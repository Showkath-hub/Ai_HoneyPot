"""
DNS Honeypot v2.0 - UDP listener that logs DNS queries.
Detects DNS exfiltration, C2 beaconing, DGA (Domain Generation Algorithm) patterns.
Returns NXDOMAIN for all queries - won't become an open resolver.
"""
import asyncio
import logging
import socket
import struct
import re
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("dns_honeypot")


def _parse_dns_query(data: bytes) -> dict:
    """Parse a raw DNS query packet and extract the queried domain and type."""
    try:
        if len(data) < 12:
            return {"domain": "parse_error", "qtype": "UNKNOWN", "txid": 0}

        txid = struct.unpack(">H", data[:2])[0]
        # Skip 10 bytes of header, parse question section
        offset = 12
        labels = []
        while offset < len(data):
            length = data[offset]
            if length == 0:
                offset += 1
                break
            offset += 1
            if offset + length > len(data):
                break
            labels.append(data[offset:offset + length].decode("ascii", errors="ignore"))
            offset += length
        domain = ".".join(labels)

        qtype_raw = struct.unpack(">H", data[offset:offset + 2])[0] if offset + 2 <= len(data) else 1
        QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 255: "ANY"}
        qtype = QTYPES.get(qtype_raw, str(qtype_raw))

        return {"domain": domain, "qtype": qtype, "txid": txid}
    except Exception as e:
        return {"domain": "parse_error", "qtype": "UNKNOWN", "txid": 0}


def _build_nxdomain_response(data: bytes) -> bytes:
    """Build NXDOMAIN response for a query."""
    if len(data) < 12:
        return b""
    try:
        txid = data[:2]
        # Flags: QR=1, OPCODE=0, AA=0, TC=0, RD=1, RA=0, RCODE=3 (NXDOMAIN)
        flags = struct.pack(">H", 0x8183)
        qdcount = data[4:6]
        ancount = struct.pack(">H", 0)
        nscount = struct.pack(">H", 0)
        arcount = struct.pack(">H", 0)
        question = data[12:]  # Echo back the question section
        return txid + flags + qdcount + ancount + nscount + arcount + question
    except Exception:
        return b""


def _classify_dns_query(domain: str) -> tuple:
    """Classify the DNS query to detect suspicious patterns."""
    if not domain or domain == "parse_error":
        return "Unknown", 0.3

    domain_lower = domain.lower()

    # DGA detection: long random-looking subdomains
    labels = domain_lower.split(".")
    if labels:
        longest = max(labels, key=len)
        if len(longest) > 20 and re.match(r'^[a-f0-9]{20,}$', longest):
            return "DNS Exfiltration (Hex Encoded)", 0.90
        if len(longest) > 25 and not any(w in longest for w in ["google", "amazon", "cloudflare", "microsoft"]):
            return "DGA / DNS Tunneling", 0.85

    # Suspicious TLDs or keywords
    if any(kw in domain_lower for kw in [".onion", "tor2web", "i2p"]):
        return "Dark Web / Anonymity Network Query", 0.80

    if any(kw in domain_lower for kw in ["c2", "cnc", "bot", "ddns", "dyndns", "ngrok", "serveo"]):
        return "Possible C2 Beacon", 0.75

    # Recon queries
    if any(kw in domain_lower for kw in ["passwd", "secret", "admin", "internal", "corp", "intranet"]):
        return "Internal Network Reconnaissance", 0.65

    return "DNS Probe", 0.40


async def _log_dns_attack(ip: str, query_info: dict, classification: str, risk: float):
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            payload = (
                f"[DNS] Query: {query_info['domain']} | "
                f"Type: {query_info['qtype']} | "
                f"Classification: {classification} | "
                f"TxID: {query_info['txid']}"
            )

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol="DNS",
                src_ip=ip,
                dst_port=5353,
                payload=payload,
                raw_command=f"DNS {query_info['qtype']} {query_info['domain']}",
                geo_country=country or "Unknown",
                geo_city=city or "Unknown",
                geo_lat=lat,
                geo_lon=lon,
                risk_score=risk,
            )
            db.add(attack)
            await db.commit()
            await db.refresh(attack)

            from app.services.ai_analysis import ai_analyzer
            await ai_analyzer.analyze_attack(attack, db)
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

    except Exception as e:
        logger.error(f"DNS logging error: {e}")


class DNSProtocol(asyncio.DatagramProtocol):
    """Async UDP DNS honeypot."""

    def __init__(self):
        self.transport = None

    def connection_made(self, transport):
        self.transport = transport
        logger.info("🌐 DNS Honeypot UDP listener ready")

    def datagram_received(self, data, addr):
        ip = addr[0]
        query_info = _parse_dns_query(data)
        classification, risk = _classify_dns_query(query_info["domain"])

        logger.info(
            f"🌐 DNS query from {ip}: {query_info['domain']} ({query_info['qtype']}) "
            f"→ {classification} [{risk:.0%} risk]"
        )

        # Send NXDOMAIN response
        response = _build_nxdomain_response(data)
        if response:
            self.transport.sendto(response, addr)

        # Log attack (don't await in datagram handler)
        asyncio.create_task(_log_dns_attack(ip, query_info, classification, risk))

    def error_received(self, exc):
        logger.error(f"DNS UDP error: {exc}")


async def start_dns_honeypot(host="0.0.0.0", port=5353):
    loop = asyncio.get_running_loop()
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            lambda: DNSProtocol(),
            local_addr=(host, port),
            family=socket.AF_INET,
        )
        logger.info(f"🌐 DNS Honeypot running on UDP {host}:{port}")
        try:
            await asyncio.Future()  # Run forever
        finally:
            transport.close()
    except Exception as e:
        logger.error(f"DNS Honeypot start error: {e}")
