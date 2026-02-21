"""
RDP Honeypot v2.0 - Fake Remote Desktop Protocol listener on port 3389.
Sends a realistic RDP TPKT/X.224 Connection Confirm response to fingerprint
scanners like nmap, masscan, and RDP brute-force tools.
"""
import asyncio
import logging
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("rdp_honeypot")

# Realistic RDP Connection Confirm (CC) TPKT packet
# This is what a real RDP server sends after receiving a Connection Request (CR)
RDP_TPKT_CC = bytes([
    # TPKT Header: version=3, reserved=0, length=11 bytes
    0x03, 0x00, 0x00, 0x0B,
    # X.224 Connection Confirm (CC) TPDU
    0x06,        # length indicator = 6
    0xD0,        # CC TPDU code (0xD0)
    0x00, 0x00,  # DST-REF = 0
    0x00, 0x00,  # SRC-REF = 0
    0x00         # Class option = 0
])

# RDP Negotiation Response (NegotiateResponse)
# Tells client we support TLS (PROTOCOL_SSL = 0x01)
RDP_NEG_RESP = bytes([
    0x02,                    # type = TYPE_RDP_NEG_RSP
    0x00,                    # flags
    0x08, 0x00,              # length = 8
    0x01, 0x00, 0x00, 0x00  # selectedProtocol = PROTOCOL_SSL (TLS)
])

RDP_FULL_RESPONSE = RDP_TPKT_CC + RDP_NEG_RESP


async def _log_rdp_attack(ip: str, data: bytes, negotiation_hint: str):
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            payload = (
                f"[RDP CONNECT] {negotiation_hint} | "
                f"data_len={len(data)} | hex={data[:32].hex()}"
            )

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol="RDP",
                src_ip=ip,
                dst_port=3389,
                payload=payload,
                raw_command=f"RDP CONNECT {negotiation_hint}",
                geo_country=country or "Unknown",
                geo_city=city or "Unknown",
                geo_lat=lat,
                geo_lon=lon,
                risk_score=0.70,
            )
            db.add(attack)
            await db.commit()
            await db.refresh(attack)

            from app.services.ai_analysis import ai_analyzer
            await ai_analyzer.analyze_attack(attack, db)
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

    except Exception as e:
        logger.error(f"RDP logging error: {e}")


def _parse_rdp_connection_request(data: bytes) -> str:
    """Extract hints from an RDP Connection Request packet."""
    try:
        text = data.decode("ascii", errors="ignore").lower()
        hints = []
        if "cookie:" in text:
            hints.append("has_cookie (Mstshash)")
        if "rdp" in text:
            hints.append("RDP_client")
        if len(data) < 30:
            hints.append("scanner_probe (short pkt)")
        else:
            hints.append("RDP_client_handshake")
        return " | ".join(hints) if hints else "unknown_client"
    except Exception:
        return "parse_error"


class RDPProtocol(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.ip = "Unknown"
        self.responded = False

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "Unknown"
        logger.info(f"🖥️  RDP connection from {self.ip}")
        # DON'T send anything yet - wait for client's Connection Request first

    def data_received(self, data):
        if self.responded:
            return  # Already handled
        self.responded = True

        hint = _parse_rdp_connection_request(data)
        logger.warning(f"RDP probe from {self.ip}: {hint}")

        asyncio.create_task(_log_rdp_attack(self.ip, data, hint))

        # Send the realistic Connection Confirm response
        asyncio.create_task(self._respond())

    async def _respond(self):
        await asyncio.sleep(0.1)
        try:
            self.transport.write(RDP_FULL_RESPONSE)
            # Leave connection open briefly to see if they keep going
            await asyncio.sleep(3)
            self.transport.close()
        except Exception:
            pass

    def connection_lost(self, exc):
        logger.debug(f"RDP connection closed from {self.ip}")


async def start_rdp_honeypot(host="0.0.0.0", port=3389):
    loop = asyncio.get_running_loop()
    try:
        server = await loop.create_server(lambda: RDPProtocol(), host, port)
        logger.info(f"🖥️  RDP Honeypot running on {host}:{port}")
        async with server:
            await server.serve_forever()
    except PermissionError:
        logger.error(f"RDP: Port {port} may be in use by Windows. Try stopping RDP service or use 33890.")
    except Exception as e:
        logger.error(f"RDP Honeypot start error: {e}")
