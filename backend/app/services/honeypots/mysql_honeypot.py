"""
MySQL Honeypot v2.0 - Fake MySQL 8.0 server that captures authentication attempts.
Sends realistic MySQL server greeting/handshake to fingerprint attackers.
"""
import asyncio
import logging
import struct
import os
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("mysql_honeypot")


def _build_mysql_handshake() -> bytes:
    """
    Build a realistic MySQL 8.0 server handshake (Protocol Version 10).
    This is what real MySQL sends first when a client connects.
    """
    # Server greeting fields
    protocol_version = 10
    server_version = b"8.0.36-Ubuntu\x00"
    connection_id = struct.pack("<I", 1337)
    auth_plugin_data_1 = os.urandom(8) + b"\x00"  # 8 bytes + NUL
    capability_flags_1 = struct.pack("<H", 0xF7FF)
    character_set = b"\x21"  # utf8
    status_flags = struct.pack("<H", 0x0002)
    capability_flags_2 = struct.pack("<H", 0x8181)
    auth_plugin_data_len = b"\x00" if True else struct.pack("B", 13)
    reserved = b"\x00" * 10
    auth_plugin_data_2 = os.urandom(12) + b"\x00"
    auth_plugin_name = b"caching_sha2_password\x00"

    payload = (
        bytes([protocol_version]) +
        server_version +
        connection_id +
        auth_plugin_data_1 +
        capability_flags_1 +
        character_set +
        status_flags +
        capability_flags_2 +
        bytes([21]) +  # auth_plugin_data_len
        reserved +
        auth_plugin_data_2 +
        auth_plugin_name
    )

    # MySQL packet: 3-byte length (little-endian) + 1-byte sequence
    pkt_len = struct.pack("<I", len(payload))[:3]
    return pkt_len + b"\x00" + payload  # sequence = 0


def _build_mysql_error(code: int = 1045, msg: str = "Access denied for user") -> bytes:
    """Build a MySQL error packet (ER_ACCESS_DENIED_ERROR)."""
    msg_bytes = msg.encode("utf-8")
    # Error packet: 0xFF + error_code (2 bytes LE) + '#' + sqlstate (5 bytes) + message
    payload = b"\xFF" + struct.pack("<H", code) + b"#28000" + msg_bytes
    pkt_len = struct.pack("<I", len(payload))[:3]
    return pkt_len + b"\x02" + payload  # sequence = 2


async def _log_mysql_attack(ip: str, data: bytes):
    """Parse and log a MySQL connection attempt."""
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            # Try to extract username from client handshake response
            username = "unknown"
            try:
                # Skip 4 header bytes + 4 capability flags + 4 max packet + 1 charset + 23 reserved
                offset = 4 + 4 + 4 + 1 + 23
                if len(data) > offset:
                    raw = data[offset:]
                    null_pos = raw.find(b"\x00")
                    if null_pos > 0:
                        username = raw[:null_pos].decode("utf-8", errors="ignore")
            except Exception:
                pass

            payload = f"[MYSQL AUTH] user={username} | raw_len={len(data)} | hex={data[:32].hex()}"

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol="MYSQL",
                src_ip=ip,
                dst_port=3306,
                payload=payload,
                raw_command=f"CONNECT user={username}",
                geo_country=country or "Unknown",
                geo_city=city or "Unknown",
                geo_lat=lat,
                geo_lon=lon,
                risk_score=0.75,
            )
            db.add(attack)
            await db.commit()
            await db.refresh(attack)

            from app.services.ai_analysis import ai_analyzer
            await ai_analyzer.analyze_attack(attack, db)
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

    except Exception as e:
        logger.error(f"MySQL logging error: {e}")


class MySQLProtocol(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.ip = "Unknown"
        self.greeted = False

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "Unknown"
        logger.info(f"🗄️  MySQL connection from {self.ip}")

        # Send handshake immediately
        self.transport.write(_build_mysql_handshake())
        self.greeted = True

    def data_received(self, data):
        if self.greeted and len(data) > 4:
            logger.warning(f"MySQL auth attempt from {self.ip}: {len(data)} bytes")
            asyncio.create_task(_log_mysql_attack(self.ip, data))
            # Send plausible error (access denied) after brief delay
            asyncio.create_task(self._delayed_error())

    async def _delayed_error(self):
        await asyncio.sleep(0.3)
        try:
            self.transport.write(_build_mysql_error())
            await asyncio.sleep(0.5)
            self.transport.close()
        except Exception:
            pass

    def connection_lost(self, exc):
        logger.debug(f"MySQL connection closed from {self.ip}")


async def start_mysql_honeypot(host="0.0.0.0", port=3306):
    loop = asyncio.get_running_loop()
    try:
        server = await loop.create_server(lambda: MySQLProtocol(), host, port)
        logger.info(f"🗄️  MySQL Honeypot running on {host}:{port}")
        async with server:
            await server.serve_forever()
    except PermissionError:
        logger.error(f"MySQL: Port {port} requires admin. Try port 3307.")
    except Exception as e:
        logger.error(f"MySQL Honeypot start error: {e}")
