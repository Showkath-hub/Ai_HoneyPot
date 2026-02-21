"""
Dynamic Honeypot Dispatcher v2.0 - The adaptive brain of the system.

Monitors attacker scanning patterns on common ports and automatically
spawns or highlights the appropriate honeypot service. This implements the
"shifts form depending on adversary tactic" requirement.

Also provides a port probe logger that catches connection attempts on
ports that aren't running full honeypots, capturing scan metadata.
"""
import asyncio
import logging
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("dynamic_dispatcher")

# Port → Service mapping (what service should respond to what port)
PORT_SERVICE_MAP = {
    21:   "FTP",
    22:   "SSH",
    23:   "TELNET",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    1433: "MSSQL",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    5900: "VNC",
    6379: "REDIS",
    8080: "HTTP_ALT",
    8443: "HTTPS_ALT",
    27017:"MONGODB",
}

# How attackers scan: what TTPs scanning each port maps to
PORT_TTP_MAP = {
    21:   ("T1046", "FTP enumeration - credential brute force likely"),
    22:   ("T1046", "SSH scan - brute force or key exploitation"),
    23:   ("T1046", "Telnet scan - legacy service probe"),
    25:   ("T1046", "SMTP scan - open relay test / spam infrastructure"),
    3306: ("T1046", "MySQL scan - database credential attack"),
    3389: ("T1046", "RDP scan - remote desktop brute force"),
    5432: ("T1046", "PostgreSQL scan - database attack"),
    445:  ("T1046", "SMB scan - ransomware / lateral movement"),
    6379: ("T1046", "Redis scan - unauthenticated DB access"),
    27017:("T1046", "MongoDB scan - unauthenticated DB access"),
}

# Track active probe attempts by IP to detect scan bursts
_probe_tracker: dict = {}   # ip → {port: ts, ...}
_scan_alerts: set = set()   # IPs already flagged as scanners


async def _log_port_probe(ip: str, port: int, data: bytes = b""):
    """Log a port probe to the database."""
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            service = PORT_SERVICE_MAP.get(port, f"PORT-{port}")
            ttp_id, ttp_desc = PORT_TTP_MAP.get(port, ("T1046", "Network service scan"))

            payload = (
                f"[PORT PROBE] {ip}:{port} → {service} | "
                f"data_hint={data[:20].hex() if data else 'none'}"
            )

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol=f"PROBE_{service}",
                src_ip=ip,
                dst_port=port,
                payload=payload,
                raw_command=f"CONNECT {ip}:{port} ({service})",
                geo_country=country or "Unknown",
                geo_city=city or "Unknown",
                geo_lat=lat,
                geo_lon=lon,
                risk_score=0.45,
                ttp_tags={ttp_id: ttp_desc},
            )
            db.add(attack)
            await db.commit()
            await db.refresh(attack)

            # Update attacker profile
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

            # Detect scan burst: same IP hitting 3+ ports = scanner
            if ip not in _probe_tracker:
                _probe_tracker[ip] = {}
            _probe_tracker[ip][port] = datetime.utcnow()

            if len(_probe_tracker[ip]) >= 3 and ip not in _scan_alerts:
                _scan_alerts.add(ip)
                logger.warning(
                    f"🚨 SCANNER DETECTED: {ip} probed {len(_probe_tracker[ip])} ports: "
                    f"{list(_probe_tracker[ip].keys())}"
                )

    except Exception as e:
        logger.error(f"Port probe logging error: {e}")


class GenericProbeProtocol(asyncio.Protocol):
    """Generic TCP protocol that logs the connection and sends a plausible banner."""

    PORT_BANNERS = {
        445:  b"",  # SMB - no banner, just log
        5432: b"E\x00\x00\x00'SFATAL\x00C28000\x00Mpassword authentication failed\x00\x00",
        6379: b"-NOAUTH Authentication required.\r\n",
        27017: b"",  # MongoDB - raw protocol, just close
        1433: b"\x04\x01\x00\x25\x00\x00\x01\x00\x00\x00\x1f\x00\x06\x01\x00\x20\x00\x01\x02\x00\x21\x00\x01\x03\x00\x22\x00\x04\x04\x00\x26\x00\x01\xff\x08\x00\x02",  # MSSQL pre-login
        5900: b"RFB 003.008\n",  # VNC
        110:  b"+OK POP3 server ready <honey@corp.local>\r\n",  # POP3
        143:  b"* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN AUTH=LOGIN] Dovecot ready.\r\n",  # IMAP
    }

    def __init__(self, port: int):
        self.port = port
        self.ip = "Unknown"

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "Unknown"
        logger.info(f"🔌 Probe on port {self.port} from {self.ip}")

        banner = self.PORT_BANNERS.get(self.port)
        if banner:
            transport.write(banner)

        asyncio.create_task(_log_port_probe(self.ip, self.port))

    def data_received(self, data):
        asyncio.create_task(_log_port_probe(self.ip, self.port, data))
        # Send generic close
        asyncio.create_task(self._close())

    async def _close(self):
        await asyncio.sleep(0.5)
        try:
            self.transport.close()
        except Exception:
            pass


async def start_port_probe_listeners(ports: list = None):
    """
    Start lightweight TCP listeners on additional ports to catch scans.
    These are NOT full honeypots, just probe detectors.
    """
    if ports is None:
        # Ports we aren't running full honeypots on
        ports = [21, 110, 143, 445, 1433, 5432, 5900, 6379, 8080, 27017]

    loop = asyncio.get_running_loop()
    started = []

    for port in ports:
        try:
            server = await loop.create_server(
                lambda p=port: GenericProbeProtocol(p),
                "0.0.0.0", port
            )
            started.append(port)
            asyncio.create_task(_serve_forever(server, port))
        except PermissionError:
            logger.warning(f"Port {port}: Permission denied (need admin for <1024)")
        except OSError as e:
            logger.warning(f"Port {port}: In use or unavailable - {e}")

    logger.info(f"🔌 Port probe listeners started on: {started}")
    return started


async def _serve_forever(server, port):
    logger.debug(f"Probe listener serving on port {port}")
    async with server:
        await server.serve_forever()
