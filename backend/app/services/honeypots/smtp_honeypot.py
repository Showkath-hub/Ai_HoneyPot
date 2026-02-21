"""
SMTP Honeypot v2.0 - Fake Postfix SMTP server.
Captures email sender, recipient, and body data from attackers
testing for open relays or credential stuffing via SMTP.
"""
import asyncio
import logging
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("smtp_honeypot")

SMTP_BANNER = b"220 mail.corp-internal.local ESMTP Postfix (Ubuntu 22.04)\r\n"

SMTP_RESPONSES = {
    "ehlo": (
        b"250-mail.corp-internal.local\r\n"
        b"250-PIPELINING\r\n"
        b"250-SIZE 10240000\r\n"
        b"250-STARTTLS\r\n"
        b"250-AUTH LOGIN PLAIN\r\n"
        b"250-ENHANCEDSTATUSCODES\r\n"
        b"250 8BITMIME\r\n"
    ),
    "helo": b"250 mail.corp-internal.local\r\n",
    "starttls": b"454 TLS not available due to local problem\r\n",
    "auth": b"334 VXNlcm5hbWU6\r\n",  # base64("Username:")
    "mail from": b"250 2.1.0 Ok\r\n",
    "rcpt to": b"250 2.1.5 Ok\r\n",
    "data": b"354 End data with <CR LF>.<CR LF>\r\n",
    "quit": b"221 2.0.0 Bye\r\n",
    "rset": b"250 2.0.0 Ok\r\n",
    "noop": b"250 2.0.0 Ok\r\n",
    "vrfy": b"550 5.1.1 User unknown\r\n",
}


async def _log_smtp_attack(ip: str, session_data: dict):
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            payload = (
                f"[SMTP] MAIL FROM:{session_data.get('mail_from', '?')} "
                f"RCPT TO:{session_data.get('rcpt_to', '?')} "
                f"AUTH:{session_data.get('auth_attempt', 'None')} "
                f"DATA_SNIPPET:{session_data.get('data', '')[:200]}"
            )
            raw_cmd = f"MAIL FROM:{session_data.get('mail_from', '?')} RCPT TO:{session_data.get('rcpt_to', '?')}"

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol="SMTP",
                src_ip=ip,
                dst_port=2525,
                payload=payload,
                raw_command=raw_cmd,
                geo_country=country or "Unknown",
                geo_city=city or "Unknown",
                geo_lat=lat,
                geo_lon=lon,
                risk_score=0.60,
            )
            db.add(attack)
            await db.commit()
            await db.refresh(attack)

            from app.services.ai_analysis import ai_analyzer
            await ai_analyzer.analyze_attack(attack, db)
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

    except Exception as e:
        logger.error(f"SMTP logging error: {e}")


class SMTPProtocol(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.ip = "Unknown"
        self.buffer = b""
        self.session = {
            "mail_from": None,
            "rcpt_to": None,
            "auth_attempt": None,
            "data": "",
            "in_data": False,
        }
        self.logged = False

    def connection_made(self, transport):
        self.transport = transport
        peer = transport.get_extra_info("peername")
        self.ip = peer[0] if peer else "Unknown"
        logger.info(f"📧 SMTP connection from {self.ip}")
        self.transport.write(SMTP_BANNER)

    def data_received(self, data):
        self.buffer += data
        while b"\r\n" in self.buffer:
            line, self.buffer = self.buffer.split(b"\r\n", 1)
            self._handle_line(line.decode("utf-8", errors="ignore").strip())

    def _handle_line(self, line: str):
        cmd = line.upper()
        logger.debug(f"SMTP [{self.ip}]: {line}")

        if self.session["in_data"]:
            if line == ".":
                self.session["in_data"] = False
                self.transport.write(b"250 2.0.0 Ok: queued as HONEYPOT\r\n")
                if not self.logged:
                    self.logged = True
                    asyncio.create_task(_log_smtp_attack(self.ip, dict(self.session)))
            else:
                self.session["data"] += line + "\n"
            return

        lower = line.lower()
        if "mail from" in lower:
            self.session["mail_from"] = line
            self.transport.write(SMTP_RESPONSES["mail from"])
        elif "rcpt to" in lower:
            self.session["rcpt_to"] = line
            self.transport.write(SMTP_RESPONSES["rcpt to"])
        elif lower.startswith("auth"):
            self.session["auth_attempt"] = line
            self.transport.write(SMTP_RESPONSES["auth"])
        elif lower == "data":
            self.session["in_data"] = True
            self.transport.write(SMTP_RESPONSES["data"])
        elif lower.startswith("ehlo"):
            self.transport.write(SMTP_RESPONSES["ehlo"])
        elif lower.startswith("helo"):
            self.transport.write(SMTP_RESPONSES["helo"])
        elif lower == "starttls":
            self.transport.write(SMTP_RESPONSES["starttls"])
        elif lower == "quit":
            self.transport.write(SMTP_RESPONSES["quit"])
            if not self.logged and (self.session["mail_from"] or self.session["auth_attempt"]):
                self.logged = True
                asyncio.create_task(_log_smtp_attack(self.ip, dict(self.session)))
            asyncio.create_task(self._close())
        elif lower in ("rset", "noop"):
            self.transport.write(SMTP_RESPONSES.get(lower, b"500 5.5.1 Error\r\n"))
        elif lower.startswith("vrfy"):
            self.transport.write(SMTP_RESPONSES["vrfy"])
        else:
            # Log unknown commands - could be custom probes
            self.session["auth_attempt"] = (self.session.get("auth_attempt") or "") + f"|{line}"
            self.transport.write(b"500 5.5.2 Error: bad syntax\r\n")

    async def _close(self):
        await asyncio.sleep(0.1)
        self.transport.close()

    def connection_lost(self, exc):
        if not self.logged and self.session.get("mail_from"):
            asyncio.create_task(_log_smtp_attack(self.ip, dict(self.session)))


async def start_smtp_honeypot(host="0.0.0.0", port=2525):
    loop = asyncio.get_running_loop()
    try:
        server = await loop.create_server(lambda: SMTPProtocol(), host, port)
        logger.info(f"📧 SMTP Honeypot running on {host}:{port}")
        async with server:
            await server.serve_forever()
    except Exception as e:
        logger.error(f"SMTP Honeypot start error: {e}")
