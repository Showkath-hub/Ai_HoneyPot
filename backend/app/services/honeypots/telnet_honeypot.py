import asyncio
import logging
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack
from datetime import datetime
import random

logger = logging.getLogger("telnet_honeypot")

WELCOME_BANNER = b"\r\nUbuntu 22.04.1 LTS (GNU/Linux 5.15.0-53-generic x86_64)\r\n\r\n"
LOGIN_PROMPT = b"login: "
PASSWORD_PROMPT = b"Password: "
SHELL_PROMPT = b"root@ubuntu:~# "

class TelnetProtocol(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.state = "CONNECT" # CONNECT, USER, PASS, SHELL
        self.username = ""
        self.password = ""
        self.ip = ""
        self.buffer = b""

    def connection_made(self, transport):
        self.transport = transport
        self.ip = transport.get_extra_info('peername')[0]
        logger.info(f"Telnet connection from {self.ip}")
        
        self.transport.write(WELCOME_BANNER)
        self.transport.write(LOGIN_PROMPT)
        self.state = "USER"

    def data_received(self, data):
        # Basic Telnet negotiation handling (IAC commands) could be added here
        # For now, we strip non-printable if needed or just handle text
        
        # Handle backspace (simple)
        if data == b'\x08' or data == b'\x7f':
            self.buffer = self.buffer[:-1]
            return

        self.buffer += data
        
        # Check for newline (Enter key)
        if b"\r\n" in self.buffer or b"\n" in self.buffer:
            line = self.buffer.decode("utf-8", errors="ignore").strip()
            self.buffer = b""
            self.handle_input(line)

    def handle_input(self, line):
        if self.state == "USER":
            self.username = line
            self.transport.write(PASSWORD_PROMPT)
            self.state = "PASS"
            return

        if self.state == "PASS":
            self.password = line
            # Default: Let them in! Capture the creds
            self.log_attack("LOGIN", f"User: {self.username} Pass: {self.password}", risk=0.7)
            
            self.transport.write(b"\r\nLast login: " + datetime.utcnow().strftime("%a %b %d %H:%M:%S").encode() + b" from 192.168.1.5\r\n")
            self.transport.write(SHELL_PROMPT)
            self.state = "SHELL"
            return

        if self.state == "SHELL":
            if not line:
                self.transport.write(SHELL_PROMPT)
                return
            
            self.log_attack("COMMAND", line, risk=0.5)
            response = self.execute_fake_command(line)
            self.transport.write(response + b"\r\n" + SHELL_PROMPT)

    def execute_fake_command(self, cmd):
        cmd = cmd.lower().strip()
        if cmd == "ls":
            return b"backup.sql  config.php  id_rsa  notes.txt  wallet.dat"
        elif cmd == "whoami":
            return b"root"
        elif cmd == "pwd":
            return b"/root"
        elif cmd == "id":
            return b"uid=0(root) gid=0(root) groups=0(root)"
        elif cmd == "help":
            return b"GNU bash, version 5.1.16(1)-release (x86_64-pc-linux-gnu)\r\nThese shell commands are defined internally.  Type `help' to see this list."
        elif cmd == "exit":
            self.transport.close()
            return b"logout"
        elif cmd == "":
            return b""
        else:
            return f"{cmd}: command not found".encode()

    def log_attack(self, type, payload, risk=0.5):
        # Fire and forget async logging task
        asyncio.create_task(self._save_to_db(type, payload, risk))

    async def _save_to_db(self, type, payload, risk):
        try:
            async with AsyncSessionLocal() as db:
                # Resolve Location
                from app.services.geoip_service import geoip_service
                lat, lon, country, city = geoip_service.get_location(self.ip)

                attack = Attack(
                    timestamp=datetime.utcnow(),
                    protocol="TELNET",
                    src_ip=self.ip,
                    dst_port=23,
                    payload=f"[{type}] {payload}",
                    geo_country=country or "Unknown",
                    geo_city=city or "Unknown",
                    geo_lat=lat,
                    geo_lon=lon,
                    risk_score=risk
                )
                db.add(attack)
                await db.commit()
                await db.refresh(attack)
                print(f"Logged Telnet Attack: {payload}")
                
                # Trigger AI Analysis
                from app.services.ai_analysis import ai_analyzer
                await ai_analyzer.analyze_attack(attack, db)
        except Exception as e:
            logger.error(f"DB Error: {e}")

async def start_telnet_server(host="0.0.0.0", port=2323):
    loop = asyncio.get_running_loop()
    server = await loop.create_server(
        lambda: TelnetProtocol(),
        host, port
    )
    logger.info(f"Telnet Honeypot started on {host}:{port}")
    async with server:
        await server.serve_forever()
