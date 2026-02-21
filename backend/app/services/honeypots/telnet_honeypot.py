import asyncio
import logging
from datetime import datetime
import random
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("telnet_honeypot")

WELCOME_BANNER = b"\r\nUbuntu 22.04.1 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
LOGIN_PROMPT = b"login: "
PASSWORD_PROMPT = b"Password: "
SHELL_PROMPT = b"root@prod-srv-01:~# "

FAKE_COMMANDS = {
    "ls":        b"backup.sql  config.php  credentials.txt  id_rsa  notes.txt  wallet.dat",
    "ls -la":    b"total 56\ndrwx------  2 root root 4096 Jan 15 09:11 .\n-rw-------  1 root root 3248 Jan 14 backup.sql\n-rw-r--r--  1 root root 2183 Jan 15 config.php\n-rw-------  1 root root  380 Jan 14 credentials.txt",
    "pwd":       b"/root",
    "whoami":    b"root",
    "id":        b"uid=0(root) gid=0(root) groups=0(root)",
    "uname -a":  b"Linux prod-srv-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "hostname":  b"prod-srv-01",
    "ps aux":    b"USER       PID %CPU %MEM COMMAND\nroot         1  0.0  0.1 /sbin/init\nmysql      892  0.0  2.1 /usr/sbin/mysqld",
    "netstat -tlnp": b"tcp 0 0 0.0.0.0:22 LISTEN 312/sshd\ntcp 0 0 0.0.0.0:3306 LISTEN 892/mysqld",
    "ifconfig":  b"eth0: inet 10.0.2.15 netmask 255.255.255.0",
    "cat /etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndev:x:1001:1001::/home/dev:/bin/bash",
    "cat credentials.txt": b"database_pass=Sup3r$ecret2024!\napi_key=sk-prod-a1b2c3\nbackup_pass=Backup@2024",
    "env":       b"USER=root\nMYSQL_ROOT_PASSWORD=mysql_root_2024!\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "history":   b"    1  ssh root@192.168.1.100\n    2  mysql -u root -p\n    3  cat credentials.txt",
    "exit":      b"logout",
    "help":      b"GNU bash 5.1 - available commands: ls, cat, pwd, whoami, id, history, exit",
}


class TelnetProtocol(asyncio.Protocol):
    def __init__(self):
        self.transport = None
        self.state = "CONNECT"
        self.username = ""
        self.password = ""
        self.ip = ""
        self.buffer = b""

    def connection_made(self, transport):
        self.transport = transport
        self.ip = transport.get_extra_info('peername')[0]
        logger.info(f"📟 Telnet connection from {self.ip}")
        self.transport.write(WELCOME_BANNER)
        self.transport.write(LOGIN_PROMPT)
        self.state = "USER"

    def data_received(self, data):
        if data == b'\x08' or data == b'\x7f':
            self.buffer = self.buffer[:-1]
            return
        self.buffer += data
        if b"\r\n" in self.buffer or b"\n" in self.buffer:
            line = self.buffer.decode("utf-8", errors="ignore").strip()
            self.buffer = b""
            self.handle_input(line)

    def handle_input(self, line):
        if self.state == "USER":
            self.username = line
            self.transport.write(PASSWORD_PROMPT)
            self.state = "PASS"
        elif self.state == "PASS":
            self.password = line
            self.log_attack("AUTH", f"user={self.username} pass={self.password}", risk=0.75)
            last_date = datetime.utcnow().strftime("%a %b %d %H:%M:%S")
            self.transport.write(
                b"\r\nLast login: " + last_date.encode() +
                b" from 192.168.1.50\r\n" + SHELL_PROMPT
            )
            self.state = "SHELL"
        elif self.state == "SHELL":
            if not line:
                self.transport.write(SHELL_PROMPT)
                return
            self.log_attack("COMMAND", line, risk=0.5)
            response = self.execute_command(line)
            self.transport.write(response + b"\r\n" + SHELL_PROMPT)

    def execute_command(self, cmd):
        key = cmd.strip().lower()
        if key in FAKE_COMMANDS:
            if key == "exit":
                self.transport.close()
            return FAKE_COMMANDS[key]
        elif key.startswith("cat "):
            return f"{key[4:].strip()}: No such file or directory".encode()
        elif key.startswith("cd "):
            return b""
        elif key.startswith("echo "):
            return cmd[5:].strip().encode()
        elif key.startswith("wget ") or key.startswith("curl "):
            return b"Error: Connection timed out."
        elif "mysql" in key:
            return b"Welcome to the MySQL monitor.\nmysql> "
        else:
            return f"{cmd.split()[0] if cmd.split() else cmd}: command not found".encode()

    def log_attack(self, atype, payload, risk=0.5):
        asyncio.create_task(self._save_to_db(atype, payload, risk))

    async def _save_to_db(self, atype, payload, risk):
        try:
            async with AsyncSessionLocal() as db:
                from app.services.geoip_service import geoip_service
                lat, lon, country, city = geoip_service.get_location(self.ip)

                raw_cmd = payload if atype == "COMMAND" else None
                attack = Attack(
                    timestamp=datetime.utcnow(),
                    protocol="TELNET",
                    src_ip=self.ip,
                    dst_port=2323,
                    payload=f"[{atype}] {payload}",
                    raw_command=raw_cmd,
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
            logger.error(f"Telnet DB error: {e}")


async def start_telnet_server(host="0.0.0.0", port=2323):
    loop = asyncio.get_running_loop()
    server = await loop.create_server(lambda: TelnetProtocol(), host, port)
    logger.info(f"📟 Telnet Honeypot running on {host}:{port}")
    async with server:
        await server.serve_forever()
