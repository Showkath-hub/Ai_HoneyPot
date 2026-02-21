"""
SSH Honeypot v2.0 - Full interactive fake SSH server using asyncssh.
Captures credentials, commands, and generates AI threat profiles.
"""
import asyncio
import asyncssh
import logging
import os
from datetime import datetime
from app.db.session import AsyncSessionLocal
from app.models.attack import Attack

logger = logging.getLogger("ssh_honeypot")

KEY_FILE = os.path.join(os.path.dirname(__file__), "ssh_host_key")

# ── Fake filesystem responses ────────────────────────────────────────────────
FAKE_FS = {
    "ls":               "backup.sql  config.php  credentials.txt  id_rsa  notes.txt  wallet.dat  .ssh",
    "ls -la":           "total 68\ndrwx------  4 root root 4096 Jan 15 09:11 .\ndrwxr-xr-x 22 root root 4096 Jan 10 08:00 ..\n-rw-------  1 root root 3248 Jan 14 22:01 backup.sql\n-rw-r--r--  1 root root 2183 Jan 15 09:11 config.php\n-rw-------  1 root root  380 Jan 14 22:01 credentials.txt\n-rw-------  1 root root 1679 Jan 13 11:50 id_rsa\n-rw-r--r--  1 root root  411 Jan 13 11:50 id_rsa.pub\n-rw-r--r--  1 root root  215 Jan 15 09:10 notes.txt\n-rw-r--r--  1 root root 6291 Jan 14 22:01 wallet.dat\ndrwx------  2 root root 4096 Jan 13 11:50 .ssh",
    "ls -al":           "total 68\ndrwx------  4 root root 4096 Jan 15 09:11 .\ndrwxr-xr-x 22 root root 4096 Jan 10 08:00 ..\n-rw-------  1 root root 3248 Jan 14 22:01 backup.sql\n-rw-------  1 root root  380 Jan 14 22:01 credentials.txt\n-rw-------  1 root root 1679 Jan 13 11:50 id_rsa",
    "pwd":              "/root",
    "whoami":           "root",
    "id":               "uid=0(root) gid=0(root) groups=0(root)",
    "hostname":         "prod-srv-01",
    "uname -a":         "Linux prod-srv-01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux",
    "uname":            "Linux",
    "uptime":           " 09:11:04 up 42 days,  3:25,  1 user,  load average: 0.01, 0.03, 0.00",
    "ps aux":           "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot         1  0.0  0.1  22580  6412 ?        Ss   Jan10   0:08 /sbin/init\nroot       312  0.0  0.2  72296  9840 ?        Ss   Jan10   0:05 /usr/sbin/sshd -D\nroot      1542  0.0  0.1  22584  5120 pts/0    Ss   09:11   0:00 bash\nmysql      892  0.0  2.1 557892 87612 ?        Ssl  Jan10   1:24 /usr/sbin/mysqld",
    "netstat -tlnp":    "Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\ntcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      312/sshd\ntcp        0      0 0.0.0.0:3306            0.0.0.0:*               LISTEN      892/mysqld\ntcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1102/apache2",
    "ifconfig":         "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n        inet6 fe80::a00:27ff:fe4e:66a1  prefixlen 64  scopeid 0x20<link>\n        ether 08:00:27:4e:66:a1  txqueuelen 1000  (Ethernet)\n        RX packets 8823  bytes 12634011 (12.6 MB)",
    "ip addr":          "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    link/ether 08:00:27:4e:66:a1 brd ff:ff:ff:ff:ff:ff\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0",
    "cat /etc/passwd":  "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev/null:/usr/sbin/nologin\nmysql:x:116:122:MySQL Server,,,:/nonexistent:/bin/false\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ndev:x:1001:1001:,,,:/home/dev:/bin/bash",
    "cat /etc/shadow":  "cat: /etc/shadow: Permission denied",
    "cat credentials.txt": "# Internal Credentials - DO NOT SHARE\ndatabase_host=10.0.2.15\ndatabase_user=dbadmin\ndatabase_pass=Sup3r$ecret2024!\napi_key=sk-prod-a1b2c3d4e5f6g7h8i9j0\nbackup_server=192.168.1.100\nbackup_pass=Backup@2024",
    "cat config.php":   "<?php\ndefine('DB_HOST', '127.0.0.1');\ndefine('DB_USER', 'root');\ndefine('DB_PASS', 'mysql_root_2024!');\ndefine('DB_NAME', 'production_db');\ndefine('APP_SECRET', 'a9f8e7d6c5b4a3b2');\n?>",
    "cat notes.txt":    "TODO:\n- Update SSL certs before Jan 20\n- Migrate DB to new server: 192.168.1.200\n- Admin panel at /admin (user: webmaster, pass: WebAdmin@123)\n- VPN: vpn.corp.local (key: /root/.ssh/vpn_key)",
    "env":              "USER=root\nHOME=/root\nLOGNAME=root\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nMYSQL_ROOT_PASSWORD=mysql_root_2024!\nSECRET_KEY=a9f8e7d6c5b4a3b2\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    "history":          "    1  ssh root@192.168.1.100\n    2  mysql -u root -p\n    3  cat credentials.txt\n    4  ls -la\n    5  scp backup.sql root@192.168.1.100:/backups/\n    6  chmod 600 id_rsa\n    7  python3 exploit.py\n    8  crontab -e",
    "crontab -l":       "# Edit this file to introduce tasks to be run by cron.\n*/5 * * * * /root/backup.sh > /dev/null 2>&1\n0 2 * * * /usr/bin/python3 /root/sync.py",
    "df -h":            "Filesystem      Size  Used Avail Use% Mounted on\nudev            1.9G     0  1.9G   0% /dev\ntmpfs           391M  1.1M  390M   1% /run\n/dev/sda1        58G   24G   31G  44% /",
    "free -h":          "               total        used        free      shared  buff/cache   available\nMem:           3.8Gi       812Mi       2.2Gi        12Mi       818Mi       2.8Gi\nSwap:          2.0Gi          0B       2.0Gi",
    "find / -name '*.txt' 2>/dev/null": "/root/notes.txt\n/var/log/syslog.txt\n/home/dev/todo.txt",
    "find / -perm -4000 2>/dev/null":   "/usr/bin/sudo\n/usr/bin/passwd\n/usr/bin/gpasswd\n/usr/lib/openssh/ssh-keysign",
}


async def _log_ssh_attack(ip: str, username: str, password: str = None, command: str = None, attack_type: str = "AUTH"):
    """Save an SSH attack event to the database and trigger AI analysis."""
    try:
        async with AsyncSessionLocal() as db:
            from app.services.geoip_service import geoip_service
            lat, lon, country, city = geoip_service.get_location(ip)

            payload = ""
            raw_cmd = None
            if attack_type == "AUTH":
                payload = f"[SSH AUTH] user={username} pass={password}"
            elif attack_type == "COMMAND":
                payload = f"[SSH CMD] user={username} $ {command}"
                raw_cmd = command

            risk = 0.7 if attack_type == "AUTH" else 0.5

            attack = Attack(
                timestamp=datetime.utcnow(),
                protocol="SSH",
                src_ip=ip,
                dst_port=2222,
                payload=payload,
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

            # AI Analysis
            from app.services.ai_analysis import ai_analyzer
            await ai_analyzer.analyze_attack(attack, db)

            # Profile update
            from app.services.attacker_profiler import update_attacker_profile
            await update_attacker_profile(db, attack)

    except Exception as e:
        logger.error(f"SSH DB logging error: {e}")


class HoneySSHServer(asyncssh.SSHServer):
    def __init__(self):
        self._ip = "Unknown"

    def connection_made(self, conn):
        self._ip = conn.get_extra_info('peername')[0]
        logger.info(f"🔐 SSH connection from {self._ip}")

    def connection_lost(self, exc):
        logger.info(f"SSH connection closed from {self._ip}")

    def password_auth_supported(self):
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        # Always reject public keys but log the attempt
        asyncio.create_task(_log_ssh_attack(self._ip, username, attack_type="PUBKEY_ATTEMPT"))
        return False

    def validate_password(self, username, password):
        asyncio.create_task(_log_ssh_attack(self._ip, username, password, attack_type="AUTH"))
        logger.warning(f"🔑 SSH creds captured from {self._ip}: {username}:{password}")
        # Accept everything to allow shell session (maximum deception)
        return True

    def begin_auth(self, username):
        return True


class HoneySSHSession(asyncssh.SSHServerSession):
    def __init__(self):
        self._ip = "Unknown"
        self._username = "root"
        self._buf = ""
        self._session = None

    def connection_made(self, chan):
        self._session = chan
        peer = chan.get_extra_info('peername')
        if peer:
            self._ip = peer[0]

    def shell_requested(self):
        return True

    def exec_requested(self, command):
        return True

    def session_started(self):
        banner = (
            "Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n\r\n"
            "Last login: Fri Jan 15 08:44:12 2024 from 192.168.1.50\r\n"
            "\r\n"
        )
        self._session.write(banner)
        self._session.write("root@prod-srv-01:~# ")

    def data_received(self, data, datatype):
        if not data:
            return
        self._buf += data

        if '\n' in self._buf or '\r' in self._buf:
            for ch in ['\r\n', '\r', '\n']:
                self._buf = self._buf.replace(ch, '\n')
            for line in self._buf.split('\n'):
                line = line.strip()
                if line:
                    asyncio.create_task(self._handle_command(line))
            self._buf = ""

    async def _handle_command(self, cmd: str):
        asyncio.create_task(_log_ssh_attack(self._ip, self._username, command=cmd, attack_type="COMMAND"))

        cmd_lower = cmd.strip().lower()

        if cmd_lower in ("exit", "logout", "quit"):
            self._session.write("logout\r\n")
            self._session.close()
            return

        # Look up fake response
        response = None
        for key, val in FAKE_FS.items():
            if cmd_lower == key or cmd.strip() == key:
                response = val
                break

        # Dynamic fallback
        if response is None:
            if cmd_lower.startswith("cd "):
                response = ""  # Silently succeed
            elif cmd_lower.startswith("cat "):
                response = f"cat: {cmd[4:].strip()}: No such file or directory"
            elif cmd_lower.startswith("mkdir "):
                response = ""
            elif cmd_lower.startswith("echo "):
                response = cmd[5:].strip().strip('"').strip("'")
            elif cmd_lower.startswith("wget ") or cmd_lower.startswith("curl "):
                response = f"--2024-01-15 09:15:33--  {cmd.split()[1] if len(cmd.split()) > 1 else 'http://unknown'}\nResolving... connected.\nError: Connection timed out."
            elif cmd_lower == "python3" or cmd_lower == "python":
                response = "Python 3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\nType 'help', 'copyright', 'credits' or 'license' for more information.\n>>> "
            elif cmd_lower.startswith("sudo "):
                response = f"[sudo] password for root: \nSorry, try again."
            elif "mysql" in cmd_lower:
                response = "Welcome to the MySQL monitor.  Commands end with ; or \\g.\nmysql> "
            else:
                response = f"bash: {cmd.split()[0]}: command not found"

        output = response.replace('\n', '\r\n') + '\r\n'
        self._session.write(output)
        self._session.write("root@prod-srv-01:~# ")

    def eof_received(self):
        self._session.close()


def _create_ssh_session():
    return HoneySSHSession()


async def start_ssh_honeypot(host="0.0.0.0", port=2222):
    """Start the full SSH honeypot server."""
    # Generate or load host key
    if not os.path.exists(KEY_FILE):
        logger.info("Generating SSH host key...")
        key = asyncssh.generate_private_key('ssh-rsa')
        key.write_private_key(KEY_FILE)

    try:
        server = await asyncssh.create_server(
            HoneySSHServer,
            host, port,
            server_host_keys=[KEY_FILE],
            process_factory=None,
            session_factory=_create_ssh_session,
        )
        logger.info(f"🔐 SSH Honeypot running on {host}:{port}")
        async with server:
            await server.serve_forever()
    except Exception as e:
        logger.error(f"SSH Honeypot failed to start: {e}")
