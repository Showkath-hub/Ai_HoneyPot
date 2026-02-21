import asyncio
import asyncssh
import logging

logger = logging.getLogger("ssh_honeypot")

class HoneyPotSSHServer(asyncssh.SSHServer):
    def connection_made(self, conn):
        self._conn = conn
        logger.info('SSH Connection received from %s', conn.get_extra_info('peername')[0])

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        # Log the attempt
        logger.info('Login attempt: %s:%s', username, password)
        # Always fail or accept specific ones for high-interaction
        # For now, we accept "root:toor" to let them in and record commands
        if username == 'root' and password == 'toor':
            return True
        return False

async def start_ssh_honeypot(port=2222):
    # Load or generate host keys
    # In a real app we would load strictly
    # await asyncssh.create_server(HoneyPotSSHServer, '', port, server_host_keys=['ssh_host_key'])
    pass # Placeholder for actual runner logic, needs keys
