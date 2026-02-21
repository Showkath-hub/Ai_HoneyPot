import logging
import asyncio
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from app.db.session import SessionLocal
from app.models.attack import Attack
from app.models.session import Session
from sqlalchemy import select
from datetime import datetime

# Custom Handler to intercept commands
class HoneyPotFTPHandler(FTPHandler):
    def on_connect(self):
        print(f"FTP Connection from {self.remote_ip}:{self.remote_port}")

    def on_login(self, username):
        # Log successful login (or attempted if we forced it)
        self.log_attack("USER_LOGIN", f"Username: {username}")

    def on_file_received(self, file):
        self.log_attack("FILE_UPLOAD", f"Uploaded: {file}")

    def on_incomplete_file_received(self, file):
        self.log_attack("FILE_UPLOAD_PARTIAL", f"Uploaded: {file}")

    def log_attack(self, command, payload):
        # We need to run sync DB code in async loop or separate thread
        # For simplicity in this demo, we'll just print, but in prod we'd push to DB
        print(f"FTP ATTACK: {self.remote_ip} - {command} - {payload}")
        
        # Async DB insertion would go here. 
        # Since pyftpdlib is threaded/async based, we need to be careful with SQLAlchemy async sessions.
        # For MVP, we will rely on standard logging which can be parsed or pushed to a queue.

async def start_ftp_honeypot(host="0.0.0.0", port=2121):
    authorizer = DummyAuthorizer()
    # Allow anonymous access to attract attackers
    authorizer.add_anonymous(r"C:\temp", perm="elradfmw") 
    
    handler = HoneyPotFTPHandler
    handler.authorizer = authorizer
    
    # On Windows, pyftpdlib might struggle with low ports if not admin. Using 2121.
    server = FTPServer((host, port), handler)
    
    logging.info(f"Starting FTP Honeypot on {host}:{port}")
    
    # Run in a separate thread so it doesn't block FastAPI
    loop = asyncio.get_event_loop()
    await loop.run_in_executor(None, server.serve_forever)
