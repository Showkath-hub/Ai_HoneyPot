from typing import List, Union, Optional
from pydantic import AnyHttpUrl, validator
from pydantic_settings import BaseSettings
import os

# Calculate correct DB Path relative to this file
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DB_PATH = os.path.join(BASE_DIR, "honeypot.db")

class Settings(BaseSettings):
    PROJECT_NAME: str = "AI Enhanced HoneyPot v2.0"
    API_V1_STR: str = "/api/v1"
    SECRET_KEY: str = "YOUR_SUPER_SECRET_KEY_HERE_CHANGE_IN_PROD"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    BACKEND_CORS_ORIGINS: List[AnyHttpUrl] = [
        "http://localhost:3000",
        "http://localhost:8000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    @validator("BACKEND_CORS_ORIGINS", pre=True)
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",")]
        elif isinstance(v, (list, str)):
            return v
        raise ValueError(v)

    # Database
    DATABASE_URL: str = f"sqlite+aiosqlite:///{DB_PATH}"

    # Gemini AI
    GEMINI_API_KEY: str = "YOUR_GEMINI_API_KEY_HERE"

    # Honeypot Ports
    SSH_PORT: int = 2222
    TELNET_PORT: int = 2323
    FTP_PORT: int = 2121
    MYSQL_PORT: int = 3306
    SMTP_PORT: int = 2525
    RDP_PORT: int = 3389
    DNS_PORT: int = 5353

    class Config:
        case_sensitive = True
        env_file = ".env"

settings = Settings()
