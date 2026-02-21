"""
AI-Enhanced HoneyPot & Deception System v2.0
Main FastAPI application - Starts all honeypot services on boot.
"""
import asyncio
import logging
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from app.api import router as api_router
from app.core.config import settings

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("honeypot.main")

app = FastAPI(
    title="AI Enhanced HoneyPot & Deception System",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    description=(
        "v2.0 — Adaptive multi-protocol honeypot powered by Google Gemini 1.5 Flash. "
        "Real-time TTP fingerprinting, attacker profiling, and threat intel export."
    ),
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

# CORS
origins = [
    "http://localhost:3000",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register HTTP Honeypot Routes
from app.services.honeypots import http_honeypot
app.include_router(api_router, prefix=settings.API_V1_STR)
app.include_router(http_honeypot.router, prefix="", tags=["http-honeypots"])


@app.on_event("startup")
async def startup():
    """Initialize DB and start all honeypot services."""
    # 1. Initialize database
    from app.db.session import engine
    from app.db.base import Base
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    logger.info("✅ Database initialized")

    # 2. Initialize AI Engine
    from app.services.ai_analysis import ai_analyzer
    status = "Gemini 1.5 Flash ✅" if ai_analyzer._available else "Heuristic fallback ⚠️ (set GEMINI_API_KEY)"
    logger.info(f"🤖 AI Engine: {status}")

    # 3. Start TCP Honeypots as background tasks
    # --- Telnet
    asyncio.create_task(
        _start_service("Telnet", _import_and_start("app.services.honeypots.telnet_honeypot", "start_telnet_server", port=settings.TELNET_PORT))
    )

    # --- SSH
    asyncio.create_task(
        _start_service("SSH", _import_and_start("app.services.honeypots.ssh_honeypot", "start_ssh_honeypot", port=settings.SSH_PORT))
    )

    # --- MySQL
    asyncio.create_task(
        _start_service("MySQL", _import_and_start("app.services.honeypots.mysql_honeypot", "start_mysql_honeypot", port=settings.MYSQL_PORT))
    )

    # --- SMTP
    asyncio.create_task(
        _start_service("SMTP", _import_and_start("app.services.honeypots.smtp_honeypot", "start_smtp_honeypot", port=settings.SMTP_PORT))
    )

    # --- RDP
    asyncio.create_task(
        _start_service("RDP", _import_and_start("app.services.honeypots.rdp_honeypot", "start_rdp_honeypot", port=settings.RDP_PORT))
    )

    # --- DNS (UDP)
    asyncio.create_task(
        _start_service("DNS", _import_and_start("app.services.honeypots.dns_honeypot", "start_dns_honeypot", port=settings.DNS_PORT))
    )

    # --- Port Probe Listeners (broad scan detection)
    asyncio.create_task(
        _start_service("PortProbes", _import_probe_listeners())
    )

    logger.info("🍯 All honeypot services launching...")
    logger.info("=" * 60)
    logger.info("   AI HONEYPOT v2.0 — LIVE ATTACK SURFACE READY")
    logger.info(f"   SSH:    port {settings.SSH_PORT}")
    logger.info(f"   Telnet: port {settings.TELNET_PORT}")
    logger.info(f"   MySQL:  port {settings.MYSQL_PORT}")
    logger.info(f"   SMTP:   port {settings.SMTP_PORT}")
    logger.info(f"   RDP:    port {settings.RDP_PORT}")
    logger.info(f"   DNS:    port {settings.DNS_PORT} (UDP)")
    logger.info(f"   HTTP:   /erp/login, /wp-admin, /phpmyadmin, /admin")
    logger.info("=" * 60)


async def _start_service(name: str, coro):
    """Wrapper that catches service startup errors gracefully."""
    try:
        await coro
    except Exception as e:
        logger.error(f"❌ {name} honeypot start error: {e}")


async def _import_and_start(module_path: str, func_name: str, **kwargs):
    import importlib
    mod = importlib.import_module(module_path)
    fn = getattr(mod, func_name)
    await fn(**kwargs)


async def _import_probe_listeners():
    from app.services.honeypots.dynamic_dispatcher import start_port_probe_listeners
    await start_port_probe_listeners()


@app.get("/")
async def root():
    return RedirectResponse(url="/erp/login")


@app.get("/api/health")
async def health():
    from app.services.ai_analysis import ai_analyzer
    return {
        "status": "operational",
        "version": "2.0.0",
        "ai_engine": "gemini-1.5-flash" if ai_analyzer._available else "heuristic",
        "honeypots": ["SSH", "Telnet", "MySQL", "SMTP", "RDP", "DNS", "HTTP-ERP", "HTTP-WP", "HTTP-PMA", "HTTP-Admin"],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
