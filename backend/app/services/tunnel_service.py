"""
Tunnel Service — Auto-starts pyngrok tunnel on app startup.
Exposes the local backend (port 8000) via a public HTTPS URL.
"""
import logging
import asyncio

logger = logging.getLogger("tunnel_service")

_tunnel_url: str = ""


def get_tunnel_url() -> str:
    return _tunnel_url


async def start_tunnel(port: int = 8000) -> str:
    """Start ngrok HTTP tunnel. Returns public URL or empty string."""
    global _tunnel_url
    try:
        from app.core.config import settings
        token = settings.NGROK_AUTH_TOKEN
        if not token or token == "YOUR_NGROK_AUTH_TOKEN_HERE":
            logger.warning("NGROK_AUTH_TOKEN not set — tunneling disabled. Get a free token at https://dashboard.ngrok.com/")
            return ""

        from pyngrok import ngrok, conf
        conf.get_default().auth_token = token

        # Kill any existing tunnels cleanly
        try:
            ngrok.kill()
        except Exception:
            pass

        # Open HTTPS tunnel
        loop = asyncio.get_event_loop()
        tunnel = await loop.run_in_executor(None, lambda: ngrok.connect(port, "http"))
        _tunnel_url = tunnel.public_url.replace("http://", "https://")

        logger.info("=" * 60)
        logger.info(f"  NGROK TUNNEL ACTIVE")
        logger.info(f"  Public URL: {_tunnel_url}")
        logger.info(f"  API Docs:   {_tunnel_url}/docs")
        logger.info(f"  Dashboard:  {_tunnel_url}/api/v1/dashboard/stats")
        logger.info("=" * 60)
        return _tunnel_url

    except ImportError:
        logger.error("pyngrok not installed. Run: pip install pyngrok")
        return ""
    except Exception as e:
        logger.error(f"Tunnel start failed: {e}")
        return ""


def stop_tunnel():
    """Gracefully close all ngrok tunnels."""
    global _tunnel_url
    try:
        from pyngrok import ngrok
        ngrok.kill()
        _tunnel_url = ""
        logger.info("Ngrok tunnel closed.")
    except Exception:
        pass
