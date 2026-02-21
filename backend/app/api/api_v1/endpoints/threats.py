"""
Threats API Endpoint - Export threat intelligence, honeypot status, and tunnel URLs.
"""
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.api import deps
from app.core.config import settings
import io

router = APIRouter()


@router.get("/export/json/{ip}")
async def export_json(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Download full threat intelligence JSON for one attacker IP."""
    from app.services.threat_intel_export import export_attacker_json
    data = await export_attacker_json(ip, db)
    import json
    content = json.dumps(data, indent=2, default=str)
    return StreamingResponse(
        io.BytesIO(content.encode()),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=threat_report_{ip}.json"}
    )


@router.get("/export/csv")
async def export_csv(db: AsyncSession = Depends(deps.get_db)):
    """Download all attacks as CSV."""
    from app.services.threat_intel_export import export_all_attacks_csv
    csv_content = await export_all_attacks_csv(db)
    return StreamingResponse(
        io.BytesIO(csv_content.encode()),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=honeypot_attacks.csv"}
    )


@router.get("/export/stix/{ip}")
async def export_stix(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Download STIX 2.1 threat bundle for one attacker."""
    from app.services.threat_intel_export import export_attacker_json
    data = await export_attacker_json(ip, db)
    stix = data.get("stix_bundle", {})
    import json
    content = json.dumps(stix, indent=2)
    return StreamingResponse(
        io.BytesIO(content.encode()),
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename=stix_{ip}.json"}
    )


@router.get("/honeypots/status")
async def honeypot_status():
    """Return live status of all honeypot services."""
    import asyncio
    import socket

    def probe_tcp(port: int) -> bool:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            result = s.connect_ex(("127.0.0.1", port))
            s.close()
            return result == 0
        except Exception:
            return False

    services = [
        {"name": "SSH Honeypot",       "port": settings.SSH_PORT,    "protocol": "TCP",  "icon": "SSH"},
        {"name": "Telnet Honeypot",     "port": settings.TELNET_PORT,  "protocol": "TCP",  "icon": "Telnet"},
        {"name": "FTP Honeypot",        "port": settings.FTP_PORT,     "protocol": "TCP",  "icon": "FTP"},
        {"name": "HTTP API",            "port": 8000,                  "protocol": "TCP",  "icon": "HTTP"},
        {"name": "MySQL Honeypot",      "port": settings.MYSQL_PORT,   "protocol": "TCP",  "icon": "MySQL"},
        {"name": "SMTP Honeypot",       "port": settings.SMTP_PORT,    "protocol": "TCP",  "icon": "SMTP"},
        {"name": "RDP Honeypot",        "port": settings.RDP_PORT,     "protocol": "TCP",  "icon": "RDP"},
        {"name": "DNS Honeypot",        "port": settings.DNS_PORT,     "protocol": "UDP",  "icon": "DNS"},
        {"name": "Port Probe: FTP",     "port": 21,                    "protocol": "TCP",  "icon": "Probe"},
        {"name": "Port Probe: POP3",    "port": 110,                   "protocol": "TCP",  "icon": "Probe"},
        {"name": "Port Probe: IMAP",    "port": 143,                   "protocol": "TCP",  "icon": "Probe"},
        {"name": "Port Probe: Redis",   "port": 6379,                  "protocol": "TCP",  "icon": "Probe"},
        {"name": "Port Probe: MongoDB", "port": 27017,                 "protocol": "TCP",  "icon": "Probe"},
    ]

    result = []
    for svc in services:
        if svc["protocol"] == "UDP":
            status = "running"  # UDP is hard to probe from same process
        else:
            status = "running" if probe_tcp(svc["port"]) else "stopped"
        result.append({**svc, "status": status})

    return result


@router.get("/tunnel/url")
async def get_tunnel_url_endpoint():
    """Return the active ngrok public tunnel URL (if configured)."""
    from app.services.tunnel_service import get_tunnel_url
    url = get_tunnel_url()
    return {
        "tunnel_url": url or None,
        "active": bool(url),
        "api_docs": f"{url}/api/docs" if url else None,
        "dashboard": f"{url}/api/v1/dashboard/stats" if url else None,
    }
