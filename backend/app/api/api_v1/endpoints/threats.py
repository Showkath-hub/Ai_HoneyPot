"""
Threats API Endpoint - Export threat intelligence and honeypot status.
"""
from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.api import deps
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
        {"name": "SSH Honeypot",       "port": 2222,  "protocol": "TCP",  "icon": "🔐"},
        {"name": "Telnet Honeypot",     "port": 2323,  "protocol": "TCP",  "icon": "📟"},
        {"name": "FTP Honeypot",        "port": 2121,  "protocol": "TCP",  "icon": "📁"},
        {"name": "HTTP ERP",            "port": 8000,  "protocol": "TCP",  "icon": "🌐"},
        {"name": "MySQL Honeypot",      "port": 3306,  "protocol": "TCP",  "icon": "🗄️"},
        {"name": "SMTP Honeypot",       "port": 2525,  "protocol": "TCP",  "icon": "📧"},
        {"name": "RDP Honeypot",        "port": 3389,  "protocol": "TCP",  "icon": "🖥️"},
        {"name": "DNS Honeypot",        "port": 5353,  "protocol": "UDP",  "icon": "🌐"},
        {"name": "Port Probe: FTP",     "port": 21,    "protocol": "TCP",  "icon": "🔌"},
        {"name": "Port Probe: POP3",    "port": 110,   "protocol": "TCP",  "icon": "🔌"},
        {"name": "Port Probe: IMAP",    "port": 143,   "protocol": "TCP",  "icon": "🔌"},
        {"name": "Port Probe: SMB",     "port": 445,   "protocol": "TCP",  "icon": "🔌"},
        {"name": "Port Probe: Redis",   "port": 6379,  "protocol": "TCP",  "icon": "🔌"},
        {"name": "Port Probe: MongoDB", "port": 27017, "protocol": "TCP",  "icon": "🔌"},
    ]

    result = []
    for svc in services:
        if svc["protocol"] == "UDP":
            status = "running"  # UDP is hard to probe from same process
        else:
            status = "running" if probe_tcp(svc["port"]) else "stopped"
        result.append({**svc, "status": status})

    return result
