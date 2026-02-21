"""
Attacker Profiles API Endpoint.
Provides per-IP attacker profiles, threat levels, TTPs, and AI-generated reports.
"""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.api import deps
from app.models.attacker import AttackerProfile
from app.models.attack import Attack

router = APIRouter()


@router.get("/")
async def list_attackers(db: AsyncSession = Depends(deps.get_db)):
    """List all unique attacker profiles ordered by threat level."""
    result = await db.execute(
        select(AttackerProfile).order_by(
            AttackerProfile.reputation_score.desc(),
            AttackerProfile.last_seen.desc()
        )
    )
    profiles = result.scalars().all()

    return [
        {
            "ip": p.ip_address,
            "country": p.country,
            "city": p.city,
            "threat_level": p.threat_level,
            "total_attacks": p.total_attacks,
            "reputation_score": round(p.reputation_score or 0.0, 2),
            "first_seen": str(p.first_seen),
            "last_seen": str(p.last_seen),
            "actor_type": p.ai_actor_type,
            "tags": p.tags or [],
            "protocols_used": p.protocols_used or [],
            "ttp_count": len(p.ttps or {}),
            "tools": p.tool_signatures or [],
        }
        for p in profiles
    ]


@router.get("/{ip}")
async def get_attacker_detail(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Full detail of one attacker: profile + recent attacks + commands."""
    result = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail=f"No profile found for {ip}")

    attacks_res = await db.execute(
        select(Attack).where(Attack.src_ip == ip)
        .order_by(Attack.timestamp.desc()).limit(50)
    )
    attacks = attacks_res.scalars().all()

    return {
        "ip": profile.ip_address,
        "country": profile.country,
        "city": profile.city,
        "threat_level": profile.threat_level,
        "total_attacks": profile.total_attacks,
        "reputation_score": round(profile.reputation_score or 0.0, 2),
        "first_seen": str(profile.first_seen),
        "last_seen": str(profile.last_seen),
        "actor_type": profile.ai_actor_type,
        "tags": profile.tags or [],
        "protocols_used": profile.protocols_used or [],
        "tool_signatures": profile.tool_signatures or [],
        "ttps": profile.ttps or {},
        "commands_seen": profile.commands_seen or [],
        "ai_report": profile.ai_report,
        "recent_attacks": [
            {
                "id": a.id,
                "timestamp": str(a.timestamp),
                "protocol": a.protocol,
                "payload": a.payload,
                "ai_intent": a.ai_intent,
                "ai_summary": a.ai_summary,
                "risk_score": a.risk_score,
                "ttps": a.ttp_tags,
                "raw_command": a.raw_command,
            }
            for a in attacks
        ],
    }


@router.post("/{ip}/generate-report")
async def generate_ai_report(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Trigger Gemini to generate a fresh AI threat report for this attacker."""
    from app.services.attacker_profiler import generate_ai_report_for_attacker
    report = await generate_ai_report_for_attacker(ip, db)
    return {"ip": ip, "report": report}


@router.get("/{ip}/report/download")
async def download_intel_report(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Download a full HTML Intelligence Report for this attacker (printable/save-as-PDF)."""
    from fastapi.responses import HTMLResponse
    from jinja2 import Environment, FileSystemLoader
    from pathlib import Path
    from datetime import datetime as dt

    result = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail=f"No profile found for {ip}")

    attacks_res = await db.execute(
        select(Attack).where(Attack.src_ip == ip).order_by(Attack.timestamp.asc())
    )
    attacks = attacks_res.scalars().all()

    # Render Jinja2 template
    templates_dir = Path(__file__).parent.parent.parent.parent / "templates"
    env = Environment(loader=FileSystemLoader(str(templates_dir)), autoescape=True)
    template = env.get_template("report_template.html")

    html = template.render(
        attacker_ip=ip,
        generated_at=dt.utcnow().strftime("%Y-%m-%d %H:%M:%S"),
        threat_level=profile.threat_level or "MEDIUM",
        country=profile.country or "Unknown",
        city=profile.city or "Unknown",
        total_attacks=profile.total_attacks or 0,
        actor_type=profile.ai_actor_type or "Unknown",
        first_seen=str(profile.first_seen)[:19] if profile.first_seen else "Unknown",
        last_seen=str(profile.last_seen)[:19] if profile.last_seen else "Unknown",
        reputation_score=round(profile.reputation_score or 0.0, 1),
        protocols_used=profile.protocols_used or [],
        ttps=profile.ttps or {},
        tool_signatures=profile.tool_signatures or [],
        commands_seen=profile.commands_seen or [],
        ai_report=profile.ai_report or "",
        ai_source="gemini" if profile.ai_report else "heuristic",
    )

    safe_ip = ip.replace(".", "_").replace(":", "_")
    filename = f"threat_report_{safe_ip}.html"
    return HTMLResponse(
        content=html,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@router.get("/{ip}/report/json")
async def get_report_json(ip: str, db: AsyncSession = Depends(deps.get_db)):
    """Retrieve full attacker intelligence data in machine-readable JSON format."""
    import json
    result = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = result.scalar_one_or_none()
    if not profile:
        raise HTTPException(status_code=404, detail="Attacker not found")
    
    # Ensure nested data is properly formatted
    return {
        "ip": profile.ip_address,
        "threat_level": profile.threat_level,
        "first_seen": str(profile.first_seen) if profile.first_seen else None,
        "last_seen": str(profile.last_seen) if profile.last_seen else None,
        "total_attacks": profile.total_attacks,
        "geo": {
            "country": profile.country,
            "city": profile.city,
        },
        "ttps": profile.ttps or {},
        "protocols": profile.protocols_used or [],
        "commands": profile.commands_seen or [],
        "reputation_score": profile.reputation_score,
        "ai_assessment": {
            "actor_type": profile.ai_actor_type,
            "narrative": profile.ai_report,
            "source": "gemini" if profile.ai_report else "heuristic"
        }
    }

