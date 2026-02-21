"""
Threat Intelligence Export Service.
Exports attacker data as JSON, CSV, and STIX 2.1 lite bundles.
"""
import json
import csv
import io
import logging
from datetime import datetime, timezone
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.attack import Attack
from app.models.attacker import AttackerProfile
from app.models.threat_report import ThreatReport

logger = logging.getLogger("threat_intel_export")


def _make_stix_bundle(profile: AttackerProfile, attacks: list) -> dict:
    """Generate a STIX 2.1 lite bundle for the attacker."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ip = profile.ip_address
    ttps = profile.ttps or {}

    objects = []

    # Threat Actor
    actor_id = f"threat-actor--honeypot-{ip.replace('.', '-')}"
    objects.append({
        "type": "threat-actor",
        "spec_version": "2.1",
        "id": actor_id,
        "created": now,
        "modified": now,
        "name": f"Unknown Actor ({ip})",
        "description": profile.ai_report or f"Attacker from {ip}",
        "threat_actor_types": ["criminal"],
        "sophistication": profile.ai_actor_type or "Unknown",
        "labels": profile.tags or [],
    })

    # Observable IPv4
    obs_id = f"ipv4-addr--{ip.replace('.', '-')}"
    objects.append({
        "type": "ipv4-addr",
        "spec_version": "2.1",
        "id": obs_id,
        "value": ip,
    })

    # Attack Patterns (TTPs)
    for tid, tname in ttps.items():
        ap_id = f"attack-pattern--{tid.lower()}"
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "name": f"{tid} - {tname}",
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": tid,
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
            }]
        })

    # Indicators (attack events)
    for a in attacks[-10:]:
        ind_id = f"indicator--attack-{a.id}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created": a.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if a.timestamp else now,
            "modified": now,
            "name": f"{a.protocol} attack from {a.src_ip}",
            "pattern": f"[ipv4-addr:value = '{a.src_ip}']",
            "pattern_type": "stix",
            "valid_from": a.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ") if a.timestamp else now,
            "labels": ["malicious-activity"],
            "description": a.ai_summary or a.payload or "",
        })

    return {
        "type": "bundle",
        "id": f"bundle--honeypot-{ip.replace('.', '-')}",
        "spec_version": "2.1",
        "objects": objects,
    }


async def export_attacker_json(ip: str, db: AsyncSession) -> dict:
    """Full JSON threat intelligence report for one attacker."""
    profile_res = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = profile_res.scalar_one_or_none()

    attacks_res = await db.execute(
        select(Attack).where(Attack.src_ip == ip).order_by(Attack.timestamp.asc())
    )
    attacks = attacks_res.scalars().all()

    if not profile:
        return {"error": f"No profile found for {ip}"}

    attack_list = []
    for a in attacks:
        attack_list.append({
            "id": a.id,
            "timestamp": str(a.timestamp),
            "protocol": a.protocol,
            "dst_port": a.dst_port,
            "payload": a.payload,
            "ai_intent": a.ai_intent,
            "ai_summary": a.ai_summary,
            "confidence": a.ai_confidence,
            "risk_score": a.risk_score,
            "ttps": a.ttp_tags,
            "tool_guess": a.tool_guess,
            "raw_command": a.raw_command,
            "geo": {"country": a.geo_country, "city": a.geo_city, "lat": a.geo_lat, "lon": a.geo_lon},
        })

    stix = _make_stix_bundle(profile, attacks)

    report = {
        "report_generated": datetime.utcnow().isoformat() + "Z",
        "system": "AI-Enhanced HoneyPot v2.0",
        "attacker": {
            "ip": ip,
            "country": profile.country,
            "city": profile.city,
            "first_seen": str(profile.first_seen),
            "last_seen": str(profile.last_seen),
            "total_attacks": profile.total_attacks,
            "threat_level": profile.threat_level,
            "reputation_score": round(profile.reputation_score or 0.0, 2),
            "tags": profile.tags,
            "tool_signatures": profile.tool_signatures,
            "ttps": profile.ttps,
            "protocols_used": profile.protocols_used,
            "commands_seen": profile.commands_seen,
            "actor_type": profile.ai_actor_type,
            "ai_report": profile.ai_report,
        },
        "attacks": attack_list,
        "stix_bundle": stix,
    }

    # Save to ThreatReport table
    try:
        tr = ThreatReport(
            attacker_ip=ip,
            created_at=datetime.utcnow(),
            executive_summary=profile.ai_report or f"Attacker {ip} - {profile.threat_level} threat",
            ttps_observed=[f"{k} - {v}" for k, v in (profile.ttps or {}).items()],
            tools_used=profile.tool_signatures or [],
            total_attacks=profile.total_attacks or 0,
            protocols_targeted=profile.protocols_used or [],
            stix_bundle=json.dumps(stix),
            raw_json=json.dumps(report),
        )
        db.add(tr)
        await db.commit()
    except Exception as e:
        logger.warning(f"Could not save ThreatReport to DB: {e}")

    return report


async def export_all_attacks_csv(db: AsyncSession) -> str:
    """Export all attacks as CSV string."""
    result = await db.execute(select(Attack).order_by(Attack.timestamp.asc()))
    attacks = result.scalars().all()

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=[
        "id", "timestamp", "protocol", "src_ip", "dst_port",
        "geo_country", "geo_city", "risk_score",
        "ai_intent", "ai_summary", "ttps", "tool_guess", "payload"
    ])
    writer.writeheader()
    for a in attacks:
        writer.writerow({
            "id": a.id,
            "timestamp": str(a.timestamp),
            "protocol": a.protocol,
            "src_ip": a.src_ip,
            "dst_port": a.dst_port,
            "geo_country": a.geo_country,
            "geo_city": a.geo_city,
            "risk_score": a.risk_score,
            "ai_intent": a.ai_intent,
            "ai_summary": a.ai_summary,
            "ttps": json.dumps(a.ttp_tags or {}),
            "tool_guess": a.tool_guess,
            "payload": (a.payload or "")[:200],
        })

    return output.getvalue()
