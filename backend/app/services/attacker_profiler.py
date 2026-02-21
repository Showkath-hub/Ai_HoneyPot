"""
Attacker Profiler Service - Maintains persistent profiles for each attacker IP.
Updates profiles after every attack and generates AI-powered threat assessments.
"""
import logging
from datetime import datetime
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.attacker import AttackerProfile
from app.models.attack import Attack

logger = logging.getLogger("attacker_profiler")


def _compute_threat_level(profile: AttackerProfile) -> str:
    score = profile.reputation_score
    attacks = profile.total_attacks
    ttps = profile.ttps or {}

    # High-impact TTPs bump level
    critical_ttps = {"T1485", "T1486", "T1059", "T1105", "T1003", "T1190"}
    if any(t in critical_ttps for t in ttps.keys()):
        score += 30

    # Multi-protocol attacks = more sophisticated
    protos = profile.protocols_used or []
    if len(set(protos)) >= 3:
        score += 20

    # Volume
    if attacks > 50:
        score += 25
    elif attacks > 10:
        score += 10

    if score >= 80 or "T1485" in ttps or "T1486" in ttps:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"
    else:
        return "LOW"


async def update_attacker_profile(db: AsyncSession, attack: Attack) -> AttackerProfile:
    """
    Create or update an attacker's profile based on a new attack event.
    Called after every attack is logged and AI-analyzed.
    """
    ip = attack.src_ip

    # Find or create profile
    result = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = result.scalar_one_or_none()

    now = datetime.utcnow()

    if not profile:
        profile = AttackerProfile(
            ip_address=ip,
            first_seen=now,
            last_seen=now,
            total_attacks=0,
            reputation_score=0.0,
            threat_level="LOW",
            country=attack.geo_country or "Unknown",
            city=attack.geo_city or "Unknown",
            ja3_hashes=[],
            tool_signatures=[],
            tags=[],
            ttps={},
            protocols_used=[],
            commands_seen=[],
        )
        db.add(profile)
        await db.flush()

    # Update basic counters
    profile.last_seen = now
    profile.total_attacks = (profile.total_attacks or 0) + 1
    profile.country = attack.geo_country or profile.country
    profile.city = attack.geo_city or profile.city

    # Update protocol list (deduplicated)
    protocols = list(profile.protocols_used or [])
    if attack.protocol and attack.protocol not in protocols:
        protocols.append(attack.protocol)
    profile.protocols_used = protocols

    # Merge TTPs
    existing_ttps = dict(profile.ttps or {})
    new_ttps = attack.ttp_tags or {}
    if isinstance(new_ttps, dict):
        for tid, tname in new_ttps.items():
            if tid in existing_ttps:
                pass  # Already tracked
            else:
                existing_ttps[tid] = tname
    profile.ttps = existing_ttps

    # Track tool signatures
    tools = list(profile.tool_signatures or [])
    if attack.tool_guess and attack.tool_guess != "Unknown" and attack.tool_guess not in tools:
        tools.append(attack.tool_guess)
    profile.tool_signatures = tools

    # Track unique commands executed
    cmds = list(profile.commands_seen or [])
    if attack.raw_command and attack.raw_command not in cmds:
        cmds.append(attack.raw_command)
        if len(cmds) > 200:
            cmds = cmds[-200:]  # Keep last 200
    profile.commands_seen = cmds

    # Update reputation score (weighted by risk)
    current_score = profile.reputation_score or 0.0
    attack_risk = (attack.risk_score or 0.0) * 100
    # Exponential moving average: new = 80% old + 20% new
    profile.reputation_score = min(100.0, (current_score * 0.85) + (attack_risk * 0.15))

    # Recompute threat level
    profile.threat_level = _compute_threat_level(profile)

    # Auto-tag
    tags = list(profile.tags or [])
    if "scanner" not in tags and any(t in (profile.ttps or {}) for t in ["T1046"]):
        tags.append("scanner")
    if "brute-force" not in tags and "T1110" in (profile.ttps or {}):
        tags.append("brute-force")
    if "exploit" not in tags and any(t in (profile.ttps or {}) for t in ["T1059", "T1190"]):
        tags.append("exploit")
    if "destructive" not in tags and any(t in (profile.ttps or {}) for t in ["T1485", "T1486"]):
        tags.append("destructive")
    profile.tags = tags

    # AI actor type (simple heuristic, refined by Gemini report)
    if profile.threat_level == "CRITICAL":
        profile.ai_actor_type = "APT / Advanced Threat"
    elif "brute-force" in tags and len(protocols) == 1:
        profile.ai_actor_type = "Botnet / Automated Scanner"
    elif len(protocols) >= 3:
        profile.ai_actor_type = "Skilled Attacker"
    else:
        profile.ai_actor_type = "Script Kiddie"

    await db.commit()
    await db.refresh(profile)

    logger.info(
        f"📋 Profile updated: {ip} | Attacks: {profile.total_attacks} | "
        f"Level: {profile.threat_level} | TTPs: {len(existing_ttps)} | "
        f"Type: {profile.ai_actor_type}"
    )
    return profile


async def generate_ai_report_for_attacker(ip: str, db: AsyncSession) -> str:
    """
    Trigger Gemini to write a full threat report for an attacker.
    """
    result = await db.execute(select(AttackerProfile).where(AttackerProfile.ip_address == ip))
    profile = result.scalar_one_or_none()

    attacks_result = await db.execute(
        select(Attack).where(Attack.src_ip == ip).order_by(Attack.timestamp.asc())
    )
    attacks = attacks_result.scalars().all()

    if not profile or not attacks:
        return "No data available for this IP."

    from app.services.ai_analysis import ai_analyzer
    report = await ai_analyzer.generate_attacker_report(ip, attacks, profile)

    profile.ai_report = report
    await db.commit()

    return report
