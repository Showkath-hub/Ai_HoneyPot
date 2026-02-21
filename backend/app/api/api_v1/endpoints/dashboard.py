"""
Dashboard API v2.0 - Real-time stats, AI summary via Gemini, protocol breakdown, and timeline.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from app.api import deps
from app.models.attack import Attack
from app.models.session import Session
from app.models.attacker import AttackerProfile
from app.services.geoip_service import geoip_service
from datetime import datetime, timedelta
import logging

router = APIRouter()
logger = logging.getLogger("dashboard_api")


@router.get("/stats")
async def get_stats(db: AsyncSession = Depends(deps.get_db)):
    """Real-time aggregate stats."""
    result_attacks = await db.execute(select(Attack))
    attacks = result_attacks.scalars().all()

    result_profiles = await db.execute(select(AttackerProfile))
    profiles = result_profiles.scalars().all()

    unique_ips = set(a.src_ip for a in attacks)
    high_risk = [a for a in attacks if (a.risk_score or 0) > 0.75]

    # Threat level from profiles
    critical_count = sum(1 for p in profiles if p.threat_level == "CRITICAL")
    high_count = sum(1 for p in profiles if p.threat_level == "HIGH")

    global_threat = "CRITICAL" if critical_count > 0 else "HIGH" if high_count > 0 else "MEDIUM" if attacks else "LOW"

    # Top protocols
    protocol_counts = {}
    for a in attacks:
        proto = a.protocol or "UNKNOWN"
        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
    top_protocols = sorted(protocol_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    # Top TTPs
    ttp_counts = {}
    for a in attacks:
        for tid in (a.ttp_tags or {}).keys():
            ttp_counts[tid] = ttp_counts.get(tid, 0) + 1
    top_ttps = sorted(ttp_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    return {
        "total_attacks": len(attacks),
        "unique_attackers": len(unique_ips),
        "high_risk_events": len(high_risk),
        "global_threat_level": global_threat,
        "total_sessions": len(profiles),
        "critical_attackers": critical_count,
        "protocol_breakdown": dict(top_protocols),
        "top_ttps": dict(top_ttps),
    }


@router.get("/map-data")
async def get_map_data(db: AsyncSession = Depends(deps.get_db)):
    result = await db.execute(
        select(Attack).order_by(Attack.timestamp.desc()).limit(200)
    )
    attacks = result.scalars().all()

    target_lat = 16.4419  # KL University, India
    target_lon = 80.6340

    map_data = []
    for a in attacks:
        lat, lon = a.geo_lat, a.geo_lon
        country, city = a.geo_country, a.geo_city

        if not lat:
            lat, lon, country, city = geoip_service.get_location(a.src_ip)
        if not lat:
            continue

        # Color by threat intensity
        risk = a.risk_score or 0
        color = "#ff0000" if risk > 0.85 else "#ff8c00" if risk > 0.6 else "#ffd700"

        map_data.append({
            "id": a.id,
            "src_lat": lat,
            "src_lon": lon,
            "dst_lat": target_lat,
            "dst_lon": target_lon,
            "country": country,
            "city": city,
            "src_ip": a.src_ip,
            "timestamp": str(a.timestamp),
            "protocol": a.protocol,
            "ai_intent": a.ai_intent,
            "color": color,
            "risk_score": risk,
        })

    return map_data


@router.get("/ai-summary")
async def get_ai_summary(db: AsyncSession = Depends(deps.get_db)):
    """Generate AI insights using Gemini based on recent high-risk attacks."""
    result = await db.execute(
        select(Attack)
        .where(Attack.risk_score > 0.5)
        .order_by(desc(Attack.timestamp))
        .limit(10)
    )
    attacks = result.scalars().all()

    if not attacks:
        return [{"type": "INFO", "message": "🟢 System online. Monitoring all honeypot services. No threats detected.", "source": "system"}]

    # Build context
    context_parts = []
    for a in attacks[:5]:
        context_parts.append(
            f"- [{a.protocol}] from {a.src_ip} ({a.geo_country}): "
            f"intent={a.ai_intent or 'Unknown'}, risk={a.risk_score:.2f}, "
            f"payload={str(a.payload or '')[:80]}"
        )
    context = "\n".join(context_parts)

    insights = []

    # Try Gemini first
    try:
        from app.services.ai_analysis import ai_analyzer
        if ai_analyzer._available:
            import google.generativeai as genai
            import json, re

            prompt = f"""You are a SOC analyst AI. Analyze these honeypot attack events and return ONLY valid JSON array.

RECENT HIGH-RISK ATTACKS:
{context}

Return a JSON array of 3-4 insights (no markdown, no extra text):
[
  {{"type": "CRITICAL|WARNING|ALERT|INFO", "message": "concise insight", "source": "gemini"}},
  ...
]"""
            response = ai_analyzer._model.generate_content(
                prompt,
                generation_config={"response_mime_type": "application/json", "max_output_tokens": 400}
            )
            raw = response.text.strip()
            if raw.startswith("```"):
                raw = re.sub(r"```(?:json)?\n?", "", raw).strip("`").strip()
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                insights = parsed[:4]
    except Exception as e:
        logger.warning(f"Gemini summary failed: {e}")

    # Heuristic fallback
    if not insights:
        for a in attacks[:4]:
            p = str(a.payload or "").lower()
            if a.risk_score > 0.85:
                atype = "CRITICAL"
            elif a.risk_score > 0.65:
                atype = "WARNING"
            else:
                atype = "ALERT"
            msg = (
                f"{a.ai_intent or 'Suspicious activity'} from {a.src_ip} "
                f"({a.geo_country or 'Unknown'}) via {a.protocol}"
            )
            if a.ai_summary:
                msg = a.ai_summary[:120]
            insights.append({"type": atype, "message": msg, "source": "heuristic"})

    return insights[:4]


@router.get("/protocol-breakdown")
async def protocol_breakdown(db: AsyncSession = Depends(deps.get_db)):
    """Attack count by protocol for charts."""
    result = await db.execute(select(Attack))
    attacks = result.scalars().all()
    counts = {}
    for a in attacks:
        p = a.protocol or "UNKNOWN"
        counts[p] = counts.get(p, 0) + 1
    return [{"protocol": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)]


@router.get("/timeline")
async def attack_timeline(db: AsyncSession = Depends(deps.get_db)):
    """Attacks per hour for last 24 hours."""
    since = datetime.utcnow() - timedelta(hours=24)
    result = await db.execute(
        select(Attack).where(Attack.timestamp >= since).order_by(Attack.timestamp.asc())
    )
    attacks = result.scalars().all()

    # Bucket by hour
    buckets = {}
    for a in attacks:
        if a.timestamp:
            hour = a.timestamp.strftime("%Y-%m-%d %H:00")
            buckets[hour] = buckets.get(hour, 0) + 1

    return [{"hour": k, "count": v} for k, v in sorted(buckets.items())]
