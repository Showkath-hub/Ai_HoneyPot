"""
Dashboard API v2.1 - With 30s TTL caching for performance + all new SDK calls.
"""
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from app.api import deps
from app.models.attack import Attack
from app.models.attacker import AttackerProfile
from app.services.geoip_service import geoip_service
from datetime import datetime, timedelta
import logging, time, json, re

router = APIRouter()
logger = logging.getLogger("dashboard_api")

# ── 30-second in-memory TTL cache ──────────────────────────────────────────
_CACHE: dict = {}
CACHE_TTL = 30  # seconds

def _cache_get(key: str):
    entry = _CACHE.get(key)
    if entry and (time.time() - entry["ts"]) < CACHE_TTL:
        return entry["data"]
    return None

def _cache_set(key: str, data):
    _CACHE[key] = {"ts": time.time(), "data": data}
    return data


@router.get("/stats")
async def get_stats(db: AsyncSession = Depends(deps.get_db)):
    """Real-time aggregate stats — cached 30s."""
    cached = _cache_get("stats")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    result_attacks = await db.execute(select(Attack))
    attacks = result_attacks.scalars().all()
    result_profiles = await db.execute(select(AttackerProfile))
    profiles = result_profiles.scalars().all()

    unique_ips = set(a.src_ip for a in attacks)
    high_risk = [a for a in attacks if (a.risk_score or 0) > 0.75]
    critical_count = sum(1 for p in profiles if p.threat_level == "CRITICAL")
    high_count = sum(1 for p in profiles if p.threat_level == "HIGH")
    global_threat = "CRITICAL" if critical_count > 0 else "HIGH" if high_count > 0 else "MEDIUM" if attacks else "LOW"

    protocol_counts: dict = {}
    ttp_counts: dict = {}
    for a in attacks:
        proto = a.protocol or "UNKNOWN"
        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1
        for tid in (a.ttp_tags or {}).keys():
            ttp_counts[tid] = ttp_counts.get(tid, 0) + 1

    data = {
        "total_attacks": len(attacks),
        "unique_attackers": len(unique_ips),
        "high_risk_events": len(high_risk),
        "global_threat_level": global_threat,
        "total_sessions": len(profiles),
        "critical_attackers": critical_count,
        "protocol_breakdown": dict(sorted(protocol_counts.items(), key=lambda x: x[1], reverse=True)[:5]),
        "top_ttps": dict(sorted(ttp_counts.items(), key=lambda x: x[1], reverse=True)[:5]),
    }
    _cache_set("stats", data)
    return JSONResponse(content=data, headers={"Cache-Control": "max-age=30", "X-Cache": "MISS"})


@router.get("/map-data")
async def get_map_data(db: AsyncSession = Depends(deps.get_db)):
    cached = _cache_get("map-data")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    result = await db.execute(select(Attack).order_by(Attack.timestamp.desc()).limit(200))
    attacks = result.scalars().all()

    target_lat, target_lon = 16.4419, 80.6340  # KL University

    map_data = []
    for a in attacks:
        lat, lon = a.geo_lat, a.geo_lon
        country, city = a.geo_country, a.geo_city
        if not lat:
            lat, lon, country, city = geoip_service.get_location(a.src_ip)
        if not lat:
            continue
        risk = a.risk_score or 0
        color = "#ff0000" if risk > 0.85 else "#ff8c00" if risk > 0.6 else "#ffd700"
        map_data.append({
            "id": a.id, "src_lat": lat, "src_lon": lon,
            "dst_lat": target_lat, "dst_lon": target_lon,
            "country": country, "city": city, "src_ip": a.src_ip,
            "timestamp": str(a.timestamp), "protocol": a.protocol,
            "ai_intent": a.ai_intent, "color": color, "risk_score": risk,
        })

    _cache_set("map-data", map_data)
    return JSONResponse(content=map_data, headers={"Cache-Control": "max-age=30", "X-Cache": "MISS"})


@router.get("/ai-summary")
async def get_ai_summary(db: AsyncSession = Depends(deps.get_db)):
    """Gemini-powered SOC insights — cached 30s."""
    cached = _cache_get("ai-summary")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    result = await db.execute(
        select(Attack).where(Attack.risk_score > 0.5).order_by(desc(Attack.timestamp)).limit(10)
    )
    attacks = result.scalars().all()

    if not attacks:
        data = [{"type": "INFO", "message": "System online. Monitoring all honeypot services. No threats detected.", "source": "system"}]
        return JSONResponse(content=_cache_set("ai-summary", data), headers={"Cache-Control": "max-age=30"})

    context_parts = []
    for a in attacks[:5]:
        context_parts.append(
            f"- [{a.protocol}] from {a.src_ip} ({a.geo_country}): "
            f"intent={a.ai_intent or 'Unknown'}, risk={a.risk_score:.2f}, "
            f"payload={str(a.payload or '')[:80]}"
        )
    context = "\n".join(context_parts)
    insights = []

    try:
        from app.services.ai_analysis import ai_analyzer
        if ai_analyzer._available:
            prompt = f"""You are a SOC analyst. Analyze these honeypot attacks and return ONLY a JSON array of 3 insights.

ATTACKS:
{context}

Return exactly: [{{"type":"CRITICAL|WARNING|ALERT|INFO","message":"concise one-line insight","source":"gemini"}}]
No markdown, no code blocks, only JSON array."""
            response = ai_analyzer._client.models.generate_content(
                model=ai_analyzer._model_name,
                contents=prompt,
                config={"max_output_tokens": 300, "temperature": 0.1},
            )
            raw = response.text.strip().lstrip("```json").rstrip("```").strip()
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                insights = parsed[:4]
    except Exception as e:
        logger.warning(f"Gemini summary failed: {e}")

    if not insights:
        for a in attacks[:4]:
            atype = "CRITICAL" if (a.risk_score or 0) > 0.85 else "WARNING" if (a.risk_score or 0) > 0.65 else "ALERT"
            msg = a.ai_summary or f"{a.ai_intent or 'Suspicious activity'} from {a.src_ip} ({a.geo_country or 'Unknown'}) via {a.protocol}"
            insights.append({"type": atype, "message": msg[:150], "source": "heuristic"})

    data = insights[:4]
    return JSONResponse(content=_cache_set("ai-summary", data), headers={"Cache-Control": "max-age=30"})


@router.get("/protocol-breakdown")
async def protocol_breakdown(db: AsyncSession = Depends(deps.get_db)):
    cached = _cache_get("protocol-breakdown")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    result = await db.execute(select(Attack))
    attacks = result.scalars().all()
    counts: dict = {}
    for a in attacks:
        p = a.protocol or "UNKNOWN"
        counts[p] = counts.get(p, 0) + 1
    data = [{"protocol": k, "count": v} for k, v in sorted(counts.items(), key=lambda x: x[1], reverse=True)]
    return JSONResponse(content=_cache_set("protocol-breakdown", data), headers={"Cache-Control": "max-age=30"})


@router.get("/timeline")
async def attack_timeline(db: AsyncSession = Depends(deps.get_db)):
    cached = _cache_get("timeline")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    since = datetime.utcnow() - timedelta(hours=24)
    result = await db.execute(
        select(Attack).where(Attack.timestamp >= since).order_by(Attack.timestamp.asc())
    )
    attacks = result.scalars().all()
    buckets: dict = {}
    for a in attacks:
        if a.timestamp:
            hour = a.timestamp.strftime("%Y-%m-%d %H:00")
            buckets[hour] = buckets.get(hour, 0) + 1
    data = [{"hour": k, "count": v} for k, v in sorted(buckets.items())]
    return JSONResponse(content=_cache_set("timeline", data), headers={"Cache-Control": "max-age=30"})
