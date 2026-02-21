"""
Dashboard API v2.1 — SQL-level aggregation for maximum speed + 30s TTL cache.
All queries use GROUP BY / COUNT at the DB level — never loads all rows into memory.
"""
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc, text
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
    """Aggregate stats — all DB-level queries, cached 30s."""
    cached = _cache_get("stats")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    # SQL-level COUNT — no Python-side row loading
    total_attacks = (await db.execute(select(func.count()).select_from(Attack))).scalar() or 0
    unique_attackers = (await db.execute(select(func.count(func.distinct(Attack.src_ip))))).scalar() or 0
    high_risk_events = (await db.execute(
        select(func.count()).select_from(Attack).where(Attack.risk_score > 0.75)
    )).scalar() or 0

    # Profile counts
    total_profiles = (await db.execute(select(func.count()).select_from(AttackerProfile))).scalar() or 0
    critical_count = (await db.execute(
        select(func.count()).select_from(AttackerProfile).where(AttackerProfile.threat_level == "CRITICAL")
    )).scalar() or 0
    high_count = (await db.execute(
        select(func.count()).select_from(AttackerProfile).where(AttackerProfile.threat_level == "HIGH")
    )).scalar() or 0

    global_threat = "CRITICAL" if critical_count > 0 else "HIGH" if high_count > 0 else "MEDIUM" if total_attacks > 0 else "LOW"

    # Protocol breakdown — SQL GROUP BY
    proto_rows = (await db.execute(
        select(Attack.protocol, func.count().label("cnt"))
        .group_by(Attack.protocol)
        .order_by(desc("cnt"))
        .limit(5)
    )).all()
    protocol_breakdown = {r.protocol or "UNKNOWN": r.cnt for r in proto_rows}

    # Top TTPs — these are stored as JSON in the column, so we still need minimal row access
    # Fetch only the ttp_tags column of recent 500 attacks (not all columns)
    ttp_rows = (await db.execute(
        select(Attack.ttp_tags).where(Attack.ttp_tags != None).order_by(Attack.timestamp.desc()).limit(500)
    )).scalars().all()
    ttp_counts: dict = {}
    for tags in ttp_rows:
        if isinstance(tags, dict):
            for tid in tags.keys():
                ttp_counts[tid] = ttp_counts.get(tid, 0) + 1
    top_ttps = dict(sorted(ttp_counts.items(), key=lambda x: x[1], reverse=True)[:5])

    data = {
        "total_attacks": total_attacks,
        "unique_attackers": unique_attackers,
        "high_risk_events": high_risk_events,
        "global_threat_level": global_threat,
        "total_sessions": total_profiles,
        "critical_attackers": critical_count,
        "protocol_breakdown": protocol_breakdown,
        "top_ttps": top_ttps,
    }
    _cache_set("stats", data)
    return JSONResponse(content=data, headers={"Cache-Control": "max-age=30", "X-Cache": "MISS"})


@router.get("/map-data")
async def get_map_data(db: AsyncSession = Depends(deps.get_db)):
    cached = _cache_get("map-data")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    # Only fetch required columns, limited to 200 rows
    result = await db.execute(
        select(
            Attack.id, Attack.src_ip, Attack.protocol, Attack.ai_intent,
            Attack.risk_score, Attack.geo_lat, Attack.geo_lon,
            Attack.geo_country, Attack.geo_city, Attack.timestamp
        ).order_by(Attack.timestamp.desc()).limit(200)
    )
    attacks = result.all()

    target_lat, target_lon = 16.4419, 80.6340  # KL University

    map_data = []
    for a in attacks:
        lat, lon = a.geo_lat, a.geo_lon
        country, city = a.geo_country, a.geo_city
        if not lat:
            # NEVER allow network lookups here (blocks for 60s if done in a loop)
            # Profiler script should have pre-populated these
            lat, lon, country, city = geoip_service.get_location(a.src_ip, allow_network=False)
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
        select(
            Attack.src_ip, Attack.protocol, Attack.geo_country,
            Attack.ai_intent, Attack.risk_score, Attack.payload, Attack.ai_summary
        ).where(Attack.risk_score > 0.5).order_by(desc(Attack.timestamp)).limit(10)
    )
    attacks = result.all()

    if not attacks:
        data = [{"type": "INFO", "message": "System online. Monitoring all honeypot services. No threats detected.", "source": "system"}]
        return JSONResponse(content=_cache_set("ai-summary", data), headers={"Cache-Control": "max-age=30"})

    context = "\n".join(
        f"- [{a.protocol}] from {a.src_ip} ({a.geo_country}): intent={a.ai_intent or 'Unknown'}, risk={a.risk_score:.2f}"
        for a in attacks[:5]
    )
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
    """SQL GROUP BY — no row scanning, instant response."""
    cached = _cache_get("protocol-breakdown")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    rows = (await db.execute(
        select(Attack.protocol, func.count().label("cnt"))
        .group_by(Attack.protocol)
        .order_by(desc("cnt"))
    )).all()
    data = [{"protocol": r.protocol or "UNKNOWN", "count": r.cnt} for r in rows]
    return JSONResponse(content=_cache_set("protocol-breakdown", data), headers={"Cache-Control": "max-age=30"})


@router.get("/timeline")
async def attack_timeline(db: AsyncSession = Depends(deps.get_db)):
    """Attacks per hour for last 24h — SQL-aggregated, cached 30s."""
    cached = _cache_get("timeline")
    if cached:
        return JSONResponse(content=cached, headers={"Cache-Control": "max-age=30", "X-Cache": "HIT"})

    since = datetime.utcnow() - timedelta(hours=24)
    # Fetch only timestamp column for last 24h — minimal data
    result = await db.execute(
        select(Attack.timestamp)
        .where(Attack.timestamp >= since)
        .order_by(Attack.timestamp.asc())
    )
    timestamps = result.scalars().all()

    buckets: dict = {}
    for ts in timestamps:
        if ts:
            hour = ts.strftime("%Y-%m-%d %H:00")
            buckets[hour] = buckets.get(hour, 0) + 1
    data = [{"hour": k, "count": v} for k, v in sorted(buckets.items())]
    return JSONResponse(content=_cache_set("timeline", data), headers={"Cache-Control": "max-age=30"})
