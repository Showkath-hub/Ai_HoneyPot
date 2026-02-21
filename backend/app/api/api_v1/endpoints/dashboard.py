from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc
from app.api import deps
from app.models.attack import Attack
from app.models.session import Session
from app.models.attacker import AttackerProfile

from app.services.geoip_service import geoip_service

router = APIRouter()

@router.get("/stats")
async def get_stats(db: AsyncSession = Depends(deps.get_db)):
    result_attacks = await db.execute(select(Attack))
    attacks = result_attacks.scalars().all()
    total_attacks = len(attacks)
    
    total_sessions = 5 # Mock active sessions

    unique_ips = set(a.src_ip for a in attacks)
    unique_attackers = len(unique_ips)

    return {
        "total_attacks": total_attacks,
        "total_sessions": total_sessions,
        "unique_attackers": unique_attackers,
        "top_countries": [] 
    }

@router.get("/map-data")
async def get_map_data(db: AsyncSession = Depends(deps.get_db)):
    result = await db.execute(
        select(Attack)
        .order_by(Attack.timestamp.desc())
        .limit(100)
    )
    attacks = result.scalars().all()
    
    map_data = []
    target_lat = 20.5937
    target_lon = 78.9629

    for a in attacks:
        lat, lon = a.geo_lat, a.geo_lon
        country, city = a.geo_country, a.geo_city

        # Fallback for old data or failed lookups: Try one more time if missing
        if not lat:
             lat, lon, country, city = geoip_service.get_location(a.src_ip)
        
        if not lat:
             continue 

        map_data.append({
            "id": a.id,
            "src_lat": lat,
            "src_lon": lon,
            "dst_lat": target_lat,
            "dst_lon": target_lon,
            "country": country,
            "city": city,
            "src_ip": a.src_ip,
            "timestamp": a.timestamp,
            "protocol": a.protocol,
            "color": "red" if a.risk_score > 0.8 else "orange"
        })

    return map_data

@router.get("/ai-summary")
async def get_ai_summary(db: AsyncSession = Depends(deps.get_db)):
    """
    Returns AI-generated insights based on recent high-risk attacks.
    """
    result = await db.execute(
        select(Attack)
        .where(Attack.risk_score > 0.6)
        .order_by(desc(Attack.timestamp))
        .limit(5)
    )
    attacks = result.scalars().all()
    
    insights = []
    
    if not attacks:
        insights.append({
            "type": "INFO", 
            "message": "System baseline normal. No high-risk threats detected recently."
        })
    else:
        for attack in attacks:
            msg = f"Detected suspicious activity from {attack.src_ip} ({attack.geo_country})."
            
            p = str(attack.payload).lower()
            if "login" in p:
                msg = f"CRITICAL: Credential harvesting attempt from {attack.src_ip}. Target: {str(attack.payload)[:40]}..."
                insights.append({"type": "CRITICAL", "message": msg})
                
            elif "select" in p or "union" in p or "drop" in p:
                 msg = f"WARNING: SQL Injection pattern detected from {attack.src_ip}."
                 insights.append({"type": "WARNING", "message": msg})
                 
            elif "ls" in p or "cd" in p or "whoami" in p:
                 msg = f"ALERT: Shell exploration commands executed by {attack.src_ip}."
                 insights.append({"type": "ALERT", "message": msg})
                 
            else:
                 insights.append({"type": "WARNING", "message": msg})

    return insights[:3]
