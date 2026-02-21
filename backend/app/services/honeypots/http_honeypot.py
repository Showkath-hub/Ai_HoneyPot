from fastapi import APIRouter, Request, BackgroundTasks, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_db
from app.models.attack import Attack
from datetime import datetime
import logging

router = APIRouter()
logger = logging.getLogger("http_honeypot")

# Realistic ERP Login HTML Template
ERP_LOGIN_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Secure Enterprise Login | ERP System</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f0f2f5; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-container { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); width: 100%; max-width: 400px; text-align: center; border-top: 4px solid #0056b3; }
        .logo { font-size: 24px; font-weight: bold; color: #333; margin-bottom: 5px; }
        .subtitle { color: #666; font-size: 14px; margin-bottom: 30px; }
        .form-group { margin-bottom: 20px; text-align: left; }
        label { display: block; margin-bottom: 5px; color: #333; font-weight: 500; font-size: 14px; }
        input { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 4px; box-sizing: border-box; font-size: 14px; transition: border 0.3s; }
        input:focus { border-color: #0056b3; outline: none; }
        button { width: 100%; padding: 12px; background-color: #0056b3; color: white; border: none; border-radius: 4px; font-size: 16px; font-weight: 600; cursor: pointer; transition: background 0.3s; }
        button:hover { background-color: #004494; }
        .footer { margin-top: 20px; font-size: 12px; color: #999; }
        .error { color: #dc3545; background: #f8d7da; border: 1px solid #f5c6cb; padding: 10px; border-radius: 4px; margin-bottom: 20px; display: none; font-size: 14px; }
    </style>
</head>
<body>
    <div class="login-container">
        <div class="logo">Global Enterprise ERP</div>
        <div class="subtitle">Authorized Personnel Only</div>
        
        <div id="error-msg" class="error">Invalid credentials. Access denied.</div>

        <form action="/erp/login" method="POST">
            <div class="form-group">
                <label for="username">Corporate ID</label>
                <input type="text" id="username" name="username" required placeholder="Ex: emp12345">
            </div>
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
            <button type="submit">Secure Login</button>
        </form>

        <div class="footer">
            &copy; 2026 Enterprise Systems. All rights reserved.<br>
            Use of this system is monitored.
        </div>
    </div>
</body>
</html>
"""

async def log_erp_attack(username: str, password: str, ip: str, user_agent: str, db: AsyncSession):
    try:
        # Determine risk
        risk = 0.6 # Base risk for attempting login
        if "admin" in username.lower() or "root" in username.lower():
            risk = 0.95
        
        # Resolve Location
        from app.services.geoip_service import geoip_service
        lat, lon, country, city = geoip_service.get_location(ip)
        
        attack = Attack(
            timestamp=datetime.utcnow(),
            protocol="HTTP_ERP",
            src_ip=ip,
            dst_port=8000,
            payload=f"LOGIN ATTEMPT | User: {username} | Pass: {password} | UA: {user_agent}",
            geo_country=country or "Unknown",
            geo_city=city or "Unknown",
            geo_lat=lat,
            geo_lon=lon,
            risk_score=risk
        )
        db.add(attack)
        await db.commit()
        await db.refresh(attack)
        logger.warning(f"ERP Honeypot: Captured credentials from {ip}: {username}:{password}")
        
        # Trigger AI Analysis
        from app.services.ai_analysis import ai_analyzer
        await ai_analyzer.analyze_attack(attack, db)
    except Exception as e:
        logger.error(f"Failed to log ERP attack: {e}")

@router.get("/login", response_class=HTMLResponse)
async def login_page():
    return ERP_LOGIN_HTML

@router.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request, db: AsyncSession = Depends(get_db)):
    # Extract form data
    form = await request.form()
    username = form.get("username", "")
    password = form.get("password", "")
    
    # Extract Metadata
    client_ip = request.client.host
    user_agent = request.headers.get("user-agent", "Unknown")

    # Log the attack (using background task or direct await)
    # Direct await for simplicity in this demo to ensure DB write
    await log_erp_attack(username, password, client_ip, user_agent, db)

    # Return the page again with an error message (Simulated Failure)
    return ERP_LOGIN_HTML.replace('display: none;', 'display: block;')
