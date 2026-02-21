"""
HTTP Honeypot v2.0 - Multiple realistic decoy web pages.
Simulates ERP login, WordPress admin, phpMyAdmin, and generic admin panels
to attract web attackers, credential stuffers, and script scanners.
"""
from fastapi import APIRouter, Request, Form, Depends
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.db.session import get_db
from app.models.attack import Attack
from datetime import datetime
import logging

router = APIRouter()
logger = logging.getLogger("http_honeypot")

# ── HTML Templates ────────────────────────────────────────────────────────────

ERP_LOGIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Secure Enterprise Login | ERP v7.2</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh}
.card{background:#1e293b;padding:40px;border-radius:12px;box-shadow:0 25px 50px rgba(0,0,0,.5);width:100%;max-width:420px;border-top:4px solid #3b82f6}
.logo{color:#3b82f6;font-size:26px;font-weight:700;margin-bottom:4px}.sub{color:#64748b;font-size:13px;margin-bottom:28px}
label{display:block;color:#94a3b8;font-size:12px;font-weight:600;margin-bottom:6px;text-transform:uppercase;letter-spacing:.05em}
input{width:100%;padding:11px 14px;background:#0f172a;border:1px solid #334155;border-radius:8px;color:#f1f5f9;font-size:14px;margin-bottom:18px;transition:border .2s}
input:focus{outline:none;border-color:#3b82f6}
button{width:100%;padding:13px;background:#3b82f6;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;transition:background .2s}
button:hover{background:#2563eb}
.err{background:#450a0a;border:1px solid #7f1d1d;color:#fca5a5;padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:16px;display:none}
.footer{color:#475569;font-size:11px;margin-top:20px;text-align:center}
</style></head>
<body><div class="card">
<div class="logo">🏢 GlobalCorp ERP</div>
<div class="sub">Enterprise Resource Planning v7.2 | Authorized Personnel Only</div>
<div id="err" class="err">⚠ Invalid credentials. This access attempt has been logged.</div>
<form action="/erp/login" method="POST">
<label>Corporate ID / Username</label><input type="text" name="username" placeholder="e.g. emp.12345" required>
<label>Password</label><input type="password" name="password" required>
<button type="submit">🔐 Secure Sign In</button>
</form>
<div class="footer">© 2026 GlobalCorp Systems. Unauthorized access is strictly prohibited.<br>Monitored by GlobalCorp Security Operations.</div>
</div></body></html>"""

WP_ADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Log In &lsaquo; HoneyBlog — WordPress</title>
<style>
body{background:#f1f1f1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif}
#login{width:320px;margin:80px auto}
.login-title{font-size:20px;font-weight:400;color:#3c434a;text-align:center;margin-bottom:24px}
h1 a{background:url('https://s.w.org/style/images/about/WordPress-logotype-wmark.png') no-repeat center;background-size:64px;display:block;height:64px;text-indent:-9999px}
form{background:#fff;padding:26px 24px;border-radius:4px;box-shadow:0 1px 3px rgba(0,0,0,.1)}
label{display:block;font-size:14px;font-weight:600;margin-bottom:5px;color:#1d2327}
input[type=text],input[type=password]{width:100%;padding:8px;border:1px solid #8c8f94;border-radius:4px;font-size:14px;margin-bottom:14px;box-sizing:border-box}
input[type=submit]{width:100%;background:#2271b1;color:#fff;border:none;padding:10px;border-radius:4px;font-size:14px;cursor:pointer;font-weight:600}
input[type=submit]:hover{background:#135e96}
.message{padding:12px;margin:12px 0;border-left:4px solid #d63638;background:#fcf0f1;font-size:13px;display:none}
#nav{text-align:center;margin-top:16px;font-size:13px;color:#646970}
#nav a{color:#2271b1}
</style></head>
<body>
<div id="login">
<h1><a href="/">WordPress</a></h1>
<div class="login-title">HoneyBlog</div>
<div class="message" id="err">ERROR: Invalid username or incorrect password.</div>
<form name="loginform" action="/wp-admin/wp-login.php" method="post">
<label for="user_login">Username or Email Address</label>
<input type="text" name="log" id="user_login" value="" size="20" required>
<label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" size="20" required>
<input type="hidden" name="wp-submit" value="Log+In">
<input type="hidden" name="redirect_to" value="/wp-admin/">
<input type="hidden" name="testcookie" value="1">
<input type="submit" name="wp-submit" id="wp-submit" value="Log In">
</form>
<div id="nav"><a href="#">Lost your password?</a></div>
</div></body></html>"""

PHPMYADMIN_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>phpMyAdmin</title>
<style>
body{background:#f5f5f5;font-family:sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
.box{background:#fff;width:380px;border-radius:4px;box-shadow:0 2px 8px rgba(0,0,0,.15);overflow:hidden}
.header{background:#3d4350;padding:20px;text-align:center;color:#fff}
.header h1{font-size:22px;font-weight:300;margin-bottom:2px}
.header p{font-size:12px;opacity:.7}
.body{padding:24px}
label{display:block;font-size:13px;color:#555;margin-bottom:4px;font-weight:600}
input{width:100%;padding:9px 10px;border:1px solid #ccc;border-radius:3px;font-size:14px;margin-bottom:16px;box-sizing:border-box}
button{width:100%;padding:10px;background:#3d4350;color:#fff;border:none;border-radius:3px;cursor:pointer;font-size:14px}
button:hover{background:#2c3140}
.err{background:#fdf2f2;border:1px solid #e3b3b3;color:#a94442;padding:8px 12px;border-radius:3px;font-size:13px;margin-bottom:12px;display:none}
.footer{background:#f0f0f0;padding:10px 24px;text-align:center;font-size:11px;color:#999;border-top:1px solid #ddd}
</style></head>
<body><div class="box">
<div class="header"><h1>phpMyAdmin</h1><p>4.9.7 / MySQL 8.0.36</p></div>
<div class="body">
<div class="err" id="err">Access denied for user 'root'@'localhost'</div>
<form action="/phpmyadmin/index.php" method="POST">
<input type="hidden" name="pma_serverhash" value="<?php echo session_id(); ?>">
<label>Username</label><input type="text" name="pma_username" value="root" required>
<label>Password</label><input type="password" name="pma_password" required>
<label>Server</label><input type="text" name="pma_server" value="127.0.0.1">
<button type="submit">Go →</button>
</form>
</div>
<div class="footer">MySQL: 8.0.36 | Server: localhost | Charset: UTF-8 Unicode (utf8)</div>
</div></body></html>"""

ADMIN_PANEL_HTML = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Admin Dashboard - System Access</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:linear-gradient(135deg,#0a0a0a,#1a1a2e);font-family:'Courier New',monospace;color:#00ff41;display:flex;justify-content:center;align-items:center;height:100vh}
.terminal{width:420px;background:#000;border:1px solid #00ff41;border-radius:4px;padding:30px;box-shadow:0 0 30px #00ff4133}
.header{border-bottom:1px solid #00ff4166;padding-bottom:14px;margin-bottom:20px}
.header h2{font-size:14px;letter-spacing:.2em;color:#00ff41}
.header p{font-size:11px;color:#00aa22;margin-top:4px}
label{display:block;font-size:12px;color:#00aa22;margin-bottom:4px;letter-spacing:.1em}
input{width:100%;background:#001100;border:1px solid #00ff4166;color:#00ff41;padding:9px;font-family:'Courier New',monospace;font-size:13px;border-radius:2px;margin-bottom:14px}
input:focus{outline:none;border-color:#00ff41;box-shadow:0 0 8px #00ff4133}
button{width:100%;padding:11px;background:#00ff41;color:#000;border:none;font-family:'Courier New',monospace;font-size:13px;font-weight:700;cursor:pointer;letter-spacing:.1em}
.blink{animation:blink 1s step-end infinite}
@keyframes blink{50%{opacity:0}}
</style></head>
<body><div class="terminal">
<div class="header">
<h2>◆ SYSTEM ADMIN <span class="blink">_</span></h2>
<p>∷ RESTRICTED ACCESS · AUTHORIZED PERSONNEL ONLY</p>
</div>
<form action="/admin/login" method="POST">
<label>USER_ID:</label><input type="text" name="username" placeholder="admin" required>
<label>PASS_KEY:</label><input type="password" name="password" required>
<button type="submit">[ AUTHENTICATE ]</button>
</form>
</div></body></html>"""


# ── Shared Attack Logger ──────────────────────────────────────────────────────

async def _log_http_attack(
    username: str, password: str, ip: str, user_agent: str,
    db: AsyncSession, protocol: str, port: int, endpoint: str
):
    try:
        risk = 0.6
        if any(a in (username or "").lower() for a in ["admin", "root", "sa", "administrator"]):
            risk = 0.95
        elif any(a in (password or "").lower() for a in ["123", "password", "admin"]):
            risk = 0.75

        from app.services.geoip_service import geoip_service
        lat, lon, country, city = geoip_service.get_location(ip)

        payload = (
            f"[{protocol}] POST {endpoint} | "
            f"user={username} | pass={password} | "
            f"UA={user_agent[:100]}"
        )

        attack = Attack(
            timestamp=datetime.utcnow(),
            protocol=protocol,
            src_ip=ip,
            dst_port=port,
            payload=payload,
            raw_command=f"LOGIN user={username} pass={password}",
            geo_country=country or "Unknown",
            geo_city=city or "Unknown",
            geo_lat=lat,
            geo_lon=lon,
            risk_score=risk,
        )
        db.add(attack)
        await db.commit()
        await db.refresh(attack)

        from app.services.ai_analysis import ai_analyzer
        await ai_analyzer.analyze_attack(attack, db)
        from app.services.attacker_profiler import update_attacker_profile
        await update_attacker_profile(db, attack)

        logger.warning(f"🌐 {protocol} creds from {ip}: {username}:{password}")
    except Exception as e:
        logger.error(f"HTTP attack log error: {e}")


# ── ERP Honeypot ──────────────────────────────────────────────────────────────

@router.get("/erp/login", response_class=HTMLResponse)
async def erp_login_get():
    return ERP_LOGIN_HTML

@router.post("/erp/login", response_class=HTMLResponse)
async def erp_login_post(request: Request, db: AsyncSession = Depends(get_db)):
    form = await request.form()
    await _log_http_attack(
        form.get("username", ""), form.get("password", ""),
        request.client.host, request.headers.get("user-agent", "Unknown"),
        db, "HTTP_ERP", 8000, "/erp/login"
    )
    return ERP_LOGIN_HTML.replace('display:none', 'display:block')


# ── WordPress Admin Honeypot ──────────────────────────────────────────────────

@router.get("/wp-login.php", response_class=HTMLResponse)
@router.get("/wp-admin", response_class=HTMLResponse)
@router.get("/wp-admin/", response_class=HTMLResponse)
async def wp_admin_get():
    return WP_ADMIN_HTML

@router.post("/wp-admin/wp-login.php", response_class=HTMLResponse)
async def wp_admin_post(request: Request, db: AsyncSession = Depends(get_db)):
    form = await request.form()
    await _log_http_attack(
        form.get("log", ""), form.get("pwd", ""),
        request.client.host, request.headers.get("user-agent", "Unknown"),
        db, "HTTP_WORDPRESS", 8000, "/wp-admin"
    )
    return WP_ADMIN_HTML.replace('display:none', 'display:block')


# ── phpMyAdmin Honeypot ───────────────────────────────────────────────────────

@router.get("/phpmyadmin", response_class=HTMLResponse)
@router.get("/phpmyadmin/", response_class=HTMLResponse)
@router.get("/pma", response_class=HTMLResponse)
async def phpmyadmin_get():
    return PHPMYADMIN_HTML

@router.post("/phpmyadmin/index.php", response_class=HTMLResponse)
async def phpmyadmin_post(request: Request, db: AsyncSession = Depends(get_db)):
    form = await request.form()
    await _log_http_attack(
        form.get("pma_username", ""), form.get("pma_password", ""),
        request.client.host, request.headers.get("user-agent", "Unknown"),
        db, "HTTP_PHPMYADMIN", 8000, "/phpmyadmin"
    )
    return PHPMYADMIN_HTML.replace('display:none', 'display:block')


# ── Generic Admin Panel ───────────────────────────────────────────────────────

@router.get("/admin", response_class=HTMLResponse)
@router.get("/admin/", response_class=HTMLResponse)
@router.get("/administrator", response_class=HTMLResponse)
@router.get("/panel", response_class=HTMLResponse)
async def admin_get():
    return ADMIN_PANEL_HTML

@router.post("/admin/login", response_class=HTMLResponse)
async def admin_post(request: Request, db: AsyncSession = Depends(get_db)):
    form = await request.form()
    await _log_http_attack(
        form.get("username", ""), form.get("password", ""),
        request.client.host, request.headers.get("user-agent", "Unknown"),
        db, "HTTP_ADMIN", 8000, "/admin/login"
    )
    return ADMIN_PANEL_HTML

# ── robots.txt (lure path discovery for basic bots) ──────────────────────────

@router.get("/robots.txt")
async def robots_txt():
    return HTMLResponse(
        content=(
            "User-agent: *\n"
            "Disallow: /admin/\n"
            "Disallow: /phpmyadmin/\n"
            "Disallow: /wp-admin/\n"
            "Disallow: /backup/\n"
            "Disallow: /db/\n"
            "Disallow: /config/\n"
            "Disallow: /secret/\n"
        ),
        media_type="text/plain"
    )
