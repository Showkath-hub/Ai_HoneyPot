import os
import sys
import asyncio
import importlib.util
from pathlib import Path

# Fix path to find app module
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

async def check_env():
    print("🔍 Starting Environment Check...")
    
    # 1. Check critical modules
    critical_modules = ["fastapi", "sqlalchemy", "asyncssh", "pyngrok", "google.genai", "pydantic_settings", "requests"]
    missing = []
    for mod in critical_modules:
        if importlib.util.find_spec(mod) is None:
            missing.append(mod)
    
    if missing:
        print(f"❌ Missing modules: {', '.join(missing)}")
        return False
    print("✅ All critical Python modules found.")

    # 2. Initialize Database
    try:
        from app.db.session import engine
        from app.db.base import Base
        print("🗄️  Initializing database schema...")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        print("✅ Database schema initialized/verified.")
    except Exception as e:
        print(f"❌ Database initialization failed: {e}")
        return False

    # 3. Check for .env
    env_path = Path("..") / ".env"
    if not env_path.exists():
        print("⚠️  .env file not found in backend directory.")
        # Create template? No, let setup.bat handle it
    else:
        print("✅ .env file found.")

    # 4. Check for GeoIP DB
    geoip_path = Path("..") / "GeoLite2-City.mmdb"
    if not geoip_path.exists():
        print("⚠️  GeoLite2-City.mmdb not found. GeoIP features will be limited to IP-API.com.")
    else:
        print("✅ GeoIP database found.")

    print("\n✨ Environment check complete! You are ready to launch.")
    return True

if __name__ == "__main__":
    success = asyncio.run(check_env())
    sys.exit(0 if success else 1)
