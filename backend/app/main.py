from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from app.api import router as api_router
from app.core.config import settings

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    description="AI Enhanced HoneyPot & Deception System API",
    version="1.0.0",
)

# Set all CORS enabled origins
# Hardcoded to avoid .env parsing issues
origins = [
    "http://localhost:3000",
    "http://localhost:8000",
    "http://127.0.0.1:3000",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

from app.services.honeypots import http_honeypot

app.include_router(api_router, prefix=settings.API_V1_STR)
app.include_router(http_honeypot.router, prefix="/erp", tags=["honeypot"])

@app.on_event("startup")
async def init_db():
    from app.db.session import engine
    from app.db.base import Base
    async with engine.begin() as conn:
        # await conn.run_sync(Base.metadata.drop_all) # For dev only
        await conn.run_sync(Base.metadata.create_all)

    # Start Telnet Honeypot in Background
    from app.services.honeypots.telnet_honeypot import start_telnet_server
    import asyncio
    asyncio.create_task(start_telnet_server(port=2323))

@app.get("/")
async def root():
    # Redirect to the Honeypot Login Page
    return RedirectResponse(url="/erp/login")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)
