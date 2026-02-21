from fastapi import APIRouter
from app.api.api_v1.endpoints import attacks, dashboard, attackers, threats

api_router = APIRouter()
api_router.include_router(attacks.router, prefix="/attacks", tags=["attacks"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["dashboard"])
api_router.include_router(attackers.router, prefix="/attackers", tags=["attackers"])
api_router.include_router(threats.router, prefix="/threats", tags=["threats"])
