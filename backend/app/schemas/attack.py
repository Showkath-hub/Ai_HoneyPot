from datetime import datetime
from typing import Optional
from pydantic import BaseModel

class AttackBase(BaseModel):
    timestamp: datetime
    protocol: str
    src_ip: str
    dst_port: int
    payload: Optional[str] = None
    session_id: Optional[int] = None
    geo_country: Optional[str] = None
    geo_city: Optional[str] = None
    risk_score: float = 0.0

class AttackCreate(AttackBase):
    pass

class Attack(AttackBase):
    id: int

    class Config:
        from_attributes = True
