from sqlalchemy import Column, Integer, String, DateTime, Float, JSON
from sqlalchemy.orm import relationship
from datetime import datetime
from app.db.base_class import Base

class AttackerProfile(Base):
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, unique=True, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    
    total_attacks = Column(Integer, default=0)
    reputation_score = Column(Float, default=0.0) # 0-100
    
    ja3_hashes = Column(JSON, default=list) # List of seen JA3s
    tags = Column(JSON, default=list) # ["scanner", "botnet", "manual"]
    
    sessions = relationship("Session", back_populates="attacker")
