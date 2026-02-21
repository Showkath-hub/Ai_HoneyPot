from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from datetime import datetime
from app.db.base_class import Base

class Session(Base):
    id = Column(Integer, primary_key=True, index=True)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, nullable=True)
    src_ip = Column(String, index=True)
    protocol = Column(String)
    
    attacker_id = Column(Integer, ForeignKey("attackerprofile.id"), nullable=True)
    attacker = relationship("AttackerProfile", back_populates="sessions")
    
    attacks = relationship("Attack", back_populates="session")
    
    commands_count = Column(Integer, default=0)
    is_interactive = Column(Boolean, default=False)
    summary = Column(String, nullable=True) # AI Generated Summary
