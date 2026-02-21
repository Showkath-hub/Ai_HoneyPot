from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Float
from sqlalchemy.orm import relationship
from datetime import datetime
from app.db.base_class import Base

class Attack(Base):
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    protocol = Column(String, index=True)  # SSH, HTTP, TCP
    src_ip = Column(String, index=True)
    dst_port = Column(Integer)
    payload = Column(String)  # Raw payload or command
    
    # Relationships
    session_id = Column(Integer, ForeignKey("session.id"), nullable=True)
    session = relationship("Session", back_populates="attacks")
    
    # Enrichment
    geo_country = Column(String, nullable=True)
    geo_city = Column(String, nullable=True)
    geo_lat = Column(Float, nullable=True)
    geo_lon = Column(Float, nullable=True)
    risk_score = Column(Float, default=0.0)
