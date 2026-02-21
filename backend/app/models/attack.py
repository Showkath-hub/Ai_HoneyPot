from sqlalchemy import Column, Integer, String, DateTime, ForeignKey, Float, JSON, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.db.base_class import Base

class Attack(Base):
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    protocol = Column(String, index=True)  # SSH, HTTP, TCP, MYSQL, SMTP, RDP, DNS, TELNET, FTP
    src_ip = Column(String, index=True)
    dst_port = Column(Integer)
    payload = Column(Text)  # Raw payload or command

    # Relationships
    session_id = Column(Integer, ForeignKey("session.id"), nullable=True)
    session = relationship("Session", back_populates="attacks")

    # Geo Enrichment
    geo_country = Column(String, nullable=True)
    geo_city = Column(String, nullable=True)
    geo_lat = Column(Float, nullable=True)
    geo_lon = Column(Float, nullable=True)

    # Risk
    risk_score = Column(Float, default=0.0)

    # === V2.0 - Gemini AI Analysis ===
    ai_summary = Column(Text, nullable=True)       # Gemini's plain-English summary
    ai_intent = Column(String, nullable=True)      # Reconnaissance, Exploitation, etc.
    ai_confidence = Column(Float, nullable=True)   # 0.0 - 1.0
    ttp_tags = Column(JSON, default=list)          # ["T1046", "T1110.001"] MITRE ATT&CK IDs
    tool_guess = Column(String, nullable=True)     # "nmap", "masscan", "metasploit" etc.
    raw_command = Column(Text, nullable=True)      # Clean extracted command (for shell honeys)
