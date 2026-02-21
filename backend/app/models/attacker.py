from sqlalchemy import Column, Integer, String, DateTime, Float, JSON, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.db.base_class import Base

class AttackerProfile(Base):
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, unique=True, index=True)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    total_attacks = Column(Integer, default=0)
    reputation_score = Column(Float, default=0.0)  # 0-100

    # === V2.0 Expanded Fields ===
    threat_level = Column(String, default="UNKNOWN")         # LOW, MEDIUM, HIGH, CRITICAL
    country = Column(String, nullable=True)
    city = Column(String, nullable=True)

    # Fingerprinting
    ja3_hashes = Column(JSON, default=list)       # TLS fingerprints
    tool_signatures = Column(JSON, default=list)  # ["nmap","masscan","metasploit"]
    tags = Column(JSON, default=list)             # ["scanner","botnet","manual","apt"]

    # MITRE ATT&CK
    ttps = Column(JSON, default=dict)             # {"T1046": 3, "T1110.001": 5} - technique + hit count
    protocols_used = Column(JSON, default=list)   # ["SSH","MYSQL","HTTP"]

    # Commands executed (from interactive sessions)
    commands_seen = Column(JSON, default=list)    # All unique commands used

    # AI Generated
    ai_report = Column(Text, nullable=True)       # Full Gemini-written attacker narrative
    ai_actor_type = Column(String, nullable=True) # "Script Kiddie", "APT", "Botnet", "Pen Tester"

    sessions = relationship("Session", back_populates="attacker")
