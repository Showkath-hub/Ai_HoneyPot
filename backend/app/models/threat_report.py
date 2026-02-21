from sqlalchemy import Column, Integer, String, DateTime, Text, JSON, ForeignKey
from datetime import datetime
from app.db.base_class import Base

class ThreatReport(Base):
    """Exportable, shareable threat intelligence report per attacker."""
    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    attacker_ip = Column(String, index=True)

    # Report content
    executive_summary = Column(Text, nullable=True)         # Short overview for management
    technical_summary = Column(Text, nullable=True)         # Full Gemini technical analysis
    ttps_observed = Column(JSON, default=list)              # ["T1046 - Network Service Scanning", ...]
    tools_used = Column(JSON, default=list)                 # ["nmap", "hydra", ...]
    campaign_assessment = Column(Text, nullable=True)       # Gemini's threat actor categorization
    recommendations = Column(JSON, default=list)            # Defensive suggestions

    # Raw data
    total_attacks = Column(Integer, default=0)
    attack_timeline = Column(JSON, default=list)            # [{ts, protocol, payload}, ...]
    protocols_targeted = Column(JSON, default=list)

    # Export
    stix_bundle = Column(Text, nullable=True)               # STIX 2.1 JSON string
    raw_json = Column(Text, nullable=True)                  # Full JSON export
