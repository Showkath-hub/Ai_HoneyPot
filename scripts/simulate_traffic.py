import asyncio
import random
from datetime import datetime
import sys
import os

# Add backend to path
sys.path.append(os.path.join(os.path.dirname(__file__), "../backend"))

from app.db.session import AsyncSessionLocal
from app.models.attack import Attack
from app.models.session import Session
from app.models.attacker import AttackerProfile

# Real IPs from common attack sources (for demo visualization)
# These will map to real countries via GeoIP
# Real IPs with Coordinates for Simulation
MOCK_ATTACKERS = [
    {"ip": "103.145.13.58", "country": "China", "lat": 35.8617, "lon": 104.1954},
    {"ip": "185.156.73.90", "country": "Russia", "lat": 61.5240, "lon": 105.3188},
    {"ip": "45.141.87.16", "country": "Netherlands", "lat": 52.1326, "lon": 5.2913},
    {"ip": "192.241.220.183", "country": "United States", "lat": 37.0902, "lon": -95.7129},
    {"ip": "103.109.102.244", "country": "India", "lat": 20.5937, "lon": 78.9629},
    {"ip": "177.54.145.9", "country": "Brazil", "lat": -14.2350, "lon": -51.9253},
    {"ip": "41.202.68.78", "country": "Egypt", "lat": 26.8206, "lon": 30.8025},
]

PROTOCOLS = ["SSH", "HTTP", "FTP", "TELNET", "SQL"]

async def generate_traffic():
    print("Generating simulated attack traffic...")
    async with AsyncSessionLocal() as db:
        try:
            # Create 20 random attacks
            for _ in range(20):
                attacker = random.choice(MOCK_ATTACKERS)
                protocol = random.choice(PROTOCOLS)
                
                attack = Attack(
                    timestamp=datetime.utcnow(),
                    protocol=protocol,
                    src_ip=attacker["ip"],
                    dst_port=random.choice([22, 80, 443, 21, 23, 3306]),
                    payload=f"Simulated {protocol} attack payload",
                    geo_country=attacker["country"],
                    geo_city="Unknown",
                    geo_lat=attacker["lat"],
                    geo_lon=attacker["lon"],
                    risk_score=random.choice([random.uniform(0.1, 0.4), random.uniform(0.5, 0.7), random.uniform(0.8, 0.99)])
                )
                db.add(attack)
                print(f"Logged: {protocol} from {attacker['country']} ({attacker['ip']})")
        
            await db.commit()
            print("Successfully generated 20 attacks! Refresh your dashboard.")
        
        except Exception as e:
            print(f"Error generating traffic: {e}")
            await db.rollback()

if __name__ == "__main__":
    asyncio.run(generate_traffic())
