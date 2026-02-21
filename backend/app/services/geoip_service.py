import geoip2.database
from typing import Optional, Tuple
import os
import threading
from functools import lru_cache

class GeoIPService:
    def __init__(self, db_path: str = "GeoLite2-City.mmdb"):
        self.db_path = db_path
        self.reader = None
        self._lock = threading.Lock()
        try:
            if os.path.exists(db_path):
                self.reader = geoip2.database.Reader(db_path)
            else:
                print(f"Warning: GeoIP database not found at {db_path}. GeoIP features will be disabled.")
        except Exception as e:
            print(f"Error initializing GeoIP: {e}")

    @lru_cache(maxsize=1000)
    def _fetch_from_api(self, ip_address: str) -> Optional[Tuple[float, float, str, str]]:
        """Separate cached method for network lookups."""
        try:
            import requests 
            # 1s timeout is enough; if it's slower, we skip to prevent UI hangs
            response = requests.get(f"http://ip-api.com/json/{ip_address}?fields=status,country,city,lat,lon", timeout=1.0)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return (data.get("lat"), data.get("lon"), data.get("country"), data.get("city"))
        except Exception:
            pass
        return None

    def get_location(self, ip_address: str, allow_network: bool = True) -> Tuple[Optional[float], Optional[float], Optional[str], Optional[str]]:
        # 1. Try IP-API.com if allowed
        if allow_network:
            res = self._fetch_from_api(ip_address)
            if res: return res

        # 2. Fallback to Local DB (if exists)
        if self.reader:
            try:
                response = self.reader.city(ip_address)
                lat = response.location.latitude
                lon = response.location.longitude
                country = response.country.name
                city = response.city.name
                return lat, lon, country, city
            except:
                pass

        # 3. Fallback to Mock Data (Demo Mode)
        MOCK_LOCATIONS = {
            "103.145.13.58": (35.8617, 104.1954, "China", "Beijing"),
            "185.156.73.90": (61.5240, 105.3188, "Russia", "Moscow"),
            "45.141.87.16": (52.1326, 5.2913, "Netherlands", "Amsterdam"),
            "192.241.220.183": (37.0902, -95.7129, "United States", "New York"),
            "103.109.102.244": (20.5937, 78.9629, "India", "Mumbai"),
            "177.54.145.9": (-14.2350, -51.9253, "Brazil", "Brasilia"),
            "41.202.68.78": (26.8206, 30.8025, "Egypt", "Cairo"),
        }
        if ip_address in MOCK_LOCATIONS:
            return MOCK_LOCATIONS[ip_address]
            
        return None, None, None, None

    def close(self):
        if self.reader:
            self.reader.close()

# Global instance
geoip_service = GeoIPService()
