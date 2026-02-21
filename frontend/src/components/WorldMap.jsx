import { MapContainer, TileLayer, CircleMarker, Popup } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';

export function WorldMap({ attacks }) {
    return (
        <div className="rounded-xl border bg-card text-card-foreground shadow h-[400px] overflow-hidden">
            <MapContainer center={[20, 0]} zoom={2} scrollWheelZoom={false} style={{ height: "100%", width: "100%" }}>
                <TileLayer
                    attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors'
                    url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
                />
                {attacks.map((attack) => (
                    (attack.lat && attack.lon) ? (
                        <CircleMarker
                            key={attack.id}
                            center={[attack.lat, attack.lon]}
                            pathOptions={{ color: 'red', fillColor: '#fca5a5', fillOpacity: 0.5 }}
                            radius={5}
                        >
                            <Popup>
                                IP: {attack.src_ip} <br />
                                Country: {attack.country} <br />
                                Protocol: {attack.protocol}
                            </Popup>
                        </CircleMarker>
                    ) : null
                ))}
            </MapContainer>
        </div>
    );
}
