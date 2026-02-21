import { MapContainer, TileLayer, CircleMarker, Popup, Polyline } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { useEffect, useState } from 'react';

// Neon colors for T-Pot "Cyber" look
const PROTOCOL_COLORS = {
    "SSH": "#ea580c",   // Orange
    "FTP": "#f472b6",   // Pink/Magenta
    "TELNET": "#facc15", // Yellow
    "HTTP": "#4ade80",  // Neon Green
    "SQL": "#38bdf8",   // Cyan
    "DEFAULT": "#94a3b8" // Slate
};

// Add CSS for flying animation
const animationStyles = `
    @keyframes dash {
        to {
            stroke-dashoffset: -100;
        }
    }
    .flying-line {
        animation: dash 2s linear infinite;
    }
`;

// Helper to generate a curved path (Quadratic Bezier)
function getCurvedPath(startLat, startLng, endLat, endLng) {
    if (!startLat || !startLng || !endLat || !endLng) return [];

    const offsetX = endLng - startLng;
    const offsetY = endLat - startLat;

    const r = Math.sqrt(Math.pow(offsetX, 2) + Math.pow(offsetY, 2));
    const theta = Math.atan2(offsetY, offsetX);

    // Curvature
    const thetaOffset = 0.3;
    const r2 = (r * 0.6) / Math.cos(thetaOffset);
    const theta2 = theta + thetaOffset;

    const midpointLng = startLng + (r2 * Math.cos(theta2));
    const midpointLat = startLat + (r2 * Math.sin(theta2));

    const path = [];
    // Higher resolution for smooth curves
    for (let t = 0; t <= 1; t += 0.02) {
        const lat = (1 - t) * (1 - t) * startLat + 2 * (1 - t) * t * midpointLat + t * t * endLat;
        const lng = (1 - t) * (1 - t) * startLng + 2 * (1 - t) * t * midpointLng + t * t * endLng;
        path.push([lat, lng]);
    }
    return path;
}

export function AttackMap2D({ attacks }) {
    const [paths, setPaths] = useState([]);

    useEffect(() => {
        // Limit to recent attacks to avoid performance issues
        const recentAttacks = attacks.slice(0, 50);

        const newPaths = recentAttacks
            .filter(a => a.src_lat && a.src_lon && a.dst_lat && a.dst_lon)
            .map(a => ({
                id: a.id,
                positions: getCurvedPath(a.src_lat, a.src_lon, a.dst_lat, a.dst_lon),
                color: PROTOCOL_COLORS[a.protocol] || PROTOCOL_COLORS["DEFAULT"],
                protocol: a.protocol,
                country: a.country,
                ip: a.src_ip,
                dst: [a.dst_lat, a.dst_lon]
            }));
        setPaths(newPaths);
    }, [attacks]);

    return (
        <div className="rounded-xl border bg-card text-card-foreground shadow h-[500px] overflow-hidden relative">
            <style>{animationStyles}</style>

            <MapContainer
                center={[20, 0]}
                zoom={2}
                scrollWheelZoom={false}
                style={{ height: "100%", width: "100%", background: "#050510" }}
            >
                <TileLayer
                    url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
                    attribution='&copy; <a href="https://carto.com/attributions">CARTO</a>'
                    opacity={0.7}
                />

                {/* Destination (HoneyPot) */}
                {paths.length > 0 && (
                    <CircleMarker
                        center={paths[0].dst}
                        pathOptions={{ color: '#fff', fillColor: '#3b82f6', fillOpacity: 1 }}
                        radius={6}
                    >
                        <Popup><strong>HQ: AI HoneyPot</strong></Popup>
                    </CircleMarker>
                )}

                {/* Attack Sources */}
                {attacks.map((attack) => (
                    attack.src_lat && (
                        <CircleMarker
                            key={`src-${attack.id}`}
                            center={[attack.src_lat, attack.src_lon]}
                            pathOptions={{
                                color: PROTOCOL_COLORS[attack.protocol] || PROTOCOL_COLORS["DEFAULT"],
                                fillColor: PROTOCOL_COLORS[attack.protocol] || PROTOCOL_COLORS["DEFAULT"],
                                fillOpacity: 1,
                                weight: 1
                            }}
                            radius={4}
                        >
                            <Popup className="bg-slate-900 text-white border-slate-700">
                                <div className="text-xs">
                                    <div className="font-bold text-sm mb-1">{attack.src_ip}</div>
                                    <div>{attack.city}, {attack.country}</div>
                                    <div style={{ color: PROTOCOL_COLORS[attack.protocol] }}>{attack.protocol}</div>
                                </div>
                            </Popup>
                        </CircleMarker>
                    )
                ))}

                {/* Flying Lines */}
                {paths.map((path) => (
                    <Polyline
                        key={`path-${path.id}`}
                        positions={path.positions}
                        pathOptions={{
                            color: path.color,
                            weight: 2,
                            opacity: 0.8,
                            dashArray: '10, 20',    // Length of dash, length of gap
                            className: 'flying-line' //Triggers CSS animation
                        }}
                    />
                ))}
            </MapContainer>

            {/* Legend */}
            <div className="absolute bottom-4 left-4 bg-black/80 p-3 rounded border border-slate-700 text-xs text-white z-[1000] backdrop-blur-sm">
                <h4 className="font-bold mb-2 uppercase text-slate-400">Protocols</h4>
                {Object.entries(PROTOCOL_COLORS).map(([proto, color]) => (
                    <div key={proto} className="flex items-center gap-2 mb-1">
                        <span className="w-2 h-2 rounded-full shadow-lg" style={{ backgroundColor: color, boxShadow: `0 0 5px ${color}` }}></span>
                        <span>{proto}</span>
                    </div>
                ))}
            </div>
        </div>
    );
}
