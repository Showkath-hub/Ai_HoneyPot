import { useEffect, useState, useRef } from 'react';
import Globe from 'react-globe.gl';

export function FlyingLinesMap({ attacks }) {
    const globeEl = useRef();
    const [arcsData, setArcsData] = useState([]);
    const [ringsData, setRingsData] = useState([]);

    useEffect(() => {
        // Transform attacks into arcs (flying lines)
        const newArcs = attacks
            .filter(a => a.src_lat && a.src_lon && a.dst_lat && a.dst_lon)
            .map(a => ({
                startLat: a.src_lat,
                startLng: a.src_lon,
                endLat: a.dst_lat,
                endLng: a.dst_lon,
                color: a.color || 'red',
                name: `${a.src_ip} -> System`
            }));

        setArcsData(newArcs);

        // Add rings at the destination (Our System)
        if (newArcs.length > 0) {
            const dest = newArcs[0];
            setRingsData([{ lat: dest.endLat, lng: dest.endLng, maxR: 5, propagationSpeed: 5, repeatPeriod: 1000 }]);
        }

    }, [attacks]);

    return (
        <div className="rounded-xl border bg-card text-card-foreground shadow h-[400px] overflow-hidden relative">
            <Globe
                ref={globeEl}
                globeImageUrl="//unpkg.com/three-globe/example/img/earth-night.jpg"
                arcsData={arcsData}
                arcColor="color"
                arcDashLength={0.4}
                arcDashGap={4}
                arcDashInitialGap={() => Math.random() * 5}
                arcDashAnimateTime={1000}
                ringsData={ringsData}
                ringColor={() => t => `rgba(255,100,50,${1 - t})`}
                ringMaxRadius="maxR"
                ringPropagationSpeed="propagationSpeed"
                ringRepeatPeriod="repeatPeriod"
                width={800} // Parent container will clip, but giving it explicit width helps
                height={400}
                backgroundColor="#020817" // Match shadcn dark theme
            />
            <div className="absolute bottom-2 right-2 text-xs text-muted-foreground bg-background/80 p-1 rounded">
                Drag to rotate • Scroll to zoom
            </div>
        </div>
    );
}
