import { useEffect, useState } from 'react';
import { RefreshCw, CheckCircle2, XCircle, Wifi } from 'lucide-react';
import api from '../services/api';

export function HoneypotStatus() {
    const [services, setServices] = useState([]);
    const [loading, setLoading] = useState(true);

    const fetchStatus = async () => {
        setLoading(true);
        try {
            const res = await api.get('/threats/honeypots/status');
            setServices(res.data);
        } catch (e) { console.error(e); }
        setLoading(false);
    };

    useEffect(() => { fetchStatus(); const i = setInterval(fetchStatus, 8000); return () => clearInterval(i); }, []);

    const running = services.filter(s => s.status === 'running').length;
    const total = services.length;

    return (
        <div className="p-6 space-y-5">
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold">Honeypot Status</h1>
                    <p className="text-gray-400 text-sm mt-0.5">{running}/{total} services operational</p>
                </div>
                <button onClick={fetchStatus} className="flex items-center gap-2 px-3 py-2 bg-[#1e2d4a] hover:bg-[#203358] rounded-lg text-sm text-gray-300 border border-[#2e3f5e] transition-colors">
                    <RefreshCw size={14} className={loading ? 'animate-spin' : ''} /> Refresh
                </button>
            </div>

            {/* Summary bar */}
            <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                <div className="flex items-center gap-4">
                    <div className="flex-1 bg-[#1e2d4a] rounded-full h-2">
                        <div
                            className="bg-cyan-500 h-2 rounded-full transition-all duration-500"
                            style={{ width: `${total > 0 ? (running / total) * 100 : 0}%` }}
                        />
                    </div>
                    <span className="text-sm text-white font-bold">{total > 0 ? ((running / total) * 100).toFixed(0) : 0}% Online</span>
                </div>
            </div>

            {/* Service grid */}
            {loading && services.length === 0
                ? <div className="text-gray-500 text-sm text-center py-12">Loading service status...</div>
                : (
                    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                        {services.map((svc) => (
                            <div key={`${svc.name}-${svc.port}`}
                                className={`bg-[#0d1424] border rounded-xl p-4 transition-all ${svc.status === 'running'
                                        ? 'border-green-500/30 hover:border-green-500/60'
                                        : 'border-red-500/30 hover:border-red-500/50'
                                    }`}
                            >
                                <div className="flex items-center justify-between">
                                    <div className="flex items-center gap-3">
                                        <span className="text-2xl">{svc.icon}</span>
                                        <div>
                                            <div className="text-white text-sm font-semibold">{svc.name}</div>
                                            <div className="text-gray-500 text-xs font-mono">:{svc.port} · {svc.protocol}</div>
                                        </div>
                                    </div>
                                    {svc.status === 'running'
                                        ? <CheckCircle2 size={20} className="text-green-400" />
                                        : <XCircle size={20} className="text-red-400" />
                                    }
                                </div>

                                <div className="mt-3 flex items-center gap-2">
                                    <div className={`w-1.5 h-1.5 rounded-full ${svc.status === 'running' ? 'bg-green-400 animate-pulse' : 'bg-red-400'}`} />
                                    <span className={`text-xs font-semibold ${svc.status === 'running' ? 'text-green-400' : 'text-red-400'}`}>
                                        {svc.status === 'running' ? 'LISTENING' : 'OFFLINE'}
                                    </span>
                                </div>
                            </div>
                        ))}
                    </div>
                )
            }

            {/* Info note */}
            <div className="bg-blue-500/5 border border-blue-500/20 rounded-xl p-4 text-sm text-blue-300">
                <div className="flex items-center gap-2 mb-1">
                    <Wifi size={14} />
                    <span className="font-semibold">Port Availability Note</span>
                </div>
                <p className="text-xs text-blue-400/80">
                    Some ports (&lt;1024) require administrator/root privileges. Services shown as offline may need elevated privileges
                    or the port may be in use. Run the backend as Administrator to enable all services. RDP (3389) may conflict with Windows Remote Desktop.
                </p>
            </div>
        </div>
    );
}
