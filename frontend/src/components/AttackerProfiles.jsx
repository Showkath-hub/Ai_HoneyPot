import { useEffect, useState } from 'react';
import { Users, Search, ChevronRight, RefreshCw } from 'lucide-react';
import api from '../services/api';

const THREAT_COLORS = {
    CRITICAL: 'text-red-400 bg-red-500/10 border-red-500/30',
    HIGH: 'text-orange-400 bg-orange-500/10 border-orange-500/30',
    MEDIUM: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
    LOW: 'text-green-400 bg-green-500/10 border-green-500/30',
    UNKNOWN: 'text-gray-400 bg-gray-500/10 border-gray-500/30',
};

export function AttackerProfiles({ onSelect }) {
    const [profiles, setProfiles] = useState([]);
    const [loading, setLoading] = useState(true);
    const [search, setSearch] = useState('');
    const [filter, setFilter] = useState('ALL');

    const fetchProfiles = async () => {
        setLoading(true);
        try {
            const res = await api.get('/attackers/');
            setProfiles(res.data);
        } catch (e) { console.error(e); }
        setLoading(false);
    };

    useEffect(() => { fetchProfiles(); const i = setInterval(fetchProfiles, 10000); return () => clearInterval(i); }, []);

    const filtered = profiles.filter(p => {
        const matchSearch = (p.ip || '').includes(search) || (p.country || '').toLowerCase().includes(search.toLowerCase());
        const matchFilter = filter === 'ALL' || p.threat_level === filter;
        return matchSearch && matchFilter;
    });

    return (
        <div className="p-6 space-y-5">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold">Attacker Profiles</h1>
                    <p className="text-gray-400 text-sm mt-0.5">Auto-profiled from honeypot interactions · {profiles.length} unique IPs</p>
                </div>
                <button onClick={fetchProfiles} className="flex items-center gap-2 px-3 py-2 bg-[#1e2d4a] hover:bg-[#203358] rounded-lg text-sm text-gray-300 border border-[#2e3f5e] transition-colors">
                    <RefreshCw size={14} /> Refresh
                </button>
            </div>

            {/* Filters */}
            <div className="flex items-center gap-3 flex-wrap">
                <div className="flex items-center gap-2 bg-[#0d1424] border border-[#1e2d4a] rounded-lg px-3 py-2 flex-1 max-w-xs">
                    <Search size={15} className="text-gray-500" />
                    <input
                        className="bg-transparent text-sm text-white outline-none placeholder-gray-600 flex-1"
                        placeholder="Search IP or country..."
                        value={search}
                        onChange={e => setSearch(e.target.value)}
                    />
                </div>
                {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(f => (
                    <button key={f}
                        onClick={() => setFilter(f)}
                        className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-all ${filter === f ? 'bg-cyan-500/20 text-cyan-400 border-cyan-500/40' : 'text-gray-500 border-[#1e2d4a] hover:text-white'}`}
                    >{f}</button>
                ))}
            </div>

            {/* Table */}
            {loading
                ? <div className="text-gray-500 text-sm text-center py-12">Loading profiles...</div>
                : filtered.length === 0
                    ? <div className="text-gray-500 text-sm text-center py-12">No profiles found. Start attackers to populate data.</div>
                    : (
                        <div className="space-y-2">
                            {filtered.map((p) => (
                                <button
                                    key={p.ip}
                                    onClick={() => onSelect(p.ip)}
                                    className="w-full bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4 hover:border-cyan-500/40 hover:bg-[#101929] transition-all text-left group"
                                >
                                    <div className="flex items-center justify-between">
                                        <div className="flex items-center gap-4">
                                            {/* Threat badge */}
                                            <span className={`px-2.5 py-1 rounded-full text-xs font-bold border ${THREAT_COLORS[p.threat_level] || THREAT_COLORS.UNKNOWN}`}>
                                                {p.threat_level}
                                            </span>
                                            {/* IP */}
                                            <div>
                                                <div className="font-mono font-bold text-white text-sm">{p.ip}</div>
                                                <div className="text-xs text-gray-500">{p.city || '?'}, {p.country || 'Unknown'}</div>
                                            </div>
                                            {/* Actor type */}
                                            <div className="hidden md:block text-xs text-gray-400 bg-[#1e2d4a] px-2 py-1 rounded-md">
                                                {p.actor_type || 'Unknown'}
                                            </div>
                                        </div>

                                        <div className="flex items-center gap-6">
                                            {/* Stats */}
                                            <div className="text-right hidden sm:block">
                                                <div className="text-white text-sm font-bold">{p.total_attacks}</div>
                                                <div className="text-gray-500 text-xs">attacks</div>
                                            </div>
                                            <div className="text-right hidden md:block">
                                                <div className="text-white text-sm font-bold">{p.ttp_count || 0}</div>
                                                <div className="text-gray-500 text-xs">TTPs</div>
                                            </div>
                                            <div className="text-right hidden lg:block">
                                                <div className="text-white text-sm font-bold">{p.reputation_score?.toFixed(0) || 0}</div>
                                                <div className="text-gray-500 text-xs">rep. score</div>
                                            </div>
                                            {/* Tags */}
                                            <div className="hidden xl:flex gap-1 flex-wrap max-w-[160px]">
                                                {(p.tags || []).slice(0, 3).map(t => (
                                                    <span key={t} className="text-[10px] px-1.5 py-0.5 bg-purple-500/10 text-purple-400 border border-purple-500/20 rounded">{t}</span>
                                                ))}
                                            </div>
                                            {/* Protocols */}
                                            <div className="hidden xl:flex gap-1 flex-wrap max-w-[160px]">
                                                {(p.protocols_used || []).slice(0, 3).map(pr => (
                                                    <span key={pr} className="text-[10px] px-1.5 py-0.5 bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 rounded">{pr}</span>
                                                ))}
                                            </div>
                                            <ChevronRight size={16} className="text-gray-600 group-hover:text-cyan-400 transition-colors" />
                                        </div>
                                    </div>

                                    {/* Protocols mobile */}
                                    <div className="flex gap-1 flex-wrap mt-2 xl:hidden">
                                        {(p.protocols_used || []).slice(0, 5).map(pr => (
                                            <span key={pr} className="text-[10px] px-1.5 py-0.5 bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 rounded">{pr}</span>
                                        ))}
                                    </div>
                                </button>
                            ))}
                        </div>
                    )
            }
        </div>
    );
}
