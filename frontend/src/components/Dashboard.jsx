import { useEffect, useState } from 'react';
import { ShieldAlert, Globe, Activity, Users, Zap, Brain, Clock } from 'lucide-react';
import { StatsCard } from './StatsCard';
import { AttackTable } from './AttackTable';
import { AttackMap2D } from './AttackMap2D';
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, PieChart, Pie, Legend } from 'recharts';
import api from '../services/api';

const PROTOCOL_COLORS = {
    'SSH': '#06b6d4', 'TELNET': '#8b5cf6', 'HTTP_ERP': '#3b82f6',
    'HTTP_WORDPRESS': '#f59e0b', 'HTTP_PHPMYADMIN': '#10b981',
    'HTTP_ADMIN': '#6366f1', 'MYSQL': '#f97316', 'SMTP': '#ec4899',
    'RDP': '#ef4444', 'DNS': '#84cc16', 'FTP': '#a78bfa',
};

function ThreatLevelBadge({ level }) {
    const colors = { CRITICAL: 'bg-red-500/20 text-red-400 border-red-500/40', HIGH: 'bg-orange-500/20 text-orange-400 border-orange-500/40', MEDIUM: 'bg-yellow-500/20 text-yellow-400 border-yellow-500/40', LOW: 'bg-green-500/20 text-green-400 border-green-500/40' };
    return <span className={`px-2.5 py-1 rounded-full text-xs font-bold border ${colors[level] || colors.LOW}`}>{level}</span>;
}

function AiInsightCard({ insight }) {
    const styles = {
        CRITICAL: 'border-red-500/40 bg-red-500/10 text-red-300',
        WARNING: 'border-yellow-500/40 bg-yellow-500/10 text-yellow-300',
        ALERT: 'border-orange-500/40 bg-orange-500/10 text-orange-300',
        INFO: 'border-blue-500/40 bg-blue-500/10 text-blue-300',
    };
    const icons = { CRITICAL: '🚨', WARNING: '⚠️', ALERT: '🔔', INFO: 'ℹ️' };
    return (
        <div className={`p-3 border rounded-lg text-sm ${styles[insight.type] || styles.INFO}`}>
            <div className="flex items-start gap-2">
                <span>{icons[insight.type] || '•'}</span>
                <div>
                    <span className="font-bold">{insight.type}: </span>
                    {insight.message}
                    {insight.source === 'gemini' && <span className="ml-2 text-xs opacity-60">🤖 Gemini</span>}
                </div>
            </div>
        </div>
    );
}

export function Dashboard({ onSelectIP }) {
    const [stats, setStats] = useState({ total_attacks: 0, unique_attackers: 0, high_risk_events: 0, global_threat_level: 'LOW', critical_attackers: 0 });
    const [attacks, setAttacks] = useState([]);
    const [mapData, setMapData] = useState([]);
    const [aiSummary, setAiSummary] = useState([]);
    const [protocolData, setProtocolData] = useState([]);
    const [timeline, setTimeline] = useState([]);

    useEffect(() => {
        const fetchAll = async () => {
            try {
                const [statsR, attacksR, mapR, aiR, protoR, timeR] = await Promise.all([
                    api.get('/dashboard/stats'),
                    api.get('/attacks/?limit=15'),
                    api.get('/dashboard/map-data'),
                    api.get('/dashboard/ai-summary'),
                    api.get('/dashboard/protocol-breakdown'),
                    api.get('/dashboard/timeline'),
                ]);
                setStats(statsR.data);
                setAttacks(attacksR.data);
                setMapData(mapR.data);
                setAiSummary(aiR.data);
                setProtocolData(protoR.data.slice(0, 8));
                setTimeline(timeR.data);
            } catch (e) { console.error(e); }
        };
        fetchAll();
        const interval = setInterval(fetchAll, 5000);
        return () => clearInterval(interval);
    }, []);

    return (
        <div className="p-6 space-y-6">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div>
                    <h1 className="text-2xl font-bold text-white">SOC Dashboard</h1>
                    <p className="text-gray-400 text-sm mt-0.5">AI-Enhanced HoneyPot & Deception System v2.0</p>
                </div>
                <div className="flex items-center gap-2">
                    <div className="w-2 h-2 bg-green-400 rounded-full animate-pulse"></div>
                    <span className="text-xs text-green-400">Live</span>
                    <ThreatLevelBadge level={stats.global_threat_level} />
                </div>
            </div>

            {/* Stats row */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <StatsCard title="Total Attacks" value={stats.total_attacks} icon={ShieldAlert} color="cyan" />
                <StatsCard title="Unique Attackers" value={stats.unique_attackers} icon={Users} color="violet" />
                <StatsCard title="High-Risk Events" value={stats.high_risk_events} icon={Zap} color="orange" />
                <StatsCard title="Critical Actors" value={stats.critical_attackers} icon={Brain} color="red" />
            </div>

            {/* Map + AI Summary */}
            <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
                <div className="xl:col-span-2 bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <h3 className="font-semibold text-white mb-3">🌍 Live Attack Map</h3>
                    <AttackMap2D attacks={mapData} />
                </div>
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <div className="flex items-center gap-2 mb-3">
                        <Brain size={16} className="text-cyan-400" />
                        <h3 className="font-semibold text-white">AI Threat Insights</h3>
                    </div>
                    <div className="space-y-2">
                        {aiSummary.length === 0
                            ? <p className="text-gray-500 text-sm">Analyzing attack patterns...</p>
                            : aiSummary.map((ins, i) => <AiInsightCard key={i} insight={ins} />)
                        }
                    </div>
                </div>
            </div>

            {/* Charts row */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Protocol Breakdown */}
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <h3 className="font-semibold text-white mb-3">📡 Protocol Breakdown</h3>
                    {protocolData.length > 0 ? (
                        <ResponsiveContainer width="100%" height={200}>
                            <BarChart data={protocolData} margin={{ top: 0, right: 10, left: -20, bottom: 0 }}>
                                <XAxis dataKey="protocol" tick={{ fill: '#6b7280', fontSize: 11 }} />
                                <YAxis tick={{ fill: '#6b7280', fontSize: 11 }} />
                                <Tooltip contentStyle={{ background: '#0d1424', border: '1px solid #1e2d4a', borderRadius: 8, color: '#fff' }} />
                                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                                    {protocolData.map((entry, i) => (
                                        <Cell key={i} fill={PROTOCOL_COLORS[entry.protocol] || '#64748b'} />
                                    ))}
                                </Bar>
                            </BarChart>
                        </ResponsiveContainer>
                    ) : <p className="text-gray-500 text-sm">No attack data yet.</p>}
                </div>

                {/* Timeline */}
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <div className="flex items-center gap-2 mb-3">
                        <Clock size={16} className="text-cyan-400" />
                        <h3 className="font-semibold text-white">Attack Timeline (24h)</h3>
                    </div>
                    {timeline.length > 0 ? (
                        <ResponsiveContainer width="100%" height={200}>
                            <BarChart data={timeline} margin={{ top: 0, right: 10, left: -20, bottom: 0 }}>
                                <XAxis dataKey="hour" tick={{ fill: '#6b7280', fontSize: 9 }} tickFormatter={(v) => v.split(' ')[1]} />
                                <YAxis tick={{ fill: '#6b7280', fontSize: 11 }} />
                                <Tooltip contentStyle={{ background: '#0d1424', border: '1px solid #1e2d4a', borderRadius: 8, color: '#fff' }} />
                                <Bar dataKey="count" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                            </BarChart>
                        </ResponsiveContainer>
                    ) : <p className="text-gray-500 text-sm">No attacks in last 24h.</p>}
                </div>
            </div>

            {/* Attack table */}
            <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                <h3 className="font-semibold text-white mb-3">📋 Recent Attack Events</h3>
                <AttackTable attacks={attacks} onSelectIP={onSelectIP} />
            </div>
        </div>
    );
}
