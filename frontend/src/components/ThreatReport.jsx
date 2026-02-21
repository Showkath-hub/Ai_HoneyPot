import { useEffect, useState } from 'react';
import { ArrowLeft, Download, Brain, Shield, Terminal, AlertTriangle } from 'lucide-react';
import api from '../services/api';

const MITRE_URL = (tid) => `https://attack.mitre.org/techniques/${tid.replace('.', '/')}/`;

export function ThreatReport({ ip, onBack }) {
    const [profile, setProfile] = useState(null);
    const [generating, setGenerating] = useState(false);

    useEffect(() => {
        if (!ip) return;
        api.get(`/attackers/${ip}`).then(r => setProfile(r.data)).catch(console.error);
    }, [ip]);

    const handleGenerateReport = async () => {
        setGenerating(true);
        try {
            const res = await api.post(`/attackers/${ip}/generate-report`);
            setProfile(prev => ({ ...prev, ai_report: res.data.report }));
        } catch (e) { console.error(e); }
        setGenerating(false);
    };

    const downloadJSON = () => {
        window.open(`/api/v1/threats/export/json/${ip}`, '_blank');
    };

    const downloadCSV = () => {
        window.open('/api/v1/threats/export/csv', '_blank');
    };

    const downloadSTIX = () => {
        window.open(`/api/v1/threats/export/stix/${ip}`, '_blank');
    };

    const downloadIntelReport = () => {
        // Triggers the HTML intelligence report download (printable / save as PDF)
        const a = document.createElement('a');
        a.href = `/api/v1/attackers/${encodeURIComponent(ip)}/report/download`;
        a.download = `threat_report_${ip.replace(/\./g, '_')}.html`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
    };

    if (!ip) return (
        <div className="p-6 text-center text-gray-500">
            <p>Select an attacker from the profile list.</p>
        </div>
    );

    if (!profile) return (
        <div className="p-6 space-y-4 animate-pulse">
            <div className="h-8 bg-white/5 rounded-xl w-1/3" />
            <div className="h-4 bg-white/5 rounded w-1/4" />
            <div className="grid grid-cols-4 gap-3">
                {[...Array(4)].map((_, i) => <div key={i} className="h-16 bg-white/5 rounded-xl" />)}
            </div>
            <div className="h-40 bg-white/5 rounded-xl" />
            <div className="h-48 bg-white/5 rounded-xl" />
        </div>
    );

    const THREAT_COLORS = { CRITICAL: 'text-red-400', HIGH: 'text-orange-400', MEDIUM: 'text-yellow-400', LOW: 'text-green-400' };

    return (
        <div className="p-6 space-y-5">
            {/* Header */}
            <div className="flex items-center justify-between">
                <div className="flex items-center gap-4">
                    {onBack && (
                        <button onClick={onBack} className="p-2 rounded-lg hover:bg-white/5 text-gray-400 hover:text-white transition-colors">
                            <ArrowLeft size={18} />
                        </button>
                    )}
                    <div>
                        <div className="flex items-center gap-3">
                            <h1 className="text-xl font-bold font-mono">{ip}</h1>
                            <span className={`text-sm font-bold ${THREAT_COLORS[profile.threat_level] || 'text-gray-400'}`}>
                                ● {profile.threat_level}
                            </span>
                        </div>
                        <p className="text-gray-400 text-sm">{profile.city}, {profile.country} · {profile.actor_type}</p>
                    </div>
                </div>

                {/* Export Buttons */}
                <div className="flex items-center gap-2 flex-wrap">
                    <button
                        onClick={downloadIntelReport}
                        className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600/20 hover:bg-cyan-600/40 text-cyan-300 border border-cyan-500/40 rounded-lg text-xs font-bold transition-colors shadow-sm shadow-cyan-900/30"
                        title="Download full HTML Intelligence Report (printable / save as PDF)"
                    >
                        <Download size={13} /> Intel Report
                    </button>
                    <button onClick={downloadJSON} className="flex items-center gap-1.5 px-3 py-1.5 bg-blue-600/20 hover:bg-blue-600/30 text-blue-400 border border-blue-600/30 rounded-lg text-xs font-semibold transition-colors">
                        <Download size={13} /> JSON
                    </button>
                    <button onClick={downloadCSV} className="flex items-center gap-1.5 px-3 py-1.5 bg-green-600/20 hover:bg-green-600/30 text-green-400 border border-green-600/30 rounded-lg text-xs font-semibold transition-colors">
                        <Download size={13} /> CSV
                    </button>
                    <button onClick={downloadSTIX} className="flex items-center gap-1.5 px-3 py-1.5 bg-purple-600/20 hover:bg-purple-600/30 text-purple-400 border border-purple-600/30 rounded-lg text-xs font-semibold transition-colors">
                        <Download size={13} /> STIX
                    </button>
                </div>
            </div>

            {/* Quick stats */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                {[
                    { label: 'Total Attacks', value: profile.total_attacks },
                    { label: 'Reputation Score', value: `${(profile.reputation_score || 0).toFixed(0)}/100` },
                    { label: 'TTPs Observed', value: Object.keys(profile.ttps || {}).length },
                    { label: 'Commands Recorded', value: (profile.commands_seen || []).length },
                ].map(({ label, value }) => (
                    <div key={label} className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-3">
                        <div className="text-white text-xl font-bold">{value}</div>
                        <div className="text-gray-500 text-xs mt-0.5">{label}</div>
                    </div>
                ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* MITRE ATT&CK TTPs */}
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <div className="flex items-center gap-2 mb-3">
                        <Shield size={16} className="text-red-400" />
                        <h3 className="font-semibold text-white">MITRE ATT&CK Techniques</h3>
                    </div>
                    {Object.keys(profile.ttps || {}).length === 0
                        ? <p className="text-gray-500 text-sm">No TTPs identified yet.</p>
                        : (
                            <div className="space-y-2 max-h-64 overflow-auto">
                                {Object.entries(profile.ttps || {}).map(([tid, tname]) => (
                                    <a key={tid} href={MITRE_URL(tid)} target="_blank" rel="noreferrer"
                                        className="flex items-center gap-3 p-2 bg-red-500/5 border border-red-500/20 rounded-lg hover:bg-red-500/10 transition-colors group"
                                    >
                                        <span className="font-mono text-xs text-red-400 font-bold w-20 shrink-0">{tid}</span>
                                        <span className="text-gray-300 text-xs">{tname || 'Unknown technique'}</span>
                                        <span className="ml-auto text-gray-600 group-hover:text-red-400 text-xs">↗</span>
                                    </a>
                                ))}
                            </div>
                        )
                    }
                </div>

                {/* Commands Seen */}
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <div className="flex items-center gap-2 mb-3">
                        <Terminal size={16} className="text-green-400" />
                        <h3 className="font-semibold text-white">Commands Executed</h3>
                    </div>
                    {(profile.commands_seen || []).length === 0
                        ? <p className="text-gray-500 text-sm">No commands recorded yet.</p>
                        : (
                            <div className="space-y-1 max-h-64 overflow-auto font-mono">
                                {(profile.commands_seen || []).map((cmd, i) => (
                                    <div key={i} className="flex items-center gap-2 text-xs p-1.5 hover:bg-white/5 rounded">
                                        <span className="text-green-400">$</span>
                                        <span className="text-green-300">{cmd}</span>
                                    </div>
                                ))}
                            </div>
                        )
                    }
                </div>
            </div>

            {/* Tool signatures + tags */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <h3 className="font-semibold text-white mb-3">🔧 Tools Detected</h3>
                    <div className="flex flex-wrap gap-2">
                        {(profile.tool_signatures || []).length === 0
                            ? <p className="text-gray-500 text-sm">No tools identified.</p>
                            : (profile.tool_signatures || []).map(t => (
                                <span key={t} className="px-2.5 py-1 bg-orange-500/10 border border-orange-500/20 text-orange-400 rounded text-xs font-mono">{t}</span>
                            ))
                        }
                    </div>
                </div>
                <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                    <h3 className="font-semibold text-white mb-3">📡 Protocols Targeted</h3>
                    <div className="flex flex-wrap gap-2">
                        {(profile.protocols_used || []).map(p => (
                            <span key={p} className="px-2.5 py-1 bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 rounded text-xs font-mono">{p}</span>
                        ))}
                    </div>
                </div>
            </div>

            {/* AI Report */}
            <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                <div className="flex items-center justify-between mb-3">
                    <div className="flex items-center gap-2">
                        <Brain size={16} className="text-cyan-400" />
                        <h3 className="font-semibold text-white">AI Threat Intelligence Report</h3>
                        <span className="text-xs text-gray-500">by Gemini 2.0 Flash</span>
                    </div>
                    <button
                        onClick={handleGenerateReport}
                        disabled={generating}
                        className="flex items-center gap-1.5 px-3 py-1.5 bg-cyan-600/20 hover:bg-cyan-600/30 text-cyan-400 border border-cyan-600/30 rounded-lg text-xs disabled:opacity-50 transition-colors"
                    >
                        <Brain size={13} /> {generating ? 'Generating...' : 'Generate Report'}
                    </button>
                </div>
                {profile.ai_report
                    ? <p className="text-gray-300 text-sm leading-relaxed whitespace-pre-wrap">{profile.ai_report}</p>
                    : <p className="text-gray-500 text-sm">Click "Generate Report" to produce a full AI-written threat analysis.</p>
                }
            </div>

            {/* Recent attacks */}
            <div className="bg-[#0d1424] border border-[#1e2d4a] rounded-xl p-4">
                <h3 className="font-semibold text-white mb-3">📋 Recent Interactions</h3>
                <div className="space-y-2 max-h-80 overflow-auto">
                    {(profile.recent_attacks || []).map(a => (
                        <div key={a.id} className="text-xs bg-black/30 border border-[#1e2d4a] rounded-lg p-3">
                            <div className="flex items-center gap-3 mb-1">
                                <span className="text-cyan-400 font-mono">{a.protocol}</span>
                                <span className="text-gray-500">{new Date(a.timestamp).toLocaleString()}</span>
                                <span className={`font-bold ${a.risk_score > 0.8 ? 'text-red-400' : a.risk_score > 0.5 ? 'text-orange-400' : 'text-yellow-400'}`}>
                                    Risk: {(a.risk_score * 100).toFixed(0)}%
                                </span>
                                {a.ai_intent && <span className="text-purple-400">{a.ai_intent}</span>}
                            </div>
                            {a.raw_command && <div className="text-green-400 font-mono mt-1">$ {a.raw_command}</div>}
                            {a.ai_summary && <div className="text-gray-400 mt-1">{a.ai_summary}</div>}
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
}
