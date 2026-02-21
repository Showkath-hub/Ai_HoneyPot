
const getFlagEmoji = (countryCode) => {
    if (!countryCode) return "🌐";

    // Manual map for common ones if full name is used
    const codeMap = {
        "China": "CN", "Russia": "RU", "United States": "US", "USA": "US", "Netherlands": "NL",
        "India": "IN", "Brazil": "BR", "Egypt": "EG", "United Kingdom": "GB",
        "Japan": "JP", "Germany": "DE", "France": "FR", "Korea": "KR", "South Korea": "KR"
    };

    const code = codeMap[countryCode] || "UN";
    if (code === "UN") return "🌐";

    return code.toUpperCase().replace(/./g, char => String.fromCodePoint(char.charCodeAt(0) + 127397));
};

const PROTO_COLORS = {
    SSH: '#06b6d4', TELNET: '#8b5cf6', MYSQL: '#f97316', SMTP: '#ec4899',
    RDP: '#ef4444', DNS: '#84cc16', FTP: '#a78bfa',
    HTTP_ERP: '#3b82f6', HTTP_WORDPRESS: '#f59e0b', HTTP_PHPMYADMIN: '#10b981', HTTP_ADMIN: '#6366f1',
};

export function AttackTable({ attacks, onSelectIP }) {
    return (
        <div className="relative w-full overflow-auto">
            <table className="w-full caption-bottom text-sm text-left">
                <thead>
                    <tr className="border-b border-[#1e2d4a]">
                        {['Time', 'Src IP', 'Country', 'Protocol', 'AI Intent', 'Risk'].map(h => (
                            <th key={h} className="h-10 px-3 text-left text-xs font-semibold text-gray-500 uppercase tracking-wider">{h}</th>
                        ))}
                    </tr>
                </thead>
                <tbody>
                    {attacks.length === 0 && (
                        <tr><td colSpan={6} className="text-center py-8 text-gray-600 text-sm">Waiting for attack events...</td></tr>
                    )}
                    {attacks.map((attack) => (
                        <tr key={attack.id} className="border-b border-[#1e2d4a]/50 hover:bg-white/[0.02] transition-colors">
                            <td className="px-3 py-2.5 text-gray-500 tabular-nums text-xs">{new Date(attack.timestamp).toLocaleTimeString()}</td>
                            <td className="px-3 py-2.5">
                                <button
                                    onClick={() => onSelectIP && onSelectIP(attack.src_ip)}
                                    className="font-mono text-cyan-400 hover:text-cyan-300 hover:underline text-xs"
                                >
                                    {attack.src_ip}
                                </button>
                            </td>
                            <td className="px-3 py-2.5 text-gray-400 text-xs">
                                <div className="flex items-center gap-1.5">
                                    <span>{getFlagEmoji(attack.geo_country)}</span>
                                    <span>{attack.geo_country || 'Unknown'}</span>
                                </div>
                            </td>
                            <td className="px-3 py-2.5">
                                <span className="px-2 py-0.5 rounded text-xs font-mono font-semibold"
                                    style={{ background: `${PROTO_COLORS[attack.protocol] || '#64748b'}22`, color: PROTO_COLORS[attack.protocol] || '#94a3b8' }}>
                                    {attack.protocol || 'UNKNOWN'}
                                </span>
                            </td>
                            <td className="px-3 py-2.5 text-xs text-purple-400 max-w-[180px] truncate">
                                {attack.ai_intent || '—'}
                            </td>
                            <td className="px-3 py-2.5">
                                <div className="flex items-center gap-2">
                                    <div className="w-20 bg-[#1e2d4a] rounded-full h-1.5">
                                        <div
                                            className={`h-1.5 rounded-full ${attack.risk_score > 0.8 ? 'bg-red-500' : attack.risk_score > 0.5 ? 'bg-orange-500' : 'bg-yellow-500'}`}
                                            style={{ width: `${Math.min((attack.risk_score || 0) * 100, 100)}%` }}
                                        />
                                    </div>
                                    <span className="text-xs text-gray-500 w-8 text-right">{Math.round((attack.risk_score || 0) * 100)}%</span>
                                </div>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}
