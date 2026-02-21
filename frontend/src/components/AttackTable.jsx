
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

export function AttackTable({ attacks }) {
    return (
        <div className="rounded-xl border bg-card text-card-foreground shadow">
            <div className="p-6">
                <h3 className="font-semibold text-lg mb-4">Recent Attacks</h3>
                <div className="relative w-full overflow-auto">
                    <table className="w-full caption-bottom text-sm text-left">
                        <thead className="[&_tr]:border-b">
                            <tr className="border-b transition-colors hover:bg-muted/50">
                                <th className="h-12 px-4 align-middle font-medium text-muted-foreground">Timestamp</th>
                                <th className="h-12 px-4 align-middle font-medium text-muted-foreground">Src IP</th>
                                <th className="h-12 px-4 align-middle font-medium text-muted-foreground">Country</th>
                                <th className="h-12 px-4 align-middle font-medium text-muted-foreground">Protocol</th>
                                <th className="h-12 px-4 align-middle font-medium text-muted-foreground">Risk Score</th>
                            </tr>
                        </thead>
                        <tbody className="[&_tr:last-child]:border-0">
                            {attacks.map((attack) => (
                                <tr key={attack.id} className="border-b transition-colors hover:bg-muted/50">
                                    <td className="p-4 py-3">{new Date(attack.timestamp).toLocaleTimeString()}</td>
                                    <td className="p-4 py-3 font-mono">{attack.src_ip}</td>
                                    <td className="p-4 py-3">
                                        <div className="flex items-center gap-2">
                                            <span className="text-xl" role="img" aria-label={attack.geo_country}>
                                                {getFlagEmoji(attack.geo_country)}
                                            </span>
                                            <span>{attack.geo_country || "Unknown"}</span>
                                        </div>
                                    </td>
                                    <td className="p-4 py-3">
                                        <span className="inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold"
                                            style={{
                                                backgroundColor: attack.protocol === 'SSH' ? 'rgba(234, 88, 12, 0.2)' :
                                                    attack.protocol === 'FTP' ? 'rgba(244, 114, 182, 0.2)' :
                                                        'rgba(148, 163, 184, 0.1)',
                                                color: attack.protocol === 'SSH' ? '#ea580c' :
                                                    attack.protocol === 'FTP' ? '#ec4899' :
                                                        'inherit',
                                                borderColor: 'transparent'
                                            }}
                                        >
                                            {attack.protocol}
                                        </span>
                                    </td>
                                    <td className="p-4 py-3">
                                        <div className="flex items-center gap-2">
                                            <div className="w-full bg-slate-700/50 rounded-full h-2">
                                                <div
                                                    className={`h-2 rounded-full transition-all duration-500 ${attack.risk_score > 0.8 ? 'bg-red-500 shadow-[0_0_8px_rgba(239,68,68,0.6)]' :
                                                            attack.risk_score > 0.5 ? 'bg-yellow-500' : 'bg-green-500'
                                                        }`}
                                                    style={{ width: `${Math.min(attack.risk_score * 100, 100)}%` }}
                                                ></div>
                                            </div>
                                            <span className="text-xs text-muted-foreground w-8 text-right">
                                                {Math.round(attack.risk_score * 100)}%
                                            </span>
                                        </div>
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
}
