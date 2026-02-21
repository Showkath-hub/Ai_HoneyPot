const COLOR_MAP = {
    cyan: { bg: 'bg-cyan-500/10', border: 'border-cyan-500/30', text: 'text-cyan-400', icon: 'text-cyan-400' },
    violet: { bg: 'bg-violet-500/10', border: 'border-violet-500/30', text: 'text-violet-400', icon: 'text-violet-400' },
    orange: { bg: 'bg-orange-500/10', border: 'border-orange-500/30', text: 'text-orange-400', icon: 'text-orange-400' },
    red: { bg: 'bg-red-500/10', border: 'border-red-500/30', text: 'text-red-400', icon: 'text-red-400' },
    green: { bg: 'bg-green-500/10', border: 'border-green-500/30', text: 'text-green-400', icon: 'text-green-400' },
};

export function StatsCard({ title, value, icon: Icon, color = 'cyan', change, trend }) {
    const c = COLOR_MAP[color] || COLOR_MAP.cyan;
    return (
        <div className={`relative overflow-hidden rounded-xl border ${c.border} ${c.bg} p-5 group`}>
            <div className="flex items-center justify-between">
                <div>
                    <p className="text-gray-400 text-xs font-medium uppercase tracking-wider mb-1">{title}</p>
                    <div className="text-3xl font-bold text-white">{value}</div>
                    {change !== undefined && (
                        <p className={`text-xs mt-1 ${trend === 'up' ? 'text-green-400' : 'text-red-400'}`}>
                            {trend === 'up' ? '↑' : '↓'} {change}
                        </p>
                    )}
                </div>
                {Icon && (
                    <div className={`p-3 rounded-xl ${c.bg} border ${c.border}`}>
                        <Icon size={22} className={c.icon} />
                    </div>
                )}
            </div>
        </div>
    );
}
