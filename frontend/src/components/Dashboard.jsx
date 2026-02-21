import { useEffect, useState } from 'react';
import { StatsCard } from './StatsCard';
import { AttackTable } from './AttackTable';
import { AttackMap2D } from './AttackMap2D';
import { ShieldAlert, Globe, Activity, Users } from 'lucide-react';
import api from '../services/api';

export function Dashboard() {
    const [stats, setStats] = useState({ total_attacks: 0, total_sessions: 0, unique_attackers: 0 });
    const [attacks, setAttacks] = useState([]);
    const [mapData, setMapData] = useState([]);
    const [aiSummary, setAiSummary] = useState([]);

    useEffect(() => {
        const fetchData = async () => {
            try {
                const statsRes = await api.get('/dashboard/stats');
                setStats(statsRes.data);

                const attacksRes = await api.get('/attacks/?limit=10');
                setAttacks(attacksRes.data);

                const mapRes = await api.get('/dashboard/map-data');
                setMapData(mapRes.data);

                const aiRes = await api.get('/dashboard/ai-summary');
                setAiSummary(aiRes.data);
            } catch (error) {
                console.error("Error fetching dashboard data", error);
            }
        };

        fetchData();
        const interval = setInterval(fetchData, 5000); // Live update every 5s
        return () => clearInterval(interval);
    }, []);

    const getAlertStyle = (type) => {
        switch (type) {
            case 'CRITICAL': return 'bg-red-900/20 border-red-900/50 text-red-200';
            case 'WARNING': return 'bg-yellow-900/20 border-yellow-900/50 text-yellow-200';
            case 'ALERT': return 'bg-orange-900/20 border-orange-900/50 text-orange-200';
            default: return 'bg-blue-900/20 border-blue-900/50 text-blue-200';
        }
    };

    return (
        <div className="flex min-h-screen w-full flex-col bg-muted/40">
            <div className="flex flex-col sm:gap-4 sm:py-4 sm:pl-14">
                <header className="sticky top-0 z-30 flex h-14 items-center gap-4 border-b bg-background px-4 sm:static sm:h-auto sm:border-0 sm:bg-transparent sm:px-6">
                    <h1 className="text-xl font-bold tracking-tight text-white">SOC Dashboard - AI HoneyPot</h1>
                </header>
                <main className="grid flex-1 items-start gap-4 p-4 sm:px-6 sm:py-0 md:gap-8">
                    <div className="grid gap-4 md:grid-cols-2 md:gap-8 lg:grid-cols-4">
                        <StatsCard title="Total Attacks" value={stats.total_attacks} change="+12.5%" trend="up" icon={ShieldAlert} />
                        <StatsCard title="Active Sessions" value={stats.total_sessions} change="+2.1%" trend="up" icon={Activity} />
                        <StatsCard title="Unique Attackers" value={stats.unique_attackers} change="+5.4%" trend="up" icon={Users} />
                        <StatsCard title="Threat Level" value="HIGH" change="Critical" trend="up" icon={Globe} />
                    </div>
                    <div className="grid gap-4 md:gap-8 lg:grid-cols-2 xl:grid-cols-3">
                        <div className="xl:col-span-2">
                            <AttackMap2D attacks={mapData} />
                        </div>
                        <div className="xl:col-span-1">
                            <div className="rounded-xl border bg-card text-card-foreground shadow p-6">
                                <h3 className="font-semibold mb-4 text-white">AI Threat Summary</h3>
                                <div className="space-y-4">
                                    {aiSummary.length === 0 ? (
                                        <div className="p-3 bg-gray-800/50 border border-gray-700 rounded text-sm text-gray-400">
                                            Initializing AI analysis engine...
                                        </div>
                                    ) : (
                                        aiSummary.map((insight, idx) => (
                                            <div key={idx} className={`p-3 border rounded text-sm ${getAlertStyle(insight.type)}`}>
                                                <strong>{insight.type}:</strong> {insight.message}
                                            </div>
                                        ))
                                    )}
                                </div>
                            </div>
                        </div>
                    </div>
                    <AttackTable attacks={attacks} />
                </main>
            </div>
        </div>
    );
}
