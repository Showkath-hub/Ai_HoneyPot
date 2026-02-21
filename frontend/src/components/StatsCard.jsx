import { ArrowUpRight, ArrowDownRight } from "lucide-react";

export function StatsCard({ title, value, change, icon: Icon, trend }) {
    return (
        <div className="rounded-xl border bg-card text-card-foreground shadow p-6">
            <div className="flex flex-row items-center justify-between space-y-0 pb-2">
                <h3 className="tracking-tight text-sm font-medium text-muted-foreground">{title}</h3>
                {Icon && <Icon className="h-4 w-4 text-muted-foreground" />}
            </div>
            <div>
                <div className="text-2xl font-bold">{value}</div>
                <p className="text-xs text-muted-foreground mt-1 flex items-center">
                    {trend === "up" ? (
                        <ArrowUpRight className="h-4 w-4 text-green-500 mr-1" />
                    ) : (
                        <ArrowDownRight className="h-4 w-4 text-red-500 mr-1" />
                    )}
                    <span className={trend === "up" ? "text-green-500" : "text-red-500"}>
                        {change}
                    </span>
                    <span className="ml-1">from last hour</span>
                </p>
            </div>
        </div>
    );
}
