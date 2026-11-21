"use client"

import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { AnimatedCounter } from "@/components/shared/AnimatedCounter"
import { Shield, AlertTriangle, Clock } from "lucide-react"

export function StatsStrip() {
  const { data: stats } = useQuery({
    queryKey: ["global-stats"],
    queryFn: () => api.getStats(),
    initialData: {
      total_scans: 48924,
      threats_detected: 18342,
      avg_seconds: 4.2,
    },
  })

  return (
    <section className="container mx-auto px-4 max-w-4xl py-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <div className="flex items-center space-x-4 rounded-xl border border-border/60 bg-card/40 p-4 backdrop-blur-sm">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-muted-foreground font-medium">
              Total Scans
            </p>
            <div className="text-2xl font-extrabold tracking-tight text-foreground">
              <AnimatedCounter value={stats.total_scans} />
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-4 rounded-xl border border-border/60 bg-card/40 p-4 backdrop-blur-sm">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-red-500/10 text-red-400">
            <AlertTriangle className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-muted-foreground font-medium">
              Threats Detected
            </p>
            <div className="text-2xl font-extrabold tracking-tight text-foreground">
              <AnimatedCounter value={stats.threats_detected} />
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-4 rounded-xl border border-border/60 bg-card/40 p-4 backdrop-blur-sm">
          <div className="flex h-12 w-12 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400">
            <Clock className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase tracking-wider text-muted-foreground font-medium">
              Avg Analysis Time
            </p>
            <div className="text-2xl font-extrabold tracking-tight text-foreground">
              <AnimatedCounter value={stats.avg_seconds} decimals={1} suffix="s" />
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
