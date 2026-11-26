"use client"

import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { AnimatedCounter } from "@/components/shared/AnimatedCounter"
import { FileCheck, ShieldAlert, Timer } from "lucide-react"

export function TrustStrip() {
  const { data: stats, isLoading, isError } = useQuery({
    queryKey: ["global-stats"],
    queryFn: () => api.getStats(),
  })

  // If stats endpoint fails or is unavailable, hide the strip entirely
  if (isError || (!isLoading && !stats)) {
    return null
  }

  // Loading skeleton state
  if (isLoading || !stats) {
    return (
      <section className="border-b border-border bg-background-cream py-8">
        <div className="container grid grid-cols-1 md:grid-cols-3 gap-6">
          {[1, 2, 3].map((i) => (
            <div key={i} className="flex items-center space-x-4 p-2 animate-pulse">
              <div className="h-12 w-12 rounded-xl bg-border/60" />
              <div className="space-y-2 flex-1">
                <div className="h-3 w-24 bg-border/60 rounded" />
                <div className="h-6 w-16 bg-border/60 rounded" />
              </div>
            </div>
          ))}
        </div>
      </section>
    )
  }

  return (
    <section className="border-b border-border bg-background-cream py-8">
      <div className="container grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="flex items-center space-x-4 p-2">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-card border border-border shadow-soft text-primary">
            <FileCheck className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase font-medium tracking-wider text-muted-foreground">
              Files Analyzed
            </p>
            <div className="font-serif text-2xl font-bold text-primary mt-0.5">
              <AnimatedCounter value={stats.total_scans} />
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-4 p-2">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-card border border-border shadow-soft text-accent">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase font-medium tracking-wider text-muted-foreground">
              Threats Detected
            </p>
            <div className="font-serif text-2xl font-bold text-primary mt-0.5">
              <AnimatedCounter value={stats.threats_detected} />
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-4 p-2">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-card border border-border shadow-soft text-emerald-700">
            <Timer className="h-6 w-6" />
          </div>
          <div>
            <p className="text-xs uppercase font-medium tracking-wider text-muted-foreground">
              Avg Analysis Time
            </p>
            <div className="font-serif text-2xl font-bold text-primary mt-0.5">
              <AnimatedCounter value={stats.avg_seconds} decimals={1} suffix="s" />
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
