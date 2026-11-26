"use client"

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { SeverityBadge } from "@/components/shared/SeverityBadge"
import { formatBytes, timeAgo, truncate } from "@/lib/utils"
import { FileCode, ArrowRight, ShieldCheck } from "lucide-react"

export function RecentScansSection() {
  const { data, isLoading } = useQuery({
    queryKey: ["recent-scans-home"],
    queryFn: () => api.listScans({ limit: 5 }),
  })

  const scans = data?.items?.slice(0, 5) || []

  return (
    <section className="py-20 border-b border-border bg-background">
      <div className="container max-w-4xl space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 className="font-serif text-2xl font-bold text-primary">
              Recent Telemetry Records
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              Latest file submissions and hash verifications
            </p>
          </div>
          <Link
            href="/history"
            className="text-xs font-semibold text-accent hover:underline flex items-center gap-1 self-start sm:self-auto"
          >
            <span>View all past scans</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        <div className="rounded-xl border border-border bg-card shadow-soft overflow-hidden">
          {isLoading ? (
            <div className="p-8 text-center text-xs text-muted-foreground">
              Loading recent telemetry...
            </div>
          ) : scans.length === 0 ? (
            <div className="p-12 text-center text-muted-foreground space-y-2">
              <ShieldCheck className="h-8 w-8 mx-auto text-muted-foreground/40" />
              <p className="text-sm font-semibold text-foreground">No recent scans recorded</p>
              <p className="text-xs">Submit a sample on the analyze page to generate your first assessment.</p>
            </div>
          ) : (
            <div className="divide-y divide-border">
              {scans.map((scan) => (
                <Link
                  key={scan.id}
                  href={`/scan/${scan.id}`}
                  className="flex items-center justify-between p-4 hover:bg-secondary/40 transition-colors group"
                >
                  <div className="flex items-center space-x-3.5 min-w-0 pr-4">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-primary group-hover:bg-accent/10 group-hover:text-accent transition-colors">
                      <FileCode className="h-4 w-4" />
                    </div>
                    <div className="min-w-0">
                      <p className="font-medium text-xs sm:text-sm text-foreground truncate group-hover:text-accent transition-colors">
                        {scan.filename}
                      </p>
                      <div className="flex items-center space-x-2 text-[11px] text-muted-foreground font-mono">
                        <span>{truncate(scan.sha256, 16)}</span>
                        <span>•</span>
                        <span>{formatBytes(scan.size)}</span>
                        <span>•</span>
                        <span>{timeAgo(scan.created_at)}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center space-x-3 shrink-0">
                    <SeverityBadge severity={scan.score.severity} />
                    <span className="font-mono text-xs font-bold text-foreground hidden sm:inline-block">
                      {scan.score.value}/100
                    </span>
                    <ArrowRight className="h-4 w-4 text-muted-foreground group-hover:translate-x-1 group-hover:text-accent transition-transform" />
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
