"use client"

import Link from "next/link"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { SeverityBadge } from "@/components/shared/SeverityBadge"
import { formatBytes, timeAgo, truncate } from "@/lib/utils"
import { FileCode, ArrowRight, ShieldAlert } from "lucide-react"

export function RecentScans() {
  const { data, isLoading } = useQuery({
    queryKey: ["recent-scans-home"],
    queryFn: () => api.listScans({ limit: 5 }),
  })

  const scans = data?.items?.slice(0, 5) || []

  return (
    <section className="container mx-auto px-4 max-w-4xl py-6">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h2 className="text-xl font-bold tracking-tight">Recent Threat Assessments</h2>
          <p className="text-xs text-muted-foreground">Latest community and platform submissions</p>
        </div>
        <Link
          href="/history"
          className="flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:underline"
        >
          <span>View all scans</span>
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      </div>

      <div className="rounded-xl border border-border/60 bg-card/40 backdrop-blur-sm overflow-hidden">
        {isLoading ? (
          <div className="p-8 text-center text-sm text-muted-foreground">
            Loading recent analyses...
          </div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center text-muted-foreground space-y-2">
            <ShieldAlert className="h-8 w-8 mx-auto text-muted-foreground/40" />
            <p className="text-sm font-medium">No recent scans recorded</p>
            <p className="text-xs">Upload your first sample above to generate an assessment.</p>
          </div>
        ) : (
          <div className="divide-y divide-border/40">
            {scans.map((scan) => (
              <Link
                key={scan.id}
                href={`/scan/${scan.id}`}
                className="flex items-center justify-between p-4 hover:bg-muted/40 transition-colors group"
              >
                <div className="flex items-center space-x-3 min-w-0 pr-4">
                  <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-secondary text-foreground group-hover:text-cyan-400 transition-colors">
                    <FileCode className="h-4 w-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="font-medium text-sm text-foreground truncate group-hover:text-cyan-400 transition-colors">
                      {scan.filename}
                    </p>
                    <div className="flex items-center space-x-2 text-xs text-muted-foreground font-mono">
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
                  <div className="text-right hidden sm:block">
                    <span className="text-sm font-bold font-mono text-foreground">
                      {scan.score.value}/100
                    </span>
                  </div>
                  <ArrowRight className="h-4 w-4 text-muted-foreground group-hover:translate-x-1 group-hover:text-cyan-400 transition-transform" />
                </div>
              </Link>
            ))}
          </div>
        )}
      </div>
    </section>
  )
}
