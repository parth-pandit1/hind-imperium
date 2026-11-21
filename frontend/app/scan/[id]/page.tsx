"use client"

import * as React from "react"
import { useParams, useRouter } from "next/navigation"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { ProgressStepper } from "@/components/scan/ProgressStepper"
import { FileHeader } from "@/components/report/FileHeader"
import { ScoreGauge } from "@/components/report/ScoreGauge"
import { ScoreBreakdown } from "@/components/report/ScoreBreakdown"
import { ReportTabs } from "@/components/report/ReportTabs"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { ShieldAlert, Bot } from "lucide-react"

export default function ScanReportPage() {
  const params = useParams()
  const router = useRouter()
  const id = Array.isArray(params.id) ? params.id[0] : (params.id as string)

  const { data: scan, isLoading, refetch } = useQuery({
    queryKey: ["scan-report", id],
    queryFn: () => api.getScan(id),
    refetchInterval: (query) => {
      const data = query.state.data
      if (!data) return 1500
      // Poll every 1.5s while queued or running
      if (data.status === "queued" || data.status === "running") {
        return 1500
      }
      return false
    },
  })

  if (isLoading) {
    return (
      <div className="container mx-auto px-4 py-20 text-center">
        <div className="h-10 w-10 mx-auto rounded-full border-2 border-cyan-400 border-t-transparent animate-spin mb-4" />
        <p className="text-sm text-muted-foreground font-mono">Loading report telemetry...</p>
      </div>
    )
  }

  if (!scan) {
    return (
      <div className="container mx-auto px-4 py-20 text-center space-y-4">
        <ShieldAlert className="h-12 w-12 text-red-500 mx-auto" />
        <h2 className="text-xl font-bold">Scan Report Not Found</h2>
        <p className="text-sm text-muted-foreground">The requested scan ID could not be retrieved.</p>
        <button
          onClick={() => router.push("/")}
          className="rounded-lg bg-primary px-4 py-2 text-xs font-semibold text-primary-foreground"
        >
          Submit a new scan
        </button>
      </div>
    )
  }

  // If in progress or failed
  if (scan.status === "queued" || scan.status === "running" || scan.status === "failed") {
    return (
      <ProgressStepper
        currentStage={scan.progress_stage}
        status={scan.status}
        error={scan.error}
        onRetry={() => refetch()}
      />
    )
  }

  // Done — Full Report View
  return (
    <div className="flex flex-col min-h-screen">
      {/* Sticky Header */}
      <FileHeader scan={scan} />

      <div className="container mx-auto px-4 py-6 max-w-7xl space-y-6">
        {/* Hero Row: Gauge + Score Breakdown + AI Verdict */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Circular Gauge */}
          <Card className="lg:col-span-4 bg-card/50 border-border/70 backdrop-blur-sm flex flex-col justify-center">
            <CardHeader className="pb-0 text-center">
              <CardTitle className="text-xs uppercase font-medium text-muted-foreground tracking-wider">
                Threat Risk Score
              </CardTitle>
            </CardHeader>
            <CardContent className="pt-2">
              <ScoreGauge score={scan.score.value} severity={scan.score.severity} />
            </CardContent>
          </Card>

          {/* Breakdown Chart */}
          <Card className="lg:col-span-4 bg-card/50 border-border/70 backdrop-blur-sm">
            <CardContent className="p-6">
              <ScoreBreakdown factors={scan.score.factors} />
            </CardContent>
          </Card>

          {/* Executive AI Verdict */}
          <Card className="lg:col-span-4 bg-card/50 border-border/70 backdrop-blur-sm flex flex-col justify-between">
            <CardHeader className="pb-2">
              <CardTitle className="text-xs uppercase font-medium text-muted-foreground tracking-wider flex items-center gap-1.5">
                <Bot className="h-4 w-4 text-cyan-400" />
                Autonomous Verdict
              </CardTitle>
            </CardHeader>
            <CardContent className="text-xs text-foreground/90 leading-relaxed space-y-2">
              <p>{scan.ai.summary}</p>
            </CardContent>
            <div className="px-6 py-3 border-t border-border/40 text-[10px] text-muted-foreground">
              Synthesized by Mistral-7B • Zero cloud telemetry leakage
            </div>
          </Card>
        </div>

        {/* Detailed Tabs */}
        <ReportTabs scan={scan} />
      </div>
    </div>
  )
}
