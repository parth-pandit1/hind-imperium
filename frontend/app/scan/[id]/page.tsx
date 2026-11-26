"use client"

import * as React from "react"
import { useParams, useRouter } from "next/navigation"
import { useQuery } from "@tanstack/react-query"
import { api } from "@/lib/api"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
import { ProgressStepper } from "@/components/scan/ProgressStepper"
import { FileHeader } from "@/components/report/FileHeader"
import { ScoreGauge } from "@/components/report/ScoreGauge"
import { ScoreBreakdown } from "@/components/report/ScoreBreakdown"
import { ReportTabs } from "@/components/report/ReportTabs"
import { Card } from "@/components/ui/card"
import { Button } from "@/components/ui/button"
import { ShieldAlert, Bot, AlertCircle, RefreshCw } from "lucide-react"

export default function ScanReportPage() {
  const params = useParams()
  const router = useRouter()
  const id = Array.isArray(params.id) ? params.id[0] : (params.id as string)

  const { data: scan, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["scan-report", id],
    queryFn: () => api.getScan(id),
    refetchInterval: (query) => {
      const data = query.state.data
      if (!data) return 1500
      if (data.status === "queued" || data.status === "running") {
        return 1500
      }
      return false
    },
  })

  if (isLoading) {
    return (
      <div className="container py-24 text-center space-y-4 max-w-md mx-auto">
        <div className="h-8 w-8 mx-auto rounded-full border-2 border-accent border-t-transparent animate-spin" />
        <p className="text-xs text-muted-foreground font-mono">Loading report telemetry...</p>
      </div>
    )
  }

  if (isError) {
    return (
      <div className="container py-20 text-center space-y-4 max-w-md mx-auto">
        <AlertCircle className="h-12 w-12 text-amber-600 mx-auto" />
        <h2 className="font-serif text-2xl font-bold text-primary">Can&apos;t reach the analysis server</h2>
        <p className="text-xs text-muted-foreground">
          {error instanceof Error ? error.message : "Unable to fetch report from the backend API."}
        </p>
        <div className="flex items-center justify-center gap-3 pt-2">
          <Button variant="outline" size="sm" onClick={() => refetch()} className="gap-2 text-xs">
            <RefreshCw className="h-3.5 w-3.5" />
            <span>Retry</span>
          </Button>
          <Button variant="saffron" size="sm" onClick={() => router.push("/analyze")} className="text-xs">
            Analyze another file
          </Button>
        </div>
      </div>
    )
  }

  if (!scan) {
    return (
      <div className="container py-20 text-center space-y-4 max-w-md mx-auto">
        <ShieldAlert className="h-12 w-12 text-red-600 mx-auto" />
        <h2 className="font-serif text-2xl font-bold text-primary">Scan Report Not Found</h2>
        <p className="text-xs text-muted-foreground">The requested scan ID could not be located in records.</p>
        <Button
          onClick={() => router.push("/analyze")}
          variant="saffron"
          size="sm"
          className="text-xs font-semibold"
        >
          Submit a new sample
        </Button>
      </div>
    )
  }

  // A) While queued or running or failed
  if (scan.status === "queued" || scan.status === "running" || scan.status === "failed") {
    return (
      <div className="space-y-4 py-4">
        <div className="container max-w-2xl">
          <Breadcrumbs items={[{ label: "Scan In Progress", href: "#" }]} />
        </div>
        <ProgressStepper
          currentStage={scan.progress_stage}
          status={scan.status}
          error={scan.error}
          onRetry={() => refetch()}
        />
      </div>
    )
  }

  // B) When done: Full Report
  return (
    <div className="flex flex-col min-h-screen pb-16">
      {/* Sticky Header */}
      <FileHeader scan={scan} />

      <div className="container py-6 space-y-6">
        <Breadcrumbs items={[{ label: "History", href: "/history" }, { label: scan.filename }]} />

        {/* Verdict Section: Gauge + Score Breakdown + AI Verdict */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Circular Gauge */}
          <Card className="lg:col-span-4 p-4 flex flex-col justify-center text-center">
            <span className="font-serif text-xs font-bold uppercase tracking-wider text-primary mb-2">
              Threat Score
            </span>
            <ScoreGauge score={scan.score.value} severity={scan.score.severity} />
          </Card>

          {/* Breakdown Chart */}
          <Card className="lg:col-span-4 p-5 flex flex-col justify-center">
            <ScoreBreakdown factors={scan.score.factors} />
          </Card>

          {/* 2-3 sentence verdict */}
          <Card className="lg:col-span-4 p-5 flex flex-col justify-between space-y-3">
            <div>
              <span className="font-serif text-xs font-bold uppercase tracking-wider text-primary flex items-center gap-1.5 mb-2">
                <Bot className="h-4 w-4 text-accent" />
                <span>Executive Verdict</span>
              </span>
              <p className="text-xs text-foreground leading-relaxed">
                {scan.ai.summary}
              </p>
            </div>
            <div className="pt-2 border-t border-border text-[10px] text-muted-foreground">
              Evaluated by local Mistral-7B model • Zero data exposure
            </div>
          </Card>
        </div>

        {/* Report Tabs (Overview | PE | Entropy | Strings | YARA | IOCs | Intel | AI) */}
        <ReportTabs scan={scan} />
      </div>
    </div>
  )
}
