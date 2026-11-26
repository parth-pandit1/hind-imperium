"use client"

import * as React from "react"
import { ProgressStage } from "@/lib/types"
import { CheckCircle2, Circle, Loader2, AlertCircle, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"

interface ProgressStepperProps {
  currentStage: ProgressStage
  status: "queued" | "running" | "done" | "failed"
  error?: string
  onRetry?: () => void
}

const STAGES: Array<{ key: ProgressStage; label: string; desc: string }> = [
  { key: "queued", label: "Queued", desc: "Sample assigned worker slot and allocated in isolated memory" },
  { key: "hashing", label: "Hashing", desc: "Computing SHA256, SHA1, and MD5 cryptographic digests" },
  { key: "filetype", label: "MIME & Magic", desc: "Validating true binary file signatures vs. file extension" },
  { key: "pe", label: "PE Dissection", desc: "Parsing section headers, anomalies, and import tables" },
  { key: "entropy", label: "Entropy Calculation", desc: "Measuring Shannon randomness for encrypted or packed layers" },
  { key: "strings", label: "Strings Extraction", desc: "Decoding ASCII, UTF-16, URLs, registry paths, and commands" },
  { key: "yara", label: "YARA Rule Scan", desc: "Matching signatures against curated malware family definitions" },
  { key: "iocs", label: "IOC Extraction", desc: "Compiling and defanging network and host indicators" },
  { key: "intel", label: "Threat Intelligence", desc: "Querying VirusTotal and abuse.ch MalwareBazaar hash databases" },
  { key: "scoring", label: "Heuristic Scoring", desc: "Aggregating findings into a normalized threat score (0-100)" },
]

export function ProgressStepper({
  currentStage,
  status,
  error,
  onRetry,
}: ProgressStepperProps) {
  const [elapsed, setElapsed] = React.useState(0)

  React.useEffect(() => {
    if (status === "done" || status === "failed") return
    const timer = setInterval(() => setElapsed((prev) => prev + 1), 1000)
    return () => clearInterval(timer)
  }, [status])

  const stageOrder = STAGES.map((s) => s.key)
  const currentIndex = stageOrder.indexOf(currentStage)
  const percent = Math.min(
    Math.round(((currentIndex >= 0 ? currentIndex + 1 : 1) / STAGES.length) * 100),
    status === "done" ? 100 : 95
  )

  return (
    <div className="container py-12 max-w-2xl">
      <div className="rounded-2xl border border-border bg-card p-6 md:p-8 shadow-soft space-y-6">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between border-b border-border pb-5 gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="h-2 w-2 rounded-full bg-accent animate-ping" />
              <h2 className="font-serif text-xl font-bold text-primary">
                {status === "failed" ? "Analysis Interrupted" : "Static Analysis in Progress"}
              </h2>
            </div>
            <p className="text-xs text-muted-foreground mt-0.5">
              Parsing payload structures and correlating threat intelligence
            </p>
          </div>

          <div className="flex items-center gap-3 text-xs font-mono">
            <span className="rounded-md border border-border bg-secondary px-2.5 py-1 text-muted-foreground">
              Elapsed: <strong className="text-foreground">{elapsed}s</strong>
            </span>
            <span className="rounded-md border border-accent/30 bg-accent/10 px-2.5 py-1 text-accent font-bold">
              {percent}%
            </span>
          </div>
        </div>

        {/* Progress Bar */}
        <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
          <div
            className={`h-full transition-all duration-500 ease-out ${
              status === "failed" ? "bg-red-600" : "bg-accent"
            }`}
            style={{ width: `${percent}%` }}
          />
        </div>

        {/* Failed Error Message */}
        {status === "failed" && (
          <div className="rounded-xl border border-red-200 bg-red-50 p-4 text-xs text-red-800 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <AlertCircle className="h-4 w-4 text-red-600" />
              <span>Inspection Error</span>
            </div>
            <p className="leading-relaxed">
              {error || "An unexpected error occurred during processing. The worker was unable to parse this file structure."}
            </p>
            {onRetry && (
              <Button
                variant="outline"
                size="sm"
                onClick={onRetry}
                className="mt-2 border-red-300 text-red-700 hover:bg-red-100"
              >
                <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
                Retry Analysis
              </Button>
            )}
          </div>
        )}

        {/* Stepper Checklist */}
        <div className="space-y-3 pt-2">
          {STAGES.map((stage, idx) => {
            const isCompleted = currentIndex > idx || status === "done"
            const isCurrent = currentIndex === idx && status !== "done" && status !== "failed"
            const isPending = currentIndex < idx

            return (
              <div
                key={stage.key}
                className={`flex items-start space-x-3 transition-opacity ${
                  isPending ? "opacity-40" : "opacity-100"
                }`}
              >
                <div className="mt-0.5 shrink-0">
                  {isCompleted ? (
                    <CheckCircle2 className="h-4.5 w-4.5 text-emerald-600" />
                  ) : isCurrent ? (
                    <Loader2 className="h-4.5 w-4.5 animate-spin text-accent" />
                  ) : status === "failed" && currentIndex === idx ? (
                    <AlertCircle className="h-4.5 w-4.5 text-red-600" />
                  ) : (
                    <Circle className="h-4.5 w-4.5 text-muted-foreground/30" />
                  )}
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <p
                      className={`text-xs font-semibold ${
                        isCurrent
                          ? "text-accent font-bold"
                          : isCompleted
                          ? "text-primary"
                          : "text-muted-foreground"
                      }`}
                    >
                      {stage.label}
                    </p>
                    {isCurrent && (
                      <span className="text-[10px] font-mono text-accent animate-pulse font-medium">
                        Running...
                      </span>
                    )}
                  </div>
                  <p className="text-[11px] text-muted-foreground truncate">{stage.desc}</p>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
