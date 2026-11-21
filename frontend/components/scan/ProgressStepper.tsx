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
  { key: "queued", label: "Queued", desc: "Assigned worker and awaiting slot" },
  { key: "hashing", label: "Cryptographic Hashing", desc: "Computing SHA256, SHA1, and MD5 digests" },
  { key: "filetype", label: "MIME & Magic Detection", desc: "Validating true binary format vs extension" },
  { key: "pe", label: "PE Structure Dissection", desc: "Parsing optional headers, sections, and import tables" },
  { key: "entropy", label: "Shannon Entropy Calculation", desc: "Measuring byte randomness for packed or encrypted payloads" },
  { key: "strings", label: "String Pattern Extraction", desc: "Extracting ASCII, Unicode, commands, and file paths" },
  { key: "yara", label: "YARA Rule Matching", desc: "Scanning against curated malware family signature database" },
  { key: "iocs", label: "IOC Extraction & Defanging", desc: "Compiling IPs, domains, URLs, and registry keys" },
  { key: "intel", label: "Threat Intelligence Query", desc: "Enriching telemetry from VirusTotal and MalwareBazaar" },
  { key: "scoring", label: "Heuristic Threat Scoring", desc: "Aggregating risk weights into 0–100 verdict" },
  { key: "done", label: "AI Assessment Complete", desc: "Generating final behavioral summary" },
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
    <div className="container mx-auto px-4 max-w-3xl py-12">
      <div className="rounded-2xl border border-border/80 bg-card/60 p-6 md:p-10 shadow-xl backdrop-blur-md">
        {/* Header */}
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between pb-6 border-b border-border/60 gap-4">
          <div>
            <div className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-cyan-400 animate-ping" />
              <h2 className="text-xl font-bold text-foreground">
                {status === "failed" ? "Analysis Failed" : "Dynamic Analysis In Progress"}
              </h2>
            </div>
            <p className="text-xs text-muted-foreground mt-1">
              Executing static disassembly and intelligence correlation pipeline
            </p>
          </div>

          <div className="flex items-center gap-4 text-xs font-mono">
            <div className="rounded-lg bg-secondary/60 px-3 py-1.5 border border-border/60">
              <span className="text-muted-foreground mr-1.5">Elapsed:</span>
              <span className="font-bold text-foreground">{elapsed}s</span>
            </div>
            <div className="rounded-lg bg-cyan-500/10 px-3 py-1.5 border border-cyan-500/30 text-cyan-400 font-bold">
              {percent}%
            </div>
          </div>
        </div>

        {/* Progress Bar */}
        <div className="my-6">
          <div className="h-2 w-full overflow-hidden rounded-full bg-secondary/80">
            <div
              className={`h-full transition-all duration-500 ease-out ${
                status === "failed" ? "bg-red-500" : "bg-gradient-to-r from-cyan-500 to-blue-500"
              }`}
              style={{ width: `${percent}%` }}
            />
          </div>
        </div>

        {/* Error notice if failed */}
        {status === "failed" && (
          <div className="mb-6 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-red-400 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-sm">
              <AlertCircle className="h-4 w-4" />
              <span>Inspection Aborted</span>
            </div>
            <p className="text-xs text-muted-foreground">
              {error || "An unexpected error occurred during processing. The worker was unable to parse this file structure."}
            </p>
            {onRetry && (
              <Button
                variant="outline"
                size="sm"
                onClick={onRetry}
                className="mt-2 border-red-500/40 text-red-400 hover:bg-red-500/20"
              >
                <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
                Retry Scan
              </Button>
            )}
          </div>
        )}

        {/* Stepper list */}
        <div className="space-y-4 pt-2">
          {STAGES.map((stage, idx) => {
            const isCompleted = currentIndex > idx || status === "done"
            const isCurrent = currentIndex === idx && status !== "done" && status !== "failed"
            const isPending = currentIndex < idx

            return (
              <div
                key={stage.key}
                className={`flex items-start space-x-3.5 transition-opacity ${
                  isPending ? "opacity-35" : "opacity-100"
                }`}
              >
                <div className="mt-0.5 shrink-0">
                  {isCompleted ? (
                    <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                  ) : isCurrent ? (
                    <Loader2 className="h-5 w-5 animate-spin text-cyan-400" />
                  ) : status === "failed" && currentIndex === idx ? (
                    <AlertCircle className="h-5 w-5 text-red-500" />
                  ) : (
                    <Circle className="h-5 w-5 text-muted-foreground/40" />
                  )}
                </div>

                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <p
                      className={`text-sm font-semibold ${
                        isCurrent
                          ? "text-cyan-400"
                          : isCompleted
                          ? "text-foreground"
                          : "text-muted-foreground"
                      }`}
                    >
                      {stage.label}
                    </p>
                    {isCurrent && (
                      <span className="text-[11px] font-mono text-cyan-400 animate-pulse">
                        Active...
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground truncate">{stage.desc}</p>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}
