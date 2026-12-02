"use client"

import { AlertCircle, CheckCircle2, Circle, Loader2, MinusCircle } from "lucide-react"
import { StageName, StageState } from "@/lib/types"

const STAGE_LABELS: Record<StageName, string> = {
  hashing: "Hashing",
  pe: "PE Parse",
  entropy: "Entropy",
  iocs: "IOCs",
  yara: "YARA",
  malwarebazaar: "MalwareBazaar",
  urlhaus: "URLhaus",
  virustotal: "VirusTotal",
  scoring: "Scoring",
}

interface StageStepperProps {
  stages: StageState[]
  active: boolean
}

export function StageStepper({ stages, active }: StageStepperProps) {
  const runningStage = stages.find((s) => s.status === "running")
  const completedCount = stages.filter(
    (s) => s.status === "done" || s.status === "failed"
  ).length
  const skippedCount = stages.filter((s) => s.status === "skipped").length

  return (
    <section
      aria-label="Analysis pipeline stages"
      className="glass-card rounded-2xl p-4 sm:p-5 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span
            className={`h-2 w-2 rounded-full ${
              active ? "bg-cyan-400 animate-pulse motion-reduce:animate-none" : "bg-emerald-400"
            }`}
          />
          <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
            {active ? "Live Analysis Stream" : "Pipeline Telemetry"}
          </h2>
        </div>

        <p aria-live="polite" className="font-mono text-xs text-slate-400">
          {runningStage
            ? `Running ${STAGE_LABELS[runningStage.name]}...`
            : `${completedCount} completed, ${skippedCount} skipped`}
        </p>
      </div>

      <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-8">
        {stages.map((stage) => {
          const isRunning = stage.status === "running"
          const isDone = stage.status === "done"
          const isSkipped = stage.status === "skipped"
          const isFailed = stage.status === "failed"

          return (
            <li
              key={stage.name}
              className={`flex flex-col justify-between rounded-xl border px-2.5 py-2 transition-colors ${
                isRunning
                  ? "border-cyan-400/60 bg-cyan-500/10"
                  : isDone
                  ? "border-emerald-500/30 bg-emerald-500/5"
                  : isFailed
                  ? "border-red-500/40 bg-red-500/10"
                  : isSkipped
                  ? "border-slate-700/60 bg-slate-900/40 opacity-65"
                  : "border-slate-800 bg-slate-900/30 opacity-50"
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                {isDone ? (
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" aria-hidden="true" />
                ) : isRunning ? (
                  <Loader2
                    className="h-3.5 w-3.5 shrink-0 animate-spin text-cyan-400 motion-reduce:animate-none"
                    aria-hidden="true"
                  />
                ) : isFailed ? (
                  <AlertCircle className="h-3.5 w-3.5 shrink-0 text-red-400" aria-hidden="true" />
                ) : isSkipped ? (
                  <MinusCircle className="h-3.5 w-3.5 shrink-0 text-slate-500" aria-hidden="true" />
                ) : (
                  <Circle className="h-3.5 w-3.5 shrink-0 text-slate-600" aria-hidden="true" />
                )}

                <span className="font-mono text-[10px] text-slate-400">
                  {isDone || isFailed
                    ? `${stage.ms}ms`
                    : isSkipped
                    ? "skip"
                    : isRunning
                    ? "..."
                    : "wait"}
                </span>
              </div>

              <span className="mt-1.5 truncate font-mono text-[11px] font-medium text-slate-200 print-text-dark">
                {STAGE_LABELS[stage.name]}
              </span>
            </li>
          )
        })}
      </ol>
    </section>
  )
}
