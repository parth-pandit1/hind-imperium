"use client"

import * as React from "react"
import { AlertCircle, AlertTriangle, Info, ShieldAlert, ShieldCheck } from "lucide-react"
import { SeverityLevel, VerdictLabel } from "@/lib/types"
import { getSeverityColor } from "@/lib/utils"

interface ScoreGaugeProps {
  score: number
  verdict: VerdictLabel
  severity: SeverityLevel
}

export function ScoreGauge({ score, verdict, severity }: ScoreGaugeProps) {
  const [displayScore, setDisplayScore] = React.useState(score)
  const palette = getSeverityColor(severity)

  React.useEffect(() => {
    const prefersReduced =
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches

    if (prefersReduced || score === 0) {
      setDisplayScore(score)
      return
    }

    let rafId = 0
    const duration = 650
    const start = performance.now()

    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration)
      const eased = 1 - Math.pow(1 - progress, 3)
      setDisplayScore(Math.round(score * eased))
      if (progress < 1) {
        rafId = requestAnimationFrame(tick)
      }
    }

    rafId = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(rafId)
  }, [score])

  const radius = 56
  const stroke = 9
  const normalizedRadius = radius - stroke * 2
  const circumference = normalizedRadius * 2 * Math.PI
  const strokeDashoffset = circumference - (displayScore / 100) * circumference

  const Icon =
    severity === "critical"
      ? ShieldAlert
      : severity === "high"
      ? AlertTriangle
      : severity === "medium"
      ? AlertCircle
      : severity === "low"
      ? Info
      : ShieldCheck

  return (
    <div className="flex flex-col items-center justify-center">
      <div className="relative flex items-center justify-center">
        <svg height={radius * 2} width={radius * 2} className="-rotate-90" aria-hidden="true">
          <circle
            stroke="rgba(148, 163, 184, 0.16)"
            fill="transparent"
            strokeWidth={stroke}
            r={normalizedRadius}
            cx={radius}
            cy={radius}
          />
          <circle
            stroke={palette.hex}
            fill="transparent"
            strokeWidth={stroke}
            strokeDasharray={`${circumference} ${circumference}`}
            style={{ strokeDashoffset }}
            strokeLinecap="round"
            r={normalizedRadius}
            cx={radius}
            cy={radius}
            className="transition-all duration-500 ease-out motion-reduce:transition-none"
          />
        </svg>

        <div className="absolute flex flex-col items-center text-center">
          <span className="font-mono text-3xl font-extrabold tracking-tight text-slate-100 print-text-dark">
            {displayScore}
          </span>
          <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
            / 100
          </span>
        </div>
      </div>

      <span
        className={`mt-2 inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${palette.bg} ${palette.text} ${palette.border}`}
      >
        <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>{verdict}</span>
      </span>
    </div>
  )
}
