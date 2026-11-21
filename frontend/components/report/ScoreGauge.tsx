"use client"

import { SeverityLevel } from "@/lib/types"
import { getSeverityColor } from "@/lib/utils"

interface ScoreGaugeProps {
  score: number
  severity: SeverityLevel
}

export function ScoreGauge({ score, severity }: ScoreGaugeProps) {
  const colors = getSeverityColor(severity)

  // SVG Circular progress math
  const radius = 64
  const stroke = 10
  const normalizedRadius = radius - stroke * 2
  const circumference = normalizedRadius * 2 * Math.PI
  const strokeDashoffset = circumference - (score / 100) * circumference

  return (
    <div className="relative flex flex-col items-center justify-center p-4">
      <div className={`relative flex items-center justify-center rounded-full ${colors.glow} transition-shadow`}>
        <svg height={radius * 2} width={radius * 2} className="-rotate-90">
          {/* Background circle */}
          <circle
            stroke="currentColor"
            fill="transparent"
            strokeWidth={stroke}
            r={normalizedRadius}
            cx={radius}
            cy={radius}
            className="text-secondary/80"
          />
          {/* Active progress stroke */}
          <circle
            stroke={colors.hex}
            fill="transparent"
            strokeWidth={stroke}
            strokeDasharray={circumference + " " + circumference}
            style={{ strokeDashoffset }}
            strokeLinecap="round"
            r={normalizedRadius}
            cx={radius}
            cy={radius}
            className="transition-all duration-1000 ease-out"
          />
        </svg>

        {/* Center label */}
        <div className="absolute flex flex-col items-center justify-center">
          <span className="text-3xl font-extrabold font-mono tracking-tight text-foreground">
            {score}
          </span>
          <span className="text-[10px] uppercase font-bold tracking-wider text-muted-foreground">
            / 100
          </span>
        </div>
      </div>

      <div className="mt-3 text-center">
        <span
          className={`inline-block rounded-md px-3 py-0.5 text-xs font-bold uppercase tracking-wider ${colors.bg} ${colors.text} border ${colors.border}`}
        >
          {severity} Threat
        </span>
      </div>
    </div>
  )
}
