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
  const radius = 60
  const stroke = 9
  const normalizedRadius = radius - stroke * 2
  const circumference = normalizedRadius * 2 * Math.PI
  const strokeDashoffset = circumference - (score / 100) * circumference

  return (
    <div className="relative flex flex-col items-center justify-center p-2">
      <div className="relative flex items-center justify-center">
        <svg height={radius * 2} width={radius * 2} className="-rotate-90">
          {/* Background track circle */}
          <circle
            stroke="#E8E4DA"
            fill="transparent"
            strokeWidth={stroke}
            r={normalizedRadius}
            cx={radius}
            cy={radius}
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
        <div className="absolute flex flex-col items-center justify-center text-center">
          <span className="font-mono text-3xl font-extrabold tracking-tight text-primary">
            {score}
          </span>
          <span className="text-[9px] uppercase font-bold tracking-wider text-muted-foreground">
            / 100
          </span>
        </div>
      </div>

      <div className="mt-2 text-center">
        <span
          className={`inline-block rounded-md px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider border ${colors.bg} ${colors.text} ${colors.border}`}
        >
          {severity} Severity
        </span>
      </div>
    </div>
  )
}
