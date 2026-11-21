"use client"

import { ScoreFactor } from "@/lib/types"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"

interface ScoreBreakdownProps {
  factors: ScoreFactor[]
}

export function ScoreBreakdown({ factors }: ScoreBreakdownProps) {
  if (!factors || factors.length === 0) {
    return (
      <div className="flex h-full items-center justify-center text-xs text-muted-foreground p-6">
        No negative threat factors identified.
      </div>
    )
  }

  return (
    <TooltipProvider>
      <div className="space-y-3.5">
        <h4 className="text-xs uppercase font-bold tracking-wider text-muted-foreground">
          Risk Breakdown Factors
        </h4>
        <div className="space-y-3">
          {factors.map((factor, idx) => {
            const ratio = factor.max_points > 0 ? (factor.points / factor.max_points) * 100 : 0

            return (
              <Tooltip key={idx}>
                <TooltipTrigger asChild>
                  <div className="group cursor-help space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-foreground group-hover:text-cyan-400 transition-colors">
                        {factor.name}
                      </span>
                      <span className="font-mono text-muted-foreground">
                        <strong className="text-foreground">{factor.points}</strong> / {factor.max_points} pts
                      </span>
                    </div>

                    <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                      <div
                        className="h-full bg-gradient-to-r from-amber-500 to-red-500 transition-all duration-500 rounded-full"
                        style={{ width: `${Math.min(ratio, 100)}%` }}
                      />
                    </div>
                  </div>
                </TooltipTrigger>
                <TooltipContent side="top" className="max-w-xs text-xs">
                  <p className="font-semibold text-foreground mb-0.5">{factor.name}</p>
                  <p className="text-muted-foreground">{factor.reason}</p>
                </TooltipContent>
              </Tooltip>
            )
          })}
        </div>
      </div>
    </TooltipProvider>
  )
}
