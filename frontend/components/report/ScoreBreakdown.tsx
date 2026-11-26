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
      <div className="space-y-3">
        <h4 className="font-serif text-xs font-bold uppercase tracking-wider text-primary">
          Risk Breakdown Factors
        </h4>
        <div className="space-y-2.5">
          {factors.map((factor, idx) => {
            const ratio = factor.max_points > 0 ? (factor.points / factor.max_points) * 100 : 0

            return (
              <Tooltip key={idx}>
                <TooltipTrigger asChild>
                  <div className="group cursor-help space-y-1 text-left">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-foreground group-hover:text-accent transition-colors truncate max-w-[200px]">
                        {factor.name}
                      </span>
                      <span className="font-mono text-[11px] text-muted-foreground">
                        <strong className="text-primary">{factor.points}</strong> / {factor.max_points} pts
                      </span>
                    </div>

                    <div className="h-2 w-full overflow-hidden rounded-full bg-secondary">
                      <div
                        className="h-full bg-accent transition-all duration-500 rounded-full"
                        style={{ width: `${Math.min(ratio, 100)}%` }}
                      />
                    </div>
                  </div>
                </TooltipTrigger>
                <TooltipContent side="top" className="max-w-xs text-xs bg-card border-border shadow-soft text-foreground p-2">
                  <p className="font-semibold text-primary mb-0.5">{factor.name}</p>
                  <p className="text-muted-foreground text-[11px]">{factor.reason}</p>
                </TooltipContent>
              </Tooltip>
            )
          })}
        </div>
      </div>
    </TooltipProvider>
  )
}
