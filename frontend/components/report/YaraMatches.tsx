import { YaraMatch } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Badge } from "@/components/ui/badge"
import { ShieldCheck, Terminal, AlertTriangle } from "lucide-react"

interface YaraMatchesProps {
  yara: YaraMatch[]
}

export function YaraMatches({ yara }: YaraMatchesProps) {
  if (!yara || yara.length === 0) {
    return (
      <Card className="bg-card/40 border-border/60">
        <CardContent className="flex flex-col items-center justify-center p-12 text-center text-muted-foreground space-y-2">
          <ShieldCheck className="h-10 w-10 text-emerald-400" />
          <h4 className="text-base font-semibold text-foreground">No Rules Matched</h4>
          <p className="text-xs max-w-sm">
            The file did not match any of the signatures in the local YARA ruleset.
          </p>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="space-y-4">
      {yara.map((match, idx) => (
        <Card key={idx} className="bg-card/40 border-border/60 overflow-hidden">
          <CardHeader className="bg-secondary/20 pb-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center space-x-2">
                <AlertTriangle className="h-4 w-4 text-amber-400" />
                <CardTitle className="font-mono text-sm md:text-base font-bold text-foreground">
                  {match.rule}
                </CardTitle>
              </div>

              <Badge
                variant="outline"
                className="uppercase text-[10px] border-amber-500/30 bg-amber-500/10 text-amber-400 font-bold"
              >
                {match.severity}
              </Badge>
            </div>

            <p className="text-xs text-muted-foreground mt-1">{match.description}</p>

            {match.tags && match.tags.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-2">
                {match.tags.map((t) => (
                  <span
                    key={t}
                    className="rounded bg-muted/60 px-2 py-0.5 text-[10px] font-mono text-muted-foreground"
                  >
                    #{t}
                  </span>
                ))}
              </div>
            )}
          </CardHeader>

          <CardContent className="pt-4">
            <h5 className="text-xs uppercase font-semibold text-muted-foreground mb-2 flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5 text-cyan-400" />
              Matched String Sequences
            </h5>
            <div className="rounded-lg bg-slate-950 p-3 font-mono text-xs text-emerald-400 space-y-1">
              {match.matched_strings.map((str, sIdx) => (
                <div key={sIdx} className="break-all select-all">
                  &gt; {str}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      ))}
    </div>
  )
}
