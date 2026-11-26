import { AiDetails } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Bot, AlertCircle, ShieldAlert, CheckCircle, Info } from "lucide-react"

interface AIAnalysisProps {
  ai: AiDetails
}

export function AIAnalysis({ ai }: AIAnalysisProps) {
  if (ai.status === "unavailable") {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center p-12 text-center text-muted-foreground space-y-2">
          <Bot className="h-10 w-10 text-muted-foreground/40" />
          <h4 className="font-serif text-base font-bold text-primary">AI Assessment Unavailable</h4>
          <p className="text-xs max-w-sm">
            Local Ollama Mistral-7B instance is not currently configured or did not respond.
            Deterministic static disassembly findings remain fully valid.
          </p>
        </CardContent>
      </Card>
    )
  }

  return (
    <div className="space-y-6">
      {/* Notice Banner */}
      <div className="flex items-center gap-2.5 rounded-xl border border-accent/30 bg-accent/10 p-3.5 text-xs text-foreground">
        <Info className="h-4 w-4 shrink-0 text-accent" />
        <span>
          <strong>AI-generated, verify manually:</strong> This assessment was synthesized by local Mistral-7B processing static analysis indicators. Always confirm forensic details before taking irreversible defensive actions.
        </span>
      </div>

      {/* Summary */}
      <Card>
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
            <Bot className="h-4 w-4 text-accent" />
            <span>Executive Behavioral Summary</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-4">
          <p className="text-sm text-foreground leading-relaxed">
            {ai.summary}
          </p>
          {ai.likely_family && (
            <div className="mt-3 rounded-md bg-secondary p-2.5 text-xs font-mono">
              <span className="text-muted-foreground mr-2 font-sans">Attributed Family:</span>
              <strong className="text-primary">{ai.likely_family}</strong>
            </div>
          )}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* Behaviors */}
        <Card>
          <CardHeader className="border-b border-border pb-3">
            <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-accent" />
              <span>Observed Capabilities & Behaviors</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-4">
            <ul className="space-y-2.5 text-xs text-foreground">
              {ai.behaviors.map((b, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent mt-1.5 shrink-0" />
                  <span>{b}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>

        {/* Why it is suspicious */}
        <Card>
          <CardHeader className="border-b border-border pb-3">
            <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
              <AlertCircle className="h-4 w-4 text-red-600" />
              <span>Why It Is Classified Suspicious</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="pt-4">
            <ul className="space-y-2.5 text-xs text-foreground">
              {ai.why_suspicious.map((ws, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-red-600 mt-1.5 shrink-0" />
                  <span>{ws}</span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>

      {/* Recommended actions */}
      <Card>
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
            <CheckCircle className="h-4 w-4 text-emerald-600" />
            <span>Recommended Mitigation Actions</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            {ai.recommended_actions.map((act, idx) => (
              <div
                key={idx}
                className="flex items-start gap-2 rounded-lg border border-border bg-background-cream p-3"
              >
                <span className="font-mono font-bold text-accent">{idx + 1}.</span>
                <span className="text-foreground leading-relaxed">{act}</span>
              </div>
            ))}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
