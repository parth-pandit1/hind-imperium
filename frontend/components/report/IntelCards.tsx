import { IntelDetails } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Globe, AlertTriangle, ShieldCheck, Clock, CheckCircle2 } from "lucide-react"

interface IntelCardsProps {
  intel: IntelDetails
}

export function IntelCards({ intel }: IntelCardsProps) {
  const vt = intel.virustotal
  const mb = intel.malwarebazaar

  const renderStatus = (status: string) => {
    switch (status) {
      case "not_found":
        return (
          <div className="rounded-lg border border-border bg-background-cream p-3 text-xs text-muted-foreground space-y-1">
            <p className="font-semibold text-primary">Not known to this source</p>
            <p className="text-[11px] leading-relaxed">
              This is <strong>NOT proof the file is safe</strong>. Novel malware, targeted payloads, and newly compiled internal binaries frequently have zero historical sightings.
            </p>
          </div>
        )
      case "disabled":
        return (
          <div className="rounded-lg border border-border bg-background-cream p-3 text-xs text-muted-foreground">
            Not configured. External API key not provided in environment.
          </div>
        )
      case "rate_limited":
        return (
          <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
            Quota reached, try again shortly (free tier limited to 4 req/min).
          </div>
        )
      case "error":
        return (
          <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-xs text-red-800">
            External service request failed or timed out.
          </div>
        )
      default:
        return null
    }
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
      {/* VirusTotal Card */}
      <Card className="flex flex-col justify-between">
        <div>
          <CardHeader className="border-b border-border pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
                <Globe className="h-4 w-4 text-primary" />
                <span>VirusTotal Public API v3</span>
              </CardTitle>
              <span className="text-[10px] uppercase font-mono tracking-wider text-muted-foreground font-semibold">
                SHA256 Hash Only
              </span>
            </div>
          </CardHeader>

          <CardContent className="pt-4 space-y-4">
            {vt.status === "ok" ? (
              <>
                {/* Detection Ratio Bar */}
                <div className="space-y-1.5">
                  <div className="flex justify-between text-xs">
                    <span className="font-medium text-foreground">Detection Consensus</span>
                    <span className="font-mono font-bold text-red-700">
                      {vt.malicious} / {(vt.malicious || 0) + (vt.undetected || 0) + (vt.harmless || 0)} security engines
                    </span>
                  </div>
                  <div className="h-3 w-full rounded-full bg-secondary overflow-hidden flex">
                    <div
                      className="bg-red-600 transition-all duration-500"
                      style={{
                        width: `${
                          ((vt.malicious || 0) /
                            Math.max((vt.malicious || 0) + (vt.undetected || 0) + (vt.harmless || 0), 1)) *
                          100
                        }%`,
                      }}
                    />
                    <div
                      className="bg-emerald-600 transition-all duration-500"
                      style={{
                        width: `${
                          ((vt.harmless || 0) /
                            Math.max((vt.malicious || 0) + (vt.undetected || 0) + (vt.harmless || 0), 1)) *
                          100
                        }%`,
                      }}
                    />
                  </div>
                </div>

                {vt.threat_label && (
                  <div className="rounded-md bg-secondary/70 p-2.5 text-xs font-mono">
                    <span className="text-muted-foreground mr-2 font-sans">Threat Label:</span>
                    <strong className="text-red-700">{vt.threat_label}</strong>
                  </div>
                )}

                {/* Top Engines */}
                {vt.top_engines && vt.top_engines.length > 0 && (
                  <div className="space-y-2 pt-1">
                    <h5 className="text-[11px] uppercase font-bold tracking-wider text-muted-foreground">
                      Major Engine Verdicts
                    </h5>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                      {vt.top_engines.map((eng, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between rounded bg-background-cream p-2 font-mono text-[11px] border border-border"
                        >
                          <span className="text-foreground font-sans font-medium">{eng.engine}</span>
                          <span className="text-red-700 truncate max-w-[130px] font-semibold">{eng.result}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            ) : (
              renderStatus(vt.status)
            )}
          </CardContent>
        </div>

        {vt.status === "ok" && (
          <div className="px-6 py-3 border-t border-border text-[11px] text-muted-foreground flex justify-between bg-background-cream/50 rounded-b-xl">
            <span>First seen: {vt.first_seen ? new Date(vt.first_seen).toLocaleDateString() : "N/A"}</span>
            <span>Last analyzed: {vt.last_analysis ? new Date(vt.last_analysis).toLocaleDateString() : "N/A"}</span>
          </div>
        )}
      </Card>

      {/* MalwareBazaar Card */}
      <Card className="flex flex-col justify-between">
        <div>
          <CardHeader className="border-b border-border pb-3">
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-accent" />
                <span>MalwareBazaar (abuse.ch)</span>
              </CardTitle>
              <span className="text-[10px] uppercase font-mono tracking-wider text-muted-foreground font-semibold">
                Community Database
              </span>
            </div>
          </CardHeader>

          <CardContent className="pt-4 space-y-3">
            {mb.status === "ok" ? (
              <div className="space-y-3 text-xs">
                {mb.signature && (
                  <div className="rounded-md bg-secondary/70 p-2.5 font-mono">
                    <span className="text-muted-foreground mr-2 font-sans">Malware Signature:</span>
                    <strong className="text-accent">{mb.signature}</strong>
                  </div>
                )}

                {mb.delivery_method && (
                  <div className="p-1 text-muted-foreground">
                    <span className="font-semibold text-foreground mr-1.5">Delivery Method:</span>
                    {mb.delivery_method}
                  </div>
                )}

                {mb.reporter && (
                  <div className="p-1 text-muted-foreground">
                    <span className="font-semibold text-foreground mr-1.5">Reporter:</span>
                    <span className="font-mono">{mb.reporter}</span>
                  </div>
                )}

                {mb.tags && mb.tags.length > 0 && (
                  <div className="space-y-1 pt-1">
                    <span className="text-muted-foreground font-semibold">Associated Tags:</span>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {mb.tags.map((t) => (
                        <span
                          key={t}
                          className="rounded bg-accent/10 border border-accent/20 px-2 py-0.5 text-[10px] font-mono text-accent font-semibold"
                        >
                          #{t}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              renderStatus(mb.status)
            )}
          </CardContent>
        </div>

        {mb.status === "ok" && (
          <div className="px-6 py-3 border-t border-border text-[11px] text-muted-foreground flex justify-between bg-background-cream/50 rounded-b-xl">
            <span>First seen: {mb.first_seen || "N/A"}</span>
            <span>Format: {mb.file_type || "N/A"}</span>
          </div>
        )}
      </Card>
    </div>
  )
}
