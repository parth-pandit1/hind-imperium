import { IntelDetails } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Globe, AlertTriangle, ShieldCheck, Clock, ExternalLink } from "lucide-react"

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
          <div className="rounded-lg border border-border/80 bg-muted/40 p-3 text-xs text-muted-foreground space-y-1">
            <p className="font-semibold text-foreground">Not known to this source</p>
            <p className="text-[11px] leading-relaxed">
              Note: Zero historical detections is NOT proof of safety. Novel malware variants or proprietary internal tooling typically lack telemetry.
            </p>
          </div>
        )
      case "disabled":
        return (
          <div className="rounded-lg border border-border/80 bg-muted/40 p-3 text-xs text-muted-foreground">
            API integration not configured or disabled in environment.
          </div>
        )
      case "rate_limited":
        return (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-400">
            Public API rate limit reached (4 req/min). Cached analysis will update shortly.
          </div>
        )
      case "error":
        return (
          <div className="rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-400">
            External threat intelligence lookup encountered a service error.
          </div>
        )
      default:
        return null
    }
  }

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
      {/* VirusTotal Card */}
      <Card className="bg-card/40 border-border/60 flex flex-col justify-between">
        <div>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-semibold flex items-center gap-2">
                <Globe className="h-4 w-4 text-blue-400" />
                <span>VirusTotal Public v3</span>
              </CardTitle>
              <span className="text-[10px] uppercase font-mono tracking-wider text-muted-foreground">
                SHA256 Hash Query
              </span>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {vt.status === "ok" ? (
              <>
                {/* Detection Ratio Bar */}
                <div className="space-y-1.5">
                  <div className="flex justify-between text-xs">
                    <span className="font-medium text-foreground">Detection Consensus</span>
                    <span className="font-mono font-bold text-red-400">
                      {vt.malicious} / {(vt.malicious || 0) + (vt.undetected || 0) + (vt.harmless || 0)} engines
                    </span>
                  </div>
                  <div className="h-3 w-full rounded-full bg-secondary overflow-hidden flex">
                    <div
                      className="bg-red-500 transition-all duration-500"
                      style={{
                        width: `${
                          ((vt.malicious || 0) /
                            Math.max((vt.malicious || 0) + (vt.undetected || 0) + (vt.harmless || 0), 1)) *
                          100
                        }%`,
                      }}
                    />
                    <div
                      className="bg-emerald-500 transition-all duration-500"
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
                  <div className="rounded-md bg-secondary/50 p-2.5 text-xs font-mono">
                    <span className="text-muted-foreground mr-2">Threat Classification:</span>
                    <strong className="text-red-400">{vt.threat_label}</strong>
                  </div>
                )}

                {/* Top Engines */}
                {vt.top_engines && vt.top_engines.length > 0 && (
                  <div className="space-y-2 pt-2">
                    <h5 className="text-xs uppercase font-semibold text-muted-foreground">
                      Major Security Engines
                    </h5>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs">
                      {vt.top_engines.map((eng, idx) => (
                        <div
                          key={idx}
                          className="flex items-center justify-between rounded bg-muted/40 p-2 font-mono text-[11px]"
                        >
                          <span className="text-muted-foreground font-sans font-medium">{eng.engine}</span>
                          <span className="text-red-400 truncate max-w-[130px]">{eng.result}</span>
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
          <div className="px-6 py-3 border-t border-border/40 text-[11px] text-muted-foreground flex justify-between">
            <span>First seen: {vt.first_seen ? new Date(vt.first_seen).toLocaleDateString() : "N/A"}</span>
            <span>Last analyzed: {vt.last_analysis ? new Date(vt.last_analysis).toLocaleDateString() : "N/A"}</span>
          </div>
        )}
      </Card>

      {/* MalwareBazaar Card */}
      <Card className="bg-card/40 border-border/60 flex flex-col justify-between">
        <div>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle className="text-base font-semibold flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-400" />
                <span>MalwareBazaar (abuse.ch)</span>
              </CardTitle>
              <span className="text-[10px] uppercase font-mono tracking-wider text-muted-foreground">
                Community Feed
              </span>
            </div>
          </CardHeader>

          <CardContent className="space-y-4">
            {mb.status === "ok" ? (
              <div className="space-y-3 text-xs">
                {mb.signature && (
                  <div className="rounded-md bg-secondary/50 p-2.5 font-mono">
                    <span className="text-muted-foreground mr-2">Family Signature:</span>
                    <strong className="text-amber-400">{mb.signature}</strong>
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
                          className="rounded bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 text-[10px] font-mono text-amber-400"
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
          <div className="px-6 py-3 border-t border-border/40 text-[11px] text-muted-foreground flex justify-between">
            <span>First seen: {mb.first_seen || "N/A"}</span>
            <span>Format: {mb.file_type || "N/A"}</span>
          </div>
        )}
      </Card>
    </div>
  )
}
