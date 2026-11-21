import { Scan } from "@/lib/types"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { ShieldAlert, AlertTriangle, Cpu, Terminal, CheckCircle2 } from "lucide-react"

export function OverviewTab({ scan }: OverviewTabProps) {
  const anomalies = scan.pe?.anomalies || []
  const packerHints = scan.pe?.packer_hints || []
  const behaviors = scan.ai?.behaviors || []

  return (
    <div className="space-y-6">
      {/* 4 Key Findings Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <Card className="bg-card/40 border-border/60 backdrop-blur-sm">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <ShieldAlert className="h-4 w-4 text-cyan-400" />
              File Format
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-base font-bold text-foreground">
              {scan.pe?.is_pe ? "Portable Executable (PE)" : "Non-PE Stream"}
            </p>
            <p className="text-xs text-muted-foreground mt-1">
              {scan.filetype.extension_mismatch
                ? "Discrepancy between extension and header"
                : "Valid binary header alignment"}
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/60 backdrop-blur-sm">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <Cpu className="h-4 w-4 text-amber-400" />
              Packing / Crypter
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-base font-bold text-foreground">
              {packerHints.length > 0 ? packerHints[0] : "No Packer Detected"}
            </p>
            <p className="text-xs text-muted-foreground mt-1 font-mono">
              Entropy: {scan.entropy.overall} / 8.00
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/60 backdrop-blur-sm">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <Terminal className="h-4 w-4 text-red-400" />
              YARA Matches
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-base font-bold text-foreground">
              {scan.yara.length} Rules Triggered
            </p>
            <p className="text-xs text-muted-foreground mt-1">
              {scan.yara.length > 0
                ? `${scan.yara[0].rule}`
                : "Clean against rule repository"}
            </p>
          </CardContent>
        </Card>

        <Card className="bg-card/40 border-border/60 backdrop-blur-sm">
          <CardHeader className="pb-2">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <AlertTriangle className="h-4 w-4 text-orange-400" />
              Attributed Family
            </CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-base font-bold text-foreground truncate">
              {scan.ai.likely_family || scan.intel.malwarebazaar.signature || "Unclassified"}
            </p>
            <p className="text-xs text-muted-foreground mt-1">
              {scan.intel.virustotal.status === "ok" && scan.intel.virustotal.malicious
                ? `${scan.intel.virustotal.malicious} engines flagging`
                : "Heuristic classification"}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Top Suspicious Indicators */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-base font-semibold flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-400" />
            Top Suspicious Indicators & Observed Behaviors
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {behaviors.length > 0 ? (
            <ul className="space-y-2 text-sm text-foreground">
              {behaviors.map((b, idx) => (
                <li key={idx} className="flex items-start gap-2.5">
                  <span className="h-1.5 w-1.5 rounded-full bg-cyan-400 mt-2 shrink-0" />
                  <span>{b}</span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="flex items-center gap-2 text-sm text-emerald-400">
              <CheckCircle2 className="h-4 w-4" />
              <span>No malicious runtime or static behaviors observed.</span>
            </div>
          )}

          {anomalies.length > 0 && (
            <div className="pt-3 border-t border-border/40">
              <h5 className="text-xs uppercase font-semibold text-muted-foreground mb-2">
                Structural Anomalies
              </h5>
              <div className="flex flex-wrap gap-2">
                {anomalies.map((anom, idx) => (
                  <span
                    key={idx}
                    className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2.5 py-1 text-xs text-amber-400"
                  >
                    {anom}
                  </span>
                ))}
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

interface OverviewTabProps {
  scan: Scan
}
