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
        <Card className="p-4 space-y-1">
          <CardHeader className="p-0 pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <ShieldAlert className="h-4 w-4 text-primary" />
              <span>File Format</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0 pt-1">
            <p className="text-sm font-serif font-bold text-primary">
              {scan.pe?.is_pe ? "Portable Executable (PE)" : "Non-PE Stream"}
            </p>
            <p className="text-xs text-muted-foreground mt-0.5">
              {scan.filetype.extension_mismatch
                ? "Mismatch detected vs. extension"
                : "Valid binary header alignment"}
            </p>
          </CardContent>
        </Card>

        <Card className="p-4 space-y-1">
          <CardHeader className="p-0 pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <Cpu className="h-4 w-4 text-accent" />
              <span>Packing / Obfuscation</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0 pt-1">
            <p className="text-sm font-serif font-bold text-primary">
              {packerHints.length > 0 ? packerHints[0] : "No Packer Signature"}
            </p>
            <p className="text-xs text-muted-foreground mt-0.5 font-mono">
              Entropy: {scan.entropy.overall} / 8.00
            </p>
          </CardContent>
        </Card>

        <Card className="p-4 space-y-1">
          <CardHeader className="p-0 pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <Terminal className="h-4 w-4 text-red-600" />
              <span>YARA Signatures</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0 pt-1">
            <p className="text-sm font-serif font-bold text-primary">
              {scan.yara.length} Rules Triggered
            </p>
            <p className="text-xs text-muted-foreground mt-0.5">
              {scan.yara.length > 0
                ? `${scan.yara[0].rule}`
                : "Clean against active ruleset"}
            </p>
          </CardContent>
        </Card>

        <Card className="p-4 space-y-1">
          <CardHeader className="p-0 pb-1">
            <CardTitle className="text-xs uppercase font-medium text-muted-foreground flex items-center gap-1.5">
              <AlertTriangle className="h-4 w-4 text-orange-600" />
              <span>Attributed Family</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0 pt-1">
            <p className="text-sm font-serif font-bold text-primary truncate">
              {scan.ai.likely_family || scan.intel.malwarebazaar.signature || "Unclassified"}
            </p>
            <p className="text-xs text-muted-foreground mt-0.5">
              {scan.intel.virustotal.status === "ok" && scan.intel.virustotal.malicious
                ? `${scan.intel.virustotal.malicious} engines flagging`
                : "Heuristic classification"}
            </p>
          </CardContent>
        </Card>
      </div>

      {/* Top Suspicious Indicators */}
      <Card>
        <CardHeader className="border-b border-border pb-3">
          <CardTitle className="text-base font-serif font-bold text-primary flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-accent" />
            <span>Top Suspicious Indicators & Observed Behaviors</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-4 space-y-4">
          {behaviors.length > 0 ? (
            <ul className="space-y-2 text-xs text-foreground">
              {behaviors.map((b, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="h-1.5 w-1.5 rounded-full bg-accent mt-1.5 shrink-0" />
                  <span className="leading-relaxed">{b}</span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="flex items-center gap-2 text-xs text-emerald-700 py-2">
              <CheckCircle2 className="h-4 w-4" />
              <span>No malicious runtime or static behaviors observed.</span>
            </div>
          )}

          {anomalies.length > 0 && (
            <div className="pt-3 border-t border-border space-y-2">
              <h5 className="text-[11px] uppercase font-bold tracking-wider text-muted-foreground">
                Structural Header Anomalies
              </h5>
              <div className="flex flex-wrap gap-1.5">
                {anomalies.map((anom, idx) => (
                  <span
                    key={idx}
                    className="rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1 text-xs text-amber-900"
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
