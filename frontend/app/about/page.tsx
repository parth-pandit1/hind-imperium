import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { ShieldCheck, AlertCircle, Cpu, Bot, Globe, Lock, ExternalLink } from "lucide-react"

export default function AboutPage() {
  const scoringFactors = [
    {
      factor: "YARA Rule Matches",
      max: "30 pts",
      description: "Direct signature hits from curated malware family repositories (ransomware, loaders, C2 beacons).",
    },
    {
      factor: "Shannon Entropy Analysis",
      max: "20 pts",
      description: "Section entropy exceeding 7.00/8.00 flags high probability of packing, crypters, or encrypted shellcode.",
    },
    {
      factor: "Suspicious API Imports",
      max: "20 pts",
      description: "APIs commonly leveraged in process hollowing, injection, or evasion (e.g., VirtualProtect, CreateRemoteThread).",
    },
    {
      factor: "Threat Intelligence Correlation",
      max: "20 pts",
      description: "VirusTotal detection consensus ratio and abuse.ch MalwareBazaar community family matching.",
    },
    {
      factor: "Indicator & Command Extraction",
      max: "10 pts",
      description: "Discovered vssadmin shadow deletions, bcdedit recovery alterations, or embedded onion C2 endpoints.",
    },
  ]

  return (
    <div className="container mx-auto px-4 py-12 max-w-4xl space-y-8">
      {/* Overview */}
      <div className="space-y-3">
        <div className="inline-flex items-center space-x-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-400">
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>Platform Architecture & Philosophy</span>
        </div>
        <h1 className="text-3xl sm:text-4xl font-extrabold tracking-tight">
          About Hind Imperium
        </h1>
        <p className="text-sm sm:text-base text-muted-foreground leading-relaxed">
          Hind Imperium is a self-hostable malware analysis and threat intelligence
          platform engineered for security operations teams and incident responders.
          It combines deterministic static disassembly with locally hosted large language models to
          deliver rapid threat triage without data exposure.
        </p>
      </div>

      {/* Methodology & Scoring */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-lg font-bold flex items-center gap-2">
            <Cpu className="h-5 w-5 text-cyan-400" />
            Heuristic Threat Scoring Methodology (0–100)
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-xs text-muted-foreground leading-relaxed">
            The composite risk score is computed by evaluating multiple independent static vectors.
            Each vector contributes up to its allocated weight:
          </p>

          <div className="divide-y divide-border/40 rounded-lg border border-border/60 bg-secondary/20">
            {scoringFactors.map((f, idx) => (
              <div key={idx} className="flex flex-col sm:flex-row sm:items-center justify-between p-3 gap-2">
                <div>
                  <span className="font-semibold text-xs text-foreground mr-2">{f.factor}</span>
                  <p className="text-xs text-muted-foreground">{f.description}</p>
                </div>
                <span className="font-mono text-xs font-bold text-cyan-400 shrink-0">
                  Max: {f.max}
                </span>
              </div>
            ))}
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-2 text-center text-xs">
            <div className="rounded bg-emerald-500/10 border border-emerald-500/30 p-2 text-emerald-400 font-bold">
              0–39: Clean / Benign
            </div>
            <div className="rounded bg-blue-500/10 border border-blue-500/30 p-2 text-blue-400 font-bold">
              40–54: Low Risk
            </div>
            <div className="rounded bg-amber-500/10 border border-amber-500/30 p-2 text-amber-400 font-bold">
              55–69: Medium Risk
            </div>
            <div className="rounded bg-orange-500/10 border border-orange-500/30 p-2 text-orange-400 font-bold">
              70–84: High Risk
            </div>
            <div className="rounded bg-red-500/10 border border-red-500/30 p-2 text-red-400 font-bold">
              85–100: Critical Threat
            </div>
          </div>
        </CardContent>
      </Card>

      {/* Critical Limitations */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-lg font-bold flex items-center gap-2">
            <AlertCircle className="h-5 w-5 text-amber-400" />
            Important Caveats & Limitations
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-xs text-muted-foreground leading-relaxed">
          <p>
            <strong>A lookup miss is NOT proof of safety:</strong> Novel zero-day malware, targeted spear-phishing payloads, and freshly compiled binaries will invariably have 0 historical detections on public threat registries.
          </p>
          <p>
            <strong>Zero-Execution Static Disassembly:</strong> Hind Imperium does not dynamically run code or simulate interactive sandboxed user sessions. Complex logic bombs, sleep-delays, and multi-stage stagers requiring live command-and-control responses must be corroborated with dynamic hypervisor sandboxes.
          </p>
        </CardContent>
      </Card>

      {/* Privacy and Responsible Use */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-lg font-bold flex items-center gap-2">
            <Lock className="h-5 w-5 text-emerald-400" />
            Privacy & Responsible Use
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-xs text-muted-foreground leading-relaxed">
          <p>
            Hind Imperium stores uploaded samples in an isolated, non-executable directory with random UUID identifiers. Samples are automatically deleted after 24 hours.
          </p>
          <p>
            This system is intended strictly for defensive security verification, malware research, incident response, and academic study.
          </p>
        </CardContent>
      </Card>

      {/* Credits */}
      <Card className="bg-card/40 border-border/60">
        <CardHeader>
          <CardTitle className="text-lg font-bold flex items-center gap-2">
            <Globe className="h-5 w-5 text-cyan-400" />
            External Threat Intelligence Partners & Credits
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-xs text-muted-foreground">
          <p>Hind Imperium gratefully integrates telemetry from the following community services:</p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
            <div className="rounded-lg border border-border/60 bg-secondary/30 p-3 space-y-1">
              <span className="font-semibold text-foreground">VirusTotal (Google)</span>
              <p className="text-[11px]">
                Public API v3 integration for non-intrusive SHA256 detection ratio queries.
              </p>
            </div>
            <div className="rounded-lg border border-border/60 bg-secondary/30 p-3 space-y-1">
              <span className="font-semibold text-foreground">MalwareBazaar (abuse.ch)</span>
              <p className="text-[11px]">
                Open-source malware sample catalog and intelligence sharing for security researchers.
              </p>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
