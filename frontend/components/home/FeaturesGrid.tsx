import { FileCode, Activity, Terminal, Hash, Globe, Bot } from "lucide-react"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"

export function FeaturesGrid() {
  const features = [
    {
      icon: FileCode,
      title: "PE Header & Section Analysis",
      desc: "Deep inspection of Windows Portable Executables: optional headers, timestamp validation, sections, anomalies, and suspicious API imports.",
    },
    {
      icon: Activity,
      title: "Entropy & Packing Detection",
      desc: "Calculates overall and per-section Shannon entropy. Flags packed, compressed, or encrypted sections exceeding the 7.00 threshold.",
    },
    {
      icon: Terminal,
      title: "YARA Signature Matching",
      desc: "Scans samples against curated YARA rulesets detecting known malware families, crypters, loaders, and offensive tools.",
    },
    {
      icon: Hash,
      title: "IOC Extraction & Defanging",
      desc: "Identifies IPv4 addresses, domains, URLs, email addresses, registry keys, and file paths, with one-click defanging and CSV export.",
    },
    {
      icon: Globe,
      title: "Threat Intelligence Lookups",
      desc: "Queries VirusTotal and abuse.ch MalwareBazaar by SHA256 only. Caches results and preserves analyst privacy with zero file uploads.",
    },
    {
      icon: Bot,
      title: "Local AI Synthesis",
      desc: "Synthesizes multi-module telemetry into an executive summary, tactics breakdown, and actionable remediation steps using Mistral 7B.",
    },
  ]

  return (
    <section className="py-20 border-b border-border bg-background">
      <div className="container max-w-5xl space-y-12 text-center">
        <div className="space-y-3">
          <span className="text-xs uppercase font-bold tracking-wider text-accent">
            Core Capabilities
          </span>
          <h2 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
            Engineered for Comprehensive Triage
          </h2>
          <p className="text-sm text-muted-foreground max-w-xl mx-auto leading-relaxed">
            Every analysis incorporates multiple independent inspection vectors to deliver confident threat classification.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6 text-left">
          {features.map((feat, idx) => {
            const Icon = feat.icon
            return (
              <Card key={idx} className="hover:border-accent/40 transition-all">
                <CardHeader className="pb-3">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-secondary text-primary mb-3">
                    <Icon className="h-5 w-5" />
                  </div>
                  <CardTitle className="text-base text-primary">
                    {feat.title}
                  </CardTitle>
                </CardHeader>
                <CardContent>
                  <CardDescription>
                    {feat.desc}
                  </CardDescription>
                </CardContent>
              </Card>
            )
          })}
        </div>
      </div>
    </section>
  )
}
