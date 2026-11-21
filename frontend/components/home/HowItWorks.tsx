import { Upload, Binary, Globe, Bot } from "lucide-react"

export function HowItWorks() {
  const steps = [
    {
      num: "01",
      icon: Upload,
      title: "Upload & Ingest",
      desc: "Sample is sanitized, renamed with random UUID, hashed (SHA256, MD5, SHA1), and routed into isolated worker queue.",
    },
    {
      num: "02",
      icon: Binary,
      title: "Static Analysis",
      desc: "Deep inspection computes section Shannon entropy, extracts strings, matches YARA rules, parses PE headers, and pulls IOCs.",
    },
    {
      num: "03",
      icon: Globe,
      title: "Threat Intel",
      desc: "Non-intrusive hash queries enrich telemetry via VirusTotal v3 and abuse.ch MalwareBazaar with rate limiting and cache.",
    },
    {
      num: "04",
      icon: Bot,
      title: "AI Synthesis",
      desc: "Local Mistral-7B model analyzes all signals to produce concise threat assessments, behavior breakdown, and remediation steps.",
    },
  ]

  return (
    <section className="container mx-auto px-4 max-w-5xl py-12">
      <div className="text-center mb-10">
        <h2 className="text-2xl font-bold tracking-tight sm:text-3xl">
          Multi-Stage Inspection Pipeline
        </h2>
        <p className="text-sm text-muted-foreground mt-2 max-w-xl mx-auto">
          From binary ingestion to final AI verdict in under five seconds
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
        {steps.map((step) => {
          const Icon = step.icon
          return (
            <div
              key={step.num}
              className="relative flex flex-col justify-between rounded-xl border border-border/60 bg-card/40 p-6 backdrop-blur-sm transition-all duration-200 hover:border-cyan-500/40 hover:bg-card/70"
            >
              <div className="flex items-center justify-between mb-4">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
                  <Icon className="h-5 w-5" />
                </div>
                <span className="font-mono text-2xl font-black text-muted-foreground/30">
                  {step.num}
                </span>
              </div>
              <div>
                <h3 className="font-semibold text-foreground text-base mb-1">
                  {step.title}
                </h3>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  {step.desc}
                </p>
              </div>
            </div>
          )
        })}
      </div>
    </section>
  )
}
