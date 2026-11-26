import { Upload, Binary, Globe, Bot } from "lucide-react"

export function HowItWorksSteps() {
  const steps = [
    {
      num: "01",
      icon: Upload,
      title: "Upload & Ingest",
      desc: "Uploaded sample is isolated in memory, sanitized, given a random identifier, and hashed (SHA256, SHA1, MD5).",
    },
    {
      num: "02",
      icon: Binary,
      title: "Static Analysis",
      desc: "Deterministic modules extract strings, parse PE structures, calculate Shannon section entropy, and match YARA rules.",
    },
    {
      num: "03",
      icon: Globe,
      title: "Threat Intel",
      desc: "Non-intrusive hash-only lookups enrich findings via VirusTotal v3 and abuse.ch MalwareBazaar community feeds.",
    },
    {
      num: "04",
      icon: Bot,
      title: "AI Verdict",
      desc: "A locally-hosted Mistral-7B LLM parses all static indicators to synthesize an executive summary and mitigation advice.",
    },
  ]

  return (
    <section className="py-20 border-b border-border bg-background-cream">
      <div className="container max-w-5xl space-y-12 text-center">
        <div className="space-y-3">
          <span className="text-xs uppercase font-bold tracking-wider text-accent">
            Inspection Workflow
          </span>
          <h2 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
            How Hind Imperium Works
          </h2>
          <p className="text-sm text-muted-foreground max-w-xl mx-auto leading-relaxed">
            From file ingestion to final threat verdict in seconds, without running untrusted code.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 text-left">
          {steps.map((step) => {
            const Icon = step.icon
            return (
              <div
                key={step.num}
                className="rounded-xl border border-border bg-card p-6 shadow-soft flex flex-col justify-between transition-all hover:border-accent/40 hover:shadow-soft-md"
              >
                <div>
                  <div className="flex items-center justify-between mb-4">
                    <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-secondary text-primary">
                      <Icon className="h-5 w-5" />
                    </div>
                    <span className="font-serif text-2xl font-bold text-muted-foreground/30">
                      {step.num}
                    </span>
                  </div>
                  <h3 className="font-serif font-bold text-base text-primary mb-1.5">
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
      </div>
    </section>
  )
}
