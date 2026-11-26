import Link from "next/link"
import { Button } from "@/components/ui/button"
import { ArrowRight, Shield, Hash, CheckCircle2, Cpu, Eye, FileCode, Binary, Lock } from "lucide-react"

export function Hero() {
  return (
    <section className="relative overflow-hidden py-16 md:py-24 border-b border-border bg-background">
      <div className="container grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
        {/* Left Column: Headline and Call to Actions */}
        <div className="lg:col-span-7 space-y-6 text-left">
          <div className="inline-flex items-center space-x-2 rounded-full border border-border bg-card px-3.5 py-1 text-xs font-medium text-primary shadow-xs">
            <span className="h-2 w-2 rounded-full bg-accent" />
            <span>Deterministic Static Malware Analysis & Intelligence</span>
          </div>

          <h1 className="font-serif text-4xl sm:text-5xl lg:text-6xl font-bold tracking-tight text-primary leading-[1.12]">
            Clarity in every binary.{" "}
            <span className="italic text-accent font-normal block sm:inline">
              Zero execution risk.
            </span>
          </h1>

          <p className="max-w-xl text-base sm:text-lg text-muted-foreground leading-relaxed">
            An open platform for rapid static inspection, section entropy calculation,
            threat intelligence correlation, and local AI synthesis — designed for security analysts and incident responders.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Button asChild variant="saffron" size="lg" className="shadow-soft">
              <Link href="/analyze" className="gap-2">
                <span>Analyze a file</span>
                <ArrowRight className="h-4 w-4" />
              </Link>
            </Button>

            <Button asChild variant="outline" size="lg" className="border-border hover:bg-secondary">
              <Link href="/analyze?tab=hash" className="gap-2">
                <Hash className="h-4 w-4 text-muted-foreground" />
                <span>Look up a hash</span>
              </Link>
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-6 pt-4 text-xs text-muted-foreground">
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
              Isolated in-memory parsing
            </span>
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
              Auto-deleted after 24h
            </span>
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="h-3.5 w-3.5 text-emerald-600" />
              Local Mistral-7B reasoning
            </span>
          </div>
        </div>

        {/* Right Column: Architectural Overview Card */}
        <div className="lg:col-span-5">
          <div className="relative mx-auto max-w-md rounded-2xl border border-border bg-card p-6 shadow-soft-md space-y-5">
            <div className="flex items-center justify-between border-b border-border pb-4">
              <div className="flex items-center space-x-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-secondary text-primary border border-border">
                  <Cpu className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="font-serif font-bold text-sm text-primary">
                    Static Analysis Pipeline
                  </h3>
                  <p className="text-[11px] text-muted-foreground">
                    Deterministic 4-Stage Inspection
                  </p>
                </div>
              </div>

              <span className="inline-flex items-center gap-1.5 rounded-md border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-[11px] font-semibold text-emerald-800">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-600 animate-pulse" />
                Zero-Execution
              </span>
            </div>

            {/* Pipeline Stage Indicators */}
            <div className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between rounded-lg bg-background-cream p-3 border border-border">
                <div className="flex items-center gap-2.5">
                  <Binary className="h-4 w-4 text-accent" />
                  <span className="font-medium text-foreground">1. Cryptographic Digest & Format</span>
                </div>
                <span className="font-mono text-[10px] text-muted-foreground">SHA256 / Magic</span>
              </div>

              <div className="flex items-center justify-between rounded-lg bg-background-cream p-3 border border-border">
                <div className="flex items-center gap-2.5">
                  <FileCode className="h-4 w-4 text-accent" />
                  <span className="font-medium text-foreground">2. PE Headers & Shannon Entropy</span>
                </div>
                <span className="font-mono text-[10px] text-muted-foreground">Sections / Packing</span>
              </div>

              <div className="flex items-center justify-between rounded-lg bg-background-cream p-3 border border-border">
                <div className="flex items-center gap-2.5">
                  <Eye className="h-4 w-4 text-accent" />
                  <span className="font-medium text-foreground">3. YARA Rules & IOC Extraction</span>
                </div>
                <span className="font-mono text-[10px] text-muted-foreground">Patterns / Indicators</span>
              </div>

              <div className="flex items-center justify-between rounded-lg bg-background-cream p-3 border border-border">
                <div className="flex items-center gap-2.5">
                  <Shield className="h-4 w-4 text-accent" />
                  <span className="font-medium text-foreground">4. Threat Intel & AI Synthesis</span>
                </div>
                <span className="font-mono text-[10px] text-muted-foreground">VT / MB / Mistral-7B</span>
              </div>
            </div>

            {/* Bottom Guardrail Info */}
            <div className="pt-3 border-t border-border flex items-center justify-between text-[11px] text-muted-foreground">
              <span className="flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-accent" />
                No cloud payload uploads
              </span>
              <span className="font-mono">24h TTL</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
