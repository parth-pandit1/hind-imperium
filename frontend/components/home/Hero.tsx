import Link from "next/link"
import { Button } from "@/components/ui/button"
import { ArrowRight, Shield, Hash, CheckCircle2, AlertTriangle, FileCode } from "lucide-react"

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

        {/* Right Column: Clean Illustrated Mock of a Report Card */}
        <div className="lg:col-span-5">
          <div className="relative mx-auto max-w-md rounded-2xl border border-border bg-card p-6 shadow-soft-md space-y-5">
            {/* Mock Header */}
            <div className="flex items-start justify-between border-b border-border pb-4">
              <div className="flex items-center space-x-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-red-50 text-red-700 border border-red-200">
                  <FileCode className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="font-serif font-bold text-sm text-primary truncate max-w-[190px]">
                    invoice_payment.exe
                  </h3>
                  <p className="font-mono text-[11px] text-muted-foreground">
                    ed01ebfb...080e41aa
                  </p>
                </div>
              </div>

              <span className="rounded-md border border-red-200 bg-red-50 px-2 py-0.5 text-xs font-semibold text-red-800">
                Critical 94/100
              </span>
            </div>

            {/* Mock Gauge / Summary */}
            <div className="grid grid-cols-2 gap-3 py-1 text-center">
              <div className="rounded-lg bg-background-cream p-3 border border-border">
                <span className="text-[10px] uppercase font-bold tracking-wider text-muted-foreground">
                  Entropy
                </span>
                <p className="font-mono text-lg font-bold text-red-700 mt-0.5">7.89 / 8.0</p>
                <span className="text-[10px] text-red-800 font-medium">Packed Payload</span>
              </div>
              <div className="rounded-lg bg-background-cream p-3 border border-border">
                <span className="text-[10px] uppercase font-bold tracking-wider text-muted-foreground">
                  VirusTotal
                </span>
                <p className="font-mono text-lg font-bold text-red-700 mt-0.5">64 / 72</p>
                <span className="text-[10px] text-muted-foreground">Engines Flagged</span>
              </div>
            </div>

            {/* Mock Findings */}
            <div className="space-y-2 text-xs">
              <span className="text-[10px] font-bold uppercase tracking-wider text-muted-foreground block">
                Primary Indicators
              </span>
              <div className="flex items-center gap-2 rounded-md bg-secondary/60 p-2 text-foreground">
                <AlertTriangle className="h-3.5 w-3.5 text-accent shrink-0" />
                <span className="truncate">WannaCrypt shadow copy deletion routines</span>
              </div>
              <div className="flex items-center gap-2 rounded-md bg-secondary/60 p-2 text-foreground">
                <Shield className="h-3.5 w-3.5 text-primary shrink-0" />
                <span className="truncate">Imports CryptEncrypt & VirtualAllocEx</span>
              </div>
            </div>

            {/* Link to sample report */}
            <div className="pt-2 border-t border-border flex justify-between items-center text-xs">
              <span className="text-muted-foreground">Illustrative static sample</span>
              <Link
                href="/scan/scan-crit-001"
                className="font-semibold text-accent hover:underline flex items-center gap-1"
              >
                <span>View full report</span>
                <ArrowRight className="h-3 w-3" />
              </Link>
            </div>
          </div>
        </div>
      </div>
    </section>
  )
}
