import Link from "next/link"
import { Button } from "@/components/ui/button"
import { Card, CardContent } from "@/components/ui/card"
import { ArrowRight, ShieldAlert, Cpu, AlertTriangle, Terminal } from "lucide-react"

export function SampleReportPreview() {
  return (
    <section className="py-20 border-b border-border bg-background-cream">
      <div className="container max-w-5xl space-y-10 text-center">
        <div className="space-y-3">
          <span className="text-xs uppercase font-bold tracking-wider text-accent">
            Report Walkthrough
          </span>
          <h2 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
            Structured, Actionable Threat Reports
          </h2>
          <p className="text-sm text-muted-foreground max-w-xl mx-auto leading-relaxed">
            Examine how Hind Imperium visualizes risk scores, section entropy, and intelligence correlation.
          </p>
        </div>

        {/* Static Sample Preview Card */}
        <div className="max-w-4xl mx-auto rounded-2xl border border-border bg-card p-6 md:p-8 shadow-soft text-left space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-border pb-4 gap-3">
            <div>
              <span className="text-xs font-semibold text-accent uppercase tracking-wider">
                Sample Report
              </span>
              <h3 className="font-serif text-xl font-bold text-primary mt-0.5">
                invoice_dec2024_payment_doc.exe
              </h3>
              <p className="font-mono text-xs text-muted-foreground mt-0.5">
                SHA256: ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa
              </p>
            </div>

            <span className="self-start sm:self-auto rounded-md border border-red-200 bg-red-50 px-3 py-1 text-xs font-semibold text-red-800">
              Critical (94/100)
            </span>
          </div>

          {/* Score & Verdict Row */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-center">
            {/* Mini Score Gauge */}
            <div className="flex flex-col items-center justify-center p-4 rounded-xl bg-background-cream border border-border text-center">
              <span className="font-mono text-4xl font-extrabold text-red-700">94</span>
              <span className="text-xs uppercase tracking-wider text-muted-foreground font-semibold mt-1">
                Threat Score / 100
              </span>
              <span className="mt-2 rounded bg-red-100 text-red-800 px-2 py-0.5 text-[10px] font-bold uppercase">
                Critical Severity
              </span>
            </div>

            {/* AI Summary Snippet */}
            <div className="md:col-span-2 space-y-2 text-xs text-muted-foreground leading-relaxed">
              <span className="font-serif font-bold text-sm text-primary block">
                Executive Synthesis (Mistral 7B)
              </span>
              <p>
                Confirmed high-impact ransomware payload. Contains routines disabling system recovery
                by deleting Volume Shadow Copies via vssadmin and registers persistence via HKLM Run keys.
                WinCrypt API calls encrypt documents while secondary threads establish C2 connections to bulletproof infrastructure.
              </p>
              <div className="flex flex-wrap gap-2 pt-1 font-mono text-[11px]">
                <span className="rounded bg-secondary px-2 py-0.5 text-foreground">
                  Entropy: 7.89 (.rdata)
                </span>
                <span className="rounded bg-secondary px-2 py-0.5 text-foreground">
                  VT: 64/72 Detections
                </span>
                <span className="rounded bg-secondary px-2 py-0.5 text-foreground">
                  Family: WannaCrypt
                </span>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-border flex flex-col sm:flex-row items-center justify-between gap-4">
            <span className="text-xs text-muted-foreground">
              Includes full section breakdowns, disassembled imports, IOC tables, and YARA hits.
            </span>
            <Button asChild variant="saffron" size="sm">
              <Link href="/scan/scan-crit-001" className="gap-1.5">
                <span>View full sample report</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>
        </div>
      </div>
    </section>
  )
}
