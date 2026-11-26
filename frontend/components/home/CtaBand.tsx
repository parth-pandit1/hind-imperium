import Link from "next/link"
import { Button } from "@/components/ui/button"
import { ArrowRight, Shield } from "lucide-react"

export function CtaBand() {
  return (
    <section className="py-20 bg-primary text-primary-foreground">
      <div className="container max-w-4xl text-center space-y-6">
        <div className="inline-flex items-center space-x-2 rounded-full bg-white/10 px-3.5 py-1 text-xs text-white/90">
          <Shield className="h-3.5 w-3.5 text-accent" />
          <span>Self-Hosted & Fully Open Source</span>
        </div>

        <h2 className="font-serif text-3xl sm:text-4xl md:text-5xl font-bold text-white tracking-tight">
          Ready to inspect your suspicious files?
        </h2>

        <p className="text-sm sm:text-base text-white/80 max-w-xl mx-auto leading-relaxed">
          Submit any executable, document, or script for instant deterministic triage and AI explanation.
        </p>

        <div className="pt-2 flex flex-wrap items-center justify-center gap-3">
          <Button asChild variant="saffron" size="lg" className="shadow-soft-md">
            <Link href="/analyze" className="gap-2">
              <span>Start Analyzing Now</span>
              <ArrowRight className="h-4 w-4" />
            </Link>
          </Button>

          <Button asChild variant="outline" size="lg" className="border-white/20 bg-white/10 text-white hover:bg-white/20">
            <Link href="/how-it-works">
              Read Methodology
            </Link>
          </Button>
        </div>
      </div>
    </section>
  )
}
