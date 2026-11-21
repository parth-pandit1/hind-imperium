import { ShieldAlert, Zap, Terminal } from "lucide-react"

export function Hero() {
  return (
    <section className="relative overflow-hidden pt-12 pb-8 md:pt-16 md:pb-12 text-center">
      {/* Subtle background glow */}
      <div className="pointer-events-none absolute left-1/2 top-0 -translate-x-1/2 -translate-y-1/2 h-[350px] w-[600px] rounded-full bg-cyan-500/10 blur-[120px] dark:bg-cyan-500/15" />

      <div className="container relative z-10 mx-auto px-4 max-w-4xl space-y-4">
        <div className="inline-flex items-center space-x-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-400 backdrop-blur-md">
          <Zap className="h-3.5 w-3.5 animate-pulse" />
          <span>Next-Gen Static Threat Assessment</span>
        </div>

        <h1 className="text-4xl font-extrabold tracking-tight sm:text-5xl md:text-6xl text-foreground">
          Autonomous Malware Analysis &{" "}
          <span className="bg-gradient-to-r from-cyan-400 via-teal-300 to-blue-500 bg-clip-text text-transparent">
            Threat Intelligence
          </span>
        </h1>

        <p className="mx-auto max-w-2xl text-base text-muted-foreground sm:text-lg">
          Dissect suspicious binaries, extract IOCs, inspect PE headers, compute section entropy,
          and correlate threat telemetry with local AI reporting.
        </p>

        <div className="flex flex-wrap items-center justify-center gap-3 pt-2 text-xs font-mono text-muted-foreground/80">
          <span className="flex items-center gap-1.5 rounded border border-border/60 bg-muted/40 px-2 py-0.5">
            <Terminal className="h-3 w-3 text-cyan-400" />
            Static Only
          </span>
          <span className="flex items-center gap-1.5 rounded border border-border/60 bg-muted/40 px-2 py-0.5">
            <ShieldAlert className="h-3 w-3 text-emerald-400" />
            Zero-Execution Sandbox
          </span>
          <span className="rounded border border-border/60 bg-muted/40 px-2 py-0.5">
            Max 32 MB
          </span>
        </div>
      </div>
    </section>
  )
}
