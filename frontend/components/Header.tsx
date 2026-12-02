import { ExternalLink, Shield } from "lucide-react"

const PORTFOLIO_URL = "https://parth-portfolio-peach.vercel.app/"

export function Header() {
  return (
    <header className="sticky top-0 z-30 border-b border-cyan-500/15 bg-slate-950/85 backdrop-blur-md print:static print:border-slate-300 print:bg-white">
      <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-cyan-400/35 bg-cyan-500/10 text-cyan-300 shadow-[0_0_20px_rgba(34,211,238,0.2)] print:border-slate-300 print:bg-slate-100 print:text-slate-900">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-base font-bold tracking-tight text-slate-100 sm:text-lg print-text-dark">
                Hind Imperium
              </span>
              <span className="hidden rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-cyan-300 sm:inline-block print:hidden">
                Stateless SOC
              </span>
            </div>
            <p className="truncate text-[11px] text-slate-400 print:text-slate-600">
              Real-time threat intelligence &amp; static binary triage
            </p>
          </div>
        </div>

        <a
          href={PORTFOLIO_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-cyan-400/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-200 transition-colors hover:border-cyan-400/60 hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 print:hidden"
        >
          <span>Developer</span>
          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
        </a>
      </div>
    </header>
  )
}
