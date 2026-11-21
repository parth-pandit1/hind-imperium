import Link from "next/link"
import { Shield } from "lucide-react"

export function Footer() {
  return (
    <footer className="w-full border-t border-border/50 bg-background/50 py-8 text-xs text-muted-foreground backdrop-blur-sm">
      <div className="container flex flex-col items-center justify-between gap-4 px-4 sm:flex-row sm:px-8">
        <div className="flex items-center space-x-2">
          <Shield className="h-4 w-4 text-cyan-500" />
          <span>
            Hind Imperium — Open-Source Malware Analysis & Threat Intelligence
          </span>
        </div>

        <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2">
          <Link href="/about" className="hover:text-foreground transition-colors">
            Methodology & Scoring
          </Link>
          <Link href="/history" className="hover:text-foreground transition-colors">
            Scan History
          </Link>
          <span className="text-muted-foreground/60">
            Powered by VirusTotal & abuse.ch
          </span>
        </div>

        <div className="text-center sm:text-right">
          <p className="text-[11px] text-muted-foreground/80">
            Files are analyzed in memory isolation and auto-deleted in 24 hours.
          </p>
        </div>
      </div>
    </footer>
  )
}
