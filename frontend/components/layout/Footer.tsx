import Link from "next/link"
import { Logo } from "./Logo"
import { Shield } from "lucide-react"

export function Footer() {
  return (
    <footer className="w-full border-t border-border bg-background-cream py-12 text-xs text-muted-foreground">
      <div className="container space-y-8">
        <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
          {/* Brand Column */}
          <div className="space-y-3 md:col-span-1">
            <Logo />
            <p className="text-xs text-muted-foreground leading-relaxed">
              Malware analysis and threat intelligence. Static binary dissection and local AI triage for security practitioners.
            </p>
          </div>

          {/* Product Links */}
          <div className="space-y-2">
            <h4 className="font-serif text-xs font-bold uppercase tracking-wider text-primary">
              Product
            </h4>
            <ul className="space-y-1.5">
              <li>
                <Link href="/analyze" className="hover:text-accent transition-colors">
                  Analyze Sample
                </Link>
              </li>
              <li>
                <Link href="/history" className="hover:text-accent transition-colors">
                  Telemetry History
                </Link>
              </li>
              <li>
                <Link href="/scan/scan-crit-001" className="hover:text-accent transition-colors">
                  Sample Report
                </Link>
              </li>
            </ul>
          </div>

          {/* Learn Links */}
          <div className="space-y-2">
            <h4 className="font-serif text-xs font-bold uppercase tracking-wider text-primary">
              Learn
            </h4>
            <ul className="space-y-1.5">
              <li>
                <Link href="/how-it-works" className="hover:text-accent transition-colors">
                  How It Works
                </Link>
              </li>
              <li>
                <Link href="/how-it-works#scoring" className="hover:text-accent transition-colors">
                  Scoring Methodology
                </Link>
              </li>
              <li>
                <Link href="/about" className="hover:text-accent transition-colors">
                  Project Story & Tech
                </Link>
              </li>
            </ul>
          </div>

          {/* Legal & Safety */}
          <div className="space-y-2">
            <h4 className="font-serif text-xs font-bold uppercase tracking-wider text-primary">
              Legal & Safety
            </h4>
            <ul className="space-y-1.5">
              <li>
                <Link href="/privacy" className="hover:text-accent transition-colors">
                  Privacy Policy & Retention
                </Link>
              </li>
              <li>
                <Link href="/privacy#responsible-use" className="hover:text-accent transition-colors">
                  Responsible Use Guidelines
                </Link>
              </li>
              <li>
                <Link href="/about#limitations" className="hover:text-accent transition-colors">
                  Analysis Limitations
                </Link>
              </li>
            </ul>
          </div>
        </div>

        {/* Bottom Credits & Disclaimer */}
        <div className="border-t border-border pt-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-[11px]">
          <div className="flex items-center space-x-2">
            <Shield className="h-3.5 w-3.5 text-accent" />
            <span>
              Threat intelligence enriched via VirusTotal and abuse.ch MalwareBazaar public APIs.
            </span>
          </div>

          <p className="text-center sm:text-right">
            Files are strictly parsed in memory, never executed, and automatically deleted after 24 hours.
          </p>
        </div>
      </div>
    </footer>
  )
}
