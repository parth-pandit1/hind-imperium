import type { Metadata } from "next"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Lock, Clock, ShieldCheck, EyeOff, Globe, Scale } from "lucide-react"

export const metadata: Metadata = {
  title: "Privacy Policy & Responsible Use — Hind Imperium",
  description:
    "Data retention terms, zero-execution isolation protocols, hash privacy guarantees, and responsible security research rules.",
}

export default function PrivacyPage() {
  return (
    <div className="container py-8 max-w-4xl space-y-12">
      <Breadcrumbs items={[{ label: "Privacy & Responsible Use" }]} />

      {/* Header */}
      <div className="border-b border-border pb-6 space-y-2">
        <span className="text-xs font-bold uppercase tracking-wider text-accent">
          Legal & Security Boundaries
        </span>
        <h1 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
          Privacy Policy & Responsible Use
        </h1>
        <p className="text-sm text-muted-foreground leading-relaxed">
          How Hind Imperium handles submitted artifacts, retains telemetry, interacts with external services, and enforces safety boundaries.
        </p>
      </div>

      {/* 1. What is Stored and Retention */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Clock className="h-5 w-5 text-accent" />
          <span>Data Storage & 24-Hour Automated Purge</span>
        </h2>
        <Card className="p-6 space-y-3 text-xs sm:text-sm text-muted-foreground leading-relaxed">
          <p>
            When a file sample is uploaded for analysis, it is stored in a designated isolated directory with a cryptographically randomized UUID filename. The original filename is preserved in database metadata only for reporting clarity.
          </p>
          <div className="rounded-lg bg-background-cream p-3 border border-border text-xs text-foreground font-medium">
            <strong>24-Hour Purge Guarantee:</strong> An automated background sweep service inspects file modification timestamps and permanently unlinks all binary payloads older than 24 hours. No archives or backups of uploaded files are retained.
          </div>
        </Card>
      </section>

      {/* 2. Hash-Only Lookups */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <EyeOff className="h-5 w-5 text-primary" />
          <span>Hash-Only External Lookups</span>
        </h2>
        <Card className="p-6 text-xs sm:text-sm text-muted-foreground leading-relaxed space-y-2">
          <p>
            By strict architectural design, Hind Imperium <strong>never uploads file payloads</strong> to VirusTotal, MalwareBazaar, or any cloud API.
          </p>
          <p>
            Only computed cryptographic digests (SHA256) are transmitted to external services to request historical detection telemetry. Your proprietary files, internal build scripts, and confidential documents remain completely within your self-hosted boundary.
          </p>
        </Card>
      </section>

      {/* 3. Zero-Execution Isolation */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-emerald-700" />
          <span>Zero-Execution Memory Isolation</span>
        </h2>
        <Card className="p-6 text-xs sm:text-sm text-muted-foreground leading-relaxed space-y-2">
          <p>
            Hind Imperium is a static analysis engine. At no point are submitted executables launched, simulated in hypervisors, or executed on the host operating system.
          </p>
          <p>
            Parsing libraries (such as pefile, libmagic, and YARA) evaluate raw byte sequences in memory. The storage directory is mounted with <code className="bg-secondary px-1.5 py-0.5 rounded font-mono text-xs text-foreground">noexec</code> permissions in Docker production environments to prevent accidental execution.
          </p>
        </Card>
      </section>

      {/* 4. Third-Party Services */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Globe className="h-5 w-5 text-primary" />
          <span>Third-Party Intelligence Providers</span>
        </h2>
        <Card className="p-6 text-xs sm:text-sm text-muted-foreground leading-relaxed space-y-2">
          <p>
            External intelligence queries are subject to the terms and privacy practices of the respective providers:
          </p>
          <ul className="list-disc pl-5 space-y-1">
            <li><strong>VirusTotal:</strong> Governed by Google/VirusTotal Terms of Service for public API lookups.</li>
            <li><strong>MalwareBazaar:</strong> Governed by abuse.ch data-sharing policies.</li>
          </ul>
          <p className="pt-1">
            Both integrations can be entirely disabled in the backend environment configuration (<code className="bg-secondary px-1.5 py-0.5 rounded font-mono text-xs text-foreground">.env</code>) if operating in strictly air-gapped environments.
          </p>
        </Card>
      </section>

      {/* 5. Responsible-Use Rules */}
      <section id="responsible-use" className="space-y-3 scroll-mt-20">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Scale className="h-5 w-5 text-accent" />
          <span>Responsible Use & Code of Conduct</span>
        </h2>
        <Card className="p-6 text-xs sm:text-sm text-muted-foreground leading-relaxed space-y-3">
          <p>
            Hind Imperium is engineered exclusively for authorized defensive purposes:
          </p>
          <ul className="list-disc pl-5 space-y-1.5 text-foreground">
            <li>Analyzing suspicious files encountered during security operations and incident response.</li>
            <li>Academic study, malware research, and threat signature development.</li>
            <li>Validating your organization&apos;s own software and build artifacts.</li>
          </ul>
          <p>
            Users are strictly prohibited from utilizing this platform to facilitate unauthorized network intrusion, reverse engineer software in violation of applicable laws, or optimize malware evasion against defensive controls.
          </p>
        </Card>
      </section>
    </div>
  )
}
