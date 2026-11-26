import type { Metadata } from "next"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
import { Card } from "@/components/ui/card"
import {
  ShieldCheck,
  User,
  Layers,
  AlertTriangle,
  Compass,
  Globe,
  Github,
  Linkedin,
  ExternalLink,
} from "lucide-react"

export const metadata: Metadata = {
  title: "About the Project & Limitations — Hind Imperium",
  description:
    "The mission behind Hind Imperium, student developer story, technical stack, analysis limitations, and roadmap.",
}

export default function AboutPage() {
  const githubUrl = process.env.NEXT_PUBLIC_GITHUB_URL
  const linkedinUrl = process.env.NEXT_PUBLIC_LINKEDIN_URL

  const techStack = [
    { category: "Frontend", items: ["Next.js 14 (App Router)", "TypeScript (Strict)", "Tailwind CSS", "shadcn/ui", "Recharts", "Framer Motion"] },
    { category: "Backend Engine", items: ["Python 3.11", "FastAPI", "Celery", "Redis", "SQLAlchemy 2", "Alembic", "PostgreSQL 16"] },
    { category: "Static Disassembly", items: ["pefile", "yara-python", "python-magic", "hashlib", "Regex IOC Extractors"] },
    { category: "Local AI & Infra", items: ["Ollama (Mistral 7B)", "Docker Compose", "Oracle Cloud Infrastructure Free Tier"] },
  ]

  const roadmapItems = [
    { title: "Automated YARA Rule Updates", status: "In Progress", desc: "Periodic synchronization with open-source threat feeds (YARA-Rules, Florian Roth's signatures)." },
    { title: "Advanced PDF/Office Macro Parsing", status: "Planned", desc: "Static inspection of VBA macro streams, OLE objects, and suspicious JavaScript in PDF streams." },
    { title: "Expanded Community Intel Feeds", status: "Planned", desc: "Optional connectors for URLhaus, ThreatFox, and AlienVault OTX without breaking offline privacy." },
    { title: "Interactive Graph Visualization", status: "Planned", desc: "Interactive force-directed graph illustrating relationships between IPs, domains, and extracted hashes." },
  ]

  return (
    <div className="container py-8 max-w-5xl space-y-12">
      <Breadcrumbs items={[{ label: "About" }]} />

      {/* Header */}
      <div className="border-b border-border pb-6 space-y-2">
        <span className="text-xs font-bold uppercase tracking-wider text-accent">
          Project Background
        </span>
        <h1 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
          About Hind Imperium
        </h1>
        <p className="text-sm text-muted-foreground max-w-2xl leading-relaxed">
          An open-source malware analysis platform built to bring rapid, private static disassembly and local AI synthesis to analysts everywhere.
        </p>
      </div>

      {/* 1. Mission */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-accent" />
          <span>Our Mission</span>
        </h2>
        <Card className="p-6">
          <p className="text-xs sm:text-sm text-foreground leading-relaxed">
            Incident responders and independent security researchers often face a dilemma:
            submitting sensitive enterprise binaries or novel samples to public multi-scanner clouds can leak confidential code, proprietary data, or compromise investigative confidentiality.
          </p>
          <p className="text-xs sm:text-sm text-muted-foreground leading-relaxed mt-2.5">
            <strong>Hind Imperium</strong> was created to deliver ANY.RUN and VirusTotal-style clarity while remaining entirely self-hosted, deterministic, and privacy-preserving. Payloads are disassembled strictly in isolated memory and summarized by local offline models.
          </p>
        </Card>
      </section>

      {/* 2. Project Story */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <User className="h-5 w-5 text-primary" />
          <span>The Project Story</span>
        </h2>
        <Card className="p-6 space-y-3 text-xs sm:text-sm text-muted-foreground leading-relaxed">
          <p>
            Hind Imperium was architected and developed by a cybersecurity student passionate about defensive engineering, reverse engineering, and threat intelligence.
          </p>
          <p>
            Frustrated by heavy, expensive commercial sandboxes with complex setups, the objective was to craft a lightweight yet rigorous platform that can be deployed on a single modest server (such as Oracle Cloud Free Tier) using Docker Compose, combining modern web interfaces with Python’s battle-tested static analysis ecosystem.
          </p>
        </Card>
      </section>

      {/* 3. Tech Stack */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Layers className="h-5 w-5 text-primary" />
          <span>Technical Architecture</span>
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {techStack.map((stack, idx) => (
            <Card key={idx} className="p-5 space-y-2.5">
              <h3 className="font-serif font-bold text-sm text-primary">{stack.category}</h3>
              <div className="flex flex-wrap gap-1.5">
                {stack.items.map((item) => (
                  <span
                    key={item}
                    className="rounded-md border border-border bg-secondary px-2.5 py-1 text-xs font-mono text-foreground"
                  >
                    {item}
                  </span>
                ))}
              </div>
            </Card>
          ))}
        </div>
      </section>

      {/* 4. Limitations */}
      <section id="limitations" className="space-y-3 scroll-mt-20">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <AlertTriangle className="h-5 w-5 text-red-600" />
          <span>Platform Boundaries & Limitations</span>
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <Card className="p-5 border-amber-200 bg-amber-50/50 space-y-1.5">
            <h3 className="font-serif font-bold text-sm text-amber-950">Lookup Miss ≠ Proof of Safety</h3>
            <p className="text-xs text-amber-900 leading-relaxed">
              If VirusTotal or MalwareBazaar report a hash as &ldquo;not found&rdquo;, this indicates absence of prior public sightings, not benign status. Novel ransomware, targeted APT implants, and newly compiled samples always initially lack telemetry.
            </p>
          </Card>

          <Card className="p-5 border-amber-200 bg-amber-50/50 space-y-1.5">
            <h3 className="font-serif font-bold text-sm text-amber-950">Deterministic Static Only</h3>
            <p className="text-xs text-amber-900 leading-relaxed">
              Hind Imperium intentionally avoids executing payloads. Multi-stage stagers requiring interactive C2 responses, evasion sleep loops, or hypervisor memory injection must be verified using dedicated dynamic VMs.
            </p>
          </Card>
        </div>
      </section>

      {/* 5. Roadmap */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Compass className="h-5 w-5 text-accent" />
          <span>Roadmap & Future Modules</span>
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {roadmapItems.map((item, idx) => (
            <Card key={idx} className="p-5 space-y-1.5">
              <div className="flex items-center justify-between">
                <h3 className="font-serif font-bold text-sm text-primary">{item.title}</h3>
                <span className="rounded bg-accent/10 border border-accent/20 px-2 py-0.5 text-[10px] font-semibold text-accent">
                  {item.status}
                </span>
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">{item.desc}</p>
            </Card>
          ))}
        </div>
      </section>

      {/* 6. Credits & Developer Links */}
      <section className="space-y-3">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Globe className="h-5 w-5 text-primary" />
          <span>Intelligence Credits & Contact</span>
        </h2>
        <Card className="p-6 space-y-4">
          <p className="text-xs text-muted-foreground leading-relaxed">
            Special thanks to the teams and open communities at <strong>VirusTotal (Google)</strong> and <strong>abuse.ch MalwareBazaar</strong> for maintaining public security interfaces that enable non-intrusive hash verification for researchers worldwide.
          </p>

          {(githubUrl || linkedinUrl) && (
            <div className="pt-2 border-t border-border flex flex-wrap items-center gap-4 text-xs">
              {githubUrl && (
                <a
                  href={githubUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 font-medium text-foreground hover:bg-secondary transition-colors"
                >
                  <Github className="h-4 w-4" />
                  <span>GitHub Repository</span>
                  <ExternalLink className="h-3 w-3 text-muted-foreground" />
                </a>
              )}

              {linkedinUrl && (
                <a
                  href={linkedinUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-1.5 rounded-lg border border-border bg-card px-3 py-1.5 font-medium text-foreground hover:bg-secondary transition-colors"
                >
                  <Linkedin className="h-4 w-4 text-blue-600" />
                  <span>Developer LinkedIn</span>
                  <ExternalLink className="h-3 w-3 text-muted-foreground" />
                </a>
              )}
            </div>
          )}
        </Card>
      </section>
    </div>
  )
}
