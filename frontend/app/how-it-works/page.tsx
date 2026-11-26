import type { Metadata } from "next"
import { Breadcrumbs } from "@/components/shared/Breadcrumbs"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import {
  Binary,
  UploadCloud,
  Cpu,
  Terminal,
  Activity,
  Hash,
  Globe,
  Bot,
  AlertTriangle,
  ShieldCheck,
  CheckCircle2,
} from "lucide-react"

export const metadata: Metadata = {
  title: "How It Works & Threat Scoring Methodology — Hind Imperium",
  description:
    "Learn about our multi-stage static analysis pipeline, normalized threat scoring formula (0-100), and AI synthesis architecture.",
}

export default function HowItWorksPage() {
  const pipelineStages = [
    { num: "1", title: "Ingestion & Quarantine", desc: "Random UUID naming & isolated memory storage" },
    { num: "2", title: "Cryptographic Hashes", desc: "MD5, SHA1, and SHA256 computation" },
    { num: "3", title: "Magic & PE Headers", desc: "MIME verification & section table extraction" },
    { num: "4", title: "Shannon Entropy", desc: "Detection of packing, encryption & crypters" },
    { num: "5", title: "Strings & YARA", desc: "Pattern scanning & malware family signatures" },
    { num: "6", title: "IOC Compilation", desc: "Extraction and defanging of IPs, URLs, domains" },
    { num: "7", title: "Threat Intel Query", desc: "Hash-only lookup on VirusTotal & MalwareBazaar" },
    { num: "8", title: "Local AI Synthesis", desc: "Mistral-7B reasoning & defensive remediation" },
  ]

  const modules = [
    {
      icon: Hash,
      name: "Hashing & Filetype Detection",
      detail:
        "Computes MD5, SHA1, and SHA256 digests. Uses libmagic / python-magic to verify true file formats independently of deceptive file extensions.",
    },
    {
      icon: Cpu,
      name: "PE Dissection Engine",
      detail:
        "Parses Windows Portable Executables using pefile. Evaluates compile timestamps, directory headers, imported APIs (flagging injection/evasion routines), and structural anomalies.",
    },
    {
      icon: Activity,
      name: "Shannon Entropy Calculation",
      detail:
        "Calculates byte frequency entropy (0.00 – 8.00) across individual sections. High entropy (> 7.00) flags packing, obfuscators, or encrypted payloads.",
    },
    {
      icon: Terminal,
      name: "String Extractor & IOC Parser",
      detail:
        "Extracts printable ASCII and UTF-16 strings. Employs tuned regex patterns to isolate IPv4 addresses, domains, URLs, onion C2 links, email addresses, and persistence registry keys.",
    },
    {
      icon: Binary,
      name: "YARA Rule Scanning",
      detail:
        "Matches compiled binary patterns against curated detection signatures for ransomware variants, cryptominers, RATs, and offensive framework stagers.",
    },
    {
      icon: Globe,
      name: "External Threat Intelligence",
      detail:
        "Queries VirusTotal v3 and abuse.ch MalwareBazaar by SHA256 only. Never uploads binaries. Results are cached in Redis for 24 hours to enforce rate limits.",
    },
  ]

  const scoringFactors = [
    {
      factor: "YARA Rule Matches",
      max: "30 pts",
      trigger: "Signature matches from curated ransomware, loader, or spyware rule databases.",
    },
    {
      factor: "Section Entropy Obfuscation",
      max: "20 pts",
      trigger: "Section entropy exceeding 7.00/8.00, or zero raw size with large virtual reservations (UPX/crypters).",
    },
    {
      factor: "Suspicious API Imports",
      max: "20 pts",
      trigger: "Imports APIs associated with process injection, hollowing, or encryption (VirtualAllocEx, CryptEncrypt, CreateRemoteThread).",
    },
    {
      factor: "Threat Intelligence Consensus",
      max: "20 pts",
      trigger: "Positive detection ratio on VirusTotal or verified signature on MalwareBazaar.",
    },
    {
      factor: "Suspicious Commands & Indicators",
      max: "10 pts",
      trigger: "Extracted command lines executing vssadmin shadow copy deletion, bcdedit alterations, or onion C2s.",
    },
  ]

  return (
    <div className="container py-8 max-w-5xl space-y-12">
      <Breadcrumbs items={[{ label: "How It Works" }]} />

      {/* Header */}
      <div className="border-b border-border pb-6 space-y-2">
        <span className="text-xs font-bold uppercase tracking-wider text-accent">
          Architecture & Methodology
        </span>
        <h1 className="font-serif text-3xl sm:text-4xl font-bold text-primary">
          How Hind Imperium Inspects Payloads
        </h1>
        <p className="text-sm text-muted-foreground max-w-2xl leading-relaxed">
          A transparent look at our deterministic static inspection pipeline, heuristic threat scoring formula, and local AI reasoning.
        </p>
      </div>

      {/* 1. Horizontal Pipeline Timeline */}
      <section className="space-y-4">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <UploadCloud className="h-5 w-5 text-accent" />
          <span>The 8-Stage Inspection Pipeline</span>
        </h2>
        <p className="text-xs text-muted-foreground leading-relaxed">
          When a sample is ingested, it traverses eight sequential worker tasks in isolated memory before generating the final report.
        </p>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2">
          {pipelineStages.map((stage) => (
            <div
              key={stage.num}
              className="rounded-xl border border-border bg-card p-4 shadow-soft space-y-1"
            >
              <span className="font-serif text-xs font-bold text-accent">
                Stage {stage.num}
              </span>
              <h3 className="font-serif font-bold text-xs text-primary">{stage.title}</h3>
              <p className="text-[11px] text-muted-foreground leading-tight">{stage.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* 2. Analysis Modules Breakdown */}
      <section className="space-y-4 pt-4">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Binary className="h-5 w-5 text-primary" />
          <span>Core Analysis Modules</span>
        </h2>
        <p className="text-xs text-muted-foreground leading-relaxed">
          Each module operates independently, producing structured JSON telemetry consumed by the scoring engine and AI model.
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
          {modules.map((m, idx) => {
            const Icon = m.icon
            return (
              <Card key={idx} className="p-4 space-y-2">
                <div className="flex items-center space-x-2.5">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-secondary text-primary">
                    <Icon className="h-4 w-4" />
                  </div>
                  <h3 className="font-serif font-bold text-sm text-primary">{m.name}</h3>
                </div>
                <p className="text-xs text-muted-foreground leading-relaxed pl-10">
                  {m.detail}
                </p>
              </Card>
            )
          })}
        </div>
      </section>

      {/* 3. Scoring Methodology & Severity Bands */}
      <section id="scoring" className="space-y-4 pt-4 scroll-mt-20">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Activity className="h-5 w-5 text-accent" />
          <span>Threat Scoring Methodology (0–100)</span>
        </h2>
        <p className="text-xs text-muted-foreground leading-relaxed">
          The threat score is calculated by summing points across five static risk categories. Points are capped at 100.
        </p>

        <Card className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Factor</TableHead>
                <TableHead>Max Weight</TableHead>
                <TableHead>Trigger Criteria</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {scoringFactors.map((row, idx) => (
                <TableRow key={idx}>
                  <TableCell className="font-semibold text-xs text-primary">
                    {row.factor}
                  </TableCell>
                  <TableCell className="font-mono text-xs font-bold text-accent">
                    {row.max}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground leading-relaxed">
                    {row.trigger}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>

        {/* Severity Bands Table */}
        <div className="space-y-2 pt-2">
          <h4 className="font-serif text-sm font-bold text-primary">
            Severity Classification Scale
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 text-xs">
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-emerald-800">
              <span className="font-bold block text-sm">Clean</span>
              <span className="font-mono text-xs">0 – 9 pts</span>
              <p className="text-[11px] text-emerald-700 mt-1">Benign documents, standard tools, normal entropy.</p>
            </div>
            <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-blue-800">
              <span className="font-bold block text-sm">Low</span>
              <span className="font-mono text-xs">10 – 29 pts</span>
              <p className="text-[11px] text-blue-700 mt-1">Minor anomalies, unsigned binary, or unknown telemetry.</p>
            </div>
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-amber-900">
              <span className="font-bold block text-sm">Medium</span>
              <span className="font-mono text-xs">30 – 54 pts</span>
              <p className="text-[11px] text-amber-800 mt-1">Packed with UPX, compressed code, or suspicious imports.</p>
            </div>
            <div className="rounded-lg border border-orange-200 bg-orange-50 p-3 text-orange-900">
              <span className="font-bold block text-sm">High</span>
              <span className="font-mono text-xs">55 – 79 pts</span>
              <p className="text-[11px] text-orange-800 mt-1">Multiple suspicious APIs, elevated entropy, YARA matches.</p>
            </div>
            <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-red-900">
              <span className="font-bold block text-sm">Critical</span>
              <span className="font-mono text-xs">80 – 100 pts</span>
              <p className="text-[11px] text-red-800 mt-1">Confirmed ransomware, C2 beacons, shadow deletions, high VT consensus.</p>
            </div>
          </div>
        </div>
      </section>

      {/* 4. Threat Intelligence Sources */}
      <section className="space-y-4 pt-4">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Globe className="h-5 w-5 text-primary" />
          <span>Threat Intelligence Sources</span>
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <Card className="p-5 space-y-2">
            <h3 className="font-serif font-bold text-sm text-primary">VirusTotal Public API v3</h3>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Provides multi-engine detection ratios and threat family labels based strictly on SHA256 lookups.
              Governed by a token-bucket rate limiter enforcing the 4 requests/minute free-tier quota.
            </p>
          </Card>
          <Card className="p-5 space-y-2">
            <h3 className="font-serif font-bold text-sm text-primary">abuse.ch MalwareBazaar</h3>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Community-driven repository contributing verified malware signatures, campaign tags, first-seen dates,
              and known distribution mechanisms for active threats.
            </p>
          </Card>
        </div>
      </section>

      {/* 5. How AI Explanation Works and Limits */}
      <section className="space-y-4 pt-4">
        <h2 className="font-serif text-xl font-bold text-primary flex items-center gap-2">
          <Bot className="h-5 w-5 text-accent" />
          <span>Local AI Synthesis & Model Boundaries</span>
        </h2>
        <Card className="p-6 space-y-3">
          <p className="text-xs text-foreground leading-relaxed">
            Hind Imperium uses an instance of <strong>Mistral 7B</strong> running locally via Ollama.
            Instead of exposing files to external third-party cloud AI APIs, the structured static telemetry
            (PE imports, YARA hits, entropy values, and strings) is injected into an offline prompt template.
          </p>
          <div className="rounded-lg bg-background-cream p-3 border border-border text-xs text-muted-foreground space-y-1.5">
            <span className="font-bold text-primary block">AI Verification Notice:</span>
            <p className="leading-relaxed">
              Large language models can occasionally hallucinate family attributions or misinterpret novel obfuscation patterns.
              The AI assessment is designed as an assistant for rapid triage — analysts must always corroborate findings with the raw static indicators provided in the report tabs.
            </p>
          </div>
        </Card>
      </section>
    </div>
  )
}
