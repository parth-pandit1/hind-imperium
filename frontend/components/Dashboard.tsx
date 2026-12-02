"use client"

import * as React from "react"
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileText,
  Info,
  Printer,
  RotateCcw,
  ShieldAlert,
  UploadCloud,
} from "lucide-react"
import {
  IocPieChart,
  ScoreBreakdownChart,
  SectionEntropyChart,
  VirusTotalDonut,
} from "@/components/Charts"
import { ScoreGauge } from "@/components/ScoreGauge"
import {
  AnalysisResult,
  IocSummary,
  PartialStreamState,
  StageState,
} from "@/lib/types"
import {
  buildCopySummary,
  defang,
  formatBytes,
  getSeverityColor,
} from "@/lib/utils"

interface DashboardProps {
  streamState: PartialStreamState
  stages: StageState[]
  isStreaming: boolean
  onReset: () => void
  onSwitchToFileUpload: () => void
}

const IOC_GROUP_META: Array<{ key: keyof Omit<IocSummary, "counts" | "total">; label: string; defangValue?: boolean }> = [
  { key: "urls", label: "URLs", defangValue: true },
  { key: "ips", label: "IPv4 Addresses", defangValue: true },
  { key: "domains", label: "Domains", defangValue: true },
  { key: "emails", label: "Emails", defangValue: true },
  { key: "registry_keys", label: "Registry Keys" },
  { key: "file_paths", label: "File Paths" },
]

function SkeletonCard({ title }: { title: string }) {
  return (
    <div className="glass-card rounded-2xl p-5 space-y-3 animate-pulse motion-reduce:animate-none">
      <div className="h-3 w-32 rounded bg-slate-700/70" aria-label={`Loading ${title}`} />
      <div className="h-20 w-full rounded-xl bg-slate-800/70" />
    </div>
  )
}

function CopyTextButton({
  value,
  label,
  textLabel = "Copy",
}: {
  value: string
  label: string
  textLabel?: string
}) {
  const [copied, setCopied] = React.useState(false)

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
    } catch {
      // clipboard permission blocked
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={`Copy ${label}`}
      className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700/80 bg-slate-900/70 px-2 py-0.5 font-mono text-[10px] text-slate-300 transition-colors hover:border-cyan-400/50 hover:text-cyan-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 print:hidden"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
          <span>Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3" aria-hidden="true" />
          <span>{textLabel}</span>
        </>
      )}
    </button>
  )
}

export function Dashboard({
  streamState,
  stages,
  isStreaming,
  onReset,
  onSwitchToFileUpload,
}: DashboardProps) {
  const [summaryCopied, setSummaryCopied] = React.useState(false)

  const result: AnalysisResult | undefined = streamState.result
  const activeType = result?.scan_type ?? streamState.scanType
  const isNetworkIndicator =
    activeType === "url" || activeType === "domain" || activeType === "ip"
  const indicator = result?.indicator ?? streamState.indicator
  const wasCleaned = result?.was_cleaned ?? streamState.wasCleaned
  const hashes = result?.hashes ?? streamState.hashes
  const file = result?.file ?? streamState.file
  const pe = result?.pe !== undefined ? result.pe : streamState.pe
  const entropy = result?.entropy !== undefined ? result.entropy : streamState.entropy
  const iocs = result?.iocs ?? streamState.iocs
  const yara = result?.yara ?? streamState.yara
  const virustotal = result?.virustotal ?? streamState.virustotal
  const malwarebazaar = result?.malwarebazaar ?? streamState.malwarebazaar
  const urlhaus = result?.urlhaus ?? streamState.urlhaus

  const stageStatus = (name: StageState["name"]) =>
    stages.find((s) => s.name === name)?.status ?? "pending"

  const familyTags: string[] = []
  if (virustotal?.threat_label) familyTags.push(virustotal.threat_label)
  if (malwarebazaar?.signature && !familyTags.includes(malwarebazaar.signature)) {
    familyTags.push(malwarebazaar.signature)
  }
  if (urlhaus?.listed && urlhaus.threat && !familyTags.includes(urlhaus.threat)) {
    familyTags.push(urlhaus.threat)
  }
  pe?.packer_hints?.forEach((hint) => {
    if (!familyTags.includes(hint)) familyTags.push(hint)
  })

  const showHashNotFound =
    !isStreaming &&
    result?.scan_type === "hash" &&
    result.virustotal.status !== "ok" &&
    result.malwarebazaar.status !== "ok" &&
    result.virustotal.status !== "quota_reached" &&
    result.virustotal.status !== "error"

  const showIndicatorNotFound =
    !isStreaming &&
    isNetworkIndicator &&
    Boolean(result) &&
    result?.virustotal.status !== "ok" &&
    !result?.urlhaus?.listed &&
    result?.virustotal.status !== "quota_reached" &&
    result?.virustotal.status !== "error" &&
    result?.urlhaus?.status !== "quota_reached" &&
    result?.urlhaus?.status !== "error"

  const vtBehaviorTags = virustotal?.behavior_tags ?? []
  const vtCategories = virustotal?.threat_categories ?? []
  const vtSandboxes = virustotal?.sandbox_verdicts ?? []
  const vtCrowdsourcedYara = virustotal?.crowdsourced_yara ?? []
  const vtDetails = virustotal?.details
  const hasIndicatorDetailFields = Boolean(
    vtDetails &&
      (vtDetails.final_url ||
        vtDetails.title ||
        vtDetails.http_status != null ||
        vtDetails.registrar ||
        vtDetails.creation_date ||
        (vtDetails.dns_records && vtDetails.dns_records.length > 0) ||
        vtDetails.asn != null ||
        vtDetails.as_owner ||
        vtDetails.country ||
        vtDetails.network)
  )
  const vtLink = virustotal?.vt_link
  const showBehaviorCard =
    Boolean(vtLink) ||
    vtBehaviorTags.length > 0 ||
    vtCategories.length > 0 ||
    vtSandboxes.length > 0 ||
    vtCrowdsourcedYara.length > 0

  const handleCopySummary = async () => {
    if (!result) return
    try {
      await navigator.clipboard.writeText(buildCopySummary(result))
      setSummaryCopied(true)
      setTimeout(() => setSummaryCopied(false), 1800)
    } catch {
      // ignore clipboard restriction
    }
  }

  return (
    <div className="space-y-5">
      {/* Action Toolbar */}
      {result && (
        <div className="flex flex-wrap items-center justify-between gap-3 print:hidden">
          <p className="font-mono text-xs text-slate-400">
            Scan complete — stateless mode (zero artifacts retained)
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleCopySummary}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-400/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              {summaryCopied ? (
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{summaryCopied ? "Summary Copied" : "Copy summary"}</span>
            </button>

            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-400/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <Printer className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Export report</span>
            </button>

            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>New scan</span>
            </button>
          </div>
        </div>
      )}

      {/* Non-blocking VT Quota Notice */}
      {virustotal?.status === "quota_reached" && (
        <div
          role="status"
          className="flex items-start gap-2.5 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            <strong className="font-semibold">VirusTotal quota reached.</strong>{" "}
            <span>
              {virustotal.message || "Free-tier rate limit reached (4/min, 500/day)."}{" "}
              {isNetworkIndicator
                ? "URLhaus intelligence remains intact."
                : "All local static checks and MalwareBazaar data remain intact."}
            </span>
          </div>
        </div>
      )}

      {/* Hash Not Found Anywhere Callout */}
      {showHashNotFound && (
        <div className="glass-card flex flex-col gap-3 rounded-2xl border border-cyan-500/30 p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="space-y-1 text-xs">
            <p className="font-semibold text-cyan-200 print-text-dark">
              Hash not found in external intelligence feeds
            </p>
            <p className="text-slate-400 print:text-slate-600">
              No public VirusTotal or MalwareBazaar records matched this digest. Unknown hashes are not guaranteed safe — upload the sample for deep local PE, entropy, IOC, and YARA analysis.
            </p>
          </div>
          <button
            type="button"
            onClick={onSwitchToFileUpload}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-bold text-slate-950 transition-colors hover:bg-cyan-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300 print:hidden"
          >
            <UploadCloud className="h-4 w-4" aria-hidden="true" />
            <span>Upload File</span>
          </button>
        </div>
      )}

      {/* URL/Domain/IP Not Found Anywhere Callout */}
      {showIndicatorNotFound && (
        <div className="glass-card rounded-2xl border border-cyan-500/30 p-4 space-y-1 text-xs">
          <p className="font-semibold text-cyan-200 print-text-dark">
            No external intelligence records found for this {activeType.toUpperCase()}
          </p>
          <p className="text-slate-400 print:text-slate-600">
            No known malicious reports matched in VirusTotal or URLhaus. Absence of prior public reports does not guarantee safety — inspect suspicious destinations cautiously in an isolated environment.
          </p>
        </div>
      )}

      {/* Verdict Card + Score Breakdown */}
      {result ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <section className="glass-card rounded-2xl p-5 lg:col-span-5 flex flex-col justify-between gap-4">
            <div className="flex flex-col items-center gap-4 sm:flex-row">
              <ScoreGauge
                score={result.score}
                verdict={result.verdict}
                severity={result.severity}
              />
              <div className="min-w-0 flex-1 space-y-2 text-center sm:text-left">
                <p className="text-xs leading-relaxed text-slate-200 print-text-dark">
                  {result.summary}
                </p>

                {(file?.filename || file?.type || file?.size != null) && (
                  <div className="flex flex-wrap items-center justify-center gap-2 text-[11px] font-mono text-slate-400 sm:justify-start">
                    {file.filename && (
                      <span className="inline-flex items-center gap-1 truncate max-w-full text-slate-200 print-text-dark">
                        <FileText className="h-3 w-3 text-cyan-400" aria-hidden="true" />
                        {file.filename}
                      </span>
                    )}
                    {file.type && <span>• {file.type}</span>}
                    {file.size != null && file.size > 0 && (
                      <span>• {formatBytes(file.size)}</span>
                    )}
                  </div>
                )}

                {familyTags.length > 0 && (
                  <div className="flex flex-wrap justify-center gap-1.5 pt-1 sm:justify-start">
                    {familyTags.map((tag) => (
                      <span
                        key={tag}
                        className="rounded-md border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-cyan-200 print:border-slate-400 print:text-slate-900"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>

          {result.factors.length > 0 && (
            <section className="glass-card rounded-2xl p-5 lg:col-span-7 space-y-2">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                Explainable Score Breakdown
              </h3>
              <ScoreBreakdownChart factors={result.factors} />
            </section>
          )}
        </div>
      ) : (
        isStreaming && <SkeletonCard title="Verdict assessment" />
      )}

      {/* One Compact Hashes Row */}
      {hashes && (hashes.sha256 || hashes.md5 || hashes.sha1) && (
        <section
          aria-label="Cryptographic hashes"
          className="glass-card rounded-2xl px-4 py-3 flex flex-wrap items-center gap-3"
        >
          {hashes.sha256 && (
            <div className="flex min-w-0 items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5">
              <span className="font-mono text-[10px] font-bold uppercase text-cyan-400">SHA256</span>
              <code className="truncate max-w-[180px] sm:max-w-[320px] font-mono text-[11px] text-slate-200 print-text-dark">
                {hashes.sha256}
              </code>
              <CopyTextButton value={hashes.sha256} label="SHA256" />
            </div>
          )}
          {hashes.md5 && (
            <div className="flex min-w-0 items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5">
              <span className="font-mono text-[10px] font-bold uppercase text-cyan-400">MD5</span>
              <code className="truncate max-w-[140px] sm:max-w-[200px] font-mono text-[11px] text-slate-200 print-text-dark">
                {hashes.md5}
              </code>
              <CopyTextButton value={hashes.md5} label="MD5" />
            </div>
          )}
          {hashes.sha1 && (
            <div className="flex min-w-0 items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5">
              <span className="font-mono text-[10px] font-bold uppercase text-cyan-400">SHA1</span>
              <code className="truncate max-w-[150px] sm:max-w-[220px] font-mono text-[11px] text-slate-200 print-text-dark">
                {hashes.sha1}
              </code>
              <CopyTextButton value={hashes.sha1} label="SHA1" />
            </div>
          )}
        </section>
      )}

      {/* Indicator Details Card (URL / Domain / IP — non-clickable indicator display) */}
      {isNetworkIndicator && (indicator || hasIndicatorDetailFields) && (
        <section
          aria-label="Indicator details"
          className="glass-card rounded-2xl p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                Indicator Details
              </h3>
              <span className="rounded border border-cyan-400/40 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-cyan-200">
                {activeType}
              </span>
              {wasCleaned && (
                <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                  cleaned input
                </span>
              )}
            </div>
            {virustotal?.reputation != null && (
              <span
                className={`rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                  virustotal.reputation < 0
                    ? "border-red-500/40 bg-red-500/15 text-red-200"
                    : "border-slate-700 bg-slate-900 text-slate-300"
                }`}
              >
                VT Reputation: {virustotal.reputation}
              </span>
            )}
          </div>

          {indicator && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/80 px-3.5 py-2.5">
              <code className="min-w-0 flex-1 break-all font-mono text-xs text-slate-100 print-text-dark">
                {indicator}
              </code>
              <CopyTextButton
                value={defang(indicator)}
                label="defanged indicator"
                textLabel="Copy defanged"
              />
            </div>
          )}

          {hasIndicatorDetailFields && vtDetails && (
            <div className="space-y-3">
              <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
                {vtDetails.final_url && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 sm:col-span-2 lg:col-span-3 space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="font-mono text-[10px] uppercase text-slate-400">
                        Observed Final URL (Not Linked)
                      </dt>
                      <CopyTextButton
                        value={defang(vtDetails.final_url)}
                        label="defanged final URL"
                        textLabel="Copy defanged"
                      />
                    </div>
                    <dd className="break-all font-mono text-xs text-slate-200 print-text-dark">
                      {vtDetails.final_url}
                    </dd>
                  </div>
                )}
                {vtDetails.title && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">Page Title</dt>
                    <dd className="mt-1 truncate text-xs text-slate-200 print-text-dark">
                      {vtDetails.title}
                    </dd>
                  </div>
                )}
                {vtDetails.http_status != null && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">HTTP Status</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {vtDetails.http_status}
                    </dd>
                  </div>
                )}
                {vtDetails.registrar && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">Registrar</dt>
                    <dd className="mt-1 text-xs text-slate-200 print-text-dark">
                      {vtDetails.registrar}
                    </dd>
                  </div>
                )}
                {vtDetails.creation_date && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">
                      Domain Created
                    </dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {vtDetails.creation_date.slice(0, 10)}
                    </dd>
                  </div>
                )}
                {vtDetails.asn != null && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">ASN</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      AS{vtDetails.asn}
                    </dd>
                  </div>
                )}
                {vtDetails.as_owner && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">AS Owner</dt>
                    <dd className="mt-1 text-xs text-slate-200 print-text-dark">
                      {vtDetails.as_owner}
                    </dd>
                  </div>
                )}
                {vtDetails.country && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">Country</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {vtDetails.country}
                    </dd>
                  </div>
                )}
                {vtDetails.network && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">Network CIDR</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {vtDetails.network}
                    </dd>
                  </div>
                )}
              </dl>

              {vtDetails.dns_records && vtDetails.dns_records.length > 0 && (
                <div className="space-y-1.5">
                  <h4 className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                    Historical DNS Records (Top 5)
                  </h4>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {vtDetails.dns_records.slice(0, 5).map((rec, idx) => (
                      <div
                        key={`${rec.type}-${rec.value}-${idx}`}
                        className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-1.5 font-mono text-[11px]"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-bold text-cyan-300">
                            {rec.type}
                          </span>
                          <span className="truncate text-slate-200 print-text-dark">
                            {rec.value}
                          </span>
                        </div>
                        {rec.ttl != null && (
                          <span className="shrink-0 text-[10px] text-slate-400">
                            TTL {rec.ttl}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Threat Intelligence Cards: VirusTotal & MalwareBazaar / URLhaus */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        {virustotal?.status === "ok" ? (
          <section className="glass-card rounded-2xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                VirusTotal Telemetry
              </h3>
              {virustotal.cached && (
                <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                  24h cache
                </span>
              )}
            </div>

            <VirusTotalDonut vt={virustotal} />

            {virustotal.top_engines && virustotal.top_engines.length > 0 && (
              <div className="space-y-2 pt-1">
                <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Top Detecting Engines (max 8)
                </h4>
                <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                  {virustotal.top_engines.slice(0, 8).map((eng) => (
                    <div
                      key={eng.engine}
                      className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-xs"
                    >
                      <span className="truncate font-medium text-slate-200 print-text-dark">
                        {eng.engine}
                      </span>
                      <span className="truncate max-w-[130px] font-mono text-[11px] font-semibold text-red-400 print:text-red-700">
                        {eng.result}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </section>
        ) : virustotal?.status === "not_found" && !showHashNotFound && !showIndicatorNotFound ? (
          <section className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-3">
            <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
              VirusTotal Telemetry
            </h3>
            <div className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-xs text-slate-300">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
              <span>No VirusTotal record exists yet for this indicator.</span>
            </div>
          </section>
        ) : virustotal?.status === "error" ? (
          <div className="glass-card rounded-2xl border border-red-500/30 p-4 text-xs text-red-300">
            <strong>VirusTotal unavailable:</strong> {virustotal.message || "Lookup failed."}
          </div>
        ) : (
          isStreaming &&
          stageStatus("virustotal") === "running" && <SkeletonCard title="VirusTotal" />
        )}

        {!isNetworkIndicator ? (
          malwarebazaar?.status === "ok" ? (
            <section className="glass-card rounded-2xl p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                  MalwareBazaar Intelligence
                </h3>
                {malwarebazaar.cached && (
                  <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                    24h cache
                  </span>
                )}
              </div>

              <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                {malwarebazaar.signature && (
                  <div className="rounded-xl border border-orange-500/30 bg-orange-500/10 p-3">
                    <dt className="font-mono text-[10px] uppercase text-orange-300">Signature</dt>
                    <dd className="mt-1 font-mono text-sm font-bold text-slate-100 print-text-dark">
                      {malwarebazaar.signature}
                    </dd>
                  </div>
                )}
                {malwarebazaar.first_seen && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">First Seen</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {malwarebazaar.first_seen}
                    </dd>
                  </div>
                )}
                {malwarebazaar.file_type && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">File Type</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {malwarebazaar.file_type}
                    </dd>
                  </div>
                )}
                {malwarebazaar.delivery_method && (
                  <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                    <dt className="font-mono text-[10px] uppercase text-slate-400">Delivery</dt>
                    <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                      {malwarebazaar.delivery_method}
                    </dd>
                  </div>
                )}
              </dl>

              {malwarebazaar.tags && malwarebazaar.tags.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {malwarebazaar.tags.map((tag) => (
                    <span
                      key={tag}
                      className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                    >
                      #{tag}
                    </span>
                  ))}
                </div>
              )}
            </section>
          ) : malwarebazaar?.status === "error" ? (
            <div className="glass-card rounded-2xl border border-red-500/30 p-4 text-xs text-red-300">
              <strong>MalwareBazaar unavailable:</strong>{" "}
              {malwarebazaar.message || "Lookup failed."}
            </div>
          ) : (
            isStreaming &&
            stageStatus("malwarebazaar") === "running" && <SkeletonCard title="MalwareBazaar" />
          )
        ) : urlhaus?.status === "ok" && urlhaus.listed ? (
          <section className="glass-card rounded-2xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                  URLhaus Intelligence
                </h3>
                {urlhaus.cached && (
                  <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                    24h cache
                  </span>
                )}
              </div>
              {urlhaus.urlhaus_link && (
                <a
                  href={urlhaus.urlhaus_link}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-medium text-cyan-200 transition-colors hover:border-cyan-400/70 hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 print:hidden"
                >
                  <span>View on URLhaus</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              )}
            </div>

            <dl className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
              {urlhaus.url_status && (
                <div
                  className={`rounded-xl border p-3 ${
                    urlhaus.url_status.toLowerCase() === "online"
                      ? "border-red-500/40 bg-red-500/10"
                      : "border-slate-800 bg-slate-950/70"
                  }`}
                >
                  <dt className="font-mono text-[10px] uppercase text-slate-400">URL Status</dt>
                  <dd className="mt-1 inline-flex items-center gap-1.5 font-mono text-sm font-bold text-slate-100 print-text-dark uppercase">
                    {urlhaus.url_status.toLowerCase() === "online" ? (
                      <AlertTriangle className="h-3.5 w-3.5 text-red-400" aria-hidden="true" />
                    ) : (
                      <Info className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
                    )}
                    <span>{urlhaus.url_status}</span>
                  </dd>
                </div>
              )}
              {urlhaus.threat && (
                <div className="rounded-xl border border-orange-500/30 bg-orange-500/10 p-3">
                  <dt className="font-mono text-[10px] uppercase text-orange-300">Threat</dt>
                  <dd className="mt-1 font-mono text-sm font-bold text-slate-100 print-text-dark">
                    {urlhaus.threat}
                  </dd>
                </div>
              )}
              {urlhaus.url_count != null && urlhaus.url_count > 0 && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <dt className="font-mono text-[10px] uppercase text-slate-400">
                    Associated URLs
                  </dt>
                  <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                    {urlhaus.url_count}
                  </dd>
                </div>
              )}
              {urlhaus.payload_count != null && urlhaus.payload_count > 0 && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
                  <dt className="font-mono text-[10px] uppercase text-slate-400">
                    Seen Payloads
                  </dt>
                  <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                    {urlhaus.payload_count}
                  </dd>
                </div>
              )}
              {urlhaus.date_added && (
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 sm:col-span-2">
                  <dt className="font-mono text-[10px] uppercase text-slate-400">First Reported</dt>
                  <dd className="mt-1 font-mono text-xs text-slate-200 print-text-dark">
                    {urlhaus.date_added}
                  </dd>
                </div>
              )}
            </dl>

            {urlhaus.blacklists && Object.keys(urlhaus.blacklists).length > 0 && (
              <div className="flex flex-wrap gap-2">
                {Object.entries(urlhaus.blacklists).map(([listName, listStatus]) => (
                  <span
                    key={listName}
                    className="rounded-md border border-slate-700 bg-slate-900/80 px-2.5 py-1 font-mono text-[11px] text-slate-200"
                  >
                    {listName}: <strong>{listStatus}</strong>
                  </span>
                ))}
              </div>
            )}

            {urlhaus.tags && urlhaus.tags.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {urlhaus.tags.map((tag) => (
                  <span
                    key={tag}
                    className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200"
                  >
                    #{tag}
                  </span>
                ))}
              </div>
            )}
          </section>
        ) : urlhaus?.status === "not_found" ? (
          <section className="glass-card rounded-2xl p-5 flex flex-col justify-between gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                URLhaus Intelligence
              </h3>
              {urlhaus.urlhaus_link && (
                <a
                  href={urlhaus.urlhaus_link}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-medium text-cyan-200 transition-colors hover:border-cyan-400/70 hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 print:hidden"
                >
                  <span>View on URLhaus</span>
                  <ExternalLink className="h-3 w-3" aria-hidden="true" />
                </a>
              )}
            </div>
            <div className="flex items-start gap-2.5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5 text-xs text-slate-300">
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <span>Not listed on abuse.ch URLhaus for active malware distribution.</span>
            </div>
          </section>
        ) : urlhaus?.status === "error" || urlhaus?.status === "quota_reached" || urlhaus?.status === "unconfigured" ? (
          <div className="glass-card rounded-2xl border border-amber-500/30 p-4 text-xs text-amber-200">
            <strong>URLhaus notice:</strong> {urlhaus.message || "Lookup unavailable."}
          </div>
        ) : (
          isStreaming &&
          stageStatus("urlhaus") === "running" && <SkeletonCard title="URLhaus" />
        )}
      </div>

      {/* Behavior & Sandbox Card */}
      {showBehaviorCard && (
        <section className="glass-card rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
              Behavior &amp; Sandbox
            </h3>
            {vtLink && (
              <a
                href={vtLink}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/35 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] font-medium text-cyan-200 transition-colors hover:border-cyan-400/70 hover:bg-cyan-500/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 print:hidden"
              >
                <span>View on VirusTotal</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            )}
          </div>

          {(vtCategories.length > 0 ||
            vtBehaviorTags.length > 0 ||
            vtSandboxes.length > 0 ||
            vtCrowdsourcedYara.length > 0) && (
            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {(vtCategories.length > 0 || vtBehaviorTags.length > 0) && (
              <div className="space-y-2.5">
                {vtCategories.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Threat Categories
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {vtCategories.map((cat) => (
                        <span
                          key={cat}
                          className="rounded-md border border-orange-500/35 bg-orange-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-orange-200 print:text-slate-900"
                        >
                          {cat}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {vtBehaviorTags.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Behavior Tags
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {vtBehaviorTags.map((tag) => (
                        <span
                          key={tag}
                          className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-200 print:text-slate-900"
                        >
                          {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}

            {(vtSandboxes.length > 0 || vtCrowdsourcedYara.length > 0) && (
              <div className="space-y-2.5">
                {vtSandboxes.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Sandbox Verdicts
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {vtSandboxes.map((sb) => {
                        const cat = sb.category.toLowerCase()
                        const isMal = cat === "malicious"
                        const isSusp = cat === "suspicious"
                        const isClean = cat === "harmless" || cat === "undetected"
                        const BadgeIcon = isMal
                          ? ShieldAlert
                          : isSusp
                          ? AlertTriangle
                          : isClean
                          ? CheckCircle2
                          : Info
                        const cls = isMal
                          ? "border-red-500/40 bg-red-500/15 text-red-200"
                          : isSusp
                          ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                          : isClean
                          ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-200"
                          : "border-slate-700 bg-slate-900 text-slate-300"
                        return (
                          <span
                            key={`${sb.engine}-${sb.category}`}
                            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] font-medium ${cls}`}
                          >
                            <BadgeIcon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            <span>{sb.engine}:</span>
                            <span className="uppercase">{sb.category}</span>
                          </span>
                        )
                      })}
                    </div>
                  </div>
                )}

                {vtCrowdsourcedYara.length > 0 && (
                  <div className="space-y-1.5">
                    <h4 className="font-mono text-[10px] uppercase tracking-wider text-slate-400">
                      Crowdsourced YARA Rules
                    </h4>
                    <div className="flex flex-wrap gap-1.5">
                      {vtCrowdsourcedYara.map((rule) => (
                        <span
                          key={rule}
                          className="rounded-md border border-slate-700 bg-slate-900/80 px-2 py-0.5 font-mono text-[11px] text-slate-200 print:text-slate-900"
                        >
                          {rule}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
            </div>
          )}
        </section>
      )}

      {/* File-Only Section Entropy Chart */}
      {streamState.scanType === "file" &&
        (entropy && entropy.sections.length > 0 ? (
          <section className="glass-card rounded-2xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                  Section Entropy Distribution
                </h3>
                <p className="text-xs text-slate-400">
                  Values &ge; 7.0 indicate encryption, compression, or executable packing
                </p>
              </div>
              <span className="rounded-lg border border-slate-700 bg-slate-950/80 px-3 py-1 font-mono text-xs text-slate-200">
                Overall: <strong className="text-cyan-300">{entropy.overall.toFixed(2)}</strong> / 8.00
              </span>
            </div>

            <SectionEntropyChart sections={entropy.sections} />
          </section>
        ) : (
          isStreaming && stageStatus("entropy") === "running" && <SkeletonCard title="Entropy" />
        ))}

      {/* YARA Chips + Suspicious Imports Chips */}
      {(yara && yara.length > 0) || (pe?.is_pe && pe.suspicious_imports.length > 0) ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          {yara && yara.length > 0 && (
            <section className="glass-card rounded-2xl p-5 space-y-3">
              <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                YARA Rule Matches ({yara.length})
              </h3>
              <div className="flex flex-wrap gap-2">
                {yara.map((match) => {
                  const sev =
                    match.severity === "critical" ||
                    match.severity === "high" ||
                    match.severity === "medium" ||
                    match.severity === "low"
                      ? match.severity
                      : "medium"
                  const color = getSeverityColor(sev)
                  return (
                    <div
                      key={match.rule}
                      title={match.description}
                      className={`rounded-xl border px-3 py-2 text-xs ${color.bg} ${color.border}`}
                    >
                      <div className="flex items-center gap-1.5">
                        <ShieldAlert className={`h-3.5 w-3.5 ${color.text}`} aria-hidden="true" />
                        <span className="font-mono font-bold text-slate-100 print-text-dark">
                          {match.rule}
                        </span>
                        <span className={`font-mono text-[10px] uppercase ${color.text}`}>
                          {match.severity}
                        </span>
                      </div>
                      {match.description && (
                        <p className="mt-1 text-[11px] text-slate-300 print:text-slate-700">
                          {match.description}
                        </p>
                      )}
                    </div>
                  )
                })}
              </div>
            </section>
          )}

          {pe?.is_pe && pe.suspicious_imports.length > 0 && (
            <section className="glass-card rounded-2xl p-5 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
                  Top Suspicious PE Imports ({pe.suspicious_imports.length})
                </h3>
                {pe.compile_time && (
                  <span className="font-mono text-[10px] text-slate-400">
                    Compiled: {pe.compile_time.slice(0, 10)}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {pe.suspicious_imports.map((imp) => (
                  <span
                    key={`${imp.dll}-${imp.name}`}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-orange-500/35 bg-orange-500/10 px-2.5 py-1 font-mono text-[11px] text-orange-200 print:text-slate-900"
                  >
                    <span className="font-semibold">{imp.name}</span>
                    <span className="text-[10px] text-orange-300/75">{imp.dll}</span>
                  </span>
                ))}
              </div>
              {pe.anomalies.length > 0 && (
                <ul className="space-y-1 pt-1 text-[11px] text-amber-300">
                  {pe.anomalies.map((anom) => (
                    <li key={anom} className="font-mono">
                      • {anom}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}
        </div>
      ) : null}

      {/* IOC Pie Chart + Top 5 Deduplicated IOCs */}
      {iocs && iocs.total > 0 && (
        <section className="glass-card rounded-2xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="font-mono text-xs font-semibold uppercase tracking-wider text-cyan-300 print-text-dark">
              Extracted Indicators of Compromise ({iocs.total} total)
            </h3>
            <span className="font-mono text-[10px] text-slate-400">
              Showing top 5 unique per category (network IOCs defanged)
            </span>
          </div>

          <div className="grid grid-cols-1 gap-5 md:grid-cols-12 items-start">
            <div className="md:col-span-4">
              <IocPieChart counts={iocs.counts} />
            </div>

            <div className="md:col-span-8 grid grid-cols-1 gap-3 sm:grid-cols-2">
              {IOC_GROUP_META.map(({ key, label, defangValue }) => {
                const items = iocs[key] || []
                const totalForType = iocs.counts?.[key] ?? items.length
                if (items.length === 0) return null
                const topFive = items.slice(0, 5)
                const remaining = Math.max(0, totalForType - topFive.length)

                return (
                  <div
                    key={key}
                    className="rounded-xl border border-slate-800 bg-slate-950/75 p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span className="font-bold text-slate-200 print-text-dark">{label}</span>
                      <span className="text-cyan-300">{totalForType}</span>
                    </div>
                    <ul className="space-y-1.5 font-mono text-[11px]">
                      {topFive.map((item) => {
                        const display = defangValue ? defang(item) : item
                        return (
                          <li
                            key={item}
                            className="flex items-center justify-between gap-2 rounded bg-slate-900/70 px-2 py-1"
                          >
                            <span className="truncate text-slate-300 print-text-dark">{display}</span>
                            <CopyTextButton value={display} label={label} />
                          </li>
                        )
                      })}
                    </ul>
                    {remaining > 0 && (
                      <p className="font-mono text-[10px] text-slate-400">
                        +{remaining} more
                      </p>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
