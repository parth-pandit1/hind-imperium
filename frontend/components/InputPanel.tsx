"use client"

import * as React from "react"
import {
  AlertTriangle,
  ArrowRight,
  FileCode2,
  Globe,
  Hash,
  Info,
  Link2,
  Loader2,
  type LucideIcon,
  Network,
  RefreshCw,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react"
import {
  classifyIndicatorClient,
  EICAR_SHA256,
  formatBytes,
  IndicatorType,
} from "@/lib/utils"

const MAX_FILE_BYTES = 32 * 1024 * 1024

export type InputTab = "file" | IndicatorType

const TAB_ORDER: InputTab[] = ["file", "hash", "ip", "domain", "url"]

interface TabMeta {
  id: InputTab
  label: string
  shortDesc: string
  icon: LucideIcon
}

const TAB_CONFIG: TabMeta[] = [
  { id: "file", label: "File", shortDesc: "Static binary & YARA scan", icon: UploadCloud },
  { id: "hash", label: "Hash", shortDesc: "MD5 / SHA1 / SHA256 lookup", icon: Hash },
  { id: "ip", label: "IP", shortDesc: "Public IPv4 / IPv6 intel", icon: Network },
  { id: "domain", label: "Domain", shortDesc: "Domain WHOIS, DNS & URLhaus", icon: Globe },
  { id: "url", label: "URL", shortDesc: "URLhaus & VT reputation", icon: Link2 },
]

interface IndicatorSectionConfig {
  label: string
  inputLabel: string
  placeholder: string
  submitText: string
  emptyError: string
  mismatchLabel: string
  exampleLabel: string
  exampleValue: string
}

const INDICATOR_SECTIONS: Record<IndicatorType, IndicatorSectionConfig> = {
  hash: {
    label: "Hash Digest",
    inputLabel: "Cryptographic Hash Digest (MD5, SHA1, or SHA256 — lookup only, zero storage)",
    placeholder: "Paste 32 / 40 / 64 hex digest (e.g. 275a021bbfb6...)",
    submitText: "Analyze Hash",
    emptyError: "Enter an MD5, SHA1, or SHA256 hash digest.",
    mismatchLabel: "a valid MD5, SHA1, or SHA256 hash",
    exampleLabel: "EICAR SHA256",
    exampleValue: EICAR_SHA256,
  },
  ip: {
    label: "IP Address",
    inputLabel: "Public IPv4 or IPv6 Address (lookup only — private/local ranges blocked)",
    placeholder: "Enter public IP (e.g. 8.8.8.8 or 2001:4860:4860::8888)...",
    submitText: "Analyze IP",
    emptyError: "Enter a public IPv4 or IPv6 address.",
    mismatchLabel: "a valid public IPv4 or IPv6 address",
    exampleLabel: "8.8.8.8",
    exampleValue: "8.8.8.8",
  },
  domain: {
    label: "Domain Name",
    inputLabel: "Public Domain Name (punycode & defanged [.] supported — never queried directly)",
    placeholder: "Enter domain (e.g. example.com or example[.]com)...",
    submitText: "Analyze Domain",
    emptyError: "Enter a public domain name (e.g. example.com).",
    mismatchLabel: "a valid public domain name",
    exampleLabel: "example.com",
    exampleValue: "example.com",
  },
  url: {
    label: "URL",
    inputLabel: "Full HTTP / HTTPS URL (defanged hxxp[:]// supported — never fetched)",
    placeholder: "Enter URL (e.g. https://example.com/ or hxxps[:]//example[.]com/)...",
    submitText: "Analyze URL",
    emptyError: "Enter a valid http:// or https:// URL.",
    mismatchLabel: "a valid http:// or https:// URL",
    exampleLabel: "https://example.com/",
    exampleValue: "https://example.com/",
  },
}

export interface InputErrorState {
  kind: "rate_limit" | "wakeup" | "network" | "validation" | "private_address"
  message: string
  retryAfter?: number
}

interface InputPanelProps {
  activeTab: InputTab
  onTabChange: (tab: InputTab) => void
  onSubmitIndicator: (kind: IndicatorType, value: string) => void
  onSubmitFile: (file: File) => void
  onPrivateAddress: (message: string) => void
  isStreaming: boolean
  errorState: InputErrorState | null
  rateLimitSecondsLeft: number
  onRetryLast: () => void
  onClearError: () => void
}

export function InputPanel({
  activeTab,
  onTabChange,
  onSubmitIndicator,
  onSubmitFile,
  onPrivateAddress,
  isStreaming,
  errorState,
  rateLimitSecondsLeft,
  onRetryLast,
  onClearError,
}: InputPanelProps) {
  const [inputs, setInputs] = React.useState<Record<IndicatorType, string>>({
    hash: "",
    ip: "",
    domain: "",
    url: "",
  })
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null)
  const [localError, setLocalError] = React.useState<string | null>(null)
  const [isDragging, setIsDragging] = React.useState(false)
  const fileInputRef = React.useRef<HTMLInputElement>(null)
  const tabRefs = React.useRef<Partial<Record<InputTab, HTMLButtonElement | null>>>({})

  const activeIndicatorType: IndicatorType | null =
    activeTab === "file" ? null : activeTab
  const activeValue = activeIndicatorType ? inputs[activeIndicatorType] : ""

  const classified = React.useMemo(
    () => classifyIndicatorClient(activeValue),
    [activeValue]
  )
  const isBlocked = isStreaming || rateLimitSecondsLeft > 0

  const switchTab = (nextTab: InputTab) => {
    setLocalError(null)
    onClearError()
    onTabChange(nextTab)
  }

  const handleTabKeyDown = (e: React.KeyboardEvent, tab: InputTab) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return
    e.preventDefault()
    const idx = TAB_ORDER.indexOf(tab)
    const offset = e.key === "ArrowRight" ? 1 : -1
    const nextTab = TAB_ORDER[(idx + offset + TAB_ORDER.length) % TAB_ORDER.length]
    switchTab(nextTab)
    tabRefs.current[nextTab]?.focus()
  }

  const handleTransferToDetectedSection = (targetTab: IndicatorType) => {
    const val = activeValue.trim()
    setInputs((prev) => ({ ...prev, [targetTab]: val }))
    switchTab(targetTab)
  }

  const handleIndicatorSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!activeIndicatorType) return
    onClearError()

    const meta = INDICATOR_SECTIONS[activeIndicatorType]
    const trimmed = activeValue.trim()
    if (!trimmed) {
      setLocalError(meta.emptyError)
      return
    }
    if (classified.isPrivateOrReserved) {
      setLocalError(null)
      onPrivateAddress(
        classified.error ||
          "Private, loopback, link-local, or internal addresses are local-only and are not queried externally."
      )
      return
    }
    if (classified.type && classified.type !== activeIndicatorType) {
      setLocalError(
        `Expected ${meta.mismatchLabel}, got ${classified.type.toUpperCase()}. Use the switch link below or open the ${classified.type.toUpperCase()} section.`
      )
      return
    }
    if (!classified.type) {
      setLocalError(
        classified.error || `Invalid ${meta.label.toLowerCase()}. Expected ${meta.mismatchLabel}.`
      )
      return
    }

    setLocalError(null)
    onSubmitIndicator(activeIndicatorType, trimmed)
  }

  const handleTryExample = (kind: IndicatorType, value: string) => {
    onClearError()
    setLocalError(null)
    setInputs((prev) => ({ ...prev, [kind]: value }))
    onTabChange(kind)
    onSubmitIndicator(kind, value)
  }

  const validateAndStageFile = (candidate: File) => {
    onClearError()
    if (candidate.size === 0) {
      setSelectedFile(null)
      setLocalError("File is empty (0 bytes). Choose a non-empty file.")
      return
    }
    if (candidate.size > MAX_FILE_BYTES) {
      setSelectedFile(null)
      setLocalError(
        `File (${formatBytes(candidate.size)}) exceeds the 32 MB maximum upload cap.`
      )
      return
    }
    setLocalError(null)
    setSelectedFile(candidate)
  }

  const handleFileFormSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedFile) {
      setLocalError("Select a file (up to 32 MB) to analyze.")
      return
    }
    setLocalError(null)
    onSubmitFile(selectedFile)
  }

  const activeMeta = activeIndicatorType ? INDICATOR_SECTIONS[activeIndicatorType] : null

  return (
    <section
      aria-label="Threat analysis sections"
      className="glass-card rounded-2xl p-4 sm:p-6 space-y-4 print:hidden"
    >
      {/* Dedicated Clickable Section Bar: File | Hash | IP | Domain | URL */}
      <div className="flex flex-col gap-3 border-b border-cyan-500/15 pb-3 sm:flex-row sm:items-center sm:justify-between">
        <div
          role="tablist"
          aria-label="Analysis section"
          className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-800 bg-slate-900/90 p-1 sm:inline-flex sm:flex-wrap"
        >
          {TAB_CONFIG.map((tab) => {
            const Icon = tab.icon
            const isActive = activeTab === tab.id
            return (
              <button
                key={tab.id}
                ref={(el) => {
                  tabRefs.current[tab.id] = el
                }}
                role="tab"
                id={`tab-${tab.id}`}
                type="button"
                aria-selected={isActive}
                aria-controls={`panel-${tab.id}`}
                tabIndex={isActive ? 0 : -1}
                onClick={() => switchTab(tab.id)}
                onKeyDown={(e) => handleTabKeyDown(e, tab.id)}
                title={tab.shortDesc}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  isActive
                    ? "border border-cyan-400/45 bg-cyan-500/20 text-cyan-200 shadow-[0_0_12px_rgba(34,211,238,0.12)]"
                    : "border border-transparent text-slate-400 hover:bg-slate-800/60 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>{tab.label}</span>
              </button>
            )
          })}
        </div>

        {activeIndicatorType && activeMeta ? (
          <button
            type="button"
            disabled={isBlocked}
            onClick={() => handleTryExample(activeIndicatorType, activeMeta.exampleValue)}
            className="inline-flex items-center gap-1.5 self-start rounded-lg border border-slate-700 bg-slate-900/70 px-3 py-1.5 font-mono text-[11px] text-cyan-300 transition-colors hover:border-cyan-400/50 hover:bg-cyan-500/10 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 sm:self-auto"
          >
            <Sparkles className="h-3 w-3 text-cyan-400" aria-hidden="true" />
            <span>Try example: {activeMeta.exampleLabel}</span>
          </button>
        ) : (
          <p className="font-mono text-[11px] text-slate-400">
            Zero-storage local triage (PE, entropy, IOCs, YARA)
          </p>
        )}
      </div>

      {/* Dedicated Indicator Section (Hash / IP / Domain / URL) */}
      {activeIndicatorType && activeMeta ? (
        <form
          id={`panel-${activeIndicatorType}`}
          role="tabpanel"
          aria-labelledby={`tab-${activeIndicatorType}`}
          onSubmit={handleIndicatorSubmit}
          className="space-y-3"
        >
          <label
            htmlFor={`input-${activeIndicatorType}`}
            className="block text-xs font-medium text-slate-300"
          >
            {activeMeta.inputLabel}
          </label>
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <div className="relative flex-1">
              <input
                id={`input-${activeIndicatorType}`}
                type="text"
                value={activeValue}
                onChange={(e) => {
                  const nextVal = e.target.value
                  setInputs((prev) => ({ ...prev, [activeIndicatorType]: nextVal }))
                  if (localError) setLocalError(null)
                  if (errorState) onClearError()
                }}
                placeholder={activeMeta.placeholder}
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 pr-28 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
              />
              {classified.type === activeIndicatorType && (
                <span className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-emerald-400/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-emerald-200">
                  {classified.subtype ? classified.subtype : classified.type}
                </span>
              )}
            </div>

            <button
              type="submit"
              disabled={isBlocked}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-xs font-bold text-slate-950 transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
            >
              {isStreaming ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                  <span>Streaming...</span>
                </>
              ) : rateLimitSecondsLeft > 0 ? (
                <span>Wait {rateLimitSecondsLeft}s</span>
              ) : (
                <span>{activeMeta.submitText}</span>
              )}
            </button>
          </div>

          {classified.type && classified.type !== activeIndicatorType && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-amber-200">
              <Info className="h-3.5 w-3.5 shrink-0 text-amber-300" aria-hidden="true" />
              <span>Detected a {classified.type.toUpperCase()} indicator.</span>
              <button
                type="button"
                onClick={() => handleTransferToDetectedSection(classified.type as IndicatorType)}
                className="inline-flex items-center gap-1 rounded border border-amber-400/40 bg-amber-500/15 px-2 py-0.5 font-semibold text-amber-200 hover:bg-amber-500/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-amber-400"
              >
                <span>Switch to {classified.type.toUpperCase()} section</span>
                <ArrowRight className="h-3 w-3" aria-hidden="true" />
              </button>
            </div>
          )}

          {classified.wasCleaned &&
            classified.type === activeIndicatorType &&
            !classified.isPrivateOrReserved &&
            !classified.error && (
              <p className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-cyan-300/90">
                <Info className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>Cleaned input:</span>
                <code className="rounded bg-slate-900 px-1.5 py-0.5 text-slate-200">
                  {classified.cleaned}
                </code>
              </p>
            )}
        </form>
      ) : (
        /* File Panel */
        <form
          id="panel-file"
          role="tabpanel"
          aria-labelledby="tab-file"
          onSubmit={handleFileFormSubmit}
          className="space-y-3"
        >
          <input
            ref={fileInputRef}
            id="file-upload-input"
            type="file"
            className="sr-only"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) validateAndStageFile(f)
              e.target.value = ""
            }}
          />

          {!selectedFile ? (
            <div
              onDragOver={(e) => {
                e.preventDefault()
                setIsDragging(true)
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault()
                setIsDragging(false)
                const dropped = e.dataTransfer.files?.[0]
                if (dropped) validateAndStageFile(dropped)
              }}
              className={`rounded-xl border-2 border-dashed p-6 text-center transition-colors ${
                isDragging
                  ? "border-cyan-400 bg-cyan-500/10"
                  : "border-slate-700/80 bg-slate-950/60 hover:border-cyan-500/50"
              }`}
            >
              <UploadCloud className="mx-auto h-8 w-8 text-cyan-400" aria-hidden="true" />
              <p className="mt-2 text-sm font-medium text-slate-200">
                Drag and drop a suspicious file here
              </p>
              <p className="mt-1 text-xs text-slate-400">
                Max 32 MB. Parsed statically in memory/temp, never executed, immediately deleted.
              </p>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                className="mt-4 inline-flex items-center gap-1.5 rounded-lg border border-cyan-400/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                Browse File
              </button>
            </div>
          ) : (
            <div className="flex flex-col gap-3 rounded-xl border border-slate-700/80 bg-slate-950/80 p-3.5 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex min-w-0 items-center gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
                  <FileCode2 className="h-5 w-5" aria-hidden="true" />
                </div>
                <div className="min-w-0">
                  <p className="truncate font-mono text-xs font-semibold text-slate-100">
                    {selectedFile.name}
                  </p>
                  <p className="font-mono text-[11px] text-slate-400">
                    {formatBytes(selectedFile.size)}
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  disabled={isStreaming}
                  onClick={() => {
                    setSelectedFile(null)
                    setLocalError(null)
                  }}
                  aria-label="Remove selected file"
                  className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-slate-700 text-slate-400 hover:text-slate-100 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
                <button
                  type="submit"
                  disabled={isBlocked}
                  className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2 text-xs font-bold text-slate-950 transition-colors hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
                >
                  {isStreaming ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin motion-reduce:animate-none" aria-hidden="true" />
                      <span>Streaming...</span>
                    </>
                  ) : rateLimitSecondsLeft > 0 ? (
                    <span>Wait {rateLimitSecondsLeft}s</span>
                  ) : (
                    <span>Analyze Sample</span>
                  )}
                </button>
              </div>
            </div>
          )}
        </form>
      )}

      {/* Validation / Private Address / Rate Limit / Backend Cold-Start / Network Feedback */}
      {(localError || errorState) && (
        <div
          role={errorState?.kind === "private_address" ? "status" : "alert"}
          className={`flex flex-col gap-2 rounded-xl border p-3 text-xs sm:flex-row sm:items-center sm:justify-between ${
            errorState?.kind === "wakeup"
              ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
              : errorState?.kind === "private_address"
              ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-100"
              : "border-red-500/40 bg-red-500/10 text-red-200"
          }`}
        >
          <div className="flex items-start gap-2">
            {errorState?.kind === "wakeup" ? (
              <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-amber-300 motion-reduce:animate-none" aria-hidden="true" />
            ) : errorState?.kind === "private_address" ? (
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-cyan-300" aria-hidden="true" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            )}
            <span>
              {localError
                ? localError
                : errorState?.kind === "rate_limit" && rateLimitSecondsLeft > 0
                ? `${errorState.message} Retry available in ${rateLimitSecondsLeft}s.`
                : errorState?.message}
            </span>
          </div>

          {errorState &&
            errorState.kind !== "rate_limit" &&
            errorState.kind !== "validation" &&
            errorState.kind !== "private_address" && (
              <button
                type="button"
                onClick={onRetryLast}
                className="inline-flex shrink-0 items-center gap-1.5 self-start rounded-lg border border-current/30 px-3 py-1 font-semibold hover:bg-white/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Retry</span>
              </button>
            )}
        </div>
      )}
    </section>
  )
}
