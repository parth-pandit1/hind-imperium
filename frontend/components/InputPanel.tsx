"use client"

import * as React from "react"
import {
  AlertTriangle,
  FileCode2,
  Info,
  Loader2,
  RefreshCw,
  Search,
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

const EXAMPLE_INDICATORS: Array<{ label: string; value: string }> = [
  { label: "EICAR SHA256", value: EICAR_SHA256 },
  { label: "example.com", value: "example.com" },
  { label: "8.8.8.8", value: "8.8.8.8" },
  { label: "https://example.com/", value: "https://example.com/" },
]

export interface InputErrorState {
  kind: "rate_limit" | "wakeup" | "network" | "validation" | "private_address"
  message: string
  retryAfter?: number
}

interface InputPanelProps {
  activeTab: "search" | "file"
  onTabChange: (tab: "search" | "file") => void
  onSubmitIndicator: (value: string, detectedType?: IndicatorType | null) => void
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
  const [searchValue, setSearchValue] = React.useState("")
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null)
  const [localError, setLocalError] = React.useState<string | null>(null)
  const [isDragging, setIsDragging] = React.useState(false)
  const fileInputRef = React.useRef<HTMLInputElement>(null)
  const searchTabRef = React.useRef<HTMLButtonElement>(null)
  const fileTabRef = React.useRef<HTMLButtonElement>(null)

  const classified = React.useMemo(
    () => classifyIndicatorClient(searchValue),
    [searchValue]
  )
  const isBlocked = isStreaming || rateLimitSecondsLeft > 0

  const handleTabKeyDown = (e: React.KeyboardEvent, tab: "search" | "file") => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault()
      const nextTab = tab === "search" ? "file" : "search"
      onTabChange(nextTab)
      if (nextTab === "search") searchTabRef.current?.focus()
      else fileTabRef.current?.focus()
    }
  }

  const handleSearchFormSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    onClearError()
    const trimmed = searchValue.trim()
    if (!trimmed) {
      setLocalError("Enter an MD5/SHA1/SHA256 hash, URL, domain, or public IP.")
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
    if (!classified.type) {
      setLocalError(
        classified.error ||
          "Unrecognized indicator. Enter an MD5/SHA1/SHA256 hash, URL, domain, or public IP."
      )
      return
    }
    setLocalError(null)
    onSubmitIndicator(trimmed, classified.type)
  }

  const handleTryExample = (value: string) => {
    onClearError()
    setLocalError(null)
    setSearchValue(value)
    onTabChange("search")
    const cls = classifyIndicatorClient(value)
    onSubmitIndicator(value, cls.type)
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

  return (
    <section
      aria-label="Threat analysis input"
      className="glass-card rounded-2xl p-4 sm:p-6 space-y-4 print:hidden"
    >
      {/* Tabs + Harmless Examples */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cyan-500/15 pb-3">
        <div role="tablist" aria-label="Analysis input mode" className="inline-flex rounded-xl bg-slate-900/90 p-1 border border-slate-800">
          <button
            ref={searchTabRef}
            role="tab"
            id="tab-search"
            type="button"
            aria-selected={activeTab === "search"}
            aria-controls="panel-search"
            tabIndex={activeTab === "search" ? 0 : -1}
            onClick={() => {
              setLocalError(null)
              onTabChange("search")
            }}
            onKeyDown={(e) => handleTabKeyDown(e, "search")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
              activeTab === "search"
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/40"
                : "text-slate-400 hover:text-slate-200 border border-transparent"
            }`}
          >
            <Search className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Search</span>
          </button>

          <button
            ref={fileTabRef}
            role="tab"
            id="tab-file"
            type="button"
            aria-selected={activeTab === "file"}
            aria-controls="panel-file"
            tabIndex={activeTab === "file" ? 0 : -1}
            onClick={() => {
              setLocalError(null)
              onTabChange("file")
            }}
            onKeyDown={(e) => handleTabKeyDown(e, "file")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
              activeTab === "file"
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/40"
                : "text-slate-400 hover:text-slate-200 border border-transparent"
            }`}
          >
            <UploadCloud className="h-3.5 w-3.5" aria-hidden="true" />
            <span>File</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-slate-400">
            <Sparkles className="h-3 w-3 text-cyan-400" aria-hidden="true" />
            <span>Examples:</span>
          </span>
          {EXAMPLE_INDICATORS.map((ex) => (
            <button
              key={ex.label}
              type="button"
              disabled={isBlocked}
              onClick={() => handleTryExample(ex.value)}
              className="rounded-lg border border-slate-700 bg-slate-900/70 px-2.5 py-1 font-mono text-[11px] text-cyan-300 transition-colors hover:border-cyan-400/50 hover:bg-cyan-500/10 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              {ex.label}
            </button>
          ))}
        </div>
      </div>

      {/* Search Panel */}
      {activeTab === "search" ? (
        <form
          id="panel-search"
          role="tabpanel"
          aria-labelledby="tab-search"
          onSubmit={handleSearchFormSubmit}
          className="space-y-3"
        >
          <label htmlFor="indicator-search-input" className="block text-xs font-medium text-slate-300">
            Smart Indicator Search (Hash, URL, Domain, or IP — lookup only, zero storage or target connections)
          </label>
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <div className="relative flex-1">
              <input
                id="indicator-search-input"
                type="text"
                value={searchValue}
                onChange={(e) => {
                  setSearchValue(e.target.value)
                  if (localError) setLocalError(null)
                  if (errorState) onClearError()
                }}
                placeholder="Paste SHA256/MD5/SHA1, https://example.com/, domain.com, or 8.8.8.8..."
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 pr-28 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
              />
              {classified.type && (
                <span className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-cyan-400/40 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-cyan-200">
                  {classified.type === "hash" && classified.subtype
                    ? `${classified.type} · ${classified.subtype}`
                    : classified.type}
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
                <span>Analyze</span>
              )}
            </button>
          </div>

          {classified.wasCleaned && !classified.isPrivateOrReserved && !classified.error && (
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
