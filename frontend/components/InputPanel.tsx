"use client"

import * as React from "react"
import {
  AlertTriangle,
  FileCode2,
  Hash,
  Loader2,
  RefreshCw,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react"
import { EICAR_SHA256, formatBytes, validateHash } from "@/lib/utils"

const MAX_FILE_BYTES = 32 * 1024 * 1024

export interface InputErrorState {
  kind: "rate_limit" | "wakeup" | "network" | "validation"
  message: string
  retryAfter?: number
}

interface InputPanelProps {
  activeTab: "hash" | "file"
  onTabChange: (tab: "hash" | "file") => void
  onSubmitHash: (hash: string) => void
  onSubmitFile: (file: File) => void
  isStreaming: boolean
  errorState: InputErrorState | null
  rateLimitSecondsLeft: number
  onRetryLast: () => void
  onClearError: () => void
}

export function InputPanel({
  activeTab,
  onTabChange,
  onSubmitHash,
  onSubmitFile,
  isStreaming,
  errorState,
  rateLimitSecondsLeft,
  onRetryLast,
  onClearError,
}: InputPanelProps) {
  const [hashValue, setHashValue] = React.useState("")
  const [selectedFile, setSelectedFile] = React.useState<File | null>(null)
  const [localError, setLocalError] = React.useState<string | null>(null)
  const [isDragging, setIsDragging] = React.useState(false)
  const fileInputRef = React.useRef<HTMLInputElement>(null)
  const hashTabRef = React.useRef<HTMLButtonElement>(null)
  const fileTabRef = React.useRef<HTMLButtonElement>(null)

  const detectedAlgo = validateHash(hashValue)
  const isBlocked = isStreaming || rateLimitSecondsLeft > 0

  const handleTabKeyDown = (e: React.KeyboardEvent, tab: "hash" | "file") => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault()
      const nextTab = tab === "hash" ? "file" : "hash"
      onTabChange(nextTab)
      if (nextTab === "hash") hashTabRef.current?.focus()
      else fileTabRef.current?.focus()
    }
  }

  const handleHashFormSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    onClearError()
    const clean = hashValue.trim().toLowerCase()
    if (!clean) {
      setLocalError("Enter an MD5, SHA1, or SHA256 hex digest.")
      return
    }
    if (!validateHash(clean)) {
      setLocalError("Invalid format. Expected 32-char MD5, 40-char SHA1, or 64-char SHA256 hex.")
      return
    }
    setLocalError(null)
    onSubmitHash(clean)
  }

  const handleTrySample = () => {
    onClearError()
    setLocalError(null)
    setHashValue(EICAR_SHA256)
    onTabChange("hash")
    onSubmitHash(EICAR_SHA256)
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
      {/* Tabs + Try sample */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-cyan-500/15 pb-3">
        <div role="tablist" aria-label="Analysis input mode" className="inline-flex rounded-xl bg-slate-900/90 p-1 border border-slate-800">
          <button
            ref={hashTabRef}
            role="tab"
            id="tab-hash"
            type="button"
            aria-selected={activeTab === "hash"}
            aria-controls="panel-hash"
            tabIndex={activeTab === "hash" ? 0 : -1}
            onClick={() => {
              setLocalError(null)
              onTabChange("hash")
            }}
            onKeyDown={(e) => handleTabKeyDown(e, "hash")}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
              activeTab === "hash"
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/40"
                : "text-slate-400 hover:text-slate-200 border border-transparent"
            }`}
          >
            <Hash className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Hash</span>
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

        <button
          type="button"
          disabled={isBlocked}
          onClick={handleTrySample}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900/70 px-3 py-1.5 font-mono text-[11px] text-cyan-300 transition-colors hover:border-cyan-400/50 hover:bg-cyan-500/10 disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Try sample (EICAR SHA256)</span>
        </button>
      </div>

      {/* Hash Panel */}
      {activeTab === "hash" ? (
        <form
          id="panel-hash"
          role="tabpanel"
          aria-labelledby="tab-hash"
          onSubmit={handleHashFormSubmit}
          className="space-y-3"
        >
          <label htmlFor="hash-input" className="block text-xs font-medium text-slate-300">
            Cryptographic Hash Digest (MD5, SHA1, or SHA256 — lookup only, zero storage)
          </label>
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <div className="relative flex-1">
              <input
                id="hash-input"
                type="text"
                value={hashValue}
                onChange={(e) => {
                  setHashValue(e.target.value)
                  if (localError) setLocalError(null)
                }}
                placeholder="Paste 32 / 40 / 64 hex digest..."
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3.5 py-2.5 pr-20 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none focus:ring-2 focus:ring-cyan-400/40"
              />
              {detectedAlgo && (
                <span className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-cyan-400/40 bg-cyan-500/15 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-cyan-200">
                  {detectedAlgo}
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
                <span>Analyze Hash</span>
              )}
            </button>
          </div>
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

      {/* Validation / Rate Limit / Backend Cold-Start / Network Feedback */}
      {(localError || errorState) && (
        <div
          role="alert"
          className={`flex flex-col gap-2 rounded-xl border p-3 text-xs sm:flex-row sm:items-center sm:justify-between ${
            errorState?.kind === "wakeup"
              ? "border-amber-500/40 bg-amber-500/10 text-amber-200"
              : "border-red-500/40 bg-red-500/10 text-red-200"
          }`}
        >
          <div className="flex items-start gap-2">
            {errorState?.kind === "wakeup" ? (
              <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-amber-300 motion-reduce:animate-none" aria-hidden="true" />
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

          {errorState && errorState.kind !== "rate_limit" && errorState.kind !== "validation" && (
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
