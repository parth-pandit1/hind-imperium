"use client"

import * as React from "react"
import { Dashboard } from "@/components/Dashboard"
import { Footer } from "@/components/Footer"
import { Header } from "@/components/Header"
import { InputErrorState, InputPanel } from "@/components/InputPanel"
import { StageStepper } from "@/components/StageStepper"
import {
  ApiRequestError,
  checkBackendHealth,
  streamAnalyzeFile,
  streamAnalyzeIndicator,
} from "@/lib/api"
import {
  EntropySummary,
  FileMetadata,
  HashesSummary,
  IocSummary,
  MalwareBazaarIntel,
  PartialStreamState,
  PeSummary,
  StageName,
  StageState,
  StreamEvent,
  UrlhausIntel,
  VirusTotalIntel,
  YaraMatch,
} from "@/lib/types"
import { IndicatorType } from "@/lib/utils"

function initialStages(isNetworkIndicator = false): StageState[] {
  const order: StageName[] = [
    "hashing",
    "pe",
    "entropy",
    "iocs",
    "yara",
    isNetworkIndicator ? "urlhaus" : "malwarebazaar",
    "virustotal",
    "scoring",
  ]
  return order.map((name) => ({ name, status: "pending", ms: 0 }))
}

type LastSubmission =
  | { type: "indicator"; value: string; detectedType?: IndicatorType | null }
  | { type: "file"; file: File }

export default function HomePage() {
  const [activeTab, setActiveTab] = React.useState<"search" | "file">("search")
  const [stages, setStages] = React.useState<StageState[]>(() => initialStages(false))
  const [streamState, setStreamState] = React.useState<PartialStreamState | null>(null)
  const [isStreaming, setIsStreaming] = React.useState(false)
  const [errorState, setErrorState] = React.useState<InputErrorState | null>(null)
  const [rateLimitSecondsLeft, setRateLimitSecondsLeft] = React.useState(0)

  const abortRef = React.useRef<AbortController | null>(null)
  const lastSubmissionRef = React.useRef<LastSubmission | null>(null)

  React.useEffect(() => {
    if (rateLimitSecondsLeft <= 0) return
    const timer = setInterval(() => {
      setRateLimitSecondsLeft((prev) => {
        if (prev <= 1) {
          setErrorState((curr) => (curr?.kind === "rate_limit" ? null : curr))
          return 0
        }
        return prev - 1
      })
    }, 1000)
    return () => clearInterval(timer)
  }, [rateLimitSecondsLeft])

  React.useEffect(() => {
    return () => abortRef.current?.abort()
  }, [])

  const applyStreamEvent = React.useCallback((event: StreamEvent) => {
    if (event.type === "stage") {
      setStages((prev) =>
        prev.map((s) => {
          if (event.name === "urlhaus" && s.name === "malwarebazaar") {
            return { name: "urlhaus", status: event.status, ms: event.ms }
          }
          return s.name === event.name ? { ...s, status: event.status, ms: event.ms } : s
        })
      )
      return
    }

    if (event.type === "partial") {
      setStreamState((prev) => {
        const next: PartialStreamState = prev ?? { scanType: "hash" }
        switch (event.section) {
          case "indicator": {
            const d = event.data as {
              indicator_type?: PartialStreamState["scanType"]
              indicator?: string
              was_cleaned?: boolean
            }
            return {
              ...next,
              scanType: d.indicator_type ?? next.scanType,
              indicator: d.indicator ?? next.indicator,
              wasCleaned: d.was_cleaned ?? next.wasCleaned,
            }
          }
          case "hashes": {
            const d = event.data as { hashes?: HashesSummary; file?: FileMetadata }
            return { ...next, hashes: d.hashes, file: d.file }
          }
          case "pe":
            return { ...next, pe: event.data as PeSummary }
          case "entropy":
            return { ...next, entropy: event.data as EntropySummary }
          case "iocs":
            return { ...next, iocs: event.data as IocSummary }
          case "yara":
            return { ...next, yara: event.data as YaraMatch[] }
          case "malwarebazaar":
            return { ...next, malwarebazaar: event.data as MalwareBazaarIntel }
          case "urlhaus":
            return { ...next, urlhaus: event.data as UrlhausIntel }
          case "virustotal":
            return { ...next, virustotal: event.data as VirusTotalIntel }
          default:
            return next
        }
      })
      return
    }

    if (event.type === "result") {
      setStreamState((prev) => ({
        ...(prev ?? { scanType: event.data.scan_type }),
        scanType: event.data.scan_type,
        indicator: event.data.indicator ?? prev?.indicator,
        wasCleaned: event.data.was_cleaned ?? prev?.wasCleaned,
        result: event.data,
      }))
      return
    }

    if (event.type === "error") {
      setStreamState(null)
      setErrorState({
        kind: event.code === "private_address" ? "private_address" : "network",
        message: event.message,
      })
    }
  }, [])

  const runAnalysis = React.useCallback(
    async (submission: LastSubmission) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      lastSubmissionRef.current = submission

      const initialType: PartialStreamState["scanType"] =
        submission.type === "file"
          ? "file"
          : submission.detectedType ?? "hash"
      const isNetwork =
        initialType === "url" || initialType === "domain" || initialType === "ip"

      setErrorState(null)
      setStages(initialStages(isNetwork))
      setStreamState({ scanType: initialType })
      setIsStreaming(true)

      try {
        if (submission.type === "indicator") {
          await streamAnalyzeIndicator(submission.value, applyStreamEvent, controller.signal)
        } else {
          await streamAnalyzeFile(submission.file, applyStreamEvent, controller.signal)
        }
        setIsStreaming(false)
      } catch (err) {
        if (controller.signal.aborted) return
        setIsStreaming(false)

        if (err instanceof ApiRequestError) {
          if (err.status === 429) {
            const waitSecs = err.retryAfter ?? 60
            setRateLimitSecondsLeft(waitSecs)
            setErrorState({
              kind: "rate_limit",
              message: err.message,
              retryAfter: waitSecs,
            })
            setStreamState(null)
            return
          }

          if (err.isWakeupCandidate) {
            setStreamState(null)
            setErrorState({
              kind: "wakeup",
              message:
                "Analysis server is starting up (may take 30-60s on free-tier cold start). Auto-checking...",
            })

            // Poll /health up to 6 times (every 5s) and auto-retry once backend wakes up
            for (let attempt = 0; attempt < 6; attempt += 1) {
              await new Promise((r) => setTimeout(r, 5000))
              if (controller.signal.aborted) return
              const ready = await checkBackendHealth(controller.signal)
              if (ready) {
                await runAnalysis(submission)
                return
              }
            }

            setErrorState({
              kind: "network",
              message: "Unable to reach the analysis server. Please verify backend status and retry.",
            })
            return
          }

          setStreamState(null)
          setErrorState({ kind: "validation", message: err.message })
          return
        }

        setStreamState(null)
        setErrorState({
          kind: "network",
          message: err instanceof Error ? err.message : "Network connection failed.",
        })
      }
    },
    [applyStreamEvent]
  )

  const handleReset = () => {
    abortRef.current?.abort()
    setIsStreaming(false)
    setStreamState(null)
    setStages(initialStages())
    setErrorState(null)
  }

  return (
    <>
      <Header />
      <main className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-6 sm:px-6 sm:py-8">
        <InputPanel
          activeTab={activeTab}
          onTabChange={setActiveTab}
          onSubmitIndicator={(value, detectedType) =>
            runAnalysis({ type: "indicator", value, detectedType })
          }
          onSubmitFile={(file) => runAnalysis({ type: "file", file })}
          onPrivateAddress={(message) => {
            setStreamState(null)
            setErrorState({ kind: "private_address", message })
          }}
          isStreaming={isStreaming}
          errorState={errorState}
          rateLimitSecondsLeft={rateLimitSecondsLeft}
          onRetryLast={() => {
            if (lastSubmissionRef.current) runAnalysis(lastSubmissionRef.current)
          }}
          onClearError={() => setErrorState(null)}
        />

        {streamState && (
          <div className="space-y-6">
            <StageStepper stages={stages} active={isStreaming} />
            <Dashboard
              streamState={streamState}
              stages={stages}
              isStreaming={isStreaming}
              onReset={handleReset}
              onSwitchToFileUpload={() => {
                handleReset()
                setActiveTab("file")
              }}
            />
          </div>
        )}

        {/* Inline Sources, Privacy & Fair-Use Note */}
        <section
          aria-label="About intelligence sources and fair use"
          className="rounded-2xl border border-slate-800/80 bg-slate-950/60 px-4 py-3.5 text-[11px] leading-relaxed text-slate-400 print:border-slate-300 print:bg-white print:text-slate-700"
        >
          <p>
            <strong className="font-semibold text-slate-200 print:text-slate-900">
              Stateless Triage &amp; Sources:
            </strong>{" "}
            File uploads run local hashing, PE inspection, entropy measurement, IOC regex extraction, and YARA matching in temporary memory before immediate deletion (samples are never sent to external vendors). Indicator lookups query VirusTotal v3, abuse.ch MalwareBazaar (hashes), and abuse.ch URLhaus (URLs, domains, IPs) without ever connecting to, resolving, or rendering user targets. API responses are short-lived and cached up to 24h for rate-limit fair use.
          </p>
        </section>
      </main>
      <Footer />
    </>
  )
}
