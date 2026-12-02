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
  VirusTotalIntel,
  YaraMatch,
} from "@/lib/types"

const STAGE_ORDER: StageName[] = [
  "hashing",
  "pe",
  "entropy",
  "iocs",
  "yara",
  "malwarebazaar",
  "virustotal",
  "scoring",
]

function initialStages(): StageState[] {
  return STAGE_ORDER.map((name) => ({ name, status: "pending", ms: 0 }))
}

export default function HomePage() {
  const [activeTab, setActiveTab] = React.useState<"hash" | "file">("hash")
  const [stages, setStages] = React.useState<StageState[]>(initialStages)
  const [streamState, setStreamState] = React.useState<PartialStreamState | null>(null)
  const [isStreaming, setIsStreaming] = React.useState(false)
  const [errorState, setErrorState] = React.useState<InputErrorState | null>(null)
  const [rateLimitSecondsLeft, setRateLimitSecondsLeft] = React.useState(0)

  const abortRef = React.useRef<AbortController | null>(null)
  const lastSubmissionRef = React.useRef<
    { type: "hash"; hash: string } | { type: "file"; file: File } | null
  >(null)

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
        prev.map((s) =>
          s.name === event.name ? { ...s, status: event.status, ms: event.ms } : s
        )
      )
      return
    }

    if (event.type === "partial") {
      setStreamState((prev) => {
        const next: PartialStreamState = prev ?? { scanType: "hash" }
        switch (event.section) {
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
        result: event.data,
      }))
      return
    }

    if (event.type === "error") {
      setErrorState({ kind: "network", message: event.message })
    }
  }, [])

  const runAnalysis = React.useCallback(
    async (submission: { type: "hash"; hash: string } | { type: "file"; file: File }) => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      lastSubmissionRef.current = submission

      setErrorState(null)
      setStages(initialStages())
      setStreamState({ scanType: submission.type })
      setIsStreaming(true)

      try {
        if (submission.type === "hash") {
          await streamAnalyzeIndicator(submission.hash, applyStreamEvent, controller.signal)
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
          onSubmitHash={(hash) => runAnalysis({ type: "hash", hash })}
          onSubmitFile={(file) => runAnalysis({ type: "file", file })}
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
      </main>
      <Footer />
    </>
  )
}
