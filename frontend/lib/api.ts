import { StreamEvent } from "./types"

export const API_BASE = (
  process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"
).replace(/\/+$/, "")

export class ApiRequestError extends Error {
  status: number
  retryAfter?: number
  isWakeupCandidate: boolean

  constructor(
    message: string,
    options: { status?: number; retryAfter?: number; isWakeupCandidate?: boolean } = {}
  ) {
    super(message)
    this.name = "ApiRequestError"
    this.status = options.status ?? 0
    this.retryAfter = options.retryAfter
    this.isWakeupCandidate = Boolean(options.isWakeupCandidate)
  }
}

/**
 * Consume an NDJSON Response stream safely, handling lines split across TCP/stream chunks.
 */
export async function consumeNdjsonStream(
  response: Response,
  onEvent: (event: StreamEvent) => void
): Promise<void> {
  if (!response.body) {
    throw new ApiRequestError("Response stream is unavailable.", { status: response.status })
  }

  const reader = response.body.getReader()
  const decoder = new TextDecoder()
  let buffer = ""

  while (true) {
    const { value, done } = await reader.read()
    if (done) {
      buffer += decoder.decode()
      break
    }

    buffer += decoder.decode(value, { stream: true })
    const lines = buffer.split("\n")
    buffer = lines.pop() ?? ""

    for (const rawLine of lines) {
      const trimmed = rawLine.trim()
      if (!trimmed) continue
      const event = JSON.parse(trimmed) as StreamEvent
      onEvent(event)
    }
  }

  const remaining = buffer.trim()
  if (remaining) {
    const event = JSON.parse(remaining) as StreamEvent
    onEvent(event)
  }
}

async function handleErrorResponse(response: Response): Promise<never> {
  let detail = `Request failed (${response.status})`
  try {
    const payload = (await response.json()) as { detail?: string }
    if (payload.detail) detail = payload.detail
  } catch {
    // ignore non-JSON error body
  }

  const retryHeader = response.headers.get("Retry-After")
  const retryAfter = retryHeader ? parseInt(retryHeader, 10) : undefined
  const isWakeup = response.status === 502 || response.status === 503 || response.status === 504

  throw new ApiRequestError(detail, {
    status: response.status,
    retryAfter: Number.isFinite(retryAfter) ? retryAfter : undefined,
    isWakeupCandidate: isWakeup,
  })
}

async function executeStreamFetch(
  url: string,
  init: RequestInit,
  onEvent: (event: StreamEvent) => void
): Promise<void> {
  let response: Response
  try {
    response = await fetch(url, init)
  } catch (err) {
    const msg =
      err instanceof Error ? err.message : "Unable to connect to analysis backend."
    throw new ApiRequestError(msg, { status: 0, isWakeupCandidate: true })
  }

  if (!response.ok) {
    await handleErrorResponse(response)
  }

  await consumeNdjsonStream(response, onEvent)
}

export async function checkBackendHealth(signal?: AbortSignal): Promise<boolean> {
  try {
    const res = await fetch(`${API_BASE}/health`, { method: "GET", signal })
    return res.ok
  } catch {
    return false
  }
}

export async function streamAnalyzeIndicator(
  value: string,
  onEvent: (event: StreamEvent) => void,
  signal?: AbortSignal,
  expectedType?: "hash" | "url" | "domain" | "ip"
): Promise<void> {
  await executeStreamFetch(
    `${API_BASE}/api/v1/analyze/indicator`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(expectedType ? { value, expected_type: expectedType } : { value }),
      signal,
    },
    onEvent
  )
}

export async function streamAnalyzeByType(
  indicatorType: "hash" | "ip" | "domain" | "url",
  value: string,
  onEvent: (event: StreamEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  await executeStreamFetch(
    `${API_BASE}/api/v1/analyze/${indicatorType}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ value }),
      signal,
    },
    onEvent
  )
}

export async function streamAnalyzeFile(
  file: File,
  onEvent: (event: StreamEvent) => void,
  signal?: AbortSignal
): Promise<void> {
  const formData = new FormData()
  formData.append("file", file)

  await executeStreamFetch(
    `${API_BASE}/api/v1/analyze/file`,
    {
      method: "POST",
      body: formData,
      signal,
    },
    onEvent
  )
}
