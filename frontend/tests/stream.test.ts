import { describe, it, expect, vi } from "vitest"
import {
  ApiRequestError,
  consumeNdjsonStream,
  streamAnalyzeByType,
  streamAnalyzeIndicator,
} from "../lib/api"
import { StreamEvent } from "../lib/types"

describe("consumeNdjsonStream", () => {
  it("reconstructs NDJSON objects split arbitrarily across stream chunks", async () => {
    const encoder = new TextEncoder()
    const payload =
      '{"type":"stage","name":"hashing","status":"running","ms":0}\n' +
      '{"type":"partial","section":"hashes","data":{"hashes":{"sha256":"abc"}}}\n' +
      '{"type":"stage","name":"scoring","status":"done","ms":4}'

    // Split in the middle of JSON lines intentionally
    const chunks = [
      encoder.encode(payload.slice(0, 25)),
      encoder.encode(payload.slice(25, 95)),
      encoder.encode(payload.slice(95)),
    ]

    let idx = 0
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (idx < chunks.length) {
          controller.enqueue(chunks[idx++])
        } else {
          controller.close()
        }
      },
    })

    const events: StreamEvent[] = []
    await consumeNdjsonStream(new Response(stream, { status: 200 }), (ev) => events.push(ev))

    expect(events).toHaveLength(3)
    expect(events[0]).toEqual({ type: "stage", name: "hashing", status: "running", ms: 0 })
    expect(events[1].type).toBe("partial")
    expect(events[2]).toEqual({ type: "stage", name: "scoring", status: "done", ms: 4 })
  })

  it("parses urlhaus stage, indicator/urlhaus partials, and private_address error events", async () => {
    const encoder = new TextEncoder()
    const payload =
      '{"type":"partial","section":"indicator","data":{"indicator_type":"url","indicator":"https://example.com/","was_cleaned":true}}\n' +
      '{"type":"stage","name":"urlhaus","status":"done","ms":18}\n' +
      '{"type":"partial","section":"urlhaus","data":{"status":"not_found","listed":false}}\n' +
      '{"type":"error","code":"private_address","message":"Local address blocked"}'

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(encoder.encode(payload))
        controller.close()
      },
    })

    const events: StreamEvent[] = []
    await consumeNdjsonStream(new Response(stream, { status: 200 }), (ev) => events.push(ev))

    expect(events).toHaveLength(4)
    expect(events[0].type).toBe("partial")
    expect(events[1]).toEqual({ type: "stage", name: "urlhaus", status: "done", ms: 18 })
    expect(events[2].type).toBe("partial")
    expect(events[3]).toEqual({
      type: "error",
      code: "private_address",
      message: "Local address blocked",
    })
  })

  it("throws ApiRequestError with Retry-After header on HTTP 429", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: "Rate limit exceeded" }), {
        status: 429,
        headers: { "Retry-After": "42", "Content-Type": "application/json" },
      })
    )

    try {
      await streamAnalyzeIndicator("a".repeat(64), () => {})
      expect.unreachable("Expected 429 error")
    } catch (err) {
      expect(err).toBeInstanceOf(ApiRequestError)
      const apiErr = err as ApiRequestError
      expect(apiErr.status).toBe(429)
      expect(apiErr.retryAfter).toBe(42)
    } finally {
      fetchSpy.mockRestore()
    }
  })

  it("routes each section (hash/ip/domain/url) to its dedicated endpoint", async () => {
    const calledUrls: string[] = []
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      calledUrls.push(String(input))
      return new Response('{"type":"stage","name":"scoring","status":"done","ms":1}\n', {
        status: 200,
      })
    })

    try {
      await streamAnalyzeByType("hash", "44d88612fea8a8f36de82e1278abb02f", () => {})
      await streamAnalyzeByType("ip", "8.8.8.8", () => {})
      await streamAnalyzeByType("domain", "example.com", () => {})
      await streamAnalyzeByType("url", "https://example.com/", () => {})

      expect(calledUrls).toEqual([
        "http://localhost:8000/api/v1/analyze/hash",
        "http://localhost:8000/api/v1/analyze/ip",
        "http://localhost:8000/api/v1/analyze/domain",
        "http://localhost:8000/api/v1/analyze/url",
      ])
    } finally {
      fetchSpy.mockRestore()
    }
  })
})
