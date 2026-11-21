import { GlobalStats, Scan, ScanListResponse, SeverityLevel } from "./types"
import { mockApi } from "./mock/api"

const USE_MOCK = process.env.NEXT_PUBLIC_USE_MOCK !== "false"
const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"

export const api = {
  /**
   * Upload a suspicious file for analysis.
   */
  async uploadFile(file: File): Promise<{ id: string }> {
    if (USE_MOCK) {
      return mockApi.uploadFile(file)
    }

    const formData = new FormData()
    formData.append("file", file)

    const res = await fetch(`${API_BASE}/api/v1/scans`, {
      method: "POST",
      body: formData,
    })

    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error(err.detail || `Upload failed with status ${res.status}`)
    }

    return res.json()
  },

  /**
   * Query a hash lookup (SHA256, MD5, SHA1)
   */
  async lookupHash(hash: string): Promise<{ id: string }> {
    if (USE_MOCK) {
      return mockApi.lookupHash(hash)
    }

    const res = await fetch(`${API_BASE}/api/v1/scans/hash`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hash }),
    })

    if (!res.ok) {
      const err = await res.json().catch(() => ({}))
      throw new Error(err.detail || `Hash lookup failed with status ${res.status}`)
    }

    return res.json()
  },

  /**
   * Fetch full scan report by ID
   */
  async getScan(id: string): Promise<Scan> {
    if (USE_MOCK) {
      return mockApi.getScan(id)
    }

    const res = await fetch(`${API_BASE}/api/v1/scans/${id}`)
    if (!res.ok) {
      if (res.status === 404) {
        throw new Error("Scan report not found")
      }
      throw new Error(`Failed to load scan report (${res.status})`)
    }

    return res.json()
  },

  /**
   * List recent scans with optional filters
   */
  async listScans(params?: { severity?: SeverityLevel | "all"; page?: number; limit?: number }): Promise<ScanListResponse> {
    if (USE_MOCK) {
      return mockApi.listScans(params)
    }

    const url = new URL(`${API_BASE}/api/v1/scans`)
    if (params?.severity && params.severity !== "all") {
      url.searchParams.set("severity", params.severity)
    }
    if (params?.page) {
      url.searchParams.set("page", params.page.toString())
    }

    const res = await fetch(url.toString())
    if (!res.ok) {
      throw new Error(`Failed to fetch scans (${res.status})`)
    }

    return res.json()
  },

  /**
   * Fetch global platform stats
   */
  async getStats(): Promise<GlobalStats> {
    if (USE_MOCK) {
      return mockApi.getStats()
    }

    const res = await fetch(`${API_BASE}/api/v1/stats`)
    if (!res.ok) {
      throw new Error(`Failed to fetch stats (${res.status})`)
    }

    return res.json()
  },
}
