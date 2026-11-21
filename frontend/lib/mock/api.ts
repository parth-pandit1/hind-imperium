import { GlobalStats, ProgressStage, Scan, ScanListResponse, SeverityLevel } from "../types"
import { MOCK_SCANS } from "./fixtures"

const STAGES: ProgressStage[] = [
  "queued",
  "hashing",
  "filetype",
  "pe",
  "entropy",
  "strings",
  "yara",
  "iocs",
  "intel",
  "scoring",
  "done",
]

// In-memory state for mock sessions
const mockScansDatabase = new Map<string, Scan>(Object.entries(MOCK_SCANS))

export const mockApi = {
  async uploadFile(file: File): Promise<{ id: string }> {
    await new Promise((r) => setTimeout(r, 400))
    const id = `scan-mock-${Date.now().toString(36)}`

    // Determine simulated severity based on filename keywords
    const lowerName = file.name.toLowerCase()
    const isCritical = lowerName.includes("malware") || lowerName.includes("ransom") || lowerName.includes("lock")
    const isMedium = lowerName.includes("upx") || lowerName.includes("pack") || lowerName.includes("update")

    const templateKey = isCritical ? "scan-crit-001" : isMedium ? "scan-med-002" : "scan-clean-003"
    const template = MOCK_SCANS[templateKey]

    // Create an in-progress scan
    const newScan: Scan = {
      ...template,
      id,
      filename: file.name,
      size: file.size,
      created_at: new Date().toISOString(),
      status: "running",
      progress_stage: "hashing",
    }

    mockScansDatabase.set(id, newScan)

    // Advance stages over time in background
    let currentStageIdx = 1
    const interval = setInterval(() => {
      currentStageIdx++
      const scan = mockScansDatabase.get(id)
      if (!scan) {
        clearInterval(interval)
        return
      }

      if (currentStageIdx >= STAGES.length - 1) {
        scan.status = "done"
        scan.progress_stage = "done"
        clearInterval(interval)
      } else {
        scan.progress_stage = STAGES[currentStageIdx]
      }
    }, 1200)

    return { id }
  },

  async lookupHash(hash: string): Promise<{ id: string }> {
    await new Promise((r) => setTimeout(r, 300))
    const clean = hash.trim().toLowerCase()

    // Find in mock database
    for (const scan of mockScansDatabase.values()) {
      if (
        scan.sha256.toLowerCase() === clean ||
        scan.md5.toLowerCase() === clean ||
        scan.sha1.toLowerCase() === clean
      ) {
        return { id: scan.id }
      }
    }

    // If not found in fixtures, create a simulated lookup result (e.g. unknown or critical)
    const id = `scan-hash-${clean.slice(0, 8)}`
    const template = clean.startsWith("a") || clean.startsWith("e") ? MOCK_SCANS["scan-crit-001"] : MOCK_SCANS["scan-unk-006"]
    const newScan: Scan = {
      ...template,
      id,
      sha256: clean.length === 64 ? clean : template.sha256,
      created_at: new Date().toISOString(),
    }
    mockScansDatabase.set(id, newScan)
    return { id }
  },

  async getScan(id: string): Promise<Scan> {
    await new Promise((r) => setTimeout(r, 200))
    const scan = mockScansDatabase.get(id)
    if (!scan) {
      // Fallback to critical fixture if random id accessed
      return MOCK_SCANS["scan-crit-001"]
    }
    return scan
  },

  async listScans(options?: { severity?: SeverityLevel | "all"; page?: number; limit?: number }): Promise<ScanListResponse> {
    await new Promise((r) => setTimeout(r, 250))
    let items = Array.from(mockScansDatabase.values())

    if (options?.severity && options.severity !== "all") {
      items = items.filter((s) => s.score.severity === options.severity)
    }

    // Sort newest first
    items.sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())

    return {
      items,
      total: items.length,
    }
  },

  async getStats(): Promise<GlobalStats> {
    await new Promise((r) => setTimeout(r, 150))
    return {
      total_scans: 48924,
      threats_detected: 18342,
      avg_seconds: 4.2,
    }
  },
}
