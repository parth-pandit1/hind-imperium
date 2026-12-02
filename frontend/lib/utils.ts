import { AnalysisResult, SeverityLevel } from "./types"

export const EICAR_SHA256 =
  "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

export function cn(...inputs: Array<string | false | null | undefined>): string {
  return inputs.filter(Boolean).join(" ")
}

export function formatBytes(bytes?: number | null, decimals = 2): string {
  if (bytes == null || bytes < 0) return ""
  if (bytes === 0) return "0 Bytes"
  const k = 1024
  const dm = decimals < 0 ? 0 : decimals
  const sizes = ["Bytes", "KB", "MB", "GB"]
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`
}

export function validateHash(hash: string): "sha256" | "sha1" | "md5" | null {
  const clean = hash.trim().toLowerCase()
  if (/^[a-f0-9]{64}$/.test(clean)) return "sha256"
  if (/^[a-f0-9]{40}$/.test(clean)) return "sha1"
  if (/^[a-f0-9]{32}$/.test(clean)) return "md5"
  return null
}

export function defang(input: string): string {
  if (!input) return ""
  return input
    .replace(/^https?:\/\//i, (match) =>
      match.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://"
    )
    .replace(/\./g, "[.]")
}

export function refang(input: string): string {
  if (!input) return ""
  return input
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://")
    .replace(/\[\.\]/g, ".")
}

export function getSeverityColor(severity: SeverityLevel): {
  text: string
  bg: string
  border: string
  hex: string
  barHex: string
} {
  switch (severity) {
    case "critical":
      return {
        text: "text-red-300",
        bg: "bg-red-500/15",
        border: "border-red-500/40",
        hex: "#ef4444",
        barHex: "#ef4444",
      }
    case "high":
      return {
        text: "text-orange-300",
        bg: "bg-orange-500/15",
        border: "border-orange-500/40",
        hex: "#f97316",
        barHex: "#f97316",
      }
    case "medium":
      return {
        text: "text-amber-300",
        bg: "bg-amber-500/15",
        border: "border-amber-500/40",
        hex: "#f59e0b",
        barHex: "#f59e0b",
      }
    case "low":
      return {
        text: "text-amber-200",
        bg: "bg-yellow-500/15",
        border: "border-yellow-500/40",
        hex: "#eab308",
        barHex: "#eab308",
      }
    case "clean":
    default:
      return {
        text: "text-emerald-300",
        bg: "bg-emerald-500/15",
        border: "border-emerald-500/40",
        hex: "#22c55e",
        barHex: "#22c55e",
      }
  }
}

export function buildCopySummary(result: AnalysisResult): string {
  const lines: string[] = [
    `Hind Imperium Assessment — ${result.verdict} (${result.score}/100)`,
    `Scan Type: ${result.scan_type.toUpperCase()}`,
  ]
  if (result.file.filename) {
    lines.push(`File: ${result.file.filename} (${formatBytes(result.file.size) || "unknown size"})`)
  }
  if (result.hashes.sha256) lines.push(`SHA256: ${result.hashes.sha256}`)
  if (result.hashes.sha1) lines.push(`SHA1: ${result.hashes.sha1}`)
  if (result.hashes.md5) lines.push(`MD5: ${result.hashes.md5}`)
  lines.push(`Summary: ${result.summary}`)
  if (result.factors.length > 0) {
    lines.push("Score Factors:")
    result.factors.forEach((f) => lines.push(`- ${f.label} (+${f.points} pts): ${f.reason}`))
  }
  if (result.virustotal.status === "ok") {
    lines.push(
      `VirusTotal: ${result.virustotal.malicious ?? 0} malicious / ${result.virustotal.suspicious ?? 0} suspicious`
    )
  }
  if (result.malwarebazaar.status === "ok") {
    lines.push(`MalwareBazaar: ${result.malwarebazaar.signature || "Confirmed sample"}`)
  }
  return lines.join("\n")
}
