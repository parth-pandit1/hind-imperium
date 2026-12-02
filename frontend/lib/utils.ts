import { SeverityLevel } from "./types"

export function cn(...inputs: Array<string | false | null | undefined>): string {
  return inputs.filter(Boolean).join(" ")
}

export function formatBytes(bytes: number, decimals = 2): string {
  if (!+bytes) return "0 Bytes"
  const k = 1024
  const dm = decimals < 0 ? 0 : decimals
  const sizes = ["Bytes", "KB", "MB", "GB", "TB"]
  const i = Math.floor(Math.log(bytes) / Math.log(k))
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
} {
  switch (severity) {
    case "critical":
      return {
        text: "text-red-400",
        bg: "bg-red-500/15",
        border: "border-red-500/40",
        hex: "#ef4444",
      }
    case "high":
      return {
        text: "text-orange-400",
        bg: "bg-orange-500/15",
        border: "border-orange-500/40",
        hex: "#f97316",
      }
    case "medium":
      return {
        text: "text-amber-400",
        bg: "bg-amber-500/15",
        border: "border-amber-500/40",
        hex: "#f59e0b",
      }
    case "low":
      return {
        text: "text-blue-400",
        bg: "bg-blue-500/15",
        border: "border-blue-500/40",
        hex: "#3b82f6",
      }
    case "clean":
    default:
      return {
        text: "text-emerald-400",
        bg: "bg-emerald-500/15",
        border: "border-emerald-500/40",
        hex: "#10b981",
      }
  }
}

export function truncate(str: string, maxLength: number): string {
  if (str.length <= maxLength) return str
  return str.slice(0, maxLength - 3) + "..."
}
