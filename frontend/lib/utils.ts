import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"
import { SeverityLevel } from "./types"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatBytes(bytes: number, decimals = 2): string {
  if (!+bytes) return "0 Bytes"
  const k = 1024
  const dm = decimals < 0 ? 0 : decimals
  const sizes = ["Bytes", "KB", "MB", "GB", "TB"]
  const i = Math.floor(Math.log(bytes) / Math.log(k))
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`
}

export function formatDate(dateString: string): string {
  try {
    const date = new Date(dateString)
    return new Intl.DateTimeFormat("en-US", {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(date)
  } catch {
    return dateString
  }
}

export function timeAgo(dateString: string): string {
  try {
    const now = Date.now()
    const diff = Math.floor((now - new Date(dateString).getTime()) / 1000)
    if (diff < 60) return `${diff}s ago`
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`
    return `${Math.floor(diff / 86400)}d ago`
  } catch {
    return dateString
  }
}

/**
 * Validates a hash string and returns the detected hash algorithm or null.
 */
export function validateHash(hash: string): "sha256" | "sha1" | "md5" | null {
  const clean = hash.trim().toLowerCase()
  if (/^[a-f0-9]{64}$/.test(clean)) return "sha256"
  if (/^[a-f0-9]{40}$/.test(clean)) return "sha1"
  if (/^[a-f0-9]{32}$/.test(clean)) return "md5"
  return null
}

/**
 * Defang sensitive IOCs (URLs, IPs, domains) to prevent accidental clicking.
 * e.g., http -> hxxp, . -> [.]
 */
export function defang(input: string): string {
  if (!input) return ""
  return input
    .replace(/^https?:\/\//i, (match) => match.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://")
    .replace(/\./g, "[.]")
}

export function refang(input: string): string {
  if (!input) return ""
  return input
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://")
    .replace(/\[\.\]/g, ".")
}

/**
 * Maps a numerical score (0-100) to the defined severity level:
 * Clean 0-9, Low 10-29, Medium 30-54, High 55-79, Critical 80-100
 */
export function getSeverityFromScore(score: number): SeverityLevel {
  if (score >= 80) return "critical"
  if (score >= 55) return "high"
  if (score >= 30) return "medium"
  if (score >= 10) return "low"
  return "clean"
}

/**
 * Maps severity level to light-mode styled tokens and border/bg classes
 */
export function getSeverityColor(severity: SeverityLevel): {
  text: string
  bg: string
  border: string
  glow: string
  hex: string
} {
  switch (severity) {
    case "critical":
      return {
        text: "text-red-700",
        bg: "bg-red-50",
        border: "border-red-200",
        glow: "shadow-[0_0_15px_rgba(239,68,68,0.2)]",
        hex: "#ef4444",
      }
    case "high":
      return {
        text: "text-orange-700",
        bg: "bg-orange-50",
        border: "border-orange-200",
        glow: "shadow-[0_0_15px_rgba(249,115,22,0.2)]",
        hex: "#f97316",
      }
    case "medium":
      return {
        text: "text-amber-800",
        bg: "bg-amber-50",
        border: "border-amber-200",
        glow: "shadow-[0_0_15px_rgba(245,158,11,0.2)]",
        hex: "#f59e0b",
      }
    case "low":
      return {
        text: "text-blue-700",
        bg: "bg-blue-50",
        border: "border-blue-200",
        glow: "shadow-[0_0_15px_rgba(59,130,246,0.2)]",
        hex: "#3b82f6",
      }
    case "clean":
    default:
      return {
        text: "text-emerald-700",
        bg: "bg-emerald-50",
        border: "border-emerald-200",
        glow: "shadow-[0_0_15px_rgba(16,185,129,0.2)]",
        hex: "#10b981",
      }
  }
}

export function truncate(str: string, maxLength: number): string {
  if (str.length <= maxLength) return str
  return str.slice(0, maxLength - 3) + "..."
}
