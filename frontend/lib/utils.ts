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
 * Maps severity level to Tailwind color classes and borders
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
        text: "text-red-500 dark:text-red-400",
        bg: "bg-red-500/10 dark:bg-red-950/40",
        border: "border-red-500/30 dark:border-red-800/50",
        glow: "shadow-[0_0_15px_rgba(239,68,68,0.35)]",
        hex: "#ef4444",
      }
    case "high":
      return {
        text: "text-orange-500 dark:text-orange-400",
        bg: "bg-orange-500/10 dark:bg-orange-950/40",
        border: "border-orange-500/30 dark:border-orange-800/50",
        glow: "shadow-[0_0_15px_rgba(249,115,22,0.35)]",
        hex: "#f97316",
      }
    case "medium":
      return {
        text: "text-amber-500 dark:text-amber-400",
        bg: "bg-amber-500/10 dark:bg-amber-950/40",
        border: "border-amber-500/30 dark:border-amber-800/50",
        glow: "shadow-[0_0_15px_rgba(245,158,11,0.35)]",
        hex: "#f59e0b",
      }
    case "low":
      return {
        text: "text-blue-500 dark:text-blue-400",
        bg: "bg-blue-500/10 dark:bg-blue-950/40",
        border: "border-blue-500/30 dark:border-blue-800/50",
        glow: "shadow-[0_0_15px_rgba(59,130,246,0.35)]",
        hex: "#3b82f6",
      }
    case "clean":
    default:
      return {
        text: "text-emerald-500 dark:text-emerald-400",
        bg: "bg-emerald-500/10 dark:bg-emerald-950/40",
        border: "border-emerald-500/30 dark:border-emerald-800/50",
        glow: "shadow-[0_0_15px_rgba(16,185,129,0.35)]",
        hex: "#10b981",
      }
  }
}

export function truncate(str: string, maxLength: number): string {
  if (str.length <= maxLength) return str
  return str.slice(0, maxLength - 3) + "..."
}
