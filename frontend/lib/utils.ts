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

export type IndicatorType = "hash" | "url" | "domain" | "ip"

export interface ClientClassifiedIndicator {
  cleaned: string
  wasCleaned: boolean
  type: IndicatorType | null
  subtype?: string
  isPrivateOrReserved?: boolean
  error?: string
}

export function refangIndicator(raw: string): { cleaned: string; wasCleaned: boolean } {
  const trimmed = raw.trim()
  const cleaned = trimmed
    .replace(/\[:\]/g, ":")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://")
  return { cleaned, wasCleaned: cleaned !== trimmed }
}

function isIpv4(host: string): boolean {
  const parts = host.split(".")
  if (parts.length !== 4) return false
  return parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)
}

function isNonPublicIpv4(ip: string): boolean {
  const [a, b] = ip.split(".").map(Number)
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a >= 224) return true
  return false
}

function isIpv6(host: string): boolean {
  const unwrapped = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host
  if (!unwrapped.includes(":")) return false
  return /^[0-9a-f:]+$/i.test(unwrapped) && unwrapped.split(":").length >= 3
}

function isNonPublicIpv6(host: string): boolean {
  const norm = (host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host).toLowerCase()
  return (
    norm === "::1" ||
    norm === "::" ||
    norm.startsWith("fe80:") ||
    norm.startsWith("fc") ||
    norm.startsWith("fd") ||
    norm.startsWith("ff")
  )
}

function isInternalHost(host: string, inUrl = false): boolean {
  const lower = host.toLowerCase()
  if (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal") ||
    lower.endsWith(".lan") ||
    lower.endsWith(".home") ||
    lower.endsWith(".corp") ||
    lower.endsWith(".intranet") ||
    lower.endsWith(".arpa")
  ) {
    return true
  }
  return inUrl && !lower.includes(".") && /^[a-z0-9-]+$/.test(lower)
}

const NON_TLD_EXTS = new Set([
  "exe", "dll", "sys", "bat", "cmd", "vbs", "ps1", "tmp", "bak", "log",
  "bin", "txt", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar", "7z", "sample",
])

export function classifyIndicatorClient(raw: string): ClientClassifiedIndicator {
  const trimmed = raw.trim()
  if (!trimmed) {
    return { cleaned: "", wasCleaned: false, type: null }
  }
  if (trimmed.length > 2048) {
    return {
      cleaned: trimmed,
      wasCleaned: false,
      type: null,
      error: "Input exceeds maximum length of 2048 characters.",
    }
  }

  const { cleaned, wasCleaned } = refangIndicator(trimmed)
  const hashAlgo = validateHash(cleaned)
  if (hashAlgo) {
    return {
      cleaned: cleaned.toLowerCase(),
      wasCleaned,
      type: "hash",
      subtype: hashAlgo,
    }
  }

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned)) {
    if (!/^https?:\/\//i.test(cleaned)) {
      return {
        cleaned,
        wasCleaned,
        type: null,
        error: "Only http:// and https:// URLs are supported.",
      }
    }
    try {
      const parsed = new URL(cleaned)
      const host = parsed.hostname.toLowerCase()
      if (!host) {
        return { cleaned, wasCleaned, type: null, error: "URL must include a hostname." }
      }
      if (
        (isIpv4(host) && isNonPublicIpv4(host)) ||
        (isIpv6(host) && isNonPublicIpv6(host)) ||
        (!isIpv4(host) && !isIpv6(host) && isInternalHost(host, true))
      ) {
        return {
          cleaned,
          wasCleaned,
          type: "url",
          isPrivateOrReserved: true,
          error: "Private or reserved address / internal hostnames are not queried.",
        }
      }
      return { cleaned: parsed.toString(), wasCleaned, type: "url" }
    } catch {
      return { cleaned, wasCleaned, type: null, error: "Malformed URL." }
    }
  }

  if (isIpv4(cleaned)) {
    return {
      cleaned,
      wasCleaned,
      type: "ip",
      subtype: "ipv4",
      isPrivateOrReserved: isNonPublicIpv4(cleaned),
      error: isNonPublicIpv4(cleaned)
        ? "Private or reserved IPv4 address cannot be queried externally."
        : undefined,
    }
  }

  if (isIpv6(cleaned)) {
    return {
      cleaned,
      wasCleaned,
      type: "ip",
      subtype: "ipv6",
      isPrivateOrReserved: isNonPublicIpv6(cleaned),
      error: isNonPublicIpv6(cleaned)
        ? "Private or reserved IPv6 address cannot be queried externally."
        : undefined,
    }
  }

  if (/[\/\s:?#@]/.test(cleaned)) {
    return {
      cleaned,
      wasCleaned,
      type: null,
      error: "Invalid format. Enter a hash, IP, domain, or http(s):// URL.",
    }
  }

  const host = cleaned.replace(/\.+$/, "").toLowerCase()
  if (isInternalHost(host, false)) {
    return {
      cleaned: host,
      wasCleaned,
      type: null,
      isPrivateOrReserved: true,
      error: "Private or internal hostnames are not queried.",
    }
  }

  const labels = host.split(".")
  if (labels.length < 2) {
    return {
      cleaned: host,
      wasCleaned,
      type: null,
      error: "Enter a valid hash, IP, domain, or http(s):// URL.",
    }
  }
  const tld = labels[labels.length - 1] || ""
  if (NON_TLD_EXTS.has(tld) || !/^([a-z]{2,63}|xn--[a-z0-9]{2,59})$/i.test(tld)) {
    return {
      cleaned: host,
      wasCleaned,
      type: null,
      error: "Enter a valid domain with a public TLD (e.g. example.com).",
    }
  }

  return { cleaned: host, wasCleaned, type: "domain" }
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
  if (result.indicator && result.scan_type !== "file" && result.scan_type !== "hash") {
    lines.push(`Indicator: ${defang(result.indicator)}`)
  }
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
  if (result.urlhaus?.status === "ok" && result.urlhaus.listed) {
    lines.push(
      `URLhaus: ${result.urlhaus.threat || "Listed"} (${result.urlhaus.url_status || "reported"})`
    )
  }
  return lines.join("\n")
}
