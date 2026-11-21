export type ScanStatus = "queued" | "running" | "done" | "failed"

export type ProgressStage =
  | "queued"
  | "hashing"
  | "filetype"
  | "pe"
  | "entropy"
  | "strings"
  | "yara"
  | "iocs"
  | "intel"
  | "scoring"
  | "done"
  | "failed"

export type SeverityLevel = "clean" | "low" | "medium" | "high" | "critical"

export interface ScoreFactor {
  name: string
  points: number
  max_points: number
  reason: string
}

export interface ScoreDetails {
  value: number
  severity: SeverityLevel
  factors: ScoreFactor[]
}

export interface EntropySection {
  name: string
  entropy: number
  size: number
}

export interface EntropyDetails {
  overall: number
  sections: EntropySection[]
}

export interface PeImportFunction {
  name: string
  suspicious: boolean
}

export interface PeImportDll {
  dll: string
  functions: PeImportFunction[]
}

export interface PeSectionHeader {
  name: string
  virtual_size: number
  raw_size: number
  entropy: number
}

export interface PeDetails {
  is_pe: boolean
  compile_time?: string
  sections?: PeSectionHeader[]
  imports_by_dll?: PeImportDll[]
  anomalies?: string[]
  packer_hints?: string[]
}

export interface ExtractedString {
  value: string
  encoding: string
  tags: string[]
}

export interface YaraMatch {
  rule: string
  severity: "info" | "low" | "medium" | "high" | "critical"
  tags: string[]
  description: string
  matched_strings: string[]
}

export interface IocGroup {
  ips: string[]
  domains: string[]
  urls: string[]
  emails: string[]
  registry_keys: string[]
  file_paths: string[]
}

export type IntelStatus = "ok" | "not_found" | "disabled" | "rate_limited" | "error"

export interface VirusTotalIntel {
  status: IntelStatus
  malicious?: number
  suspicious?: number
  harmless?: number
  undetected?: number
  threat_label?: string
  top_engines?: Array<{ engine: string; result: string }>
  first_seen?: string
  last_analysis?: string
}

export interface MalwareBazaarIntel {
  status: IntelStatus
  signature?: string
  tags?: string[]
  file_type?: string
  first_seen?: string
  delivery_method?: string
  reporter?: string
}

export interface IntelDetails {
  virustotal: VirusTotalIntel
  malwarebazaar: MalwareBazaarIntel
}

export interface AiDetails {
  status: "ok" | "unavailable"
  summary: string
  behaviors: string[]
  why_suspicious: string[]
  likely_family?: string
  recommended_actions: string[]
}

export interface Scan {
  id: string
  filename: string
  size: number
  sha256: string
  md5: string
  sha1: string
  created_at: string
  status: ScanStatus
  progress_stage: ProgressStage
  error?: string
  filetype: {
    detected: string
    extension_mismatch: boolean
  }
  score: ScoreDetails
  entropy: EntropyDetails
  pe?: PeDetails
  strings: ExtractedString[]
  yara: YaraMatch[]
  iocs: IocGroup
  intel: IntelDetails
  ai: AiDetails
}

export interface ScanListResponse {
  items: Scan[]
  total: number
}

export interface GlobalStats {
  total_scans: number
  threats_detected: number
  avg_seconds: number
}
