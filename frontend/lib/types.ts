export type SeverityLevel = "clean" | "low" | "medium" | "high" | "critical"

export type VerdictLabel =
  | "Clean"
  | "Low risk"
  | "Suspicious"
  | "Likely malicious"
  | "Malicious"

export type StageName =
  | "hashing"
  | "pe"
  | "entropy"
  | "iocs"
  | "yara"
  | "malwarebazaar"
  | "urlhaus"
  | "virustotal"
  | "scoring"

export type StageStatus = "pending" | "running" | "done" | "skipped" | "failed"

export type IntelStatus = "ok" | "not_found" | "quota_reached" | "unconfigured" | "error"

export interface StageState {
  name: StageName
  status: StageStatus
  ms: number
}

export interface HashesSummary {
  md5?: string | null
  sha1?: string | null
  sha256?: string | null
}

export interface FileMetadata {
  filename?: string | null
  size?: number | null
  type?: string | null
  mime?: string | null
  extension_mismatch?: boolean
}

export interface ScoreFactor {
  label: string
  points: number
  max_points: number
  reason: string
}

export interface EntropySection {
  name: string
  entropy: number
  size: number
}

export interface EntropySummary {
  overall: number
  sections: EntropySection[]
}

export interface SuspiciousImport {
  name: string
  dll: string
}

export interface PeSummary {
  is_pe: boolean
  compile_time?: string | null
  sections: EntropySection[]
  suspicious_imports: SuspiciousImport[]
  total_imports: number
  anomalies: string[]
  packer_hints: string[]
}

export interface YaraMatch {
  rule: string
  severity: string
  tags: string[]
  description: string
}

export interface IocSummary {
  ips: string[]
  domains: string[]
  urls: string[]
  emails: string[]
  registry_keys: string[]
  file_paths: string[]
  counts: Record<string, number>
  total: number
}

export interface TopEngine {
  engine: string
  result: string
}

export interface SandboxVerdict {
  engine: string
  category: string
}

export interface DnsRecord {
  type: string
  value: string
  ttl?: number | null
}

export interface IndicatorDetails {
  final_url?: string | null
  title?: string | null
  http_status?: number | null
  registrar?: string | null
  creation_date?: string | null
  dns_records?: DnsRecord[]
  asn?: number | null
  as_owner?: string | null
  country?: string | null
  network?: string | null
}

export interface VirusTotalIntel {
  status: IntelStatus
  message?: string | null
  malicious?: number
  suspicious?: number
  harmless?: number
  undetected?: number
  reputation?: number | null
  threat_label?: string | null
  top_engines?: TopEngine[]
  behavior_tags?: string[]
  threat_categories?: string[]
  sandbox_verdicts?: SandboxVerdict[]
  crowdsourced_yara?: string[]
  vt_link?: string | null
  details?: IndicatorDetails
  first_seen?: string | null
  last_analysis?: string | null
  cached?: boolean
}

export interface MalwareBazaarIntel {
  status: IntelStatus
  message?: string | null
  signature?: string | null
  tags?: string[]
  first_seen?: string | null
  file_type?: string | null
  delivery_method?: string | null
  cached?: boolean
}

export interface UrlhausIntel {
  status: IntelStatus
  listed: boolean
  message?: string | null
  url_status?: string | null
  threat?: string | null
  tags?: string[]
  date_added?: string | null
  url_count?: number
  payload_count?: number
  blacklists?: Record<string, string>
  urlhaus_link?: string | null
  cached?: boolean
}

export interface AnalysisResult {
  scan_type: "file" | "hash" | "url" | "domain" | "ip"
  indicator_type?: "file" | "hash" | "url" | "domain" | "ip"
  indicator?: string | null
  was_cleaned?: boolean
  analyzed_at?: string
  score: number
  verdict: VerdictLabel
  severity: SeverityLevel
  summary: string
  factors: ScoreFactor[]
  hashes: HashesSummary
  file: FileMetadata
  pe: PeSummary | null
  entropy: EntropySummary | null
  iocs: IocSummary
  yara: YaraMatch[]
  virustotal: VirusTotalIntel
  malwarebazaar: MalwareBazaarIntel
  urlhaus?: UrlhausIntel
}

export interface PartialStreamState {
  scanType: "file" | "hash" | "url" | "domain" | "ip"
  indicator?: string | null
  wasCleaned?: boolean
  hashes?: HashesSummary
  file?: FileMetadata
  pe?: PeSummary | null
  entropy?: EntropySummary | null
  iocs?: IocSummary
  yara?: YaraMatch[]
  malwarebazaar?: MalwareBazaarIntel
  urlhaus?: UrlhausIntel
  virustotal?: VirusTotalIntel
  result?: AnalysisResult
}

export type StreamEvent =
  | { type: "stage"; name: StageName; status: Exclude<StageStatus, "pending">; ms: number }
  | { type: "partial"; section: string; data: unknown }
  | { type: "result"; data: AnalysisResult }
  | { type: "error"; code: string; message: string }
