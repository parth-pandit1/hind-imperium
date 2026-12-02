"""Pydantic schemas for stateless Hind Imperium analysis payloads."""

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["clean", "low", "medium", "high", "critical"]
VerdictLabel = Literal[
    "Clean",
    "Low risk",
    "Suspicious",
    "Likely malicious",
    "Malicious",
]
IntelStatus = Literal["ok", "not_found", "quota_reached", "unconfigured", "error"]


IndicatorKind = Literal["file", "hash", "url", "domain", "ip"]


class IndicatorLookupRequest(BaseModel):
    value: str = Field(..., min_length=1, max_length=4096)
    expected_type: Literal["hash", "url", "domain", "ip"] | None = None


class HashesSummary(BaseModel):
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None


class FileMetadata(BaseModel):
    filename: str | None = None
    size: int | None = None
    type: str | None = None
    mime: str | None = None
    extension_mismatch: bool = False


class ScoreFactor(BaseModel):
    label: str
    points: int
    max_points: int
    reason: str


class EntropySection(BaseModel):
    name: str
    entropy: float
    size: int


class EntropySummary(BaseModel):
    overall: float = 0.0
    sections: list[EntropySection] = Field(default_factory=list)


class SuspiciousImport(BaseModel):
    name: str
    dll: str


class PeSummary(BaseModel):
    is_pe: bool = False
    compile_time: str | None = None
    sections: list[EntropySection] = Field(default_factory=list)
    suspicious_imports: list[SuspiciousImport] = Field(default_factory=list)
    total_imports: int = 0
    anomalies: list[str] = Field(default_factory=list)
    packer_hints: list[str] = Field(default_factory=list)


class YaraMatch(BaseModel):
    rule: str
    severity: str = "medium"
    tags: list[str] = Field(default_factory=list)
    description: str = ""


class IocSummary(BaseModel):
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    registry_keys: list[str] = Field(default_factory=list)
    file_paths: list[str] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    total: int = 0


class TopEngine(BaseModel):
    engine: str
    result: str


class SandboxVerdict(BaseModel):
    engine: str
    category: str


class DnsRecord(BaseModel):
    type: str
    value: str
    ttl: int | None = None


class IndicatorDetails(BaseModel):
    final_url: str | None = None
    title: str | None = None
    http_status: int | None = None
    registrar: str | None = None
    creation_date: str | None = None
    dns_records: list[DnsRecord] = Field(default_factory=list)
    asn: int | None = None
    as_owner: str | None = None
    country: str | None = None
    network: str | None = None


class VirusTotalIntel(BaseModel):
    status: IntelStatus = "unconfigured"
    message: str | None = None
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    threat_label: str | None = None
    top_engines: list[TopEngine] = Field(default_factory=list)
    behavior_tags: list[str] = Field(default_factory=list)
    threat_categories: list[str] = Field(default_factory=list)
    sandbox_verdicts: list[SandboxVerdict] = Field(default_factory=list)
    crowdsourced_yara: list[str] = Field(default_factory=list)
    vt_link: str | None = None
    details: IndicatorDetails = Field(default_factory=IndicatorDetails)
    first_seen: str | None = None
    last_analysis: str | None = None
    cached: bool = False


class MalwareBazaarIntel(BaseModel):
    status: IntelStatus = "unconfigured"
    message: str | None = None
    signature: str | None = None
    tags: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    file_type: str | None = None
    delivery_method: str | None = None
    cached: bool = False


class UrlhausIntel(BaseModel):
    status: IntelStatus = "unconfigured"
    listed: bool = False
    message: str | None = None
    url_status: str | None = None
    threat: str | None = None
    tags: list[str] = Field(default_factory=list)
    date_added: str | None = None
    url_count: int = 0
    payload_count: int = 0
    blacklists: dict[str, str] = Field(default_factory=dict)
    urlhaus_link: str | None = None
    cached: bool = False


class AnalysisResult(BaseModel):
    scan_type: IndicatorKind
    indicator_type: IndicatorKind
    indicator: str | None = None
    was_cleaned: bool = False
    score: int
    verdict: VerdictLabel
    severity: SeverityLevel
    summary: str
    factors: list[ScoreFactor] = Field(default_factory=list)
    hashes: HashesSummary = Field(default_factory=HashesSummary)
    file: FileMetadata = Field(default_factory=FileMetadata)
    pe: PeSummary | None = None
    entropy: EntropySummary | None = None
    iocs: IocSummary = Field(default_factory=IocSummary)
    yara: list[YaraMatch] = Field(default_factory=list)
    virustotal: VirusTotalIntel = Field(default_factory=VirusTotalIntel)
    malwarebazaar: MalwareBazaarIntel = Field(default_factory=MalwareBazaarIntel)
    urlhaus: UrlhausIntel | None = None
