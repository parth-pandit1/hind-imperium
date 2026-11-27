"""Pydantic schemas matching the frontend contract exactly."""

import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


# ── Severity & Progress ────────────────────────────────────────────────────────
ScanStatus = Literal["queued", "running", "done", "failed"]
ProgressStage = Literal[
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
    "failed",
]
SeverityLevel = Literal["clean", "low", "medium", "high", "critical"]
YaraSeverity = Literal["info", "low", "medium", "high", "critical"]
IntelStatus = Literal["ok", "not_found", "disabled", "rate_limited", "error"]


# ── Sub-schemas ────────────────────────────────────────────────────────────────
class FiletypeDetails(BaseModel):
    detected: str = "unknown"
    extension_mismatch: bool = False


class ScoreFactor(BaseModel):
    name: str
    points: int
    max_points: int
    reason: str


class ScoreDetails(BaseModel):
    value: int = 0
    severity: SeverityLevel = "clean"
    factors: list[ScoreFactor] = Field(default_factory=list)


class EntropySection(BaseModel):
    name: str
    entropy: float
    size: int


class EntropyDetails(BaseModel):
    overall: float = 0.0
    sections: list[EntropySection] = Field(default_factory=list)


class PeImportFunction(BaseModel):
    name: str
    suspicious: bool = False


class PeImportDll(BaseModel):
    dll: str
    functions: list[PeImportFunction] = Field(default_factory=list)


class PeSectionHeader(BaseModel):
    name: str
    virtual_size: int
    raw_size: int
    entropy: float


class PeDetails(BaseModel):
    is_pe: bool = False
    compile_time: str | None = None
    sections: list[PeSectionHeader] = Field(default_factory=list)
    imports_by_dll: list[PeImportDll] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)
    packer_hints: list[str] = Field(default_factory=list)


class ExtractedString(BaseModel):
    value: str
    encoding: str = "ascii"
    tags: list[str] = Field(default_factory=list)


class YaraMatch(BaseModel):
    rule: str
    severity: YaraSeverity = "medium"
    tags: list[str] = Field(default_factory=list)
    description: str = ""
    matched_strings: list[str] = Field(default_factory=list)


class IocGroup(BaseModel):
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    registry_keys: list[str] = Field(default_factory=list)
    file_paths: list[str] = Field(default_factory=list)


class TopEngine(BaseModel):
    engine: str
    result: str


class VirusTotalIntel(BaseModel):
    status: IntelStatus = "disabled"
    malicious: int | None = None
    suspicious: int | None = None
    harmless: int | None = None
    undetected: int | None = None
    threat_label: str | None = None
    top_engines: list[TopEngine] | None = None
    first_seen: str | None = None
    last_analysis: str | None = None


class MalwareBazaarIntel(BaseModel):
    status: IntelStatus = "disabled"
    signature: str | None = None
    tags: list[str] | None = None
    file_type: str | None = None
    first_seen: str | None = None
    delivery_method: str | None = None
    reporter: str | None = None


class IntelDetails(BaseModel):
    virustotal: VirusTotalIntel = Field(default_factory=VirusTotalIntel)
    malwarebazaar: MalwareBazaarIntel = Field(default_factory=MalwareBazaarIntel)


class AiDetails(BaseModel):
    status: Literal["ok", "unavailable"] = "unavailable"
    summary: str = "AI reasoning is pending or disabled."
    behaviors: list[str] = Field(default_factory=list)
    why_suspicious: list[str] = Field(default_factory=list)
    likely_family: str | None = None
    recommended_actions: list[str] = Field(default_factory=list)


# ── Main Scan Schemas ──────────────────────────────────────────────────────────
class ScanResponse(BaseModel):
    id: str
    filename: str
    size: int
    sha256: str
    md5: str
    sha1: str
    created_at: str
    status: ScanStatus
    progress_stage: ProgressStage
    error: str | None = None
    filetype: FiletypeDetails = Field(default_factory=FiletypeDetails)
    score: ScoreDetails = Field(default_factory=ScoreDetails)
    entropy: EntropyDetails = Field(default_factory=EntropyDetails)
    pe: PeDetails | None = None
    strings: list[ExtractedString] = Field(default_factory=list)
    yara: list[YaraMatch] = Field(default_factory=list)
    iocs: IocGroup = Field(default_factory=IocGroup)
    intel: IntelDetails = Field(default_factory=IntelDetails)
    ai: AiDetails = Field(default_factory=AiDetails)

    @classmethod
    def from_scan_model(cls, scan: Any) -> "ScanResponse":
        """Construct a complete ScanResponse from a Scan ORM model."""
        res = scan.result or {}

        # Created at ISO formatting
        created_str = (
            scan.created_at.isoformat()
            if isinstance(scan.created_at, datetime.datetime)
            else str(scan.created_at)
        )

        # Filetype
        filetype_data = res.get("filetype", {})
        filetype = FiletypeDetails(
            detected=filetype_data.get("detected", "unknown"),
            extension_mismatch=filetype_data.get("extension_mismatch", False),
        )

        # Score
        score_data = res.get("score", {})
        factors = [
            ScoreFactor(**f) for f in score_data.get("factors", [])
        ]
        score = ScoreDetails(
            value=score_data.get("value", 0),
            severity=score_data.get("severity", "clean"),
            factors=factors,
        )

        # Entropy
        entropy_data = res.get("entropy", {})
        sections = [
            EntropySection(**s) for s in entropy_data.get("sections", [])
        ]
        entropy = EntropyDetails(
            overall=entropy_data.get("overall", 0.0),
            sections=sections,
        )

        # PE
        pe_data = res.get("pe")
        pe = None
        if pe_data and pe_data.get("is_pe"):
            pe = PeDetails(
                is_pe=True,
                compile_time=pe_data.get("compile_time"),
                sections=[PeSectionHeader(**s) for s in pe_data.get("sections", [])],
                imports_by_dll=[
                    PeImportDll(
                        dll=dll_info.get("dll", ""),
                        functions=[PeImportFunction(**fn) for fn in dll_info.get("functions", [])],
                    )
                    for dll_info in pe_data.get("imports_by_dll", [])
                ],
                anomalies=pe_data.get("anomalies", []),
                packer_hints=pe_data.get("packer_hints", []),
            )

        # Strings
        strings = [
            ExtractedString(**s) for s in res.get("strings", [])
        ]

        # YARA
        yara_matches = [
            YaraMatch(**y) for y in res.get("yara", [])
        ]

        # IOCs
        iocs_data = res.get("iocs", {})
        iocs = IocGroup(
            ips=iocs_data.get("ips", []),
            domains=iocs_data.get("domains", []),
            urls=iocs_data.get("urls", []),
            emails=iocs_data.get("emails", []),
            registry_keys=iocs_data.get("registry_keys", []),
            file_paths=iocs_data.get("file_paths", []),
        )

        # Intel
        intel_data = res.get("intel", {})
        vt_data = intel_data.get("virustotal", {})
        mb_data = intel_data.get("malwarebazaar", {})
        intel = IntelDetails(
            virustotal=VirusTotalIntel(**vt_data) if vt_data else VirusTotalIntel(),
            malwarebazaar=MalwareBazaarIntel(**mb_data) if mb_data else MalwareBazaarIntel(),
        )

        # AI
        ai_data = res.get("ai", {})
        ai = AiDetails(
            status=ai_data.get("status", "unavailable"),
            summary=ai_data.get("summary", "AI reasoning is pending or disabled."),
            behaviors=ai_data.get("behaviors", []),
            why_suspicious=ai_data.get("why_suspicious", []),
            likely_family=ai_data.get("likely_family"),
            recommended_actions=ai_data.get("recommended_actions", []),
        )

        return cls(
            id=str(scan.id),
            filename=scan.filename,
            size=scan.size or res.get("size", 0),
            sha256=scan.sha256,
            md5=scan.md5 or res.get("md5", ""),
            sha1=scan.sha1 or res.get("sha1", ""),
            created_at=created_str,
            status=scan.status,
            progress_stage=scan.progress_stage,
            error=scan.error or res.get("error"),
            filetype=filetype,
            score=score,
            entropy=entropy,
            pe=pe,
            strings=strings,
            yara=yara_matches,
            iocs=iocs,
            intel=intel,
            ai=ai,
        )


class ScanListResponse(BaseModel):
    items: list[ScanResponse]
    total: int


class GlobalStats(BaseModel):
    total_scans: int = 0
    threats_detected: int = 0
    avg_seconds: float = 0.0


class HashLookupRequest(BaseModel):
    hash: str
