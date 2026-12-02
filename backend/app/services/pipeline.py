"""Stateless real-time NDJSON streaming pipeline for file and hash analysis."""

import datetime
import json
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
import structlog

from app.services.analysis.classifier import ClassifiedIndicator
from app.services.analysis.entropy import analyze_entropy
from app.services.analysis.filetype import detect_filetype
from app.services.analysis.hashing import compute_hashes
from app.services.analysis.iocs import extract_iocs
from app.services.analysis.pe import analyze_pe
from app.services.analysis.scoring import calculate_threat_score
from app.services.analysis.yara import scan_with_yara
from app.services.intel.malwarebazaar import lookup_hash as mb_lookup
from app.services.intel.urlhaus import lookup_indicator as uh_lookup
from app.services.intel.virustotal import lookup_hash as vt_lookup
from app.services.intel.virustotal import lookup_indicator as vt_indicator_lookup

logger = structlog.get_logger(__name__)


def _ndjson(payload: dict[str, Any]) -> str:
    return json.dumps(payload, separators=(",", ":")) + "\n"


def _stage_event(name: str, status: str, ms: int = 0) -> str:
    return _ndjson({"type": "stage", "name": name, "status": status, "ms": ms})


def _partial_event(section: str, data: Any) -> str:
    return _ndjson({"type": "partial", "section": section, "data": data})


def _elapsed_ms(start: float) -> int:
    return max(0, round((time.perf_counter() - start) * 1000))


def _intel_stage_status(intel_res: dict[str, Any]) -> str:
    status = intel_res.get("status")
    if status in {"ok", "not_found"}:
        return "done"
    if status in {"unconfigured", "quota_reached"}:
        return "skipped"
    return "failed"


def _strip_internal_meta(intel_res: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in intel_res.items() if k != "_meta"}


def _empty_iocs() -> dict[str, Any]:
    return {
        "ips": [],
        "domains": [],
        "urls": [],
        "emails": [],
        "registry_keys": [],
        "file_paths": [],
        "counts": {
            "ips": 0,
            "domains": 0,
            "urls": 0,
            "emails": 0,
            "registry_keys": 0,
            "file_paths": 0,
        },
        "total": 0,
    }


def _hash_algo(clean_hash: str) -> str:
    if len(clean_hash) == 64:
        return "sha256"
    if len(clean_hash) == 40:
        return "sha1"
    return "md5"


async def _run_intel_stages(
    target_hash: str,
) -> AsyncIterator[tuple[str, dict[str, Any] | None, dict[str, Any] | None]]:
    """Yield stage/partial events and final stripped intel payloads for MB & VT."""
    # MalwareBazaar stage
    yield _stage_event("malwarebazaar", "running", 0), None, None
    t0 = time.perf_counter()
    mb_raw = await mb_lookup(target_hash)
    mb_ms = _elapsed_ms(t0)
    mb_clean = _strip_internal_meta(mb_raw)
    yield _stage_event("malwarebazaar", _intel_stage_status(mb_clean), mb_ms), None, None
    yield _partial_event("malwarebazaar", mb_clean), None, None

    # VirusTotal stage
    yield _stage_event("virustotal", "running", 0), None, None
    t1 = time.perf_counter()
    vt_raw = await vt_lookup(target_hash)
    vt_ms = _elapsed_ms(t1)
    vt_clean = _strip_internal_meta(vt_raw)
    yield _stage_event("virustotal", _intel_stage_status(vt_clean), vt_ms), None, None
    yield _partial_event("virustotal", vt_clean), mb_raw, vt_raw


async def stream_hash_analysis(clean_hash: str) -> AsyncIterator[str]:
    """Stream NDJSON events for stateless hash intelligence analysis."""
    algo = _hash_algo(clean_hash)
    hashes: dict[str, str | None] = {"md5": None, "sha1": None, "sha256": None}
    hashes[algo] = clean_hash
    file_info: dict[str, Any] = {
        "filename": None,
        "size": None,
        "type": None,
        "mime": None,
        "extension_mismatch": False,
    }

    try:
        # 1. Hashing stage (instant digest validation)
        yield _stage_event("hashing", "running", 0)
        yield _stage_event("hashing", "done", 1)
        yield _partial_event("hashes", {"hashes": hashes, "file": file_info})

        # 2-5. File-only static stages skipped cleanly
        for stage in ("pe", "entropy", "iocs", "yara"):
            yield _stage_event(stage, "skipped", 0)

        # 6-7. Threat Intelligence (MalwareBazaar + VirusTotal)
        mb_raw: dict[str, Any] = {"status": "unconfigured"}
        vt_raw: dict[str, Any] = {"status": "unconfigured"}
        async for line, mb_done, vt_done in _run_intel_stages(clean_hash):
            yield line
            if mb_done is not None:
                mb_raw = mb_done
            if vt_done is not None:
                vt_raw = vt_done

        mb_clean = _strip_internal_meta(mb_raw)
        vt_clean = _strip_internal_meta(vt_raw)

        # Enrich hashes & file metadata if VT/MB returned full details
        for meta_src in (vt_raw.get("_meta") or {}, mb_raw.get("_meta") or {}):
            for key in ("md5", "sha1", "sha256"):
                if not hashes.get(key) and meta_src.get(key):
                    hashes[key] = str(meta_src[key]).lower()
            if file_info["size"] is None and meta_src.get("size") is not None:
                file_info["size"] = int(meta_src["size"])
            if not file_info["type"]:
                file_info["type"] = meta_src.get("type_description") or mb_clean.get("file_type")
            if not file_info["filename"]:
                file_info["filename"] = meta_src.get("meaningful_name") or meta_src.get("file_name")

        # 8. Scoring stage
        yield _stage_event("scoring", "running", 0)
        t_score = time.perf_counter()
        scored = calculate_threat_score({
            "scan_type": "hash",
            "virustotal": vt_clean,
            "malwarebazaar": mb_clean,
        })
        yield _stage_event("scoring", "done", _elapsed_ms(t_score))

        final_result = {
            "scan_type": "hash",
            "indicator_type": "hash",
            "indicator": clean_hash,
            "was_cleaned": False,
            **scored,
            "hashes": hashes,
            "file": file_info,
            "pe": None,
            "entropy": None,
            "iocs": _empty_iocs(),
            "yara": [],
            "virustotal": vt_clean,
            "malwarebazaar": mb_clean,
        }
        yield _ndjson({"type": "result", "data": final_result})

    except Exception as exc:
        logger.exception("hash_stream_error", hash=clean_hash, error=str(exc))
        yield _ndjson({"type": "error", "code": "analysis_failed", "message": str(exc)})


async def stream_indicator_analysis(classified: ClassifiedIndicator) -> AsyncIterator[str]:
    """Stream NDJSON events for hash, URL, domain, or IP indicators."""
    if classified.indicator_type == "hash":
        async for line in stream_hash_analysis(classified.cleaned):
            yield line
        return

    kind = classified.indicator_type
    target = classified.cleaned

    try:
        # 1-5. Local binary stages do not apply to network/URL indicators
        yield _stage_event("hashing", "running", 0)
        yield _stage_event("hashing", "skipped", 0)
        yield _partial_event(
            "indicator",
            {
                "indicator_type": kind,
                "indicator": target,
                "was_cleaned": classified.was_cleaned,
            },
        )
        for stage in ("pe", "entropy", "iocs", "yara"):
            yield _stage_event(stage, "skipped", 0)

        # 6. URLhaus (abuse.ch)
        yield _stage_event("urlhaus", "running", 0)
        t_uh = time.perf_counter()
        uh_raw = await uh_lookup(kind, target)
        uh_ms = _elapsed_ms(t_uh)
        uh_clean = _strip_internal_meta(uh_raw)
        yield _stage_event("urlhaus", _intel_stage_status(uh_clean), uh_ms)
        yield _partial_event("urlhaus", uh_clean)

        # 7. VirusTotal v3 (URL / domain / IP)
        yield _stage_event("virustotal", "running", 0)
        t_vt = time.perf_counter()
        vt_raw = await vt_indicator_lookup(kind, target)
        vt_ms = _elapsed_ms(t_vt)
        vt_clean = _strip_internal_meta(vt_raw)
        yield _stage_event("virustotal", _intel_stage_status(vt_clean), vt_ms)
        yield _partial_event("virustotal", vt_clean)

        # 8. Scoring
        yield _stage_event("scoring", "running", 0)
        t_score = time.perf_counter()
        scored = calculate_threat_score({
            "scan_type": kind,
            "indicator": target,
            "virustotal": vt_clean,
            "urlhaus": uh_clean,
        })
        yield _stage_event("scoring", "done", _elapsed_ms(t_score))

        final_result = {
            "scan_type": kind,
            "indicator_type": kind,
            "indicator": target,
            "was_cleaned": classified.was_cleaned,
            **scored,
            "hashes": {"md5": None, "sha1": None, "sha256": None},
            "file": {
                "filename": None,
                "size": None,
                "type": None,
                "mime": None,
                "extension_mismatch": False,
            },
            "pe": None,
            "entropy": None,
            "iocs": _empty_iocs(),
            "yara": [],
            "virustotal": vt_clean,
            "malwarebazaar": {"status": "unconfigured"},
            "urlhaus": uh_clean,
        }
        yield _ndjson({"type": "result", "data": final_result})

    except Exception as exc:
        logger.exception("indicator_stream_error", indicator_type=kind, error=str(exc))
        yield _ndjson({"type": "error", "code": "analysis_failed", "message": str(exc)})


async def stream_file_analysis(
    temp_path: Path,
    filename: str,
    precomputed_hashes: dict[str, str | int] | None = None,
) -> AsyncIterator[str]:
    """Stream NDJSON events for local static + intel analysis and ALWAYS delete temp file."""
    safe_name = Path(filename or "sample").name
    hashes: dict[str, str | None] = {"md5": None, "sha1": None, "sha256": None}
    file_info: dict[str, Any] = {
        "filename": safe_name,
        "size": 0,
        "type": "Unknown",
        "mime": "application/octet-stream",
        "extension_mismatch": False,
    }
    pe_data: dict[str, Any] | None = None
    entropy_data: dict[str, Any] = {"overall": 0.0, "sections": []}
    iocs_data: dict[str, Any] = _empty_iocs()
    yara_matches: list[dict[str, Any]] = []
    mb_clean: dict[str, Any] = {"status": "unconfigured"}
    vt_clean: dict[str, Any] = {"status": "unconfigured"}

    try:
        # 1. Hashing & file type detection
        yield _stage_event("hashing", "running", 0)
        t0 = time.perf_counter()
        try:
            computed: dict[str, str | int] = (
                precomputed_hashes
                if precomputed_hashes is not None
                else await anyio.to_thread.run_sync(compute_hashes, temp_path)
            )
            hashes = {
                "md5": str(computed["md5"]),
                "sha1": str(computed["sha1"]),
                "sha256": str(computed["sha256"]),
            }
            ft = await anyio.to_thread.run_sync(detect_filetype, temp_path, safe_name)
            file_info = {
                "filename": safe_name,
                "size": int(computed["size"]),
                "type": str(ft.get("detected", "Unknown")),
                "mime": str(ft.get("mime", "application/octet-stream")),
                "extension_mismatch": bool(ft.get("extension_mismatch", False)),
            }
            yield _stage_event("hashing", "done", _elapsed_ms(t0))
            yield _partial_event("hashes", {"hashes": hashes, "file": file_info})
        except Exception as exc:
            logger.error("hashing_stage_failed", error=str(exc))
            yield _stage_event("hashing", "failed", _elapsed_ms(t0))

        # 2. PE Analysis
        yield _stage_event("pe", "running", 0)
        t_pe = time.perf_counter()
        try:
            raw_pe = await anyio.to_thread.run_sync(analyze_pe, temp_path)
            if raw_pe.get("is_pe"):
                pe_data = raw_pe
                yield _stage_event("pe", "done", _elapsed_ms(t_pe))
                yield _partial_event("pe", pe_data)
            else:
                yield _stage_event("pe", "skipped", _elapsed_ms(t_pe))
        except Exception as exc:
            logger.error("pe_stage_failed", error=str(exc))
            yield _stage_event("pe", "failed", _elapsed_ms(t_pe))

        # 3. Entropy Analysis
        yield _stage_event("entropy", "running", 0)
        t_ent = time.perf_counter()
        try:
            pe_sections = pe_data.get("sections") if pe_data else None
            entropy_data = await anyio.to_thread.run_sync(
                analyze_entropy, temp_path, pe_sections
            )
            yield _stage_event("entropy", "done", _elapsed_ms(t_ent))
            yield _partial_event("entropy", entropy_data)
        except Exception as exc:
            logger.error("entropy_stage_failed", error=str(exc))
            yield _stage_event("entropy", "failed", _elapsed_ms(t_ent))

        # 4. IOC Extraction
        yield _stage_event("iocs", "running", 0)
        t_ioc = time.perf_counter()
        try:
            iocs_data = await anyio.to_thread.run_sync(extract_iocs, temp_path)
            yield _stage_event("iocs", "done", _elapsed_ms(t_ioc))
            yield _partial_event("iocs", iocs_data)
        except Exception as exc:
            logger.error("iocs_stage_failed", error=str(exc))
            yield _stage_event("iocs", "failed", _elapsed_ms(t_ioc))

        # 5. YARA Scanning
        yield _stage_event("yara", "running", 0)
        t_yara = time.perf_counter()
        try:
            yara_matches = await anyio.to_thread.run_sync(scan_with_yara, temp_path, 15)
            yield _stage_event("yara", "done", _elapsed_ms(t_yara))
            yield _partial_event("yara", yara_matches)
        except Exception as exc:
            logger.error("yara_stage_failed", error=str(exc))
            yield _stage_event("yara", "failed", _elapsed_ms(t_yara))

        # 6-7. Hash-only External Threat Intel (NEVER uploads file)
        target_sha256 = hashes.get("sha256") or ""
        if target_sha256:
            async for line, mb_done, vt_done in _run_intel_stages(target_sha256):
                yield line
                if mb_done is not None:
                    mb_clean = _strip_internal_meta(mb_done)
                if vt_done is not None:
                    vt_clean = _strip_internal_meta(vt_done)
        else:
            yield _stage_event("malwarebazaar", "skipped", 0)
            yield _stage_event("virustotal", "skipped", 0)

        # 8. Scoring
        yield _stage_event("scoring", "running", 0)
        t_score = time.perf_counter()
        scored = calculate_threat_score({
            "scan_type": "file",
            "file": file_info,
            "pe": pe_data,
            "entropy": entropy_data,
            "iocs": iocs_data,
            "yara": yara_matches,
            "virustotal": vt_clean,
            "malwarebazaar": mb_clean,
        })
        yield _stage_event("scoring", "done", _elapsed_ms(t_score))

        final_result = {
            "scan_type": "file",
            "indicator_type": "file",
            "indicator": safe_name,
            "was_cleaned": False,
            "analyzed_at": datetime.datetime.now(datetime.UTC).isoformat(),
            **scored,
            "hashes": hashes,
            "file": file_info,
            "pe": pe_data,
            "entropy": entropy_data,
            "iocs": iocs_data,
            "yara": yara_matches,
            "virustotal": vt_clean,
            "malwarebazaar": mb_clean,
        }
        yield _ndjson({"type": "result", "data": final_result})

    except Exception as exc:
        logger.exception("file_stream_error", filename=safe_name, error=str(exc))
        yield _ndjson({"type": "error", "code": "analysis_failed", "message": str(exc)})
    finally:
        temp_path.unlink(missing_ok=True)
        logger.info("temp_sample_deleted", exists_after_unlink=temp_path.exists())
