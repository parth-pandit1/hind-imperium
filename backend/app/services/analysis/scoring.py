"""Explainable 0-100 threat scoring engine for file scans and stateless indicator lookups.

Verdict Bands:
  - 0  - 19:  Clean            (severity: clean)
  - 20 - 39:  Low risk         (severity: low)
  - 40 - 59:  Suspicious       (severity: medium)
  - 60 - 79:  Likely malicious (severity: high)
  - 80 - 100: Malicious        (severity: critical)

Hash Mode Weights (max 100):
  - VirusTotal Detections: up to 60 points (scaled by malicious ratio; floor 35 when >= 30%)
  - MalwareBazaar Verified Hit: +30 points
  - Sandbox Malicious Verdict: +10 points
  - Cross-Source Malware Consensus: guarantees 80+ (Malicious) when MalwareBazaar hit
    and >= 30% VirusTotal detections both match.

URL / Domain / IP Mode Weights (max 100):
  - VirusTotal Detections: up to 55 points
  - URLhaus Listing: +30 points (+5 extra when url_status is "online")
  - Negative VirusTotal Reputation: up to 10 points
  - Cross-Source Consensus: guarantees 80+ (Malicious) when URLhaus listed + VT flagged.

File Mode Weights (unchanged):
  - VirusTotal (max 40), MalwareBazaar (+25), YARA (max 80), PE (max 35),
    Entropy (max 25), File Type Mismatch (+10), Extracted IOCs (max 15).
"""

from typing import Any


def verdict_for_score(score: int) -> tuple[str, str]:
    """Return (verdict_label, severity_slug) for a 0-100 score."""
    if score >= 80:
        return "Malicious", "critical"
    if score >= 60:
        return "Likely malicious", "high"
    if score >= 40:
        return "Suspicious", "medium"
    if score >= 20:
        return "Low risk", "low"
    return "Clean", "clean"


def _build_summary(
    scan_type: str,
    score: int,
    verdict: str,
    factors: list[dict[str, Any]],
    vt: dict[str, Any],
    mb: dict[str, Any],
    uh: dict[str, Any] | None = None,
) -> str:
    subject_map = {
        "file": "submitted file",
        "hash": "queried hash",
        "url": "queried URL",
        "domain": "queried domain",
        "ip": "queried IP address",
    }
    subject = subject_map.get(scan_type, "submitted indicator")
    if score == 0:
        if scan_type in {"url", "domain", "ip"}:
            return (
                f"The {subject} scored 0/100 ({verdict}) with no known malicious reports in "
                "VirusTotal or URLhaus. Absence of prior public reports is not proof of safety."
            )
        if vt.get("status") == "not_found" and mb.get("status") == "not_found":
            return (
                f"The {subject} scored 0/100 ({verdict}) with no matches in VirusTotal or "
                "MalwareBazaar. Absence of prior public reports does not prove it is safe."
            )
        return (
            f"The {subject} scored 0/100 ({verdict}) across active checks with no known "
            "malicious reports or high-risk behavioral indicators detected."
        )

    top_reasons = "; ".join(f["reason"] for f in factors[:2])
    family_note = ""
    if uh and uh.get("listed") and uh.get("threat"):
        family_note = f" URLhaus classification: {uh['threat']}."
    elif mb.get("status") == "ok" and mb.get("signature"):
        family_note = f" MalwareBazaar family: {mb['signature']}."
    elif vt.get("status") == "ok" and vt.get("threat_label"):
        family_note = f" VirusTotal threat classification: {vt['threat_label']}."

    return (
        f"The {subject} is assessed as {verdict} ({score}/100) driven by {top_reasons}."
        f"{family_note}"
    )


def _score_hash_mode(vt: dict[str, Any], mb: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Dedicated weighting for hash-only lookups where local file inspection is skipped."""
    factors: list[dict[str, Any]] = []
    vt_points = 0
    vt_ratio = 0.0

    if vt.get("status") == "ok":
        malicious = int(vt.get("malicious", 0))
        suspicious = int(vt.get("suspicious", 0))
        harmless = int(vt.get("harmless", 0))
        undetected = int(vt.get("undetected", 0))
        total_engines = malicious + suspicious + harmless + undetected

        if total_engines > 0 and malicious > 0:
            vt_ratio = malicious / total_engines
            vt_points = min(60, round(vt_ratio * 60))
            vt_points = max(35, vt_points) if vt_ratio >= 0.30 else max(5, vt_points)
            factors.append({
                "label": "VirusTotal Detections",
                "points": vt_points,
                "max_points": 60,
                "reason": (
                    f"{malicious}/{total_engines} engines ({vt_ratio:.0%}) flagged malicious"
                    + (f", {suspicious} suspicious" if suspicious else "")
                ),
            })
        elif total_engines > 0 and suspicious > 0:
            vt_points = 3
            factors.append({
                "label": "VirusTotal Detections",
                "points": vt_points,
                "max_points": 60,
                "reason": f"{suspicious}/{total_engines} engines marked suspicious",
            })

    mb_points = 0
    if mb.get("status") == "ok":
        mb_points = 30
        sig = mb.get("signature")
        factors.append({
            "label": "MalwareBazaar Match",
            "points": mb_points,
            "max_points": 30,
            "reason": (
                f"Verified sample in MalwareBazaar ({sig})"
                if sig
                else "Verified malicious hash in MalwareBazaar"
            ),
        })

    sandbox_verdicts = vt.get("sandbox_verdicts") or []
    malicious_sandboxes = [
        str(sv.get("engine", "sandbox"))
        for sv in sandbox_verdicts
        if isinstance(sv, dict) and str(sv.get("category", "")).lower() == "malicious"
    ]
    sandbox_points = 0
    if malicious_sandboxes:
        sandbox_points = 10
        factors.append({
            "label": "Sandbox Verdicts",
            "points": sandbox_points,
            "max_points": 10,
            "reason": f"Malicious verdict from {', '.join(malicious_sandboxes[:3])}",
        })

    subtotal = vt_points + mb_points + sandbox_points
    if mb.get("status") == "ok" and vt_ratio >= 0.30 and subtotal < 80:
        consensus_bonus = 80 - subtotal
        sig_label = f" ({mb['signature']})" if mb.get("signature") else ""
        factors.append({
            "label": "Cross-Source Consensus",
            "points": consensus_bonus,
            "max_points": 15,
            "reason": (
                f"MalwareBazaar family{sig_label} corroborated by {vt_ratio:.0%} VT detections"
            ),
        })
        subtotal += consensus_bonus

    return min(100, subtotal), factors


def _score_indicator_mode(
    vt: dict[str, Any], uh: dict[str, Any]
) -> tuple[int, list[dict[str, Any]]]:
    """Dedicated weighting for URL, domain, and IP lookups using VirusTotal + URLhaus."""
    factors: list[dict[str, Any]] = []
    vt_points = 0
    vt_malicious = 0

    if vt.get("status") == "ok":
        malicious = int(vt.get("malicious", 0))
        suspicious = int(vt.get("suspicious", 0))
        harmless = int(vt.get("harmless", 0))
        undetected = int(vt.get("undetected", 0))
        total_engines = malicious + suspicious + harmless + undetected
        vt_malicious = malicious

        if total_engines > 0 and malicious > 0:
            vt_ratio = malicious / total_engines
            scaled = round(vt_ratio * 110)
            if vt_ratio >= 0.25 or malicious >= 15:
                floor = 35
            elif malicious >= 5:
                floor = 22
            elif malicious >= 2:
                floor = 15
            else:
                floor = 8
            vt_points = min(55, max(floor, scaled))
            factors.append({
                "label": "VirusTotal Detections",
                "points": vt_points,
                "max_points": 55,
                "reason": (
                    f"{malicious}/{total_engines} vendors ({vt_ratio:.0%}) flagged malicious"
                    + (f", {suspicious} suspicious" if suspicious else "")
                ),
            })
        elif total_engines > 0 and suspicious > 0:
            vt_points = min(15, max(3, suspicious * 2))
            factors.append({
                "label": "VirusTotal Detections",
                "points": vt_points,
                "max_points": 55,
                "reason": f"{suspicious}/{total_engines} vendors marked suspicious",
            })

    uh_points = 0
    uh_online_points = 0
    uh_listed = bool(uh.get("status") == "ok" and uh.get("listed"))
    if uh_listed:
        uh_points = 30
        threat = uh.get("threat")
        factors.append({
            "label": "URLhaus Listing",
            "points": uh_points,
            "max_points": 30,
            "reason": (
                f"Listed on abuse.ch URLhaus ({threat})"
                if threat
                else "Listed on abuse.ch URLhaus"
            ),
        })
        if str(uh.get("url_status") or "").lower() == "online":
            uh_online_points = 5
            factors.append({
                "label": "URLhaus Active Status",
                "points": uh_online_points,
                "max_points": 5,
                "reason": "URLhaus reports this threat is currently online",
            })

    rep_points = 0
    rep = vt.get("reputation")
    if vt.get("status") == "ok" and isinstance(rep, int) and rep < 0:
        rep_points = min(10, max(2, round(abs(rep) / 10)))
        factors.append({
            "label": "VirusTotal Reputation",
            "points": rep_points,
            "max_points": 10,
            "reason": f"Negative VirusTotal community reputation ({rep})",
        })

    subtotal = vt_points + uh_points + uh_online_points + rep_points
    if uh_listed and vt_malicious >= 1 and subtotal < 80:
        consensus_bonus = 80 - subtotal
        factors.append({
            "label": "Cross-Source Consensus",
            "points": consensus_bonus,
            "max_points": max(15, consensus_bonus),
            "reason": (
                f"URLhaus listing corroborated by {vt_malicious} VirusTotal vendor detection(s)"
            ),
        })
        subtotal += consensus_bonus

    return min(100, subtotal), factors


def _score_file_mode(analysis: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Local static + optional threat-intel scoring for uploaded files."""
    factors: list[dict[str, Any]] = []
    vt = analysis.get("virustotal") or {}
    mb = analysis.get("malwarebazaar") or {}

    # 1. VirusTotal Detections (up to 40 pts)
    vt_points = 0
    if vt.get("status") == "ok":
        malicious = int(vt.get("malicious", 0))
        suspicious = int(vt.get("suspicious", 0))
        harmless = int(vt.get("harmless", 0))
        undetected = int(vt.get("undetected", 0))
        total_engines = malicious + suspicious + harmless + undetected

        if total_engines > 0 and (malicious + suspicious) > 0:
            ratio = (malicious + 0.5 * suspicious) / total_engines
            raw_pts = round(ratio * 80)
            floor_pts = 5 if malicious > 0 else 2
            vt_points = min(40, max(floor_pts, raw_pts))
            factors.append({
                "label": "VirusTotal Detections",
                "points": vt_points,
                "max_points": 40,
                "reason": (
                    f"{malicious} malicious and {suspicious} suspicious "
                    f"out of {total_engines} engines"
                ),
            })

    # 2. MalwareBazaar Hit (+25 pts)
    mb_points = 0
    if mb.get("status") == "ok":
        mb_points = 25
        sig = mb.get("signature")
        factors.append({
            "label": "MalwareBazaar Match",
            "points": mb_points,
            "max_points": 25,
            "reason": (
                f"Verified sample in MalwareBazaar ({sig})"
                if sig
                else "Verified malicious hash in MalwareBazaar"
            ),
        })

    # 3. YARA Signatures (up to 80 pts)
    yara_matches = analysis.get("yara") or []
    yara_points = 0
    if yara_matches:
        severities = {str(m.get("severity", "medium")).lower() for m in yara_matches}
        rule_names = [str(m.get("rule", "unknown")) for m in yara_matches]

        if "critical" in severities:
            yara_points = 80
        elif "high" in severities:
            yara_points = 55
        elif "medium" in severities:
            yara_points = 30
        else:
            yara_points = 15

        factors.append({
            "label": "YARA Signatures",
            "points": yara_points,
            "max_points": 80,
            "reason": f"Matched {len(yara_matches)} rule(s): {', '.join(rule_names[:3])}",
        })

    # 4. PE Structure & Imports (up to 35 pts)
    pe_data = analysis.get("pe")
    pe_points = 0
    if pe_data and pe_data.get("is_pe"):
        anomalies = pe_data.get("anomalies", [])
        suspicious_imports = pe_data.get("suspicious_imports", [])
        reasons: list[str] = []

        if any("W^X" in a for a in anomalies):
            pe_points += 20
            reasons.append("W^X writable/executable section")

        if any("raw size 0" in a for a in anomalies):
            pe_points += 15
            reasons.append("packed section (raw size 0)")

        if suspicious_imports:
            pe_points += min(15, len(suspicious_imports) * 3)
            reasons.append(f"{len(suspicious_imports)} high-risk Windows API import(s)")

        pe_points = min(35, pe_points)
        if pe_points > 0:
            factors.append({
                "label": "PE Structure & Imports",
                "points": pe_points,
                "max_points": 35,
                "reason": "; ".join(reasons),
            })

    # 5. Entropy Analysis (up to 25 pts)
    entropy_data = analysis.get("entropy") or {}
    overall_entropy = float(entropy_data.get("overall", 0.0))
    sections = entropy_data.get("sections") or []
    entropy_points = 0
    entropy_reasons: list[str] = []

    if overall_entropy >= 7.2:
        entropy_points += 15
        entropy_reasons.append(f"high overall entropy ({overall_entropy:.2f}/8.0)")
    elif overall_entropy >= 6.8:
        entropy_points += 8
        entropy_reasons.append(f"elevated overall entropy ({overall_entropy:.2f}/8.0)")

    high_sections = [s.get("name", "section") for s in sections if s.get("entropy", 0.0) >= 7.0]
    if high_sections:
        entropy_points += 10
        entropy_reasons.append(f"section >= 7.0 threshold ({', '.join(high_sections[:2])})")

    entropy_points = min(25, entropy_points)
    if entropy_points > 0:
        factors.append({
            "label": "Entropy & Packing",
            "points": entropy_points,
            "max_points": 25,
            "reason": "; ".join(entropy_reasons),
        })

    # 6. Extension Mismatch (+10 pts)
    file_info = analysis.get("file") or {}
    mismatch_points = 0
    if file_info.get("extension_mismatch"):
        mismatch_points = 10
        factors.append({
            "label": "File Type Mismatch",
            "points": mismatch_points,
            "max_points": 10,
            "reason": f"Header ({file_info.get('mime', 'binary')}) disagrees with file extension",
        })

    # 7. Extracted Network / Persistence IOCs (up to 15 pts)
    iocs_data = analysis.get("iocs") or {}
    counts = iocs_data.get("counts") or {}
    signal_count = (
        int(counts.get("urls", len(iocs_data.get("urls", []))))
        + int(counts.get("ips", len(iocs_data.get("ips", []))))
        + int(counts.get("registry_keys", len(iocs_data.get("registry_keys", []))))
    )
    ioc_points = 0
    if signal_count > 0:
        ioc_points = min(15, signal_count * 2)
        factors.append({
            "label": "Extracted IOCs",
            "points": ioc_points,
            "max_points": 15,
            "reason": f"{signal_count} network/persistence indicator(s) extracted",
        })

    total_score = min(
        100,
        vt_points
        + mb_points
        + yara_points
        + pe_points
        + entropy_points
        + mismatch_points
        + ioc_points,
    )
    return total_score, factors


def calculate_threat_score(analysis: dict[str, Any]) -> dict[str, Any]:
    """Calculate transparent 0-100 score, verdict, factors, and plain-English summary."""
    scan_type = str(analysis.get("scan_type", "file"))
    vt = analysis.get("virustotal") or {}
    mb = analysis.get("malwarebazaar") or {}
    uh = analysis.get("urlhaus") or {}

    if scan_type == "hash":
        total_score, factors = _score_hash_mode(vt, mb)
    elif scan_type in {"url", "domain", "ip"}:
        total_score, factors = _score_indicator_mode(vt, uh)
    else:
        total_score, factors = _score_file_mode(analysis)

    verdict, severity = verdict_for_score(total_score)
    summary = _build_summary(scan_type, total_score, verdict, factors, vt, mb, uh)

    return {
        "score": total_score,
        "verdict": verdict,
        "severity": severity,
        "summary": summary,
        "factors": factors,
    }
