"""Explainable 0-100 threat scoring engine combining static signals & threat intel.

Verdict Bands:
  - 0  - 19:  Clean            (severity: clean)
  - 20 - 39:  Low risk         (severity: low)
  - 40 - 59:  Suspicious       (severity: medium)
  - 60 - 79:  Likely malicious (severity: high)
  - 80 - 100: Malicious        (severity: critical)

Factors (additive, capped at 100):
  1. VirusTotal Detections (max 40)
  2. MalwareBazaar Hit (+25)
  3. YARA Signatures (max 80: Critical 80, High 55, Medium 30, Low 15)
  4. PE Structure & Suspicious Imports (max 35)
  5. Entropy Analysis (max 25: overall >= 7.2 [+15] / >= 6.8 [+8], section >= 7.0 [+10])
  6. Extension Mismatch (+10)
  7. Extracted IOCs (max 15)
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
) -> str:
    subject = "submitted file" if scan_type == "file" else "queried hash"
    if score == 0:
        if vt.get("status") == "not_found" and mb.get("status") == "not_found":
            return (
                f"The {subject} scored 0/100 ({verdict}) with no matches in VirusTotal or "
                "MalwareBazaar. Note that absence of public threat-intel hits does not prove a "
                "binary is benign."
            )
        return (
            f"The {subject} scored 0/100 ({verdict}) across active checks with no malicious "
            "signatures or high-risk behavioral indicators detected."
        )

    top_reasons = "; ".join(f["reason"] for f in factors[:2])
    family_note = ""
    if mb.get("status") == "ok" and mb.get("signature"):
        family_note = f" Attributed MalwareBazaar family: {mb['signature']}."
    elif vt.get("status") == "ok" and vt.get("threat_label"):
        family_note = f" VirusTotal threat classification: {vt['threat_label']}."

    return (
        f"The {subject} is assessed as {verdict} ({score}/100) driven by {top_reasons}."
        f"{family_note}"
    )


def calculate_threat_score(analysis: dict[str, Any]) -> dict[str, Any]:
    """Calculate transparent 0-100 score, verdict, factors, and plain-English summary."""
    factors: list[dict[str, Any]] = []
    scan_type = str(analysis.get("scan_type", "file"))

    # 1. VirusTotal Detections (up to 40 pts)
    vt = analysis.get("virustotal") or {}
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
    mb = analysis.get("malwarebazaar") or {}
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
    verdict, severity = verdict_for_score(total_score)
    summary = _build_summary(scan_type, total_score, verdict, factors, vt, mb)

    return {
        "score": total_score,
        "verdict": verdict,
        "severity": severity,
        "summary": summary,
        "factors": factors,
    }
