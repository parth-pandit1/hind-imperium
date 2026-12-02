"""Threat scoring engine — transparent 0-100 score from local signals only.

Severity Bands:
  - Clean:    0 - 9
  - Low:     10 - 29
  - Medium:  30 - 54
  - High:    55 - 79
  - Critical: 80 - 100

Factors:
  1. YARA Signatures (max 85 points): Critical = 85, High = 55, Medium = 30, Low = 15
  2. PE Structure & Imports (max 35 points):
     W^X violation (20), Raw size 0 (15), Suspicious APIs (up to 15)
  3. Entropy Analysis (max 25 points): Overall >= 7.2 (15), Section >= 7.5 (10), Overall >= 6.8 (8)
  4. Indicators of Compromise (max 15 points): 2 points per extracted network/registry indicator
"""

from typing import Any


def calculate_threat_score(analysis: dict[str, Any]) -> dict[str, Any]:
    """Calculate transparent 0-100 threat score and factors breakdown from local signals."""
    factors: list[dict[str, Any]] = []

    # 1. YARA Signatures
    yara_matches = analysis.get("yara", [])
    yara_points = 0
    if yara_matches:
        severities = [m.get("severity", "medium").lower() for m in yara_matches]
        rule_names = [m.get("rule", "unknown") for m in yara_matches]

        if "critical" in severities:
            yara_points = 85
        elif "high" in severities:
            yara_points = 55
        elif "medium" in severities:
            yara_points = 30
        else:
            yara_points = 15

        factors.append({
            "name": "YARA Signatures",
            "points": yara_points,
            "max_points": 85,
            "reason": f"Matched {len(yara_matches)} signature(s): {', '.join(rule_names[:3])}",
        })

    # 2. PE Anomalies and Suspicious Imports
    pe_data = analysis.get("pe")
    pe_points = 0
    if pe_data and pe_data.get("is_pe"):
        anomalies = pe_data.get("anomalies", [])
        imports = pe_data.get("imports_by_dll", [])

        # Count suspicious APIs
        suspicious_apis: list[str] = []
        for dll_entry in imports:
            for fn in dll_entry.get("functions", []):
                if fn.get("suspicious"):
                    suspicious_apis.append(fn.get("name", ""))

        reasons = []
        # W^X violation
        if any("W^X" in a for a in anomalies):
            pe_points += 20
            reasons.append("W^X writable/executable section violation")

        # Zero raw size with memory allocation
        if any("raw size 0" in a for a in anomalies):
            pe_points += 15
            reasons.append("Compressed/packed section structure")

        # Suspicious APIs
        if suspicious_apis:
            api_pts = min(15, len(suspicious_apis) * 3)
            pe_points += api_pts
            reasons.append(f"{len(suspicious_apis)} high-risk API import(s)")

        pe_points = min(35, pe_points)
        if pe_points > 0:
            factors.append({
                "name": "PE Structure & Imports",
                "points": pe_points,
                "max_points": 35,
                "reason": "; ".join(reasons) if reasons else "PE structural anomalies detected",
            })

    # 3. Entropy Analysis
    entropy_data = analysis.get("entropy", {})
    overall_entropy = entropy_data.get("overall", 0.0)
    sections = entropy_data.get("sections", [])
    entropy_points = 0
    entropy_reasons = []

    if overall_entropy >= 7.2:
        entropy_points += 15
        entropy_reasons.append(f"High overall entropy ({overall_entropy:.2f} / 8.0)")
    elif overall_entropy >= 6.8:
        entropy_points += 8
        entropy_reasons.append(f"Elevated overall entropy ({overall_entropy:.2f} / 8.0)")

    high_entropy_sections = [s.get("name") for s in sections if s.get("entropy", 0.0) >= 7.5]
    if high_entropy_sections:
        entropy_points += 10
        entropy_reasons.append(f"High section entropy in {', '.join(high_entropy_sections[:2])}")

    entropy_points = min(25, entropy_points)
    if entropy_points > 0:
        factors.append({
            "name": "Entropy Analysis",
            "points": entropy_points,
            "max_points": 25,
            "reason": "; ".join(entropy_reasons),
        })

    # 4. Indicators of Compromise (IOCs)
    iocs_data = analysis.get("iocs", {})
    ioc_points = 0
    total_iocs = 0
    ioc_types = []
    for k in ["urls", "ips", "registry_keys"]:
        items = iocs_data.get(k, [])
        if items:
            total_iocs += len(items)
            ioc_types.append(f"{len(items)} {k}")

    if total_iocs > 0:
        ioc_points = min(15, total_iocs * 2)
        factors.append({
            "name": "Extracted Indicators",
            "points": ioc_points,
            "max_points": 15,
            "reason": f"Extracted {', '.join(ioc_types)}",
        })

    # Total score calculation
    total_score = min(100, yara_points + pe_points + entropy_points + ioc_points)

    # Severity bands: Clean 0-9, Low 10-29, Medium 30-54, High 55-79, Critical 80-100
    if total_score >= 80:
        severity = "critical"
    elif total_score >= 55:
        severity = "high"
    elif total_score >= 30:
        severity = "medium"
    elif total_score >= 10:
        severity = "low"
    else:
        severity = "clean"

    return {
        "value": total_score,
        "severity": severity,
        "factors": factors,
    }
