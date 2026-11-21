"""Threat scoring engine — aggregates analysis results into a risk score."""

from typing import Any

# Score weights
WEIGHTS: dict[str, int] = {
    "yara_match": 25,
    "high_entropy": 15,
    "suspicious_imports": 10,
    "packed_sections": 20,
    "iocs_found": 10,
    "vt_detections": 20,
}


def calculate_threat_score(analysis: dict[str, Any]) -> dict[str, Any]:
    """Calculate a 0–100 threat score from analysis results.

    Returns the score, verdict, and breakdown of contributing factors.
    """
    score = 0
    breakdown: list[dict[str, Any]] = []

    # YARA matches
    yara_matches = analysis.get("yara", [])
    if yara_matches:
        points = min(WEIGHTS["yara_match"], len(yara_matches) * 10)
        score += points
        breakdown.append({"factor": "YARA matches", "points": points})

    # High entropy (possible packing)
    entropy_data = analysis.get("entropy", {})
    overall_entropy = entropy_data.get("overall_entropy", 0)
    if overall_entropy > 7.0:
        score += WEIGHTS["high_entropy"]
        breakdown.append({"factor": "High entropy", "points": WEIGHTS["high_entropy"]})

    # IOCs
    iocs = analysis.get("iocs", {})
    if iocs:
        total_iocs = sum(len(v) for v in iocs.values())
        points = min(WEIGHTS["iocs_found"], total_iocs * 2)
        score += points
        breakdown.append({"factor": "IOCs found", "points": points})

    score = min(100, score)

    if score >= 70:
        verdict = "malicious"
    elif score >= 40:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "score": score,
        "verdict": verdict,
        "breakdown": breakdown,
    }
