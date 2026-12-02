"""File and section entropy calculation for detecting packed or encrypted content."""

import math
from pathlib import Path


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte sequence (0.0 – 8.0)."""
    if not data:
        return 0.0

    frequency = [0] * 256
    for byte in data:
        frequency[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in frequency:
        if count > 0:
            prob = count / length
            entropy -= prob * math.log2(prob)

    return round(entropy, 4)


def analyze_entropy(
    file_path: Path, pe_sections: list[dict] | None = None
) -> dict[str, float | list[dict]]:
    """Calculate overall file entropy and per-section entropy for PE or chunked sections."""
    try:
        data = file_path.read_bytes()
    except Exception:
        data = b""

    overall = calculate_entropy(data)
    sections_result: list[dict] = []

    # If PE sections are provided, use their actual entropy & sizes
    if pe_sections:
        for s in pe_sections:
            sections_result.append({
                "name": s.get("name", "unknown"),
                "entropy": float(s.get("entropy", 0.0)),
                "size": int(s.get("raw_size", s.get("virtual_size", 0))),
            })
    elif len(data) > 0:
        # For non-PE files, divide into up to 4 virtual blocks to visualize entropy distribution
        block_size = max(512, len(data) // 4)
        for i in range(0, len(data), block_size):
            chunk = data[i : i + block_size]
            sections_result.append({
                "name": f"block_{i // block_size + 1}",
                "entropy": calculate_entropy(chunk),
                "size": len(chunk),
            })

    return {
        "overall": overall,
        "sections": sections_result,
    }
