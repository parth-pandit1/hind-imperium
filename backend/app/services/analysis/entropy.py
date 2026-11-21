"""File entropy calculation for detecting packed/encrypted content."""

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


def file_entropy(file_path: Path) -> dict[str, float]:
    """Calculate overall entropy of a file."""
    data = file_path.read_bytes()
    return {
        "overall_entropy": calculate_entropy(data),
        "file_size_bytes": len(data),
    }
