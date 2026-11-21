"""Indicator of Compromise (IOC) extraction via regex."""

import re
from pathlib import Path

# Patterns for common IOC types
PATTERNS: dict[str, re.Pattern[str]] = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|net|org|info|io|ru|cn|xyz|top|tk|pw|cc)\b"
    ),
    "url": re.compile(r"https?://[^\s<>\"']{4,}"),
    "email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "registry_key": re.compile(
        r"\b(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[\w\\]+\b"
    ),
    "file_path_windows": re.compile(r"[A-Z]:\\[\w\\. -]+"),
}


def extract_iocs(file_path: Path) -> dict[str, list[str]]:
    """Extract IOCs from printable strings in a file."""
    try:
        text = file_path.read_bytes().decode("utf-8", errors="replace")
    except Exception:
        return {}

    results: dict[str, list[str]] = {}
    for ioc_type, pattern in PATTERNS.items():
        matches = list(set(pattern.findall(text)))[:100]
        if matches:
            results[ioc_type] = matches

    return results
