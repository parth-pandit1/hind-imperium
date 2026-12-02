"""Indicator of Compromise (IOC) extraction via regex with low false-positive validation."""

import re
from pathlib import Path
from typing import Any

from app.services.analysis.strings import extract_strings

PATTERNS = {
    "ipv4": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
        r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
    ),
    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"(?:com|net|org|edu|gov|io|ru|cn|xyz|top|info|me|online|site|club|vip|cc|tk|ml|ga|cf|gq)\b",
        re.IGNORECASE,
    ),
    "url": re.compile(r"https?://[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,}", re.IGNORECASE),
    "email": re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
    "registry_key": re.compile(
        r"\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKLM|HKCU)"
        r"\\[a-zA-Z0-9_\\\.\-]{2,}\b",
        re.IGNORECASE,
    ),
    "file_path": re.compile(
        r"\b(?:[a-zA-Z]:\\|%(?:SystemRoot|APPDATA|LOCALAPPDATA|TEMP)%\\)"
        r"(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]+\b",
        re.IGNORECASE,
    ),
}

BENIGN_DOMAINS = {
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
    "xml.org",
}

FILTERED_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}
MAX_IOCS_PER_TYPE = 50


def extract_iocs(file_path: Path) -> dict[str, Any]:
    """Extract deduplicated IOCs grouped by type (capped at 50 each) with exact totals."""
    empty_counts = {
        "ips": 0,
        "domains": 0,
        "urls": 0,
        "emails": 0,
        "registry_keys": 0,
        "file_paths": 0,
    }
    try:
        raw_text = file_path.read_bytes().decode("utf-8", errors="replace")
        extracted = extract_strings(file_path, max_strings=2000)
        unicode_text = "\n".join(
            str(s["value"]) for s in extracted if s.get("encoding") == "utf-16le"
        )
        text = f"{raw_text}\n{unicode_text}" if unicode_text else raw_text
    except Exception:
        return {
            "ips": [],
            "domains": [],
            "urls": [],
            "emails": [],
            "registry_keys": [],
            "file_paths": [],
            "counts": empty_counts,
            "total": 0,
        }

    ips: set[str] = set()
    for ip in PATTERNS["ipv4"].findall(text):
        if ip not in FILTERED_IPS and not ip.startswith("0."):
            octets = [int(x) for x in ip.split(".")]
            if sum(octets) > 2:
                ips.add(ip)

    urls = {u.rstrip(".,;)") for u in PATTERNS["url"].findall(text)}

    domains: set[str] = set()
    for d in PATTERNS["domain"].findall(text):
        lower_d = d.lower()
        if (
            lower_d not in BENIGN_DOMAINS
            and not lower_d.endswith(".dll")
            and not lower_d.endswith(".exe")
        ):
            domains.add(lower_d)

    emails = {e.lower() for e in PATTERNS["email"].findall(text)}
    registry_keys = set(PATTERNS["registry_key"].findall(text))
    file_paths = set(PATTERNS["file_path"].findall(text))

    grouped = {
        "ips": sorted(ips),
        "domains": sorted(domains),
        "urls": sorted(urls),
        "emails": sorted(emails),
        "registry_keys": sorted(registry_keys),
        "file_paths": sorted(file_paths),
    }

    counts = {k: len(v) for k, v in grouped.items()}
    total = sum(counts.values())

    return {
        **{k: v[:MAX_IOCS_PER_TYPE] for k, v in grouped.items()},
        "counts": counts,
        "total": total,
    }
