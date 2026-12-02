"""Indicator of Compromise (IOC) extraction via regex with low false-positive validation."""

import re
from pathlib import Path

# Specific IOC extraction patterns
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

# False positive filters
BENIGN_DOMAINS = {
    "schemas.microsoft.com", "www.w3.org", "w3.org", "microsoft.com",
    "schemas.openxmlformats.org", "purl.org", "xml.org",
}

FILTERED_IPS = {"0.0.0.0", "255.255.255.255", "127.0.0.1"}


def extract_iocs(file_path: Path) -> dict[str, list[str]]:
    """Extract and validate IOCs from printable strings in a binary or document."""
    try:
        data = file_path.read_bytes()
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return {
            "ips": [],
            "domains": [],
            "urls": [],
            "emails": [],
            "registry_keys": [],
            "file_paths": [],
        }

    results: dict[str, list[str]] = {
        "ips": [],
        "domains": [],
        "urls": [],
        "emails": [],
        "registry_keys": [],
        "file_paths": [],
    }

    # IPv4
    ips = set()
    for ip in PATTERNS["ipv4"].findall(text):
        if ip not in FILTERED_IPS and not ip.startswith("0."):
            # Avoid version numbers like 1.0.0.0
            octets = [int(x) for x in ip.split(".")]
            if sum(octets) > 2:
                ips.add(ip)
    results["ips"] = sorted(list(ips))[:50]

    # URLs
    urls = set(PATTERNS["url"].findall(text))
    results["urls"] = sorted(list(urls))[:50]

    # Domains
    domains = set()
    for d in PATTERNS["domain"].findall(text):
        lower_d = d.lower()
        if (
            lower_d not in BENIGN_DOMAINS
            and not lower_d.endswith(".dll")
            and not lower_d.endswith(".exe")
        ):
            domains.add(lower_d)
    results["domains"] = sorted(list(domains))[:50]

    # Emails
    emails = set(PATTERNS["email"].findall(text))
    results["emails"] = sorted(list(emails))[:50]

    # Registry Keys
    registry_keys = set(PATTERNS["registry_key"].findall(text))
    results["registry_keys"] = sorted(list(registry_keys))[:50]

    # File Paths
    file_paths = set(PATTERNS["file_path"].findall(text))
    results["file_paths"] = sorted(list(file_paths))[:50]

    return results
