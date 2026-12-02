"""Printable string extraction from binary files — ASCII and UTF-16LE with security tagging."""

import re
from pathlib import Path

MIN_LENGTH = 4

ASCII_RE = re.compile(rb"[ -~]{%d,}" % MIN_LENGTH)
UNICODE_RE = re.compile(rb"(?:[ -~]\x00){%d,}" % MIN_LENGTH)

# Regex patterns for tagging strings
TAG_PATTERNS = [
    ("url", re.compile(r"https?://", re.IGNORECASE)),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("registry", re.compile(r"\b(?:HKEY_|HKLM\\|HKCU\\|Software\\Microsoft)", re.IGNORECASE)),
    ("path", re.compile(r"(?:[a-zA-Z]:\\|/bin/|/usr/|/etc/)", re.IGNORECASE)),
    (
        "api",
        re.compile(
            r"\b(?:VirtualAlloc|CreateProcess|WriteProcessMemory|LoadLibrary|"
            r"GetProcAddress|ShellExecute|WinExec)\w*\b",
            re.IGNORECASE,
        ),
    ),
    (
        "crypto",
        re.compile(
            r"\b(?:AES|RSA|DES|RC4|SHA256|MD5|BEGIN RSA|BEGIN PUBLIC KEY|"
            r"Bitcoin|wallet\.dat)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "powershell",
        re.compile(
            r"\b(?:powershell|cmd\.exe|IEX|DownloadString|WScript|cscript)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ransomware",
        re.compile(
            r"\b(?:vssadmin|delete shadows|wbadmin|recover your files|\.locked)\b",
            re.IGNORECASE,
        ),
    ),
]


def tag_string(s: str) -> list[str]:
    """Assign contextual security tags to an extracted string."""
    tags: list[str] = []
    for tag_name, pattern in TAG_PATTERNS:
        if pattern.search(s):
            tags.append(tag_name)
    return tags


def extract_strings(file_path: Path, max_strings: int = 500) -> list[dict[str, str | list[str]]]:
    """Extract ASCII and UTF-16LE strings and assign security tags."""
    try:
        data = file_path.read_bytes()
    except Exception:
        return []

    results: list[dict[str, str | list[str]]] = []
    seen: set[str] = set()

    # 1. ASCII strings
    for match in ASCII_RE.finditer(data):
        try:
            val = match.group().decode("ascii")
            if val not in seen and len(val.strip()) >= MIN_LENGTH:
                seen.add(val)
                results.append({
                    "value": val,
                    "encoding": "ascii",
                    "tags": tag_string(val),
                })
                if len(results) >= max_strings:
                    return results
        except Exception:
            continue

    # 2. UTF-16LE strings
    for match in UNICODE_RE.finditer(data):
        try:
            val = match.group().decode("utf-16-le", errors="replace")
            if val not in seen and len(val.strip()) >= MIN_LENGTH:
                seen.add(val)
                results.append({
                    "value": val,
                    "encoding": "utf-16le",
                    "tags": tag_string(val),
                })
                if len(results) >= max_strings:
                    return results
        except Exception:
            continue

    return results
