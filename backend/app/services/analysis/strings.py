"""Printable string extraction from binary files."""

import re
from pathlib import Path

# Minimum string length to extract
MIN_LENGTH = 4

ASCII_RE = re.compile(rb"[ -~]{%d,}" % MIN_LENGTH)
UNICODE_RE = re.compile(rb"(?:[ -~]\x00){%d,}" % MIN_LENGTH)


def extract_strings(file_path: Path, max_strings: int = 500) -> dict[str, list[str]]:
    """Extract ASCII and Unicode strings from a binary file."""
    data = file_path.read_bytes()

    ascii_strings = [m.decode("ascii") for m in ASCII_RE.findall(data)][:max_strings]
    unicode_strings = [
        m.decode("utf-16-le", errors="replace")
        for m in UNICODE_RE.findall(data)
    ][:max_strings]

    return {
        "ascii": ascii_strings,
        "unicode": unicode_strings,
        "total_count": len(ascii_strings) + len(unicode_strings),
    }
