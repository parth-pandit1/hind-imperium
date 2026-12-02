"""Tests for printable string extraction and security tagging."""

from pathlib import Path

from app.services.analysis.strings import extract_strings


def test_extract_and_tag_strings(tmp_path: Path):
    """Extracts ASCII and UTF-16 strings and assigns contextual security tags."""
    sample = tmp_path / "strings_sample.bin"
    content = (
        b"Regular text string\n"
        b"http://malicious-c2.com/beacon\n"
        b"HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
        b"VirtualAllocEx\n"
        b"powershell -nop -w hidden\n"
    )
    sample.write_bytes(content)

    strings = extract_strings(sample, max_strings=100)
    values = [s["value"] for s in strings]

    assert any("http://malicious-c2.com/beacon" in v for v in values)
    assert any("HKEY_LOCAL_MACHINE" in v for v in values)
    assert any("VirtualAllocEx" in v for v in values)

    # Check tags
    url_str = next(s for s in strings if "http://" in s["value"])
    assert "url" in url_str["tags"]

    api_str = next(s for s in strings if "VirtualAllocEx" in s["value"])
    assert "api" in api_str["tags"]
