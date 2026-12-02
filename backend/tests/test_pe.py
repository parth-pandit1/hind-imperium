"""Tests for PE file analysis."""

from pathlib import Path

from app.services.analysis.pe import analyze_pe


def test_analyze_valid_pe(tiny_pe_file: Path):
    """PE parser correctly extracts sections and header attributes from a valid PE."""
    result = analyze_pe(tiny_pe_file)
    assert result is not None
    assert result["is_pe"] is True
    assert len(result["sections"]) == 1
    assert result["sections"][0]["name"] == ".text"
    assert result["sections"][0]["raw_size"] == 0x200


def test_analyze_non_pe_file(text_file: Path):
    """PE parser safely handles non-PE files without crashing."""
    result = analyze_pe(text_file)
    assert result is not None
    assert result["is_pe"] is False
    assert result["sections"] == []
    assert result["imports_by_dll"] == []
