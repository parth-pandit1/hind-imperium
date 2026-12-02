"""Tests for file type detection and extension mismatch analysis."""

from pathlib import Path

from app.services.analysis.filetype import detect_filetype


def test_detect_pe_executable(tiny_pe_file: Path):
    """Detects PE executable and confirms no extension mismatch when named .exe."""
    result = detect_filetype(tiny_pe_file, "sample.exe")
    assert "application/x-dosexec" in str(result["mime"])
    assert result["extension_mismatch"] is False


def test_extension_mismatch_pe_as_pdf(tiny_pe_file: Path):
    """Detects extension mismatch when a PE executable is named .pdf."""
    result = detect_filetype(tiny_pe_file, "invoice.pdf")
    assert "application/x-dosexec" in str(result["mime"])
    assert result["extension_mismatch"] is True


def test_detect_plain_text(text_file: Path):
    """Detects plain text document."""
    result = detect_filetype(text_file, "notes.txt")
    assert "text" in str(result["mime"])
    assert result["extension_mismatch"] is False
