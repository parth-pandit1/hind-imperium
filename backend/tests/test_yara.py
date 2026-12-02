"""Tests for YARA rule scanning and rule files."""

from pathlib import Path

from app.services.analysis.yara import RULES_DIR, scan_with_yara


def test_yara_rule_files_exist():
    """At least 10 YARA rule files must exist in backend/yara_rules."""
    rule_files = list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara"))
    assert len(rule_files) >= 10


def test_scan_eicar_test_string(eicar_file: Path):
    """The EICAR test file matches the eicar_test_file rule with critical severity."""
    matches = scan_with_yara(eicar_file)
    assert len(matches) >= 1
    eicar_match = next((m for m in matches if m["rule"] == "eicar_test_file"), None)
    assert eicar_match is not None
    assert eicar_match["severity"] == "critical"
    assert "EICAR" in eicar_match["description"]


def test_scan_ransomware_patterns(tmp_path: Path):
    """Detects ransomware shadow copy deletion patterns."""
    f = tmp_path / "ransom.bat"
    f.write_text("vssadmin delete shadows /all /quiet\nwbadmin delete catalog")
    matches = scan_with_yara(f)
    assert any(m["rule"] == "ransomware_shadow_deletion" for m in matches)


def test_scan_clean_file_yields_no_matches(text_file: Path):
    """A clean benign file triggers no YARA rule matches."""
    matches = scan_with_yara(text_file)
    assert len(matches) == 0
