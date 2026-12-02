"""Tests for regex-based IOC extraction."""

from pathlib import Path

from app.services.analysis.iocs import extract_iocs


def test_extract_network_and_host_iocs(tmp_path: Path):
    """Extracts IPv4, domains, URLs, emails, registry keys, and file paths."""
    sample = tmp_path / "iocs_sample.txt"
    sample.write_text(
        "Contact: analyst@security.org\n"
        "Connect to C2 at https://threat-domain.ru/gate.php or 194.26.29.112:8080\n"
        "Persistence in HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor\n"
        "Payload located at C:\\Windows\\System32\\drivers\\evil.sys\n"
        "Benign false positive to ignore: schemas.microsoft.com\n"
    )

    iocs = extract_iocs(sample)
    assert "194.26.29.112" in iocs["ips"]
    assert "https://threat-domain.ru/gate.php" in iocs["urls"]
    assert "threat-domain.ru" in iocs["domains"]
    assert "schemas.microsoft.com" not in iocs["domains"]
    assert "analyst@security.org" in iocs["emails"]
    assert any("CurrentVersion\\Run" in r for r in iocs["registry_keys"])
    assert any("evil.sys" in p for p in iocs["file_paths"])
