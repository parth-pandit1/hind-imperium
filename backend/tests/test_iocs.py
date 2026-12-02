"""Tests for regex-based IOC extraction with deduplication and per-type caps."""

from pathlib import Path

from app.services.analysis.iocs import MAX_IOCS_PER_TYPE, extract_iocs


def test_extract_network_and_host_iocs(tmp_path: Path):
    sample = tmp_path / "iocs_sample.txt"
    sample.write_text(
        "Contact: analyst@security.org\n"
        "Connect to C2 at https://threat-domain.ru/gate.php or 194.26.29.112:8080\n"
        "Duplicate IP: 194.26.29.112\n"
        "Persistence in HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Backdoor\n"
        "Payload located at C:\\Windows\\System32\\drivers\\evil.sys\n"
        "Benign false positive to ignore: schemas.microsoft.com\n"
    )

    iocs = extract_iocs(sample)
    assert iocs["ips"] == ["194.26.29.112"]
    assert "https://threat-domain.ru/gate.php" in iocs["urls"]
    assert "threat-domain.ru" in iocs["domains"]
    assert "schemas.microsoft.com" not in iocs["domains"]
    assert "analyst@security.org" in iocs["emails"]
    assert any("CurrentVersion\\Run" in r for r in iocs["registry_keys"])
    assert any("evil.sys" in p for p in iocs["file_paths"])
    assert iocs["counts"]["ips"] == 1
    assert iocs["total"] >= 5


def test_iocs_cap_at_50_with_exact_total(tmp_path: Path):
    sample = tmp_path / "many_ips.txt"
    lines = [f"198.51.100.{i % 250 + 1}" for i in range(60)]
    lines += [f"203.0.113.{i % 250 + 1}" for i in range(60)]
    sample.write_text("\n".join(lines))

    iocs = extract_iocs(sample)
    assert len(iocs["ips"]) == MAX_IOCS_PER_TYPE
    assert iocs["counts"]["ips"] > MAX_IOCS_PER_TYPE
    assert iocs["total"] >= iocs["counts"]["ips"]
