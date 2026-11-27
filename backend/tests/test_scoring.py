"""Tests for the transparent threat scoring engine."""

from app.services.analysis.scoring import calculate_threat_score


def test_clean_file_scores_zero():
    """An empty analysis should score 0 in the clean band."""
    result = calculate_threat_score({})
    assert result["value"] == 0
    assert result["severity"] == "clean"
    assert result["factors"] == []


def test_critical_yara_matches():
    """A critical YARA match (such as EICAR) places the sample in the critical severity band."""
    analysis = {
        "yara": [{"rule": "eicar_test_file", "severity": "critical"}],
    }
    result = calculate_threat_score(analysis)
    assert result["value"] >= 80
    assert result["severity"] == "critical"
    assert any(f["name"] == "YARA Signatures" for f in result["factors"])


def test_pe_anomalies_and_entropy():
    """W^X violations and high entropy contribute additive score factors."""
    analysis = {
        "pe": {
            "is_pe": True,
            "anomalies": ["Section .text is both Writable and Executable (W^X violation)"],
            "imports_by_dll": [
                {"dll": "kernel32.dll", "functions": [{"name": "VirtualAlloc", "suspicious": True}]}
            ],
        },
        "entropy": {
            "overall": 7.4,
            "sections": [{"name": ".text", "entropy": 7.6, "size": 1024}],
        },
    }
    result = calculate_threat_score(analysis)
    assert result["value"] >= 45
    assert result["severity"] in {"medium", "high"}
    factor_names = [f["name"] for f in result["factors"]]
    assert "PE Structure & Imports" in factor_names
    assert "Entropy Analysis" in factor_names


def test_score_strictly_capped_at_100():
    """Cumulative signals across all categories must never exceed 100."""
    analysis = {
        "yara": [{"rule": "ransomware_shadow_deletion", "severity": "critical"}],
        "pe": {
            "is_pe": True,
            "anomalies": [
                "Section .text is both Writable and Executable (W^X violation)",
                "Section UPX0 has raw size 0 but allocates 8192 bytes",
            ],
            "imports_by_dll": [
                {"dll": "kernel32.dll", "functions": [{"name": "VirtualAlloc", "suspicious": True}]}
            ],
        },
        "entropy": {"overall": 7.8, "sections": [{"name": ".upx", "entropy": 7.9, "size": 2048}]},
        "iocs": {"urls": ["http://evil.com/c2"], "ips": ["1.2.3.4"]},
    }
    result = calculate_threat_score(analysis)
    assert result["value"] == 100
    assert result["severity"] == "critical"
