"""Tests for explainable 0-100 threat scoring & verdict bands."""

from app.services.analysis.scoring import calculate_threat_score, verdict_for_score


def test_verdict_bands():
    assert verdict_for_score(0) == ("Clean", "clean")
    assert verdict_for_score(19) == ("Clean", "clean")
    assert verdict_for_score(20) == ("Low risk", "low")
    assert verdict_for_score(39) == ("Low risk", "low")
    assert verdict_for_score(40) == ("Suspicious", "medium")
    assert verdict_for_score(59) == ("Suspicious", "medium")
    assert verdict_for_score(60) == ("Likely malicious", "high")
    assert verdict_for_score(79) == ("Likely malicious", "high")
    assert verdict_for_score(80) == ("Malicious", "critical")
    assert verdict_for_score(100) == ("Malicious", "critical")


def test_clean_file_scores_zero():
    result = calculate_threat_score({"scan_type": "file"})
    assert result["score"] == 0
    assert result["verdict"] == "Clean"
    assert result["severity"] == "clean"
    assert result["factors"] == []


def test_intel_scoring_vt_and_malwarebazaar():
    result = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 50,
            "suspicious": 0,
            "harmless": 5,
            "undetected": 15,
            "threat_label": "ransomware.lockbit",
        },
        "malwarebazaar": {
            "status": "ok",
            "signature": "LockBit",
        },
    })
    # 40 (VT) + 25 (MB) = 65 -> Likely malicious
    assert result["score"] == 65
    assert result["verdict"] == "Likely malicious"
    assert result["severity"] == "high"
    labels = [f["label"] for f in result["factors"]]
    assert "VirusTotal Detections" in labels
    assert "MalwareBazaar Match" in labels


def test_score_strictly_capped_at_100():
    result = calculate_threat_score({
        "scan_type": "file",
        "virustotal": {
            "status": "ok",
            "malicious": 60,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 5,
        },
        "malwarebazaar": {"status": "ok", "signature": "LockBit"},
        "yara": [{"rule": "ransomware_shadow_deletion", "severity": "critical"}],
        "pe": {
            "is_pe": True,
            "anomalies": ["W^X", "raw size 0"],
            "suspicious_imports": [{"name": "VirtualAlloc", "dll": "KERNEL32.dll"}],
        },
        "entropy": {"overall": 7.9, "sections": [{"name": ".upx", "entropy": 7.9, "size": 512}]},
        "iocs": {"counts": {"urls": 3, "ips": 3, "registry_keys": 3}},
    })
    assert result["score"] == 100
    assert result["verdict"] == "Malicious"
    assert result["severity"] == "critical"
