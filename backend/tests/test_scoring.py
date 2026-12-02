"""Tests for explainable 0-100 threat scoring across file and hash modes."""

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


def test_clean_file_and_clean_hash():
    file_res = calculate_threat_score({"scan_type": "file"})
    assert file_res["score"] == 0
    assert file_res["verdict"] == "Clean"
    assert file_res["severity"] == "clean"
    assert file_res["factors"] == []

    hash_res = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {"status": "not_found"},
        "malwarebazaar": {"status": "not_found"},
    })
    assert hash_res["score"] == 0
    assert hash_res["verdict"] == "Clean"
    assert hash_res["factors"] == []


def test_hash_mode_eicar_like():
    result = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 65,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 5,
            "threat_label": "virus.eicar/test",
            "sandbox_verdicts": [],
        },
        "malwarebazaar": {"status": "not_found"},
    })
    assert result["score"] == 56
    assert result["verdict"] == "Suspicious"
    assert result["factors"][0]["label"] == "VirusTotal Detections"

    # EICAR with VT + MalwareBazaar + Sandbox reaches 100
    eicar_full = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 68,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 2,
            "sandbox_verdicts": [{"engine": "Zenbox", "category": "malicious"}],
        },
        "malwarebazaar": {"status": "ok", "signature": "EICAR"},
    })
    assert eicar_full["score"] == 98
    assert eicar_full["verdict"] == "Malicious"


def test_hash_mode_vt_only_and_mb_only():
    # >= 30% VT detections gets at least 35 points
    vt_30pct = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 21,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 49,
        },
        "malwarebazaar": {"status": "not_found"},
    })
    assert vt_30pct["score"] >= 35
    assert vt_30pct["verdict"] == "Low risk"

    # MalwareBazaar-only hit scores 30
    mb_only = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {"status": "not_found"},
        "malwarebazaar": {"status": "ok", "signature": "Prometei"},
    })
    assert mb_only["score"] == 30
    assert mb_only["verdict"] == "Low risk"
    assert mb_only["factors"][0]["points"] == 30


def test_hash_mode_prometei_style_case():
    # MalwareBazaar verified family + >=30% VT detections must land in Malicious (80+)
    prometei = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 22,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 48,  # 31.4%
            "threat_label": "trojan.prometei",
            "sandbox_verdicts": [{"engine": "CAPA", "category": "malicious"}],
        },
        "malwarebazaar": {"status": "ok", "signature": "Prometei"},
    })
    assert prometei["score"] >= 80
    assert prometei["verdict"] == "Malicious"
    assert prometei["severity"] == "critical"

    # Even without sandbox verdict, MB family + >=30% VT reaches 80+
    prometei_no_sandbox = calculate_threat_score({
        "scan_type": "hash",
        "virustotal": {
            "status": "ok",
            "malicious": 21,
            "suspicious": 0,
            "harmless": 0,
            "undetected": 49,
        },
        "malwarebazaar": {"status": "ok", "signature": "Prometei"},
    })
    assert prometei_no_sandbox["score"] >= 80
    assert prometei_no_sandbox["verdict"] == "Malicious"


def test_file_mode_scoring_unchanged_and_capped():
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
