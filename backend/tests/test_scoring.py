"""Tests for the threat scoring engine."""

from app.services.analysis.scoring import calculate_threat_score


def test_clean_file_scores_low():
    """An empty analysis should score as clean."""
    result = calculate_threat_score({})
    assert result["score"] == 0
    assert result["verdict"] == "clean"


def test_yara_matches_increase_score():
    """YARA matches should increase the threat score."""
    analysis = {"yara": [{"rule": "test_rule"}]}
    result = calculate_threat_score(analysis)
    assert result["score"] > 0
    assert any(b["factor"] == "YARA matches" for b in result["breakdown"])


def test_high_entropy_increases_score():
    """High entropy should flag potential packing."""
    analysis = {"entropy": {"overall_entropy": 7.5}}
    result = calculate_threat_score(analysis)
    assert result["score"] >= 15


def test_score_capped_at_100():
    """Score should never exceed 100."""
    analysis = {
        "yara": [{"rule": f"r{i}"} for i in range(20)],
        "entropy": {"overall_entropy": 7.9},
        "iocs": {"ipv4": [f"1.2.3.{i}" for i in range(50)]},
    }
    result = calculate_threat_score(analysis)
    assert result["score"] <= 100
    assert result["verdict"] == "malicious"
