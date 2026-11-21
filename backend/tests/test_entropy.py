"""Tests for the entropy calculator."""

from app.services.analysis.entropy import calculate_entropy


def test_zero_entropy_for_uniform_data():
    """Repeated single-byte data has zero entropy."""
    assert calculate_entropy(b"\x00" * 1000) == 0.0


def test_high_entropy_for_random_data():
    """Data with all 256 byte values should have high entropy."""
    data = bytes(range(256)) * 10
    entropy = calculate_entropy(data)
    assert entropy > 7.5


def test_empty_data_returns_zero():
    """Empty input should return 0."""
    assert calculate_entropy(b"") == 0.0
