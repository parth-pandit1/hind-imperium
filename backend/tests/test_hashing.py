"""Tests for the hashing service."""

import tempfile
from pathlib import Path

from app.services.analysis.hashing import compute_hashes


def test_compute_hashes_known_content():
    """Hashing known content should produce deterministic results."""
    with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as f:
        f.write(b"hello world")
        f.flush()
        path = Path(f.name)

    hashes = compute_hashes(path)
    path.unlink()

    assert len(hashes["md5"]) == 32
    assert len(hashes["sha1"]) == 40
    assert len(hashes["sha256"]) == 64
    # Known SHA256 of "hello world"
    assert hashes["sha256"] == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
