"""File hashing utilities — streamed in chunks."""

import hashlib
from pathlib import Path


def compute_hashes(file_path: Path, chunk_size: int = 65536) -> dict[str, str | int]:
    """Compute MD5, SHA1, and SHA256 hashes and file size by streaming chunks."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0

    with open(file_path, "rb") as f:
        while chunk := f.read(chunk_size):
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)

    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
        "size": size,
    }
