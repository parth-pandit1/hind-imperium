"""Tests for 24-hour file cleanup task."""

import os
import time
from pathlib import Path
from app.core.config import settings
from app.workers.tasks import cleanup_old_uploads


def test_cleanup_deletes_files_older_than_retention(tmp_path: Path):
    """Files older than 24 hours are unlinked while recent files are preserved."""
    old_upload_dir = settings.UPLOAD_DIR
    try:
        settings.UPLOAD_DIR = str(tmp_path)

        old_file = tmp_path / "old_sample.bin"
        old_file.write_bytes(b"old data")
        # Set modification time to 25 hours ago
        past_time = time.time() - (25 * 3600)
        os.utime(old_file, (past_time, past_time))

        new_file = tmp_path / "new_sample.bin"
        new_file.write_bytes(b"new data")

        res = cleanup_old_uploads()
        assert res["deleted_files"] == 1
        assert not old_file.exists()
        assert new_file.exists()
    finally:
        settings.UPLOAD_DIR = old_upload_dir
