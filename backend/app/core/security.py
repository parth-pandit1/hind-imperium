"""File-upload validation and safety utilities."""

import time
import uuid
from pathlib import Path

from app.core.config import settings

ALLOWED_EXTENSIONS: set[str] = {
    ".exe", ".dll", ".sys", ".bin", ".elf",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".js", ".vbs", ".ps1", ".bat", ".cmd",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".apk", ".jar", ".msi", ".iso",
}


def validate_file_size(size_bytes: int) -> bool:
    """Check that file size does not exceed the configured maximum."""
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    return size_bytes <= max_bytes


def generate_safe_filename(original_name: str) -> str:
    """Generate a random filename preserving the original extension."""
    ext = Path(original_name).suffix.lower()
    return f"{uuid.uuid4().hex}{ext}"


def get_upload_path(safe_name: str) -> Path:
    """Return the full path for a safely-named upload."""
    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)
    return upload_dir / safe_name


def cleanup_old_uploads() -> int:
    """Delete uploaded files older than the retention period. Returns count deleted."""
    upload_dir = Path(settings.UPLOAD_DIR)
    if not upload_dir.exists():
        return 0

    max_age = settings.FILE_RETENTION_HOURS * 3600
    now = time.time()
    deleted = 0

    for entry in upload_dir.iterdir():
        if entry.is_file() and (now - entry.stat().st_mtime) > max_age:
            entry.unlink()
            deleted += 1

    return deleted
