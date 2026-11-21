"""File type detection."""

from pathlib import Path


def detect_filetype(file_path: Path) -> dict[str, str]:
    """Detect MIME type and description of a file.

    Uses python-magic when available; falls back to extension-based guessing.
    """
    try:
        import magic

        mime = magic.from_file(str(file_path), mime=True)
        description = magic.from_file(str(file_path))
    except ImportError:
        import mimetypes

        mime, _ = mimetypes.guess_type(str(file_path))
        mime = mime or "application/octet-stream"
        description = f"guessed from extension: {file_path.suffix}"

    return {"mime": mime, "description": description}
