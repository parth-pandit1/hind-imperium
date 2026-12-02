"""File type detection using magic bytes with extension-mismatch check."""

import mimetypes
from pathlib import Path

# Common magic header signatures
KNOWN_MAGIC_SIGNATURES = [
    (b"MZ", "application/x-dosexec", "PE32/Executable (DOS/Windows MZ)"),
    (b"\x7fELF", "application/x-executable", "ELF Executable (Linux/Unix)"),
    (b"%PDF", "application/pdf", "PDF Document"),
    (b"PK\x03\x04", "application/zip", "ZIP Archive"),
    (b"PK\x05\x06", "application/zip", "ZIP Archive (Empty)"),
    (b"PK\x07\x08", "application/zip", "ZIP Archive (Spanned)"),
    (b"Rar!\x1a\x07", "application/x-rar", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7-Zip Archive"),
    (b"\x1f\x8b", "application/gzip", "Gzip Compressed Archive"),
    (
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        "application/x-ole-storage",
        "Microsoft Composite OLE Storage",
    ),
]


def detect_magic(file_path: Path, header_sample: bytes) -> tuple[str, str]:
    """Detect MIME type and description using python-magic or header signature fallback."""
    # 1. Try python-magic if available
    try:
        import magic

        mime = magic.from_file(str(file_path), mime=True)
        desc = magic.from_file(str(file_path))
        if mime:
            return mime, desc
    except Exception:
        pass

    # 2. Match known byte signatures
    for signature, mime, desc in KNOWN_MAGIC_SIGNATURES:
        if header_sample.startswith(signature):
            return mime, desc

    # 3. Check for plain text or script
    try:
        header_sample[:512].decode("utf-8")
        if header_sample.startswith(b"#!"):
            return "text/x-shellscript", "Shell Script"
        return "text/plain", "Plain Text Document"
    except UnicodeDecodeError:
        pass

    # 4. Fallback to mimetypes guess
    guessed_mime, _ = mimetypes.guess_type(str(file_path))
    if guessed_mime:
        return guessed_mime, f"Guessed: {guessed_mime}"

    return "application/octet-stream", "Binary Data"


def detect_filetype(file_path: Path, original_filename: str | None = None) -> dict[str, str | bool]:
    """Detect filetype and check for extension mismatch against detected MIME."""
    filename = original_filename or file_path.name
    suffix = Path(filename).suffix.lower()

    # Read up to 8KB of header for magic bytes
    try:
        with open(file_path, "rb") as f:
            header_sample = f.read(8192)
    except Exception:
        header_sample = b""

    mime, description = detect_magic(file_path, header_sample)

    # Extension mismatch logic
    extension_mismatch = False
    pe_extensions = {".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx"}
    doc_extensions = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt"}
    archive_extensions = {".zip", ".rar", ".7z", ".tar", ".gz", ".jar", ".apk"}

    is_pe_mime = mime in {
        "application/x-dosexec",
        "application/x-msdownload",
        "application/x-executable",
    }
    is_doc_mime = (
        mime in {"application/pdf", "application/msword", "application/x-ole-storage"}
        or "officedocument" in mime
    )
    is_archive_mime = mime in {
        "application/zip",
        "application/x-rar",
        "application/x-7z-compressed",
        "application/gzip",
    }

    # Flag: Executable masquerading as document or archive masquerading unexpectedly
    extension_mismatch = (
        (is_pe_mime and suffix not in pe_extensions)
        or (is_doc_mime and suffix not in doc_extensions)
        or (
            is_archive_mime
            and suffix not in archive_extensions
            and suffix not in {".docx", ".xlsx"}
        )
    )

    return {
        "detected": description or mime,
        "mime": mime,
        "extension_mismatch": extension_mismatch,
    }
