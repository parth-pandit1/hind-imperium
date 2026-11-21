"""PE (Portable Executable) file analysis."""

from pathlib import Path
from typing import Any


def analyze_pe(file_path: Path) -> dict[str, Any] | None:
    """Extract PE headers, sections, and imports.

    Returns None if the file is not a valid PE.
    """
    try:
        import pefile

        pe = pefile.PE(str(file_path))
    except Exception:
        return None

    sections = []
    for section in pe.sections:
        sections.append({
            "name": section.Name.decode("utf-8", errors="replace").strip("\x00"),
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "entropy": round(section.get_entropy(), 4),
        })

    imports = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            imports.append(entry.dll.decode("utf-8", errors="replace"))

    result = {
        "is_pe": True,
        "machine": hex(pe.FILE_HEADER.Machine),
        "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "sections": sections,
        "imports": imports,
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
    }

    pe.close()
    return result
