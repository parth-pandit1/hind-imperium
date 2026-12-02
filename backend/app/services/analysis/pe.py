"""PE (Portable Executable) file analysis — robust and crash-safe."""

import contextlib
import datetime
from pathlib import Path
from typing import Any

# Known suspicious Windows APIs categorized by capability
SUSPICIOUS_APIS = {
    "virtualalloc",
    "virtualallocex",
    "virtualprotect",
    "virtualprotectex",
    "writeprocessmemory",
    "readprocessmemory",
    "createremotethread",
    "ntcreatethreadex",
    "queueuserapc",
    "setthreadcontext",
    "getthreadcontext",
    "resumethread",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
    "loadlibrarya",
    "loadlibraryw",
    "loadlibraryexa",
    "loadlibraryexw",
    "getprocaddress",
    "ldrloaddll",
    "ldrgetprocedureaddress",
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "outputdebugstringa",
    "outputdebugstringw",
    "gettickcount",
    "timegettime",
    "getasynckeystate",
    "getkeystate",
    "getkeyboardstate",
    "setwindowshookexa",
    "setwindowshookexw",
    "registerhotkey",
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "createprocessa",
    "createprocessw",
    "regcreatekeyexa",
    "regsetvalueexa",
    "regopenkeyexa",
    "cryptencrypt",
    "cryptdecrypt",
    "cryptacquirecontexta",
    "cryptacquirecontextw",
    "cryptgenrandom",
    "cryptgenkey",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "internetopena",
    "internetopenurla",
    "wsastartup",
    "connect",
    "send",
    "socket",
}

PACKER_INDICATORS = {
    "UPX0": "UPX Packer",
    "UPX1": "UPX Packer",
    "UPX2": "UPX Packer",
    ".aspack": "ASPack Protector",
    ".themida": "Themida / WinLicense Protector",
    ".vmp": "VMProtect Obfuscator",
    ".fsg": "FSG Packer",
    ".mpress": "MPRESS Packer",
    ".nsp": "NsPack Protector",
    "pec": "PECompact",
}


def analyze_pe(file_path: Path) -> dict[str, Any]:
    """Safely extract PE headers, sections, top suspicious imports, and anomalies.

    Never crashes on non-PE or malformed binaries.
    """
    try:
        import pefile

        pe = pefile.PE(str(file_path), fast_load=False)
    except Exception:
        return {
            "is_pe": False,
            "compile_time": None,
            "sections": [],
            "suspicious_imports": [],
            "total_imports": 0,
            "anomalies": [],
            "packer_hints": [],
        }

    anomalies: list[str] = []
    packer_hints: set[str] = set()

    compile_time_str = None
    try:
        timestamp = pe.FILE_HEADER.TimeDateStamp
        dt = datetime.datetime.fromtimestamp(timestamp, tz=datetime.UTC)
        compile_time_str = dt.isoformat()
        now = datetime.datetime.now(datetime.UTC)
        if dt > now + datetime.timedelta(days=1):
            anomalies.append(f"Future compilation timestamp detected ({compile_time_str})")
        elif dt.year < 2000:
            anomalies.append(f"Anomalous old compilation timestamp ({compile_time_str})")
    except Exception:
        anomalies.append("Invalid or corrupted PE compilation timestamp")

    sections: list[dict[str, Any]] = []
    for section in getattr(pe, "sections", []):
        try:
            name = section.Name.decode("utf-8", errors="replace").strip("\x00")
        except Exception:
            name = "unknown"

        raw_size = int(getattr(section, "SizeOfRawData", 0))
        virtual_size = int(getattr(section, "Misc_VirtualSize", 0))
        try:
            entropy = round(float(section.get_entropy()), 4)
        except Exception:
            entropy = 0.0

        characteristics = getattr(section, "Characteristics", 0)
        is_writable = bool(characteristics & 0x80000000)
        is_executable = bool(characteristics & 0x20000000)

        if is_writable and is_executable:
            anomalies.append(f"Section {name} is both Writable and Executable (W^X violation)")

        if raw_size == 0 and virtual_size > 0:
            anomalies.append(
                f"Section {name} has raw size 0 but allocates {virtual_size} bytes (packed)"
            )

        if entropy >= 7.0:
            anomalies.append(f"Section {name} exhibits high entropy ({entropy:.2f} / 8.0)")

        for indicator, label in PACKER_INDICATORS.items():
            if indicator.lower() in name.lower():
                packer_hints.add(label)

        sections.append({
            "name": name or ".unnamed",
            "virtual_size": virtual_size,
            "raw_size": raw_size,
            "entropy": entropy,
        })

    suspicious_imports: list[dict[str, str]] = []
    seen_apis: set[str] = set()
    total_imports = 0

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            try:
                dll_name = entry.dll.decode("utf-8", errors="replace")
            except Exception:
                dll_name = "unknown.dll"

            for imp in entry.imports:
                fn_name = ""
                if imp.name:
                    try:
                        fn_name = imp.name.decode("utf-8", errors="replace")
                    except Exception:
                        fn_name = f"ord_{imp.ordinal}"
                elif imp.ordinal:
                    fn_name = f"ord_{imp.ordinal}"

                if not fn_name:
                    continue

                total_imports += 1
                fn_lower = fn_name.lower()
                if fn_lower in SUSPICIOUS_APIS and fn_lower not in seen_apis:
                    seen_apis.add(fn_lower)
                    suspicious_imports.append({"name": fn_name, "dll": dll_name})

    if len(suspicious_imports) >= 5:
        anomalies.append(
            f"High number of suspicious API imports ({len(suspicious_imports)} detected)"
        )

    with contextlib.suppress(Exception):
        pe.close()

    return {
        "is_pe": True,
        "compile_time": compile_time_str,
        "sections": sections,
        "suspicious_imports": suspicious_imports[:10],
        "total_imports": total_imports,
        "anomalies": anomalies,
        "packer_hints": sorted(packer_hints),
    }
