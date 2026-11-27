"""PE (Portable Executable) file analysis — robust and crash-safe."""

import datetime
from pathlib import Path
from typing import Any

# Known suspicious Windows APIs categorized by capability
SUSPICIOUS_APIS = {
    # Process Injection & Memory Manipulation
    "virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex",
    "writeprocessmemory", "readprocessmemory", "createremotethread", "ntcreatethreadex",
    "queueuserapc", "setthreadcontext", "getthreadcontext", "resumethread",
    "ntunmapviewofsection", "zwunmapviewofsection",
    # Dynamic Resolution & Evasion
    "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
    "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
    # Anti-Debugging & Sandbox Evasion
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "outputdebugstringa", "outputdebugstringw", "gettickcount", "timegettime",
    # Keylogging & Input Surveillance
    "getasynckeystate", "getkeystate", "getkeyboardstate", "setwindowshookexa",
    "setwindowshookexw", "registerhotkey",
    # Persistence & Execution
    "winexec", "shellexecutea", "shellexecutew", "createprocessa", "createprocessw",
    "regcreatekeyexa", "regsetvalueexa", "regopenkeyexa",
    # Crypto & Ransomware
    "cryptencrypt", "cryptdecrypt", "cryptacquirecontexta", "cryptacquirecontextw",
    "cryptgenrandom", "cryptgenkey",
    # Network Communication
    "urldownloadtofilea", "urldownloadtofilew", "internetopena", "internetopenurla",
    "wsastartup", "connect", "send", "socket",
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


def analyze_pe(file_path: Path) -> dict[str, Any] | None:
    """Safely extract PE headers, sections, imports, anomalies, and packer hints.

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
            "imports_by_dll": [],
            "anomalies": [],
            "packer_hints": [],
        }

    anomalies: list[str] = []
    packer_hints: set[str] = set()

    # 1. Compile Timestamp
    compile_time_str = None
    try:
        timestamp = pe.FILE_HEADER.TimeDateStamp
        dt = datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc)
        compile_time_str = dt.isoformat()
        now = datetime.datetime.now(datetime.timezone.utc)
        if dt > now + datetime.timedelta(days=1):
            anomalies.append(f"Future compilation timestamp detected ({compile_time_str})")
        elif dt.year < 2000:
            anomalies.append(f"Anomalous old compilation timestamp ({compile_time_str})")
    except Exception:
        anomalies.append("Invalid or corrupted PE compilation timestamp")

    # 2. Sections
    sections: list[dict[str, Any]] = []
    has_wx_section = False

    for section in getattr(pe, "sections", []):
        try:
            name = section.Name.decode("utf-8", errors="replace").strip("\x00")
        except Exception:
            name = "unknown"

        raw_size = getattr(section, "SizeOfRawData", 0)
        virtual_size = getattr(section, "Misc_VirtualSize", 0)
        try:
            entropy = round(section.get_entropy(), 4)
        except Exception:
            entropy = 0.0

        characteristics = getattr(section, "Characteristics", 0)
        is_writable = bool(characteristics & 0x80000000)
        is_executable = bool(characteristics & 0x20000000)

        if is_writable and is_executable:
            has_wx_section = True
            anomalies.append(f"Section {name} is both Writable and Executable (W^X violation)")

        if raw_size == 0 and virtual_size > 0:
            anomalies.append(f"Section {name} has raw size 0 but allocates {virtual_size} bytes (packing indicator)")

        if entropy > 7.5:
            anomalies.append(f"Section {name} exhibits very high entropy ({entropy:.2f} / 8.0)")

        # Packer name match
        for indicator, label in PACKER_INDICATORS.items():
            if indicator.lower() in name.lower():
                packer_hints.add(label)

        sections.append({
            "name": name,
            "virtual_size": virtual_size,
            "raw_size": raw_size,
            "entropy": entropy,
        })

    # 3. Imports by DLL and Suspicious API Detection
    imports_by_dll: list[dict[str, Any]] = []
    suspicious_count = 0

    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            try:
                dll_name = entry.dll.decode("utf-8", errors="replace")
            except Exception:
                dll_name = "unknown.dll"

            functions = []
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

                is_suspicious = fn_name.lower() in SUSPICIOUS_APIS
                if is_suspicious:
                    suspicious_count += 1

                functions.append({
                    "name": fn_name,
                    "suspicious": is_suspicious,
                })

            imports_by_dll.append({
                "dll": dll_name,
                "functions": functions,
            })

    if suspicious_count >= 5:
        anomalies.append(f"High number of suspicious API imports ({suspicious_count} detected)")

    try:
        pe.close()
    except Exception:
        pass

    return {
        "is_pe": True,
        "compile_time": compile_time_str,
        "sections": sections,
        "imports_by_dll": imports_by_dll,
        "anomalies": anomalies,
        "packer_hints": sorted(list(packer_hints)),
    }
