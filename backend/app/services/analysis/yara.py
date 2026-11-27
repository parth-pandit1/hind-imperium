"""YARA rule scanning with timeout and fallback support."""

import re
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).resolve().parents[3] / "yara_rules"


def parse_yara_rule_file(rule_path: Path) -> list[dict[str, Any]]:
    """Parse YARA rules from file for pure-Python fallback execution."""
    content = rule_path.read_text(encoding="utf-8", errors="replace")
    rules: list[dict[str, Any]] = []

    # Find each rule block by locating 'rule <name>' and matching opening and closing braces
    rule_starts = list(re.finditer(r"rule\s+([a-zA-Z0-9_]+)\s*(?::\s*[a-zA-Z0-9_\s]+)?\s*\{", content))

    for idx, match in enumerate(rule_starts):
        rule_name = match.group(1)
        start_brace = match.end() - 1

        # Search for closing brace
        depth = 0
        in_string = False
        escape = False
        body_end = -1

        for i in range(start_brace, len(content)):
            char = content[i]
            if char == '"' and not escape:
                in_string = not in_string
            elif char == "\\" and in_string:
                escape = not escape
                continue
            elif not in_string:
                if char == "{":
                    depth += 1
                elif char == "}":
                    depth -= 1
                    if depth == 0:
                        body_end = i
                        break
            escape = False

        if body_end == -1:
            body = content[start_brace + 1 :]
        else:
            body = content[start_brace + 1 : body_end]

        # Extract metadata
        meta: dict[str, str] = {}
        meta_match = re.search(r"meta:\s*(.*?)(?:strings:|condition:|$)", body, re.DOTALL)
        if meta_match:
            for line in meta_match.group(1).splitlines():
                kv = re.match(r'^\s*([a-zA-Z0-9_]+)\s*=\s*["\']?(.*?)["\']?\s*$', line)
                if kv:
                    meta[kv.group(1)] = kv.group(2).rstrip('"\'')

        # Extract strings
        rule_strings: list[tuple[str, bytes, bool]] = []
        strings_match = re.search(r"strings:\s*(.*?)(?:condition:|$)", body, re.DOTALL)
        if strings_match:
            for line in strings_match.group(1).splitlines():
                sm = re.match(r'^\s*(\$[a-zA-Z0-9_]*)\s*=\s*"(.*?)"\s*(.*)$', line)
                if sm:
                    var_name = sm.group(1)
                    pattern_str = sm.group(2)
                    # Convert double-escaped backslashes in YARA literal to single backslash
                    pattern_bytes = pattern_str.replace("\\\\", "\\").encode("latin1")
                    modifiers = sm.group(3).lower()
                    nocase = "nocase" in modifiers
                    rule_strings.append((var_name, pattern_bytes, nocase))

        # Extract condition
        condition_match = re.search(r"condition:\s*(.*?)$", body, re.DOTALL)
        condition_str = condition_match.group(1).strip() if condition_match else ""

        rules.append({
            "name": rule_name,
            "meta": meta,
            "strings": rule_strings,
            "condition": condition_str,
        })

    return rules


def fallback_scan_file(file_path: Path) -> list[dict[str, Any]]:
    """Scan a file using pure-Python pattern matcher when yara-python is unavailable."""
    try:
        data = file_path.read_bytes()
    except Exception:
        return []

    matches: list[dict[str, Any]] = []
    rule_files = list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara"))

    for rule_file in rule_files:
        parsed_rules = parse_yara_rule_file(rule_file)
        for r in parsed_rules:
            matched_vars: list[str] = []
            matched_string_values: list[str] = []

            for var_name, pattern_bytes, nocase in r["strings"]:
                flags = re.IGNORECASE if nocase else 0
                if re.search(re.escape(pattern_bytes), data, flags):
                    matched_vars.append(var_name)
                    matched_string_values.append(pattern_bytes.decode("utf-8", errors="replace"))

            is_match = False
            condition = r["condition"].lower()

            if not r["strings"]:
                continue

            if "uint16(0) == 0x5a4d" in condition and not data.startswith(b"MZ"):
                continue

            if "$eicar" in matched_vars:
                is_match = True
            elif "any of" in condition and len(matched_vars) >= 1:
                is_match = True
            elif "2 of" in condition and len(matched_vars) >= 2:
                is_match = True
            elif len(matched_vars) > 0 and len(matched_vars) == len(r["strings"]):
                is_match = True
            elif len(matched_vars) > 0 and " or " in condition:
                is_match = True

            if is_match:
                severity = r["meta"].get("severity", "medium").lower()
                if severity not in {"info", "low", "medium", "high", "critical"}:
                    severity = "medium"

                matches.append({
                    "rule": r["name"],
                    "severity": severity,
                    "tags": [r["meta"].get("category", "malware")],
                    "description": r["meta"].get("description", f"Matched YARA rule {r['name']}"),
                    "matched_strings": matched_string_values[:5],
                })

    return matches


def scan_with_yara(file_path: Path, timeout: int = 15) -> list[dict[str, Any]]:
    """Scan a target file against compiled YARA rules with a timeout cap."""
    rule_files = list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara"))
    if not rule_files:
        return []

    try:
        import yara

        filepaths = {rf.stem: str(rf) for rf in rule_files}
        rules = yara.compile(filepaths=filepaths)
        raw_matches = rules.match(str(file_path), timeout=timeout)

        matches: list[dict[str, Any]] = []
        for m in raw_matches:
            severity = m.meta.get("severity", "medium").lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "medium"

            matched_strs = []
            for item in m.strings:
                if len(item) >= 3 and isinstance(item[2], bytes):
                    matched_strs.append(item[2].decode("utf-8", errors="replace"))
                else:
                    matched_strs.append(str(item))

            matches.append({
                "rule": m.rule,
                "severity": severity,
                "tags": list(m.tags) if m.tags else [m.meta.get("category", "malware")],
                "description": m.meta.get("description", f"Matched rule {m.rule}"),
                "matched_strings": matched_strs[:5],
            })
        return matches

    except ImportError:
        return fallback_scan_file(file_path)
    except Exception:
        fallback = fallback_scan_file(file_path)
        if fallback:
            return fallback
        return []
