"""YARA rule scanning with timeout and pure-Python fallback support."""

import re
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).resolve().parents[3] / "yara_rules"


def parse_yara_rule_file(rule_path: Path) -> list[dict[str, Any]]:
    """Parse YARA rules from file for pure-Python fallback execution."""
    content = rule_path.read_text(encoding="utf-8", errors="replace")
    rules: list[dict[str, Any]] = []

    rule_starts = list(
        re.finditer(r"rule\s+([a-zA-Z0-9_]+)\s*(?::\s*[a-zA-Z0-9_\s]+)?\s*\{", content)
    )

    for match in rule_starts:
        rule_name = match.group(1)
        start_brace = match.end() - 1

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

        body = (
            content[start_brace + 1 :]
            if body_end == -1
            else content[start_brace + 1 : body_end]
        )

        meta: dict[str, str] = {}
        meta_match = re.search(r"meta:\s*(.*?)(?:strings:|condition:|$)", body, re.DOTALL)
        if meta_match:
            for line in meta_match.group(1).splitlines():
                kv = re.match(r'^\s*([a-zA-Z0-9_]+)\s*=\s*["\']?(.*?)["\']?\s*$', line)
                if kv:
                    meta[kv.group(1)] = kv.group(2).rstrip('"\'')

        rule_strings: list[tuple[str, bytes, bool]] = []
        strings_match = re.search(r"strings:\s*(.*?)(?:condition:|$)", body, re.DOTALL)
        if strings_match:
            for line in strings_match.group(1).splitlines():
                sm = re.match(r'^\s*(\$[a-zA-Z0-9_]*)\s*=\s*"(.*?)"\s*(.*)$', line)
                if sm:
                    var_name = sm.group(1)
                    pattern_bytes = sm.group(2).replace("\\\\", "\\").encode("latin1")
                    nocase = "nocase" in sm.group(3).lower()
                    rule_strings.append((var_name, pattern_bytes, nocase))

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
    except OSError:
        return []

    matches: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    rule_files = sorted(list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara")))

    for rule_file in rule_files:
        for r in parse_yara_rule_file(rule_file):
            if r["name"] in seen_rules or not r["strings"]:
                continue

            matched_vars: list[str] = []
            for var_name, pattern_bytes, nocase in r["strings"]:
                flags = re.IGNORECASE if nocase else 0
                if re.search(re.escape(pattern_bytes), data, flags):
                    matched_vars.append(var_name)

            condition = r["condition"].lower()
            if "uint16(0) == 0x5a4d" in condition and not data.startswith(b"MZ"):
                continue

            all_matched = len(matched_vars) > 0 and len(matched_vars) == len(r["strings"])
            is_match = (
                "$eicar" in matched_vars
                or ("any of" in condition and len(matched_vars) >= 1)
                or ("2 of" in condition and len(matched_vars) >= 2)
                or all_matched
                or (len(matched_vars) > 0 and " or " in condition)
            )

            if is_match:
                seen_rules.add(r["name"])
                severity = r["meta"].get("severity", "medium").lower()
                if severity not in {"info", "low", "medium", "high", "critical"}:
                    severity = "medium"

                matches.append({
                    "rule": r["name"],
                    "severity": severity,
                    "tags": [r["meta"].get("category", "malware")],
                    "description": r["meta"].get("description", f"Matched rule {r['name']}"),
                })

    return matches


def scan_with_yara(file_path: Path, timeout: int = 15) -> list[dict[str, Any]]:
    """Scan a target file against compiled YARA rules with a timeout cap."""
    rule_files = sorted(list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara")))
    if not rule_files:
        return []

    try:
        import yara

        filepaths = {rf.stem: str(rf) for rf in rule_files}
        rules = yara.compile(filepaths=filepaths)
        raw_matches = rules.match(str(file_path), timeout=timeout)

        matches: list[dict[str, Any]] = []
        seen_rules: set[str] = set()
        for m in raw_matches:
            if m.rule in seen_rules:
                continue
            seen_rules.add(m.rule)
            severity = str(m.meta.get("severity", "medium")).lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "medium"

            matches.append({
                "rule": m.rule,
                "severity": severity,
                "tags": list(m.tags) if m.tags else [m.meta.get("category", "malware")],
                "description": m.meta.get("description", f"Matched rule {m.rule}"),
            })
        return matches

    except ImportError:
        return fallback_scan_file(file_path)
    except Exception:
        return fallback_scan_file(file_path)
