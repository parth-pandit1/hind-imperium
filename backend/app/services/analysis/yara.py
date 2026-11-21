"""YARA rule scanning."""

from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).resolve().parents[3] / "yara_rules"


def scan_with_yara(file_path: Path) -> list[dict[str, Any]]:
    """Scan a file against all compiled YARA rules.

    Returns a list of matched rules with metadata.
    """
    try:
        import yara
    except ImportError:
        return [{"error": "yara-python not installed"}]

    matches: list[dict[str, Any]] = []
    rule_files = list(RULES_DIR.glob("*.yar")) + list(RULES_DIR.glob("*.yara"))

    if not rule_files:
        return []

    for rule_file in rule_files:
        try:
            rules = yara.compile(filepath=str(rule_file))
            for match in rules.match(str(file_path)):
                matches.append({
                    "rule": match.rule,
                    "source": rule_file.name,
                    "tags": match.tags,
                    "meta": match.meta,
                })
        except yara.Error:
            continue

    return matches
