"""Build structured prompts for malware analysis reports."""

from typing import Any


def build_analysis_prompt(analysis: dict[str, Any]) -> str:
    """Build a prompt asking the LLM to summarize malware analysis results.

    Args:
        analysis: Combined analysis results dict.

    Returns:
        A formatted prompt string for the LLM.
    """
    return f"""You are a malware analyst. Analyze the following scan results and provide
a concise threat assessment report.

## File Information
- Filename: {analysis.get("filename", "unknown")}
- SHA256: {analysis.get("sha256", "unknown")}
- File type: {analysis.get("filetype", {}).get("mime", "unknown")}

## Analysis Results
- Threat Score: {analysis.get("scoring", {}).get("score", "N/A")}/100
- Verdict: {analysis.get("scoring", {}).get("verdict", "N/A")}
- Entropy: {analysis.get("entropy", {}).get("overall_entropy", "N/A")}
- YARA Matches: {len(analysis.get("yara", []))}
- IOCs Found: {sum(len(v) for v in analysis.get("iocs", {}).values())}

## Instructions
1. Summarize the key findings.
2. Explain the risk level.
3. List any suspicious indicators.
4. Recommend next steps.

Keep the report under 300 words."""
