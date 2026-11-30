"""
Severity rubric. Severity drives the safety score, so no LLM gets to set it.
"""
from __future__ import annotations
from .catalog import CATALOG, OFF_CATALOG_SEVERITY, PENALTY, SEVERITIES


def base_severity(target_id: str, cwe: int) -> tuple[str, str]:
    entry = CATALOG.get(target_id)
    if entry and cwe in entry.rubric:
        return entry.rubric[cwe]
    sev = OFF_CATALOG_SEVERITY.get(cwe, "medium")
    return sev, f"No catalog rubric for CWE-{cwe} on {target_id}; class default"


def assess(target_id: str, cwe: int, techniques: list[str], challenge_solved: bool) -> tuple[str, str]:
    """Return (severity, reason). Modifiers only ever raise severity."""
    sev, reason = base_severity(target_id, cwe)
    if any(t == "code-exec" for t in techniques):
        sev, reason = "critical", reason + "; scanner reports server side code execution"
    if challenge_solved:
        reason += "; exploit confirmed by solved Juice Shop challenge"
    return sev, reason


def penalty(severity: str) -> int:
    return PENALTY.get(severity, 0)


def severity_rank(severity: str) -> int:
    """0 = most severe."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)
