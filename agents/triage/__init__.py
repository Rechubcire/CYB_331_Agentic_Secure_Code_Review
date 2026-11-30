"""
Triage Agent (R2): parse scanner output, de-duplicate, map to CWE / OWASP, rank by severity.
"""
from .agent import Coverage, TriageAgent
from .models import Finding, ParseResult, RawFinding, make_finding_id

__all__ = ["TriageAgent", "Coverage", "Finding", "RawFinding", "ParseResult", "make_finding_id"]
