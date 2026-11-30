"""
Data shapes pass between the scanning wrappers, triage and the controller.
"""
from __future__ import annotations
import re
from dataclasses import asdict, dataclass, field
from typing import Any

@dataclass
class RawFinding:
    """One thing a single tool reported, before de-duplication."""
    tool: str
    target_id: str
    instance: int                 # 3000 = original, 3001 = working copy
    vuln_class: str               # sqli | xss | upload
    cwe: int
    param: str
    confirmed: bool               # tool actually proved it 
    technique: str = ""           # e.g.  "dalfox:V", "ext:.php"
    payload: str | None = None
    evidence: str = ""
    build: str | None = None


@dataclass
class ParseResult:
    """What one tool run produced. 'completed' is False when the tool failed, which is not the same as 'found nothing'."""
    tool: str
    target_id: str
    instance: int
    build: str | None
    completed: bool
    findings: list[RawFinding] = field(default_factory=list)
    error: str | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class Finding:
    """A de-duplicated, mapped and ranked finding. One per (instance, finding_id)."""
    finding_id: str               # branch safe
    instance: int
    target_id: str
    vuln_class: str
    param: str
    cwe: int
    cwe_name: str
    owasp: str
    owasp_official: bool
    severity: str
    severity_reason: str
    confirmed: bool
    status: str = "open"          # open | not_reproduced | fixed (set by controller)
    tools: list[str] = field(default_factory=list)
    techniques: list[str] = field(default_factory=list)
    payloads: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    challenge_keys: list[str] = field(default_factory=list)
    challenge_solved: bool = False
    first_seen_round: int = 0
    last_seen_round: int = 0
    build: str | None = None

    @property
    def key(self) -> tuple[int, str]:
        return (self.instance, self.finding_id)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(**d)


def make_finding_id(target_id: str, param: str, cwe: int) -> str:
    """Stable id that is also a legal git branch name for fix/<finding_id>."""
    raw = f"{target_id}-{param}-cwe{cwe}".lower()
    safe = re.sub(r"[^a-z0-9-]+", "-", raw)
    return re.sub(r"-{2,}", "-", safe).strip("-")
