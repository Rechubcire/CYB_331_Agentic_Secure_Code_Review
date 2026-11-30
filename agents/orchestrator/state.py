"""Read-only snapshot of a run, built by the controller before each round.

The orchestrator only ever *reads* this. Every number in it (score, gates,
fix attempts) is computed by the controller, so the LLM can't grade itself.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Literal

Severity = Literal["critical", "high", "medium", "low"]
FindingStatus = Literal["open", "fixed", "not_reproduced", "abandoned"]

# Same weights as the safety score in README.md; used here only to rank work.
SEVERITY_PENALTY: dict[str, int] = {"critical": 25, "high": 15, "medium": 8, "low": 3}


@dataclass(frozen=True)
class FindingSummary:
    """One triaged (confirmed) finding, as the orchestrator needs to see it."""

    finding_id: str
    target_id: str          # catalog id, e.g. "sqli-login"
    cwe: str                # e.g. "CWE-89"
    severity: Severity
    status: FindingStatus
    fix_attempts: int = 0   # counted by the controller, not the agent

    @property
    def penalty(self) -> int:
        return SEVERITY_PENALTY[self.severity]


@dataclass(frozen=True)
class Gates:
    """Readiness gates. All four must pass for the run to finish 'ready'."""

    score_ok: bool              # score >= 85
    no_open_crit_high: bool     # no open critical/high finding
    catalog_rescanned: bool     # every target re-scanned on the current hardened build
    smoke_ok: bool              # login, search, PDF upload still work

    @property
    def all_pass(self) -> bool:
        return self.score_ok and self.no_open_crit_high and self.catalog_rescanned and self.smoke_ok


@dataclass(frozen=True)
class RoundState:
    run_id: str
    round: int                          # 1-based
    score: int | None                   # None before the baseline scan
    score_history: list[int]
    gates: Gates
    findings: list[FindingSummary]
    unscanned_targets: list[str]        # catalog ids not yet scanned this run
    untriaged_raw: int                  # raw scanner hits waiting for triage
    rounds_without_improvement: int
    budget_left_usd: float
    recent_actions: list[str] = field(default_factory=list)  # e.g. "r3 remediate F-002: verified"

    @property
    def open_findings(self) -> list[FindingSummary]:
        return [f for f in self.findings if f.status == "open"]

    def to_prompt_json(self) -> str:
        """Compact, stable JSON for the LLM (sorted keys keep the prompt cache-friendly)."""
        data = asdict(self)
        data["gates"]["all_pass"] = self.gates.all_pass
        return json.dumps(data, sort_keys=True, indent=1)
