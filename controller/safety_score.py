"""
Safety score, readiness gates and stop rules. 

    safety_score = max(0, 100 - 25*critical - 15*high - 8*medium - 3*low)

Only confirmed findings with status "open" on the instance being scored count.
Unconfirmed findings are reported but do not move the score.
"""
from __future__ import annotations
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Iterable
from agents.triage.catalog import CATALOG, PENALTY

READY_THRESHOLD = 85
MAX_ROUNDS = 15
PATIENCE = 3 


def _get(obj: Any, name: str) -> Any:
    return obj[name] if isinstance(obj, dict) else getattr(obj, name)


def counted(findings: Iterable[Any], instance: int) -> list[Any]:
    return [f for f in findings if _get(f, "instance") == instance
            and _get(f, "status") == "open" and _get(f, "confirmed")]


def severity_counts(findings: Iterable[Any], instance: int) -> dict[str, int]:
    c = Counter(_get(f, "severity") for f in counted(findings, instance))
    return {s: c.get(s, 0) for s in PENALTY}


def safety_score(findings: Iterable[Any], instance: int) -> int:
    counts = severity_counts(findings, instance)
    return max(0, 100 - sum(PENALTY[s] * n for s, n in counts.items()))


@dataclass
class GateResult:
    ready: bool
    score: int
    gates: dict[str, tuple[bool, str]] = field(default_factory=dict)

    @property
    def reasons(self) -> list[str]:
        return [f"{name}: {detail}" for name, (ok, detail) in self.gates.items() if not ok]


def check_gates(findings: Iterable[Any], coverage: dict[str, Any], instance: int,
                current_build: str, smoke_ok: bool, threshold: int = READY_THRESHOLD) -> GateResult:
    findings = list(findings)
    score = safety_score(findings, instance)
    counts = severity_counts(findings, instance)
    gates: dict[str, tuple[bool, str]] = {}

    gates["score"] = (score >= threshold, f"{score} (need >= {threshold})")

    blocking = counts["critical"] + counts["high"]
    gates["no_critical_or_high"] = (blocking == 0,
                                    f"{counts['critical']} critical, {counts['high']} high open")

    # Every catalog target is re-scanned on this build, by every tool that has ever reported something to that target.
    missing = []
    for tid, entry in CATALOG.items():
        cov = coverage.get(f"{instance}:{tid}")
        needed = {t for f in findings if _get(f, "target_id") == tid for t in _get(f, "tools")} - {"scoreboard"}
        if cov is None or _get(cov, "build") != current_build:
            missing.append(f"{tid} (not scanned on {current_build})")
            continue
        ok_tools = set(_get(cov, "tools_ok"))
        if not ok_tools:
            missing.append(f"{tid} (no scan completed)")
        elif needed - ok_tools:
            missing.append(f"{tid} (missing {', '.join(sorted(needed - ok_tools))})")
    gates["full_rescan"] = (not missing, "all targets covered" if not missing else "; ".join(missing))

    gates["smoke_tests"] = (bool(smoke_ok), "pass" if smoke_ok else "fail")

    return GateResult(ready=all(ok for ok, _ in gates.values()), score=score, gates=gates)


def stop_reason(score_history: list[int], rounds_done: int, budget_exhausted: bool,
                max_rounds: int = MAX_ROUNDS, patience: int = PATIENCE) -> str | None:
    """None means keep going. `score_history` is one score per finished round."""
    if budget_exhausted:
        return "API/time budget exhausted"
    if rounds_done >= max_rounds:
        return f"hit the {max_rounds} round cap"
    if len(score_history) > patience:
        best_before = max(score_history[:-patience])
        if max(score_history[-patience:]) <= best_before:
            return f"no score improvement in the last {patience} rounds"
    return None
