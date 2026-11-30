"""Build the Orchestrator's RoundState from the run state and the TriageAgent.

Findings view ("current findings"): every finding on 3001, plus a 3000 finding
while its target has not yet been triaged on 3001 (before that, the original's
result is the best evidence of what the working copy still has). Scores are
computed on this view, so the baseline is the original's score and later scores
follow the patched copy.
"""
from __future__ import annotations

from typing import Any

from agents.orchestrator.state import FindingSummary, Gates, RoundState
from controller import budget, config
from controller.safety_score import safety_score
from controller.state import round_scans

GATE_MAP = {"score": "score_ok", "no_critical_or_high": "no_open_crit_high",
            "full_rescan": "catalog_rescanned", "smoke_tests": "smoke_ok"}
SEVERITIES = ("critical", "high", "medium", "low")


def current_findings(triage: Any) -> list[dict[str, Any]]:
    patched = {f.finding_id: f for f in triage.findings.values() if f.instance == 3001}
    covered = {k.split(":", 1)[1] for k in triage.coverage if k.startswith("3001:")}
    view = []
    for f in patched.values():
        view.append(f.to_dict())
    for f in triage.findings.values():
        if f.instance == 3000 and f.finding_id not in patched and f.target_id not in covered:
            d = f.to_dict()
            d["instance"] = 3001
            d["from_original"] = True
            view.append(d)
    return view


def find_finding(triage: Any, finding_id: str) -> Any:
    """The Finding object behind an id: the 3001 one if it exists, else the 3000 one."""
    by_inst = {f.instance: f for f in triage.findings.values() if f.finding_id == finding_id}
    return by_inst.get(3001) or by_inst.get(3000)


def current_score(state: dict, triage: Any) -> int | None:
    if state["score"]["baseline"] is None and state["triaged_upto"] == 0:
        return None
    return safety_score(current_findings(triage), 3001)


def working_instance(state: dict) -> str:
    return "original" if state["score"]["baseline"] is None else "patched"


def unscanned_targets(state: dict) -> list[str]:
    inst = working_instance(state)
    scanned = {s["target_id"] for s in round_scans(state) if s.get("instance") == inst}
    return [t for t in config.target_ids() if t not in scanned]


def untriaged_count(state: dict) -> int:
    return sum(1 for s in state["scans"][state["triaged_upto"]:]
               if s.get("purpose") not in ("verify", "readiness"))


def attempts_for(state: dict, finding_id: str) -> int:
    return sum(1 for f in state["fixes"] if f.get("finding_id") == finding_id)


def gates_valid(state: dict, hardened_commit: str | None) -> bool:
    return bool(state["score"]["gates"]) and state["score"]["gates_build"] == hardened_commit \
        and hardened_commit is not None


def build_round_state(state: dict, triage: Any, hardened_commit: str | None,
                      round_no: int) -> RoundState:
    max_attempts = config.limit("max_fix_attempts")
    summaries = []
    for d in current_findings(triage):
        if not d["confirmed"] or d["severity"] not in SEVERITIES:
            continue
        attempts = attempts_for(state, d["finding_id"])
        status = d["status"]
        if status == "open" and attempts >= max_attempts:
            status = "abandoned"
        summaries.append(FindingSummary(finding_id=d["finding_id"], target_id=d["target_id"],
                                        cwe=f"CWE-{d['cwe']}", severity=d["severity"],
                                        status=status, fix_attempts=attempts))
    summaries.sort(key=lambda f: (-f.penalty, f.finding_id))

    g = state["score"]["gates"] if gates_valid(state, hardened_commit) else {}
    gates = Gates(**{field: bool(g.get(name)) for name, field in GATE_MAP.items()})

    recent = []
    for r in state["rounds"][-5:]:
        what = r.get("target_id") or r.get("finding_id") or ""
        recent.append(f"r{r['round']} {r['action']} {what}: {r.get('outcome', '')}".strip())

    return RoundState(
        run_id=state["run_id"], round=round_no,
        score=current_score(state, triage),
        score_history=list(state["score"]["history"]),
        gates=gates, findings=summaries,
        unscanned_targets=unscanned_targets(state),
        untriaged_raw=untriaged_count(state),
        rounds_without_improvement=state["counters"]["no_improve"],
        budget_left_usd=budget.budget_left(state)["spend"],
        recent_actions=recent,
    )
