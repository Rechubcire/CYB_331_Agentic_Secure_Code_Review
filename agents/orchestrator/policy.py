"""Hard rules enforced in code, not in the prompt.

- ``hard_stop``: run limits (rounds, stagnation, budget). Checked before the LLM is asked.
- ``validate``: rejects decisions that name unknown targets, closed findings, etc.
- ``fallback``: a deterministic plan used when the LLM fails or keeps proposing
  invalid steps, so a run never stalls on an API error.
"""

from __future__ import annotations

from controller import config

from .actions import Action, Decision
from .state import RoundState

# Catalog and limits come from config/targets.json and config/settings.json.
TARGET_IDS: frozenset[str] = frozenset(config.target_ids())
ALL_TARGETS = "all"   # scan target meaning "every target not scanned yet"

MAX_ROUNDS = config.limit("max_rounds")
MAX_ROUNDS_WITHOUT_IMPROVEMENT = config.limit("no_improve_rounds")
MAX_FIX_ATTEMPTS = config.limit("max_fix_attempts")
MAX_REASON_CHARS = 200


def hard_stop(state: RoundState) -> str | None:
    """Return why the run must stop now, or None to keep going."""
    if state.round > MAX_ROUNDS:
        return f"round limit reached ({MAX_ROUNDS})"
    if state.rounds_without_improvement >= MAX_ROUNDS_WITHOUT_IMPROVEMENT:
        return f"no score improvement for {state.rounds_without_improvement} rounds"
    if state.budget_left_usd <= 0:
        return "API budget exhausted"
    if state.gates.all_pass:
        return "all readiness gates pass"
    return None


def validate(decision: Decision, state: RoundState) -> list[str]:
    """Return a list of problems with ``decision``; empty means it's allowed."""
    errors: list[str] = []
    a = decision.action

    if a is Action.SCAN:
        if decision.target_id == ALL_TARGETS:
            if not state.unscanned_targets:
                errors.append("every target is already scanned; scan one target id instead of 'all'")
        elif decision.target_id not in TARGET_IDS:
            errors.append(f"scan needs a catalog target_id or 'all', got {decision.target_id!r}")
    elif decision.target_id is not None:
        errors.append("target_id is only allowed with 'scan'")

    if a is Action.REMEDIATE:
        match = next((f for f in state.open_findings if f.finding_id == decision.finding_id), None)
        if match is None:
            errors.append(f"remediate needs an open finding_id, got {decision.finding_id!r}")
        elif match.fix_attempts >= MAX_FIX_ATTEMPTS:
            errors.append(f"{match.finding_id} already used {MAX_FIX_ATTEMPTS} fix attempts")
    elif decision.finding_id is not None:
        errors.append("finding_id is only allowed with 'remediate'")

    if a is Action.TRIAGE and state.untriaged_raw == 0:
        errors.append("nothing to triage")

    if not decision.reason.strip():
        errors.append("reason is empty")

    return errors


def clean(decision: Decision) -> Decision:
    """Trim the reason so one chatty answer can't bloat the decision log."""
    reason = " ".join(decision.reason.split())[:MAX_REASON_CHARS]
    return decision.model_copy(update={"reason": reason})


def fallback(state: RoundState) -> Decision:
    """Deterministic next step: scan -> triage -> fix biggest penalty -> readiness -> finish."""
    if len(state.unscanned_targets) > 1:
        return Decision(action=Action.SCAN, target_id=ALL_TARGETS,
                        reason=f"fallback: {len(state.unscanned_targets)} targets not scanned yet")
    if state.unscanned_targets:
        t = sorted(state.unscanned_targets)[0]
        return Decision(action=Action.SCAN, target_id=t, reason=f"fallback: {t} not scanned yet")

    if state.untriaged_raw > 0:
        return Decision(action=Action.TRIAGE, reason=f"fallback: {state.untriaged_raw} raw hits untriaged")

    fixable = [f for f in state.open_findings if f.fix_attempts < MAX_FIX_ATTEMPTS]
    if fixable:
        f = max(fixable, key=lambda f: (f.penalty, -f.fix_attempts))
        return Decision(
            action=Action.REMEDIATE,
            finding_id=f.finding_id,
            reason=f"fallback: largest open penalty ({f.severity} {f.cwe})",
        )

    if not state.gates.catalog_rescanned:
        return Decision(action=Action.READINESS_CHECK, reason="fallback: nothing left to fix; re-check catalog")

    return Decision(action=Action.FINISH, reason="fallback: no fixable findings remain")
