"""Run one Orchestrator Decision (the controller side of Section 14.3).

    scan             run_scanning_turn on [target] (or every unscanned target for "all");
                     instance is "original" until a baseline score exists, then "patched"
    triage           envelopes for scans after triaged_upto (+ a scoreboard per instance),
                     TriageAgent.run_round; the first triage of original-only scans sets
                     score.baseline
    remediate        agents.remediation.remediate, then TriageAgent.mark_fixed(3001, id)
                     if the controller verified and merged the fix
    readiness_check  controller.readiness.readiness_check
    finish           stop. "ready" only if check_gates passed on the current hardened
                     commit, whatever the Orchestrator says
"""
from __future__ import annotations

import dataclasses
from typing import Any

from agents.orchestrator import Action, Decision
from controller import config
from controller.budget import add_usage_list
from controller.readiness import readiness_check
from controller.round_state import (attempts_for, current_score, find_finding, gates_valid,
                                    unscanned_targets, working_instance)
from controller.state import round_scans, stop
from controller.triage_step import triage_scans


def _refuse(state: dict, svc: Any, decision: Decision, why: str) -> dict:
    state["counters"]["refusals"] += 1
    svc.log.log_event("refusal", tool=decision.action.value, target=decision.target_id,
                      finding=decision.finding_id, reason=why)
    return {"ok": False, "outcome": f"refused: {why}", "error": why}


def _scan(decision: Decision, state: dict, svc: Any) -> dict:
    instance = working_instance(state)
    if decision.target_id == "all":
        focus = unscanned_targets(state) or config.target_ids()
    else:
        focus = [decision.target_id]
    if instance == "patched" and not svc.instances.is_up("patched"):
        return _refuse(state, svc, decision, ":3001 is down")
    before = len(state["scans"])
    result = svc.scanning_turn(focus, instance, svc.raw_root, state)
    add_usage_list(state, result.get("usage"), "scanning")
    state["counters"]["tool_calls"] += len(result.get("calls", []))
    new = state["scans"][before:]
    found = sum(1 for s in new if s.get("outcome") == "finding")
    return {"ok": True, "outcome": f"{len(new)} scans on {instance}, {found} with findings",
            "instance": instance, "focus": focus, "final_text": result.get("final_text", "")[:300]}


def _triage(decision: Decision, state: dict, svc: Any, round_no: int) -> dict:
    scans = [s for s in state["scans"][state["triaged_upto"]:]
             if s.get("purpose") not in ("verify", "readiness")]
    if not scans:
        return _refuse(state, svc, decision, "nothing to triage")
    report = triage_scans(state, svc, scans, round_no)
    state["triaged_upto"] = len(state["scans"])
    sc = state["score"]
    if sc["baseline"] is None and all(s["instance"] == "original" for s in round_scans(state)):
        sc["baseline"] = current_score(state, svc.triage)
        svc.log.log_event("score", score=sc["baseline"], baseline=True)
    return {"ok": True, "outcome": f"{len(report['new'])} new, {len(report['not_reproduced'])} "
                                   f"not reproduced, {len(report['tool_errors'])} tool errors",
            "new": report["new"], "tool_errors": report["tool_errors"]}


def _mark_fixed(triage: Any, finding: Any) -> None:
    key = f"3001:{finding.finding_id}"
    if key in triage.findings:
        triage.mark_fixed(3001, finding.finding_id)
    else:  # only seen on the original so far: record the fixed state for the working copy
        triage.findings[key] = dataclasses.replace(finding, instance=3001, status="fixed")


def _remediate(decision: Decision, state: dict, svc: Any) -> dict:
    finding = find_finding(svc.triage, decision.finding_id or "")
    if finding is None or finding.status != "open":
        return _refuse(state, svc, decision, f"{decision.finding_id} is not an open finding")
    if attempts_for(state, finding.finding_id) >= config.limit("max_fix_attempts"):
        return _refuse(state, svc, decision, "no fix attempts left")
    result = svc.remediate(finding, state)
    for a in result.get("attempts", []):
        add_usage_list(state, (a.get("turn") or {}).get("usage"), "remediation")
    if result.get("status") == "resolved":
        _mark_fixed(svc.triage, finding)
    return {"ok": True, "outcome": result.get("status", "unresolved"),
            "attempts": len(result.get("attempts", []))}


def _finish(decision: Decision, state: dict, svc: Any) -> dict:
    hardened = svc.hardened_commit()
    gates = state["score"]["gates"]
    if gates_valid(state, hardened) and all(gates.values()):
        stop(state, "ready", f"all readiness gates pass on hardened {str(hardened)[:10]}")
    elif not gates:
        stop(state, "not_ready", f"finished without a readiness check ({decision.reason})")
    elif not gates_valid(state, hardened):
        stop(state, "not_ready", "fixes were merged after the last readiness check")
    else:
        failed = ", ".join(k for k, v in gates.items() if not v)
        stop(state, "not_ready", f"gates not passed: {failed}")
    return {"ok": True, "outcome": state["stop"]["verdict"]}


def dispatch(decision: Decision, state: dict, svc: Any, round_no: int) -> dict:
    a = decision.action
    try:
        if a is Action.SCAN:
            return _scan(decision, state, svc)
        if a is Action.TRIAGE:
            return _triage(decision, state, svc, round_no)
        if a is Action.REMEDIATE:
            return _remediate(decision, state, svc)
        if a is Action.READINESS_CHECK:
            res = readiness_check(state, svc, round_no)
            res["outcome"] = ("gates pass" if res.get("ready") else
                              f"gates not passed: {res.get('error') or [k for k, v in res['gates'].items() if not v]}")
            return res
        if a is Action.FINISH:
            return _finish(decision, state, svc)
    except Exception as exc:  # noqa: BLE001 - one bad round must not kill the run
        svc.log.log_event("error", where=f"dispatch {a.value}", message=repr(exc))
        return {"ok": False, "outcome": f"error: {exc}", "error": repr(exc)}
    return {"ok": False, "outcome": f"unknown action {a}"}
