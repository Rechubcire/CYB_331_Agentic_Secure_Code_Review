"""Readiness check (design doc Section 11.2): the controller's own full re-scan.

    1. make sure :3001 runs the hardened build (rebuild both kinds if not)
    2. restart :3001 fresh
    3. READINESS_SCANS on "patched" through the wrappers (the controller picks
       the strongest check per target, not the agent chasing the score)
    4. triage them (with any untriaged round scans)
    5. smoke tests
    6. controller.safety_score.check_gates(findings, coverage, 3001, hardened, smoke_ok)

Gates are stored with gates_build = the hardened commit they were measured on.
These scans count against the scan budget.
"""
from __future__ import annotations

from typing import Any

from agents.scanning.turn import finish_scan, start_scan
from controller.round_state import current_score
from controller.safety_score import check_gates, severity_counts
from controller.triage_step import triage_scans

PAYLOADS = ["iframe-alert", "img-onerror", "script-tag"]
READINESS_SCANS: dict[str, list[tuple[str, str]]] = {
    "sqli-login": [("sqlmap", "deep")],
    "sqli-search": [("sqlmap", "deep")],
    "xss-search": [("browser_check", p) for p in PAYLOADS],
    "xss-track": [("browser_check", p) for p in PAYLOADS] + [("dalfox", "params")],
    "xss-product": [("browser_check", p) for p in PAYLOADS],
    "upload": [("fuxploider", "types"), ("fuxploider", "size")],
}


def _fail(state: dict, svc: Any, hardened: str | None, why: str) -> dict:
    gates = {"score": False, "no_critical_or_high": False, "full_rescan": False, "smoke_tests": False}
    state["score"].update(gates=gates, gate_details={"error": why}, gates_build=hardened)
    svc.log.log_event("score", gates=gates, error=why)
    return {"ok": False, "error": why, "gates": gates}


def readiness_check(state: dict, svc: Any, round_no: int) -> dict:
    hardened = svc.hardened_commit()
    svc.ensure_on_hardened()
    if svc.patched_build() != hardened:
        res = svc.rebuild_hardened()
        if not res.get("ok"):
            return _fail(state, svc, hardened, f"hardened does not build: {res.get('error')}")
    try:
        svc.instances.restart_patched_fresh()
    except Exception as exc:  # noqa: BLE001
        return _fail(state, svc, hardened, f":3001 did not come up: {exc}")

    untriaged = [s for s in state["scans"][state["triaged_upto"]:]
                 if s.get("purpose") not in ("verify", "readiness")]
    ran: list[dict] = []
    errors: list[str] = []
    for target_id, plan in READINESS_SCANS.items():
        for tool, preset in plan:
            scan = start_scan(state, tool, target_id, preset, "patched", "readiness check",
                              svc.raw_root)
            scan.update(purpose="readiness", build=hardened)
            state["counters"]["readiness_scans"] = state["counters"].get("readiness_scans", 0) + 1
            try:
                finish_scan(scan, svc.scanners[tool](target_id, preset, "patched", scan))
            except Exception as exc:  # noqa: BLE001 - counts as a failed run in triage
                scan["error"] = str(exc)
                errors.append(f"{scan['id']} {tool} {target_id}: {exc}")
            ran.append(scan)

    report = triage_scans(state, svc, untriaged + ran, round_no)
    state["triaged_upto"] = len(state["scans"])

    smoke = svc.smoke.run("patched")
    findings = list(svc.triage.findings.values())
    result = check_gates(findings, svc.triage.coverage, 3001, hardened, bool(smoke.get("all_ok")))
    gates = {name: ok for name, (ok, _) in result.gates.items()}
    details = {name: detail for name, (_, detail) in result.gates.items()}
    if errors:
        details["scan_errors"] = errors
    details["smoke"] = smoke.get("details")
    state["score"].update(gates=gates, gate_details=details, gates_build=hardened)
    score = current_score(state, svc.triage)
    svc.log.log_event("score", score=score, gates=gates, ready=result.ready, build=hardened,
                      open_by_severity=severity_counts(findings, 3001),
                      new=report.get("new"), regressions=report.get("regressions"))
    return {"ok": True, "ready": result.ready, "score": score, "gates": gates,
            "details": details, "scan_ids": [s["id"] for s in ran]}
