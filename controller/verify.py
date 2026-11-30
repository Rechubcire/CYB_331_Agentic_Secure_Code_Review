"""The verify step (design doc Section 13.2): the controller grades every fix.

    1. restart :3001 fresh (clean database, every challenge unsolved)
    2. re-run the finding's original tool + target + preset against "patched";
       the controller picks these scans, not the Scanning Agent. For XSS also run
       the browser check with EVERY payload id.
    3. fetch the patched scoreboard
    4. TriageAgent.verify_fix -> scanner_clean, challenge_unsolved
       (challenge_unsolved is advisory, always True but recorded, when the
       target's mode in config/targets.json is "advisory")
    5. smoke tests (login, search, PDF upload)

passed = scanner_clean AND challenge_unsolved AND smoke_ok.

Verification scans are recorded in the shared scan list (so they get ids, raw
folders and a build) but carry purpose="verify": they ran on a fix/* build, so
round triage must skip them, and they do not use the Scanning Agent's scan budget.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from agents.triage.models import make_finding_id
from agents.triage.parsers import parse_envelope
from controller import config
from controller.envelopes import for_triage, scan_to_envelope, scoreboard_envelope
from controller.instances import InstanceDown, InstanceError
from controller.log import EventLog, NullLog

PAYLOAD_IDS = ["iframe-alert", "img-onerror", "script-tag"]
DEFAULT_PRESET = {"sqlmap": "confirm", "dalfox": "params"}
SCANNER_TOOLS = {"sqlmap", "dalfox", "fuxploider", "browser", "upload-size"}


def _get(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _default_scanners() -> dict[str, Callable[..., dict]]:
    from agents.scanning.browser_check import run_browser_check
    from agents.scanning.dalfox_wrapper import run_dalfox
    from agents.scanning.fuxploider_wrapper import run_fuxploider
    from agents.scanning.sqlmap_wrapper import run_sqlmap
    return {
        "sqlmap": lambda t, p, inst, scan: run_sqlmap(t, p, inst, scan["raw_dir"]),
        "dalfox": lambda t, p, inst, scan: run_dalfox(t, p, inst, scan["id"]),
        "fuxploider": lambda t, p, inst, scan: run_fuxploider(t, p, inst, raw_dir=scan["raw_dir"]),
        "browser_check": lambda t, p, inst, scan: run_browser_check(t, p, inst, raw_dir=scan["raw_dir"]),
    }


def _last_preset(scans: list[dict], tool: str, target_id: str, preset_filter=None) -> str | None:
    """Preset of the most recent scan of this tool + target that found something."""
    for s in reversed(scans):
        if s.get("tool") != tool or s.get("target_id") != target_id:
            continue
        p = s.get("preset_or_payload_id")
        if preset_filter and not preset_filter(p):
            continue
        if s.get("outcome") == "finding":
            return p
    return None


def plan_rescans(finding: Any, scans: list[dict]) -> list[tuple[str, str]]:
    """(scanning tool, preset or payload id) pairs that re-check this finding."""
    target_id = _get(finding, "target_id")
    cwe = int(_get(finding, "cwe"))
    vuln_class = _get(finding, "vuln_class")
    tools = set(_get(finding, "tools") or [])
    catalog_tools = config.target(target_id)["tools"]
    plan: list[tuple[str, str]] = []

    if vuln_class == "sqli":
        plan.append(("sqlmap", _last_preset(scans, "sqlmap", target_id) or DEFAULT_PRESET["sqlmap"]))
    elif vuln_class == "upload":
        plan.append(("fuxploider", "size" if cwe == 770 else "types"))
    elif vuln_class == "xss":
        if "dalfox" in catalog_tools and ("dalfox" in tools or not tools & SCANNER_TOOLS):
            plan.append(("dalfox", _last_preset(scans, "dalfox", target_id) or DEFAULT_PRESET["dalfox"]))
        if "browser_check" in catalog_tools:
            plan += [("browser_check", pid) for pid in PAYLOAD_IDS]
    return plan


def _own_scanner_check(finding_id: str, target_id: str, envelopes: list[dict]) -> tuple[bool, bool]:
    """(ran, clean) from our own parse, for findings triage only saw on the scoreboard."""
    results = [parse_envelope(e) for e in envelopes if e.get("tool") != "scoreboard"]
    done = [r for r in results if r.completed and r.target_id == target_id]
    found = any(make_finding_id(x.target_id, x.param, x.cwe) == finding_id
                for r in done for x in r.findings)
    return bool(done), bool(done) and not found


def verify(finding: Any, *, triage: Any, instances: Any, state: dict, raw_root: Path,
           smoke: Any, log: EventLog | None = None,
           scanners: dict[str, Callable[..., dict]] | None = None,
           fetch_scoreboard: Callable[[str], str] | None = None) -> dict[str, Any]:
    from agents.scanning.turn import finish_scan, start_scan

    log = log or NullLog()
    finding_id = _get(finding, "finding_id")
    target_id = _get(finding, "target_id")
    mode = config.target(target_id).get("mode", "strict")
    out: dict[str, Any] = {"finding_id": finding_id, "passed": False, "scanner_clean": False,
                           "challenge_unsolved": False, "smoke_ok": False, "advisory": None,
                           "details": {}, "scan_ids": []}

    try:
        instances.restart_patched_fresh()
    except (InstanceDown, InstanceError, OSError) as exc:
        out["details"]["restart"] = f"patched instance did not come up: {exc}"
        log.log_event("verify", finding=finding_id, **{k: out[k] for k in
                      ("passed", "scanner_clean", "challenge_unsolved", "smoke_ok")},
                      details=out["details"])
        return out

    scanners = scanners or _default_scanners()
    raw_root = Path(raw_root)
    raw_root.mkdir(parents=True, exist_ok=True)
    counters = state.setdefault("counters", {})
    envelopes: list[dict] = []
    for tool, preset in plan_rescans(finding, state.get("scans", [])):
        before = counters.get("scans", 0)
        scan = start_scan(state, tool, target_id, preset, "patched",
                          f"verify {finding_id}", raw_root)
        counters["scans"] = before  # controller re-scans do not use the agent's scan budget
        counters["verify_scans"] = counters.get("verify_scans", 0) + 1
        scan["purpose"] = "verify"
        scan["finding_id"] = finding_id
        out["scan_ids"].append(scan["id"])
        try:
            summary = scanners[tool](target_id, preset, "patched", scan)
            finish_scan(scan, summary)
        except Exception as exc:  # noqa: BLE001 - an unfinished scan counts as "did not run"
            scan["error"] = str(exc)
            out["details"].setdefault("scan_errors", []).append(f"{scan['id']} {tool}: {exc}")
        envelopes.append(scan_to_envelope(scan))

    build = instances.current_commit()
    board_kwargs = {"fetch": fetch_scoreboard} if fetch_scoreboard else {}
    envelopes.append(scoreboard_envelope("patched", build=build, **board_kwargs))

    check = triage.verify_fix(for_triage(envelopes), 3001, finding_id)
    scanner_ran, scanner_clean = check["scanner_ran"], check["scanner_clean"]
    if not scanner_ran and not set(_get(finding, "tools") or []) & SCANNER_TOOLS:
        scanner_ran, scanner_clean = _own_scanner_check(finding_id, target_id, envelopes)
    out["scanner_clean"] = bool(scanner_clean)
    out["details"]["scanner"] = {"ran": scanner_ran, "tool_errors": check.get("tool_errors"),
                                 "warnings": check.get("warnings")}

    raw_challenge = check["challenge_unsolved"]
    if mode == "advisory":
        out["challenge_unsolved"] = True
        out["advisory"] = {"challenge_unsolved": raw_challenge,
                           "keys": list(_get(finding, "challenge_keys") or [])}
    elif raw_challenge is None:
        # No challenge to check counts as unsolved; an unreadable scoreboard does not.
        has_keys = bool(_get(finding, "challenge_keys") or [])
        out["challenge_unsolved"] = not has_keys
        out["details"]["challenge"] = "scoreboard unreadable" if has_keys else "no linked challenge"
    else:
        out["challenge_unsolved"] = bool(raw_challenge)

    sm = smoke.run("patched") if hasattr(smoke, "run") else smoke("patched")
    out["smoke_ok"] = bool(sm.get("all_ok"))
    out["details"]["smoke"] = sm.get("details", sm)

    out["passed"] = out["scanner_clean"] and out["challenge_unsolved"] and out["smoke_ok"]
    out["build"] = build
    log.log_event("verify", finding=finding_id, passed=out["passed"],
                  rescan=out["scanner_clean"], challenge=out["challenge_unsolved"],
                  smoke=out["smoke_ok"], advisory=out["advisory"], scan_ids=out["scan_ids"],
                  build=build)
    return out
