"""Run state (design doc Section 3.2).

One dict per run, passed by reference everywhere. The Scanning Agent's
run_scanning_turn gets this same dict (it only touches "scans" and
counters["scans"]), so scan ids keep counting across rounds.

    logs/<run_id>_state.json         this dict (atomic write)
    logs/<run_id>_triage.json        TriageAgent findings + coverage
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from controller import config


def new_run_id() -> str:
    return datetime.now().strftime("%Y-%m-%dT%H-%M-%S")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_state(flags: dict[str, Any] | None = None, run_id: str | None = None,
              max_rounds: int | None = None) -> dict[str, Any]:
    run_id = run_id or new_run_id()
    limits = dict(config.limits())
    if max_rounds:
        limits["max_rounds"] = max_rounds
    state = {
        "run_id": run_id,
        "started_at": now_iso(),
        "scope": dict(config.settings()["instances"]),
        "limits": limits,
        "budget": dict(config.settings()["budget"]),
        "rounds": [],
        "scans": [],
        "fixes": [],
        "score": {"baseline": None, "current": None, "best": None, "history": [],
                  "gates": {}, "gate_details": {}, "gates_build": None},
        "counters": {"scans": 0, "verify_scans": 0, "readiness_scans": 0, "tool_calls": 0,
                     "refusals": 0, "tokens_in": 0, "tokens_out": 0, "spend_usd": 0.0,
                     "no_improve": 0},
        "usage_by_agent": {},
        "triaged_upto": 0,
        "scoreboards": {},
        "flags": dict(flags or {}),
        "stop": None,
        "metrics": {},
    }
    (config.LOGS_DIR / run_id).mkdir(parents=True, exist_ok=True)
    (config.RESULTS_DIR / run_id).mkdir(parents=True, exist_ok=True)
    return state


def state_path(run_id: str) -> Path:
    return config.LOGS_DIR / f"{run_id}_state.json"


def triage_path(run_id: str) -> Path:
    return config.LOGS_DIR / f"{run_id}_triage.json"


def save_state(state: dict[str, Any], triage: Any = None) -> Path:
    path = state_path(state["run_id"])
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(state, indent=1, default=str), encoding="utf-8")
    os.replace(tmp, path)
    if triage is not None:
        triage.save(triage_path(state["run_id"]))
    return path


def load_state(run_id: str) -> dict[str, Any]:
    return json.loads(state_path(run_id).read_text(encoding="utf-8"))


def stop(state: dict[str, Any], verdict: str, reason: str) -> None:
    """Set the stop reason once; the first reason wins."""
    if state.get("stop") is None:
        state["stop"] = {"verdict": verdict, "reason": reason, "at": now_iso()}


def round_scans(state: dict[str, Any]) -> list[dict]:
    """Scans the Scanning Agent ran (not the controller's verify/readiness re-scans)."""
    return [s for s in state["scans"] if s.get("purpose") not in ("verify", "readiness")]
