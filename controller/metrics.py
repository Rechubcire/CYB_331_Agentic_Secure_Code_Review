"""Run metrics (design doc Section 16). Every value degrades to "(not available)"
instead of failing, so a partial run still gets a report."""
from __future__ import annotations

import csv
from datetime import datetime
from statistics import mean
from typing import Any

from agents.triage.catalog import CATALOG as TRIAGE_CATALOG
from controller import config

NA = "(not available)"


def _ts(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None


def _review(run_id: str) -> dict[str, str] | None:
    path = config.RESULTS_DIR / run_id / "review.csv"
    if not path.exists():
        return None
    with path.open(encoding="utf-8", newline="") as f:
        return {row["finding_id"]: (row.get("false_positive") or "").strip().lower()
                for row in csv.DictReader(f)}


def compute_metrics(state: dict, triage: Any) -> dict:
    m: dict[str, Any] = {}
    sc = state["score"]
    findings = list(triage.findings.values()) if triage is not None else []

    m["score_baseline"] = sc.get("baseline")
    m["score_final"] = sc.get("current")
    m["score_history"] = list(sc.get("history") or [])
    m["rounds_used"] = len(state.get("rounds", []))
    m["verdict"] = (state.get("stop") or {}).get("verdict", NA)
    m["stop_reason"] = (state.get("stop") or {}).get("reason", NA)

    unique = {f.finding_id: f for f in findings}          # one per id across instances
    confirmed = [f for f in unique.values() if f.confirmed]
    m["findings_unique"] = len(unique)
    m["findings_confirmed"] = len(confirmed)
    m["classes_caught"] = sorted({f.vuln_class for f in confirmed})
    per_tool: dict[str, int] = {}
    for f in confirmed:
        for t in set(f.tools):
            per_tool[t] = per_tool.get(t, 0) + 1
    m["per_tool"] = per_tool

    review = _review(state["run_id"])
    if review is None or not unique or not all(review.get(fid) for fid in unique):
        m["fp_rate"] = "pending review"
    else:
        fps = sum(1 for fid in unique if review.get(fid) in ("true", "yes", "1", "y"))
        m["fp_rate"] = round(fps / len(unique), 3)

    fixes = state.get("fixes", [])
    resolved = [f for f in fixes if f.get("status") == "resolved"]
    attempted = {f["finding_id"] for f in fixes}
    m["fix_attempted"] = len(attempted)
    m["fix_resolved"] = len(resolved)
    m["fix_success"] = round(len(resolved) / len(attempted), 3) if attempted else NA
    m["second_try"] = sum(1 for f in resolved if f.get("attempt") == 2)

    ttr = {}
    for f in resolved:
        target = (unique.get(f["finding_id"]).target_id if f["finding_id"] in unique else None)
        firsts = [_ts(s.get("started_at")) for s in state.get("scans", [])
                  if s.get("target_id") == target and _ts(s.get("started_at"))]
        done = _ts(f.get("resolved_at"))
        if firsts and done:
            ttr[f["finding_id"]] = round((done - min(firsts)).total_seconds() / 60, 1)
    m["ttr_minutes"] = ttr
    m["ttr_mean_minutes"] = round(mean(ttr.values()), 1) if ttr else NA

    board = (state.get("scoreboards") or {}).get("original")
    related = {k for e in TRIAGE_CATALOG.values() for keys in e.challenges.values() for k in keys}
    strict = {k for tid, e in TRIAGE_CATALOG.items()
              if config.targets().get(tid, {}).get("mode") == "strict"
              for keys in e.challenges.values() for k in keys}
    if board:
        m["coverage"] = round(sum(1 for k in strict if board.get(k)) / len(strict), 3) if strict else NA
        m["missed"] = sorted(k for k in related if not board.get(k))
    else:
        m["coverage"], m["missed"] = NA, NA

    c = state.get("counters", {})
    m["refusals"] = c.get("refusals", 0)
    m["scans"] = c.get("scans", 0)
    m["verify_scans"] = c.get("verify_scans", 0)
    m["tokens_in"] = c.get("tokens_in", 0)
    m["tokens_out"] = c.get("tokens_out", 0)
    m["spend_usd"] = round(c.get("spend_usd", 0.0), 4)
    m["usage_by_agent"] = state.get("usage_by_agent", {})
    start = _ts(state.get("started_at"))
    end = _ts((state.get("stop") or {}).get("at")) or (
        _ts(state["rounds"][-1]["at"]) if state.get("rounds") else None)
    m["minutes"] = round((end - start).total_seconds() / 60, 1) if start and end else NA
    state["metrics"] = m
    return m
