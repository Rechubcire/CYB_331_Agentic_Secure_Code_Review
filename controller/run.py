"""Command line and main loop (design doc Section 15).

    python -m controller [--model dev|demo] [--max-rounds N] [--fresh] [--dry-run]
    python -m controller --metrics-only RUN_ID

The Orchestrator is not tool-calling here: each round it returns ONE structured
Decision via Orchestrator.decide(RoundState), and the controller dispatches it.
"""
from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from controller import config
from controller import state as cstate
from controller.budget import budget_gone
from controller.dispatch import dispatch
from controller.log import EventLog, set_current
from controller.round_state import build_round_state, current_score


class Interrupted(Exception):
    pass


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="python -m controller",
                                description="Agentic secure-code review of our local Juice Shop.")
    p.add_argument("--model", choices=["dev", "demo"], default="dev",
                   help="DEV_MODEL or DEMO_MODEL from .env (default dev)")
    p.add_argument("--max-rounds", type=int, default=None, help="override limits.max_rounds")
    p.add_argument("--fresh", action="store_true",
                   help="rebuild work/juice-shop with make_work_copy.sh --fresh first")
    p.add_argument("--dry-run", action="store_true",
                   help="fake instances, tools, git and model: no Juice Shop, no API key")
    p.add_argument("--metrics-only", metavar="RUN_ID",
                   help="recompute metrics and the report from a saved run")
    p.add_argument("--run-id", help=argparse.SUPPRESS)
    return p.parse_args(argv)


# rounds

def run_rounds(state: dict, svc: Any) -> None:
    max_rounds = state["limits"]["max_rounds"]
    patience = state["limits"]["no_improve_rounds"]
    sc = state["score"]
    while len(state["rounds"]) < max_rounds:
        if state.get("stop"):
            return
        round_no = len(state["rounds"]) + 1
        hardened = svc.hardened_commit()
        rs = build_round_state(state, svc.triage, hardened, round_no)
        plan = svc.orchestrator.decide(rs)
        d = plan.decision
        result = dispatch(d, state, svc, round_no)

        score = current_score(state, svc.triage)
        sc["current"] = score
        if score is not None:
            sc["history"].append(score)
        record = {"round": round_no, "action": d.action.value, "target_id": d.target_id,
                  "finding_id": d.finding_id, "reason": d.reason, "source": plan.source,
                  "outcome": result.get("outcome"), "ok": result.get("ok"), "score_after": score,
                  "at": cstate.now_iso()}
        state["rounds"].append(record)
        svc.log.log_event("round", "orchestrator", **record)

        # Progress rule: only rounds that can change the score (fixes and readiness
        # re-scans) after the baseline count toward "no improvement".
        if score is not None and (sc["best"] is None or score > sc["best"]):
            sc["best"] = score
            state["counters"]["no_improve"] = 0
        elif sc["baseline"] is not None and d.action.value in ("remediate", "readiness_check"):
            state["counters"]["no_improve"] += 1

        if state.get("stop"):
            cstate.save_state(state, svc.triage)
            return
        if state["counters"]["no_improve"] >= patience:
            cstate.stop(state, "not_ready", f"no score improvement for {patience} rounds")
        elif budget_gone(state):
            cstate.stop(state, "not_ready", "budget used up (spend or time)")
        cstate.save_state(state, svc.triage)
    cstate.stop(state, "not_ready", f"maximum rounds ({max_rounds}) reached")


# main

def _on_sigterm(signum, frame):  # noqa: ARG001
    raise Interrupted("terminated")


def _repo_commit() -> str | None:
    try:
        res = subprocess.run(["git", "rev-parse", "HEAD"], cwd=config.PROJECT_ROOT,
                             capture_output=True, text=True, timeout=10)
        return res.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _finalize(state: dict, svc: Any, log: EventLog) -> None:
    from controller.metrics import compute_metrics
    from controller.report import write_report

    steps = [
        ("stop :3001", lambda: svc.instances.stop_patched()),
        ("metrics", lambda: compute_metrics(state, svc.triage)),
        ("export patches", lambda: svc.export_patches and svc.export_patches(state["run_id"])),
        ("report", lambda: write_report(state, svc.triage)),
        ("save state", lambda: cstate.save_state(state, svc.triage)),
    ]
    for name, fn in steps:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - finish every step we can
            log.log_event("error", where=f"finalize: {name}", message=repr(exc))
            print(f"warning: {name} failed: {exc}", file=sys.stderr)
    stop = state.get("stop") or {}
    log.log_event("run_end", verdict=stop.get("verdict"), reason=stop.get("reason"),
                  metrics=state.get("metrics"))


def metrics_only(run_id: str) -> int:
    from agents.triage import TriageAgent
    from controller.metrics import compute_metrics
    from controller.report import write_report

    state = cstate.load_state(run_id)
    triage = TriageAgent.load(cstate.triage_path(run_id))
    compute_metrics(state, triage)
    path = write_report(state, triage)
    cstate.save_state(state)
    print(f"report: {path}")
    print(f"report (HTML): {path.with_suffix('.html')}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.metrics_only:
        return metrics_only(args.metrics_only)

    if args.model == "demo":
        os.environ["ORCH_DEMO"] = "1"
    else:
        os.environ.pop("ORCH_DEMO", None)

    flags = {"model": args.model, "fresh_work_copy": args.fresh, "dry_run": args.dry_run}
    state = cstate.new_state(flags, run_id=args.run_id, max_rounds=args.max_rounds)
    log = EventLog(state["run_id"])
    set_current(log)

    if args.dry_run:
        from controller.dryrun import build_services
    else:
        from controller.live import build_services
        from controller.preflight import run_preflight
        problems = run_preflight(log, skip_work_copy=args.fresh)
        if problems:
            for p in problems:
                print(f"preflight: {p}", file=sys.stderr)
            log.log_event("run_end", verdict="not_ready", reason="preflight failed", problems=problems)
            return 2

    svc = build_services(state, log)
    state["flags"]["model_name"] = getattr(svc.orchestrator, "model", None)
    log.log_event("run_start", flags=state["flags"], model=state["flags"]["model_name"],
                  git_commit=_repo_commit(), limits=state["limits"])
    print(f"run {state['run_id']}  model {state['flags']['model_name']}  log {log.path}")

    old_term = signal.signal(signal.SIGTERM, _on_sigterm)
    try:
        if args.fresh and not args.dry_run:
            print("rebuilding work/juice-shop (make_work_copy.sh --fresh, takes a while) ...")
            subprocess.run(["bash", str(config.PROJECT_ROOT / "scripts" / "make_work_copy.sh"), "--fresh"],
                           check=True)
            svc.extra.get("on_fresh_work_copy", lambda: None)()
        svc.instances.ensure_original()
        svc.instances.restart_original()
        svc.ensure_on_hardened()
        svc.instances.start_patched()
        run_rounds(state, svc)
    except (KeyboardInterrupt, Interrupted):
        cstate.stop(state, "not_ready", "interrupted")
    except Exception as exc:  # noqa: BLE001
        cstate.stop(state, "not_ready", f"crash: {exc!r}")
        log.log_event("error", where="main", message=repr(exc))
    finally:
        signal.signal(signal.SIGTERM, old_term)
        _finalize(state, svc, log)

    stop = state.get("stop") or {}
    print(f"verdict: {stop.get('verdict')}  ({stop.get('reason')})")
    print(f"score history: {state['score']['history']}")
    print(f"report: {Path(config.RESULTS_DIR) / state['run_id'] / 'report.md'}")
    print(f"report (HTML): {Path(config.RESULTS_DIR) / state['run_id'] / 'report.html'}")
    return 0 if stop.get("verdict") == "ready" else 1
