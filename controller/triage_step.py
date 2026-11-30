"""Hand scans to the TriageAgent: envelopes for the scans, plus one scoreboard per
instance they ran on. Used by the triage round and by the readiness check."""
from __future__ import annotations

from typing import Any

from agents.triage.parsers import parse_scoreboard
from controller.envelopes import for_triage, scan_to_envelope, scoreboard_envelope


def triage_scans(state: dict, svc: Any, scans: list[dict], round_no: int) -> dict:
    envs = [scan_to_envelope(s) for s in scans]
    for inst in sorted({s["instance"] for s in scans}):
        build = svc.hardened_commit() if inst == "patched" else "original"
        kwargs = {"fetch": svc.fetch_scoreboard} if svc.fetch_scoreboard else {}
        board = scoreboard_envelope(inst, build=build, **kwargs)
        envs.append(board)
        try:
            if board.get("output"):
                state.setdefault("scoreboards", {})[inst] = parse_scoreboard(board["output"])
        except (ValueError, KeyError, TypeError):
            pass
    report = svc.triage.run_round(for_triage(envs), round_no=round_no)
    return report
