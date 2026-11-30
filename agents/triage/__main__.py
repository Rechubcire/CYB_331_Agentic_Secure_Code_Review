"""
Run triage by hand on saved envelopes, for testing without the controller.
    .venv/bin/python -m agents.triage tests/samples/triage/baseline/*.json \
        --state logs/triage_state.json --round 1 --instance 3000
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path
from .agent import TriageAgent
from .parsers import load_envelopes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m agents.triage")
    ap.add_argument("envelopes", nargs="+", type=Path, help="envelope JSON files")
    ap.add_argument("--state", type=Path, required=True, help="triage state file (created if missing)")
    ap.add_argument("--round", type=int, required=True)
    ap.add_argument("--instance", type=int, default=None, help="also print the safety score for :3000 or :3001")
    args = ap.parse_args(argv)

    agent = TriageAgent.load(args.state)
    report = agent.run_round(load_envelopes(args.envelopes), args.round)
    agent.save(args.state)

    if args.instance is not None:
        from controller.safety_score import safety_score  # controller/ must be importable from repo root
        report["safety_score"] = safety_score(agent.findings.values(), args.instance)
    json.dump(report, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
