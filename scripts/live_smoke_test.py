"""Live smoke test for the Scanning Agent.

Runs a REAL run_scanning_turn() against a REAL, running Juice Shop
instance, using the REAL Anthropic API (nothing mocked). This is NOT a
pytest test -- it costs real API calls and needs the app actually up,
so it lives in scripts/ (not tests/) and is never auto-collected.

Each invocation gets its own timestamped raw_root, since
run_scanning_turn's scan-id counter (S-001, S-002, ...) starts over
every call -- reusing a folder across runs would collide trying to
recreate an existing S-001/ directory.

Usage:
    python scripts/live_smoke_test.py
    python scripts/live_smoke_test.py --instance patched --focus sqli-search
    python scripts/live_smoke_test.py --focus xss-search,xss-track
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from agents.scanning.turn import run_scanning_turn
from agents.scanning.catalog import TARGET_CATALOG


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--instance", default="original", choices=["original", "patched"])
    parser.add_argument("--focus", default="sqli-login")
    args = parser.parse_args()

    focus = args.focus.split(",")
    for target_id in focus:
        if target_id not in TARGET_CATALOG:
            print(f"Unknown target: {target_id}", file=sys.stderr)
            sys.exit(1)

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    raw_root = PROJECT_ROOT / "results" / "smoke_test" / args.instance / run_id
    raw_root.mkdir(parents=True, exist_ok=True)

    print(f"Running scanning turn: focus={focus} instance={args.instance}")
    print(f"Raw output under: {raw_root}\n")

    result = run_scanning_turn(focus=focus, instance=args.instance, raw_root=raw_root)

    print("=== Tool calls ===")
    for i, call in enumerate(result["calls"], start=1):
        r = call["result"]
        print(f"{i}. {call['tool']}  reason: {call['reason']!r}")
        print(f"   input: {call['input']}")
        print(f"   result: {json.dumps(r, default=str)}")

    print("\n=== Final summary ===")
    print(result["final_text"])

    scans_log = raw_root / "scans.jsonl"
    if scans_log.exists():
        print(f"\n=== scans.jsonl ({scans_log}) ===")
        print(scans_log.read_text())


if __name__ == "__main__":
    main()
