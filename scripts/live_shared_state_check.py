"""One-off live check: confirms run_scanning_turn's shared `state`
parameter (added tonight) actually works end-to-end against the real
Anthropic API and real tools, not just the FakeClient-based unit test.
Scan ids must keep incrementing across both calls instead of resetting
to S-001 the second time, and reusing one raw_root must not collide.

Not part of the pytest suite -- run directly:
    python3 scripts/live_shared_state_check.py
"""

import sys
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))  # so `agents.*` is importable outside pytest

from agents.scanning.turn import run_scanning_turn, _new_state  # noqa: E402

raw_root = (
    PROJECT_ROOT / "results" / "live_shared_state_check"
    / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
)

shared_state = _new_state()

print("=== call 1: sqli-search on original (shared state, call #1) ===")
result1 = run_scanning_turn(
    focus=["sqli-search"], instance="original", raw_root=raw_root, state=shared_state,
)
print("final_text:", result1["final_text"])
print("scan ids after call 1:", [s["id"] for s in shared_state["scans"]])

print()
print("=== call 2: upload on original (SAME shared state, call #2) ===")
result2 = run_scanning_turn(
    focus=["upload"], instance="original", raw_root=raw_root, state=shared_state,
)
print("final_text:", result2["final_text"])
print("scan ids after call 2:", [s["id"] for s in shared_state["scans"]])

print()
ids = [s["id"] for s in shared_state["scans"]]
assert len(ids) == len(set(ids)), f"DUPLICATE/RESET scan ids detected: {ids}"
assert ids == sorted(ids), f"scan ids out of order: {ids}"
print(f"PASS: {len(ids)} scans, ids kept incrementing across both calls: {ids}")
