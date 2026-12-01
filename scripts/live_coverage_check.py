"""One-off live check for the two catalog targets that have never actually
been run by anyone this project: xss-product (the stored-XSS browser check,
which mutates then restores a real product description) and sqli-login
(a POST-body sqlmap injection, as opposed to sqli-search's GET param --
different enough in build_sqlmap_command to deserve its own real run).
Not a pytest test -- real Anthropic API, real tools, real running Juice Shop.
"""
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from agents.scanning.turn import run_scanning_turn, _new_state

FOCUS = ["sqli-login", "xss-product"]
INSTANCE = "original"
RUN_ROOT = PROJECT_ROOT / "results" / "live_coverage_check" / "latest"


def main():
    state = _new_state()
    result = run_scanning_turn(FOCUS, INSTANCE, RUN_ROOT, state=state)
    print("=== turn final_text ===")
    print(result["final_text"])
    print(f"\nScans used: {state['counters']['scans']}")

    for scan in state["scans"]:
        print(f"\n--- scan {scan['id']} ({scan['tool']} / {scan.get('preset_or_payload_id')}"
              f" on {scan['target_id']}) ---")
        if "outcome" not in scan:
            print("  never finished (wrapper raised) -- no outcome recorded")
            continue
        print(f"  outcome={scan['outcome']} duration_s={scan['duration_s']:.2f}")
        print("  summary:", json.dumps(scan["summary"]))


if __name__ == "__main__":
    main()
