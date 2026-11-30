"""One-off, live, end-to-end check that agents.scanning.envelope.scan_to_envelope
produces envelopes agents.triage.parsers.parse_envelope can actually consume --
run against real scan output from a real scanning_turn (real Anthropic API,
real sqlmap/dalfox/fuxploider/Playwright), fed into Triage's real parser code
via a read-only worktree of their branch. Not a pytest test -- see
scripts/live_shared_state_check.py for why this kind of check lives here.

agents/triage/ in THIS repo is an empty placeholder (just .gitkeep) -- the
real implementation only exists on the triage-agent branch. Since it has no
__init__.py, it's an implicit namespace package, and that makes ordinary
sys.path-order tricks unreliable about which "agents.triage" wins. So this
loads the worktree's copy explicitly by file path and registers it directly
in sys.modules, removing the ambiguity entirely.
"""
import importlib.util
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TRIAGE_WORKTREE = PROJECT_ROOT.parent / "triage-check"

sys.path.insert(0, str(PROJECT_ROOT))

from agents.scanning.turn import run_scanning_turn, _new_state
from agents.scanning.envelope import scan_to_envelope

triage_init = TRIAGE_WORKTREE / "agents" / "triage" / "__init__.py"
spec = importlib.util.spec_from_file_location(
    "agents.triage", triage_init,
    submodule_search_locations=[str(TRIAGE_WORKTREE / "agents" / "triage")],
)
triage_pkg = importlib.util.module_from_spec(spec)
sys.modules["agents.triage"] = triage_pkg
spec.loader.exec_module(triage_pkg)

from agents.triage.parsers import parse_envelope

FOCUS = ["sqli-search", "upload", "xss-search"]
INSTANCE = "original"
RUN_ROOT = PROJECT_ROOT / "results" / "live_envelope_check" / "latest"


def main():
    state = _new_state()
    result = run_scanning_turn(FOCUS, INSTANCE, RUN_ROOT, state=state)
    print("=== turn final_text ===")
    print(result["final_text"])

    for scan in state["scans"]:
        print(f"\n--- scan {scan['id']} ({scan['tool']} / {scan.get('preset_or_payload_id')}) ---")
        if "outcome" not in scan:
            print("  never finished -- skipping envelope conversion")
            continue
        try:
            envelope = scan_to_envelope(scan)
        except ValueError as exc:
            print(f"  envelope conversion FAILED: {exc}")
            continue
        print("  envelope (minus output):",
              json.dumps({k: v for k, v in envelope.items() if k != "output"}))
        print("  output (first 300 chars):", envelope["output"][:300].replace("\n", "\\n"))

        parsed = parse_envelope(envelope)
        print(f"  parsed.completed={parsed.completed} error={parsed.error!r} "
              f"findings={len(parsed.findings)} warnings={parsed.warnings}")
        for f in parsed.findings:
            print(f"    finding: vuln_class={f.vuln_class} cwe={f.cwe} param={f.param} "
                  f"confirmed={f.confirmed} technique={f.technique}")


if __name__ == "__main__":
    main()
