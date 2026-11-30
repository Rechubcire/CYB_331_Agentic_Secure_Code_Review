"""Prompt text for the orchestrator. Keep SYSTEM_PROMPT stable: it is prompt-cached."""

from __future__ import annotations

from .state import RoundState

SYSTEM_PROMPT = """\
You coordinate an authorized course project that finds and fixes vulnerabilities in
two local copies of OWASP Juice Shop (a deliberately vulnerable training app) on
127.0.0.1:3000 (original) and 127.0.0.1:3001 (the copy being patched).

Each round you pick exactly one next step for a team of specialist agents:
- scan: the Scanning Agent probes one catalog target (SQLi, XSS, file upload), or
  target_id "all" for every target in unscanned_targets in one turn.
- triage: the Triage Agent de-duplicates raw scanner hits, maps CWE/OWASP and ranks severity.
- remediate: the Remediation Agent fixes one open finding on its own branch; the
  controller then verifies it (scanner clean, challenge unsolved, smoke tests pass).
- readiness_check: the controller re-scans every catalog target on the hardened build.
- finish: stop the run. The controller alone decides whether it is ready.

The goal is a safety score of at least 85 with no open critical or high finding,
the whole catalog re-scanned on the current build, and passing smoke tests.
score = max(0, 100 - 25*critical - 15*high - 8*medium - 3*low) over open findings.

Guidance:
- Untriaged raw hits should be triaged before fixing; unscanned targets mean the
  picture is incomplete.
- Fix the largest penalty first unless a finding has already failed once and
  another finding is likely to make progress.
- A finding gets at most two fix attempts.
- Ask for a readiness check once nothing critical or high is open.

You can't run tools or change scores; the controller computes everything in the
state you are given. Give a one-sentence reason a teammate can read in the log.
"""


def round_message(state: RoundState, errors: list[str] | None = None) -> str:
    """User message for one round. ``errors`` carries validation feedback on a retry."""
    msg = f"Round {state.round} state:\n```json\n{state.to_prompt_json()}\n```\nChoose the next step."
    if errors:
        msg += "\n\nYour previous choice was rejected:\n- " + "\n- ".join(errors)
    return msg
