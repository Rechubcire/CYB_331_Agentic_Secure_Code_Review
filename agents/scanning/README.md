# Scanning Agent

Runs the actual security tools against the running Juice Shop
instances (`:3000` original, `:3001` patched) and hands back a
structured scan history for Triage to turn into confirmed findings.

## What it does

An LLM (Anthropic API) drives a short tool-calling loop per round:
given a list of "focus" targets and which instance to scan, it decides
which tool to run, with which preset/payload, in what order, and when
it has enough signal to stop. It is not a fixed scan script — the
model reads each result and picks the next step, e.g. falling back
from `dalfox` to a real headless-browser check when a target's
reflected-payload scan comes back clean but the vulnerability class
can't be confirmed that way (Angular client-side execution, which
`dalfox` can't observe).

## Layout

- `catalog.py` — loads the shared target catalog from
  `config/targets.json` (the same file Triage reads), and validates
  tool/target pairings.
- `turn.py` — `run_scanning_turn(focus, instance, raw_root, state, ...)`,
  the LLM tool-calling loop. Owns scan-state bookkeeping (`start_scan`/
  `finish_scan`), the per-round budget (`max_scans`, `max_tool_calls`,
  `max_llm_calls`, all read from `config/settings.json` via
  `state["limits"]`, with a hardcoded fallback if that key is absent),
  and `_state_summary()`, which tells the model what's already been
  scanned so it doesn't repeat itself.
- `tools.py` — the Anthropic tool-use schema definitions
  (`run_sqlmap`, `run_dalfox`, `run_fuxploider`, `browser_xss_check`,
  `get_state_summary`) that the LLM calls against.
- `sqlmap_wrapper.py` / `dalfox_wrapper.py` / `fuxploider_wrapper.py` —
  build each tool's real argv, run it as a subprocess, and persist raw
  stdout/stderr to `raw_dir/out.txt` so Triage's parser has the actual
  console output to work from (tool-native log files don't always
  include the summary lines Triage needs — see `sqlmap_wrapper.py`'s
  comment for the specific case that motivated this).
- `browser_check.py` — Playwright-driven, real-browser XSS
  confirmation: logs in, sets up the target state (e.g. a product
  description or a tracked order), navigates, and checks whether an
  injected payload actually fires (a JS dialog, or a fallback DOM/
  console check), then restores state afterward.
- `*_parser.py` — turn each tool's raw output into the
  `{tool, target_id, outcome, ...}` summary shape `turn.py` records.
- `juice_shop_client.py` — small HTTP client for the setup/teardown
  steps `browser_check.py` needs (register, login, mutate product
  state); every call checks `raise_for_status()`.
- `challenges.py` — maps catalog targets to the Juice Shop CTF
  challenges they solve, read by the scoreboard check.
- `llm.py`, `scope.py` — model/client setup and instance URL
  resolution (`base_url("original" | "patched")`).

## How this plugs into the rest of the system

`controller/live.py` wires `run_scanning_turn` in directly as
`svc.scanning_turn`; `controller/dispatch.py`'s `_scan()` action calls
it with either a single requested target or every target the round
state considers unscanned. The scan records it appends to
`state["scans"]` are later converted to Triage's envelope format by
`controller/envelopes.py` and fed into `TriageAgent.run_round`.

## Testing

`tests/test_scanning_turn.py`, `tests/test_sqlmap_wrapper.py`,
`tests/test_dalfox_wrapper.py`, `tests/test_fuxploider_wrapper.py`,
`tests/test_browser_check.py`, `tests/test_*_parser.py`,
`tests/test_challenges.py`. All mock the subprocess/HTTP/LLM
boundaries; nothing here needs the real tools or a running Juice Shop
to pass.

## Verified against the real thing

Beyond unit tests, this component has been run live, more than once,
against a real OWASP Juice Shop v20.4.0 (`:3000`/`:3001`), with the
real Anthropic API and the real sqlmap/dalfox/fuxploider/Playwright
tools, as part of full end-to-end runs of the whole project
(`python -m controller`). That live testing is how a few real bugs
were actually found, not just theorized:

- Neither `sqlmap_wrapper.py` nor `dalfox_wrapper.py` originally
  persisted raw console output, which would have made Triage
  misreport clean scans as tool errors.
- `turn.py`'s scan budget ignored `state["limits"]` and used a
  hardcoded default instead.
- The `xss-search`/`xss-track` browser check had a real, intermittent
  false-negative: it checked whether a dialog fired immediately after
  `page.goto(..., wait_until="networkidle")`, but network-idle and
  "the onerror handler has actually run" are not the same event, and
  the two can race. Fixed by giving the browser a short buffer before
  checking (matching what the `xss-product` branch already did),
  confirmed fixed on real trials instead of by argument.
- `_state_summary()` built the model's "what have I already scanned"
  view from the full scan history with no filter on which instance
  each scan ran against. A target scanned on `:3000` looked
  already-covered the next time it was asked about on `:3001`, so the
  model silently never re-scanned it there. This broke the
  original-vs-patched re-verification loop the whole project depends
  on, and was only caught by running the real full system end to end
  and noticing a target that should have been re-checked on the
  patched build never was.
