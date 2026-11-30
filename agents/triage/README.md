# Triage Agent (R2)

Parses scanner output, removes duplicates, maps each finding to CWE and OWASP Top 10:2025,
ranks by severity, and tracks each finding across rounds. 

## Files

| File | What it does |
|---|---|
| `catalog.py` | Target catalog, CWE/OWASP table, severity rubric, Juice Shop challenge keys |
| `parsers.py` | sqlmap, Dalfox, fuxploider, browser check, upload size check, scoreboard |
| `dedupe.py` | One finding per (instance, target, param, CWE) |
| `severity.py` | Rubric lookup and modifiers |
| `agent.py` | `TriageAgent`: `run_round`, `verify_fix`, `mark_fixed`, `ranked_open`, save/load |
| `/controller/safety_score.py` | Score formula, the 4 readiness gates, stop rules |

## What the scanning wrappers must write 

```json
{"tool": "sqlmap", "target_id": "sqli-login", "instance": 3001, "build": "<hardened sha>",
 "exit_code": 0, "output_file": "raw/sqlmap-sqli-login.log"}
```

* `tool`: `sqlmap`, `dalfox`, `fuxploider`, `browser`, `upload-size`, or `scoreboard`
  (scoreboard needs no `target_id`; its output is the raw `GET /api/Challenges` JSON).
* `exit_code` is required. Empty output plus exit 0 means "clean". Empty output with no
  exit code is treated as a failed run, never as clean.
* Use `output` instead of `output_file` for inline text.
* sqlmap verification scans should use `--batch --flush-session`.
* Dalfox: `--format json`. The parser accepts v2 style records (`type` V/R/G) and is loose
  about v3 key names.
* Browser check and upload size check: a JSON list of every attempt, including failures:
  `[{"target_id": "xss-search", "param": "q", "payload": "...", "executed": true, "evidence": "..."}]`
  (upload size uses `"accepted": true` and `"cwe": 770`).

## Severity rubric (gives the README baseline of 8)

| Finding | Severity | Why |
|---|---|---|
| sqli-login, CWE-89 | critical | login as admin with no password |
| sqli-search, CWE-89 | critical | UNION dump of Users table |
| xss-product, CWE-79 | high | stored, hits every visitor |
| xss-track, CWE-79 | medium | reflected, needs a click |
| xss-search, CWE-79 | medium | DOM, needs a click |
| upload, CWE-434 | medium | non PDF/ZIP accepted, but Node does not execute it |
| upload, CWE-770 | low | over 100 kB accepted |

100 - 25 - 25 - 15 - 8 - 8 - 8 - 3 = **8**. Code execution from fuxploider raises upload to critical.

## Confirmed vs suspected

Only confirmed findings count toward the score: sqlmap with an injection type listed, Dalfox
type `V`, browser check `executed: true`, fuxploider accepting a dangerous extension, or a
matching challenge solved. sqlmap heuristic hits and Dalfox `R` results are "suspected" and
show up in `report["suspected"]` for the Orchestrator to send to a confirming tool.

## Run

```bash
.venv/bin/python -m pytest tests/test_triage.py -q
.venv/bin/python -m agents.triage tests/samples/triage/baseline/round1_envelopes.json \
    --state /tmp/triage_state.json --round 1 --instance 3000
```

