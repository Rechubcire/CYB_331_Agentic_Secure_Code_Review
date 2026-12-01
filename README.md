# CYB 331 — Agentic Secure-Code Review & Remediation

> Course project for CYB 331 (Software Security), Track A — Agentic.
> It scans and patches **only** our own local copies of OWASP Juice Shop, a deliberately vulnerable training app. Both copies listen on `127.0.0.1` only.

**Status:** in development. Items marked _TODO_ get filled in as the code lands (final submission Dec 1, 2026).

## What it does

An **Orchestrator Agent** runs a team of three specialist agents in rounds. It keeps going until a patched copy of Juice Shop scores high enough to be called ready.

1. **Scanning Agent** finds SQL injection, XSS and unsafe file upload with sqlmap, Dalfox, fuxploider and a headless-browser XSS check. It chooses which tool and target to try next, based on earlier results.
2. **Triage Agent** de-duplicates the raw findings, maps them to CWE / OWASP Top 10 and ranks severity.
3. **Remediation Agent** fixes one finding at a time on its own branch of a working copy, rebuilds the app and asks for verification.

After every round the controller re-scans and re-scores the patched copy. It does this itself, so no agent grades its own work. A fix only counts when three checks all pass:

- the same scanner that found the issue now finds nothing;
- the matching Juice Shop challenge stays unsolved;
- the feature still works (login, search and a small PDF upload).

Verified fixes are merged into a `hardened` branch and exported as `.patch` files with a before/after report.

### Safety score

Computed by the controller from **confirmed, open** findings:

```
safety_score = max(0, 100 − 25×critical − 15×high − 8×medium − 3×low)
```

The app is **ready** when all of these gates pass:

- score ≥ 85
- no open critical or high finding
- every catalog target re-scanned on the current hardened build
- smoke tests pass

The original app scores about **8** as a baseline. A run also stops after 15 rounds, after 3 rounds with no improvement, or when the API/time budget runs out.

## Architecture

![Architecture](docs/architecture.png)

| Component | What it does |
|---|---|
| Orchestrator Agent (`agents/orchestrator/`) | Reads the score, gates and open findings, then calls one specialist agent per round, with a one-line reason |
| Scanning Agent (`agents/scanning/`) | Tool wrappers for sqlmap, Dalfox, fuxploider, the Playwright browser check and the scoreboard reader |
| Triage Agent (`agents/triage/`) | Output parsers, de-duplication, CWE / OWASP mapping, severity rubric |
| Remediation Agent (`agents/remediation/`) | Reads code, applies a diff on `fix/<finding_id>`, rebuilds and restarts `:3001` |
| Controller (`controller/`) | Plain Python, no LLM: scope guard, runs every tool, the verify step, the safety score and gates, the decision log, metrics |
| `target/juice-shop/` | Untouched copy of the Juice Shop **v20.4.0** source, committed in this repo (see `target/VENDORED.md`). Nobody edits it, by hand or by the agents |
| `work/juice-shop/` | Gitignored copy of `target/juice-shop/` that the agents patch. It has its own **local** git: `main` = untouched baseline, `hardened` = verified fixes, `fix/*` = attempts |
| `results/<run-id>/` | Committed evidence: exported patches and the run report |

### Target catalog

| Target id | Endpoint | Class | Tools |
|---|---|---|---|
| `sqli-login` | `POST /rest/user/login` (email field) | SQLi — CWE-89 | sqlmap |
| `sqli-search` | `GET /rest/products/search?q=` | SQLi — CWE-89 | sqlmap |
| `xss-search` | `/#/search?q=` (DOM) | XSS — CWE-79 | Dalfox, browser check |
| `xss-track` | `/#/track-result?id=` | XSS — CWE-79 | Dalfox, browser check |
| `xss-product` | `PUT /api/Products/:id` description | XSS — CWE-79 | browser check |
| `upload` | `POST /file-upload` (field `file`) | Upload — CWE-434 / CWE-770 | fuxploider |

## Requirements
| Item | Version |
|---|---|
| Hypervisor | VMware Workstation Pro / Fusion, or VirtualBox 7 |
| Guest OS | Ubuntu 24.04 LTS (4 CPU cores, 8 GB RAM, 40 GB disk, NAT networking) |
| Docker | 29.1.3; image `bkimminich/juice-shop:v20.4.0` |
| Node.js | 22.23.5, via nvm |
| npm | 11.21.3 |
| Python | 3.12.3, in a venv with `anthropic`, `python-dotenv`, `playwright`, `pydantic`, `requests`, `pytest` |
| sqlmap | 1.8.4 stable, from apt |
| Dalfox | 3.3.0 via Snap (revision 1767) |
| fuxploider | Commit `75a81fffc784205b23a9237be7ef295ddbcc6ab2`, in its own venv |
| LLM API | An Anthropic API key with a monthly spend limit |

## Setup

### Option A — import the prepared VM

1. Import the `.ova` (VMware: File → Open; VirtualBox: File → Import Appliance). _TODO: link to the shared `.ova`._
2. Open a terminal in `~/CYB_331_Agentic_Secure_Code_Review`.
3. `cp .env.example .env` and put your API key in `ANTHROPIC_API_KEY`.
4. Skip to [Running it](#running-it).

### Option B — build it yourself (Ubuntu 24.04)

```bash
# 1. Base packages
sudo apt update && sudo apt upgrade -y
sudo apt install -y git curl jq python3-venv python3-pip build-essential

# 2. Original Juice Shop on :3000 (localhost only, never patched)
sudo apt install -y docker.io
sudo usermod -aG docker $USER && newgrp docker
docker run -d --name juice-shop --restart unless-stopped \
    -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v20.4.0
curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:3000   # expect 200

# 3. Node.js 22
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/master/install.sh | bash
source ~/.bashrc
nvm install 22

# 4. This repo
git clone git@github.com:Rechubcire/CYB_331_Agentic_Secure_Code_Review.git \
  ~/CYB_331_Agentic_Secure_Code_Review
cd ~/CYB_331_Agentic_Secure_Code_Review

# 5. Scanners
sudo apt install -y sqlmap
sudo snap install dalfox
git clone https://github.com/almandin/fuxploider.git ~/tools/fuxploider
(cd ~/tools/fuxploider && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)

# 6. Python environment + headless Chromium
python3 -m venv .venv
.venv/bin/pip install anthropic python-dotenv playwright pydantic requests pytest
.venv/bin/playwright install --with-deps chromium

# 7. API key
cp .env.example .env            # then fill in ANTHROPIC_API_KEY and the model names
```

### Make the working copy (:3001)

The agents patch a local copy of the Juice Shop **v20.4.0** source. It is the same version as the Docker image on `:3000`, so both start from identical code. The source ships inside this repo in `target/juice-shop/`, so no download is needed.

```bash
cd ~/CYB_331_Agentic_Secure_Code_Review
scripts/make_work_copy.sh          # copies target/ to work/juice-shop, local git (main + hardened),
                                   # npm install (builds frontend + server; 10+ minutes)
```

`scripts/make_work_copy.sh --fresh` deletes and recreates it. `scripts/reset_run.sh` puts an existing work copy back to the baseline between runs (stops `:3001`, restarts `:3000` for a clean scoreboard, resets `hardened` to `main`, deletes `fix/*` branches, rebuilds). `scripts/start_original.sh` starts the Docker instance on `127.0.0.1:3000` if it is not running.

Check everything without Juice Shop or an API key:

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m controller --dry-run     # fake model, tools and instances; should end "verdict: ready"
```

## Running it

```bash
cd ~/CYB_331_Agentic_Secure_Code_Review
scripts/reset_run.sh                          # clean start (skip on the very first run)
.venv/bin/python -m controller --model dev    # the controller starts :3001 itself
```

| Option | Default | What it does |
|---|---|---|
| `--model dev\|demo` | `dev` | Uses `DEV_MODEL` or `DEMO_MODEL` from `.env` for every agent |
| `--max-rounds N` | 15 | Overrides `limits.max_rounds` |
| `--fresh` | off | Recreates `work/juice-shop` with `make_work_copy.sh --fresh` before starting |
| `--dry-run` | off | Fake instances, tools, git and model: tests the loop with no Juice Shop or key |
| `--metrics-only RUN_ID` | | Recomputes metrics and the report from a saved run (e.g. after filling in `review.csv`) |

Limits, budget (`max_spend_usd`, `max_minutes`), timeouts and the per-model price table are in `config/settings.json`. Before starting, a preflight checks node, Docker and the image, the work copy, that port 3001 is free, the scanners, `.env` and the output folders, and stops with the reason if anything is missing. Ctrl-C is safe: `:3001` is stopped, patches exported and the report written.

In a second terminal, watch the decisions as they happen:

```bash
tail -f logs/<run_id>.jsonl
```

What you should see:

1. Round 1 scans every target on the original (`:3000`); round 2 triages it and records the baseline score (about 8).
2. The Orchestrator then scans the patched copy and calls fixes, largest penalty first. Each call is logged with its reason.
3. Each fix is applied on `fix/<id>-<attempt>`, rebuilt, re-scanned on `:3001`, smoke-tested, and merged into `hardened` only if every check passes. A failed fix gets one retry, then the agent moves on.
4. A readiness check re-scans the whole catalog; the run finishes **ready** or **not ready** with the reason. Only the controller can declare it ready.

Output:

| File | Contents |
|---|---|
| `logs/<run_id>.jsonl` | One JSON line per event: rounds, LLM calls, tool requests, refusals, patches, builds, verifications, scores |
| `logs/<run_id>_state.json` | The whole run state (scans, fixes, scores, counters) |
| `logs/<run_id>/patched_server.log` | Output of the `:3001` server |
| `results/<run_id>/*.patch`, `PATCHES.md` | Verified fixes exported with `git format-patch main..hardened` |
| `results/<run_id>/report.md` | Score per round, gates, findings, each fix's explanation and verify results, metrics, cost |
| `results/<run_id>/review.csv` | One row per finding for the team's false-positive review |

`results/` is gitignored so dry runs don't clutter the repo; add the final run with `git add -f results/<run_id>`.

## Results

_TODO: fill in from our final run._

| Metric | Value |
|---|---|
| Safety score: baseline → final | |
| Rounds to ready | |
| Vulnerability classes detected (of SQLi, XSS, upload) | |
| Fixes verified ÷ attempted | |
| Mean time to remediate | |
| False-positive rate | |
| Related challenges triggered | |

## Scope and safety

- **Two URLs only.** Tools may target only `http://127.0.0.1:3000` and `http://127.0.0.1:3001`, through catalog target ids. The controller enforces this in code; it doesn't rely on the prompt.
- **No raw commands.** Agents pick tools and preset names; the wrappers build the command lines.
- **Patches stay in `work/`.** Diffs apply only inside `work/juice-shop`, only on a `fix/` branch, and only in allowed source folders. `target/juice-shop` is never modified, the `main` branch in `work/` is the untouched baseline, and agent branches never go to GitHub. Only the exported patches and reports in `results/` are committed.
- **No self-grading.** The controller runs every verification and computes the score; the Orchestrator can't declare ready unless all gates pass.
- **Bounded runs.** There are caps on tool calls per turn, scans per run, fix attempts (two per finding), rounds and budget.
- **No secrets in git.** The API key lives in a gitignored `.env`; only `.env.example` is committed.

## Team

| Member | Role | Branch |
|---|---|---|
| Chase Hanavan | R1 — Scanning Agent & Environment | `scanning-agent` |
| JT Depke | R2 — Triage Agent & Safety Score | `triage-agent` |
| Kris Kuusik | R3 — Remediation Agent | `remediation-agent` |
| Eric Bucher | R4 — Orchestrator & Controller | `orchestrator` |

Contribution details: [CONTRIBUTIONS.md](CONTRIBUTIONS.md). Work goes through pull requests into `dev`; `main` only gets the milestone tags `v-midpoint` and `v-final`.

Juice Shop is © 2014–2026 Bjoern Kimminich & the OWASP Juice Shop contributors, MIT License ([upstream repo](https://github.com/juice-shop/juice-shop)). An unmodified copy of its v20.4.0 source is included in `target/juice-shop/` under that license (the upstream `LICENSE` file is kept).
