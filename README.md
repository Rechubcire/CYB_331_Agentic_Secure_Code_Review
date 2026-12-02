# CYB 331 — Agentic Secure-Code Review & Remediation

> Course project for CYB 331 (Software Security), Track A — Agentic.
> It scans and patches **only** our own local copies of OWASP Juice Shop, a deliberately vulnerable training app. Both copies run inside one VM on `127.0.0.1`.

## What it does

An **Orchestrator Agent** runs a team of three specialist agents in rounds. It keeps going until a patched copy of Juice Shop scores high enough to be called ready.

1. **Scanning Agent** finds SQL injection, XSS and unsafe file upload with sqlmap, Dalfox, fuxploider and a headless-browser XSS check. It chooses which tool and target to try next, based on earlier results.
2. **Triage Agent** de-duplicates the raw findings, maps them to CWE / OWASP Top 10 and ranks severity.
3. **Remediation Agent** fixes one finding at a time on its own branch of a working copy, rebuilds the app and asks for verification.

After every fix the controller re-checks the patched copy itself, so no agent grades its own work. A fix only counts when all three checks pass:

- the same scanner that found the issue now finds nothing;
- the matching Juice Shop challenge stays unsolved;
- the feature still works (login, search and a small PDF upload).

Verified fixes are merged into a `hardened` branch and exported as `.patch` files with a before/after report.

### Safety score

Computed by the controller from **confirmed, open** findings on the patched copy:

```
safety_score = max(0, 100 − 25×critical − 15×high − 8×medium − 3×low)
```

The app is **ready** when all four gates pass:

| Gate | Passes when |
|---|---|
| `score` | score ≥ 85 |
| `no_critical_or_high` | no confirmed critical or high finding is open |
| `full_rescan` | every catalog target was re-scanned on the current `hardened` build |
| `smoke_tests` | login, search and PDF upload work on `:3001` |

The original app scores about **8**. A run also stops after 15 rounds, after 3 rounds with no improvement, or when the spend or time budget runs out. The penalties live in `agents/triage/catalog.py` (`PENALTY`) and the threshold in `controller/safety_score.py` (`READY_THRESHOLD`).

## Architecture

![Architecture](docs/architecture.png)

| Component | What it does |
|---|---|
| Orchestrator Agent (`agents/orchestrator/`) | Reads the score, gates and open findings, then makes one decision per round (scan, triage, remediate, readiness check, finish) with a one-line reason |
| Scanning Agent (`agents/scanning/`) | Tool wrappers for sqlmap, Dalfox, fuxploider, the Playwright browser check and the scoreboard reader |
| Triage Agent (`agents/triage/`) | Output parsers, de-duplication, CWE / OWASP mapping, severity rubric |
| Remediation Agent (`agents/remediation/`) | Reads code, applies a diff on `fix/<finding_id>-<attempt>`, rebuilds and restarts `:3001` |
| Controller (`controller/`) | Plain Python, no LLM: scope guard, runs every tool, the verify step, the safety score and gates, the decision log, metrics, the report |
| `target/juice-shop/` | Untouched copy of the Juice Shop **v20.4.0** source, committed in this repo (see `target/VENDORED.md`). Nobody edits it, by hand or by the agents |
| `work/juice-shop/` | Gitignored copy of `target/juice-shop/` that the agents patch. It has its own **local** git: `main` = untouched baseline, `hardened` = verified fixes, `fix/*` = attempts |
| `results/<run_id>/` | Exported patches and the run report |

### Target catalog

| Target id | Endpoint | Class | Tools |
|---|---|---|---|
| `sqli-login` | `POST /rest/user/login` (email field) | SQLi — CWE-89 | sqlmap |
| `sqli-search` | `GET /rest/products/search?q=` | SQLi — CWE-89 | sqlmap |
| `xss-search` | `/#/search?q=` (DOM) | XSS — CWE-79 | Dalfox, browser check |
| `xss-track` | `/#/track-result?id=` | XSS — CWE-79 | Dalfox, browser check |
| `xss-product` | `PUT /api/Products/:id` description | XSS — CWE-79 | browser check |
| `upload` | `POST /file-upload` (field `file`) | Upload — CWE-434 / CWE-770 | fuxploider |

The catalog, with the source files a fix may touch and the challenges each target maps to, is in `config/targets.json`.

## Requirements

| Item | Version |
|---|---|
| Hypervisor | VMware Workstation Pro / Fusion, or VirtualBox 7 |
| Guest OS | Ubuntu 24.04 LTS (4 CPU cores, 8 GB RAM, 40 GB disk, **NAT** networking) |
| Docker | 29.1.3; image `bkimminich/juice-shop:v20.4.0` |
| Node.js | 22, via nvm |
| npm | 11 (the npm 10 that ships with Node 22 can fail on the frontend install) |
| Python | 3.12.3, in a venv with `anthropic`, `python-dotenv`, `playwright`, `pydantic`, `requests`, `pytest` |
| sqlmap | 1.8.4 stable, from apt |
| Dalfox | 3.3.0 via Snap |
| fuxploider | Commit `75a81fffc784205b23a9237be7ef295ddbcc6ab2`, in its own venv at `~/tools/fuxploider` |
| LLM API | An Anthropic API key with a monthly spend limit, and two model IDs (`DEV_MODEL`, `DEMO_MODEL`) |

## Setup (Ubuntu 24.04)

Step-by-step versions with the expected output after every command are in `docs/` (download them and open them in a browser; GitHub shows only their source):

- [`docs/setup-guide.html`](docs/setup-guide.html): build the VM yourself, run it, read the results, troubleshoot
- [`docs/vm-quick-start.html`](docs/vm-quick-start.html): import the ready-made VM export, add your API key, run

Run everything as a normal user, not root.

```bash
# 1. Base packages
sudo apt update && sudo apt upgrade -y
sudo apt install -y git curl jq lsof python3-venv python3-pip build-essential

# 2. Docker (then log out and back in so the docker group applies)
sudo apt install -y docker.io
sudo usermod -aG docker $USER
```

After logging back in:

```bash
# 3. Node.js 22 and npm 11
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/master/install.sh | bash
source ~/.bashrc
nvm install 22
npm install -g npm@11

# 4. This repo
git clone https://github.com/Rechubcire/CYB_331_Agentic_Secure_Code_Review.git \
  ~/CYB_331_Agentic_Secure_Code_Review
cd ~/CYB_331_Agentic_Secure_Code_Review
# (from a zip instead of a clone: run `git init -q` here once; make_work_copy.sh needs it)

# 5. Scanners
sudo apt install -y sqlmap
sudo snap install dalfox
git clone https://github.com/almandin/fuxploider.git ~/tools/fuxploider
(cd ~/tools/fuxploider && git checkout 75a81fffc784205b23a9237be7ef295ddbcc6ab2 \
  && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)

# 6. Python environment + headless Chromium
python3 -m venv .venv
.venv/bin/pip install anthropic python-dotenv playwright pydantic requests pytest
.venv/bin/playwright install --with-deps chromium

# 7. API key and model IDs
cp .env.example .env && chmod 600 .env
nano .env                         # fill in ANTHROPIC_API_KEY, DEV_MODEL and DEMO_MODEL
```

### Start the original (:3000) and build the working copy (:3001)

```bash
scripts/start_original.sh          # Docker container on 127.0.0.1:3000, never patched
scripts/make_work_copy.sh          # copies target/ to work/juice-shop, local git (main + hardened),
                                   # npm install, which builds frontend + server (10+ minutes)
```

The working copy is the same Juice Shop **v20.4.0** as the Docker image, so both start from identical code. You don't start `:3001` yourself: the controller does it at the start of every run.

| Script | What it does |
|---|---|
| `scripts/start_original.sh` | Starts the Docker original on `127.0.0.1:3000`, creating the container on first use |
| `scripts/make_work_copy.sh [--fresh]` | Builds `work/juice-shop`; `--fresh` deletes and recreates it |
| `scripts/reset_run.sh [--fresh]` | Clean start between runs: stops `:3001`, restarts `:3000` for a clean scoreboard, resets `hardened` to `main`, deletes `fix/*` branches, rebuilds |
| `scripts/export_patches.sh <run_id>` | Exports a run's verified fixes to `results/<run_id>/` (the controller calls it at the end of every run) |

### Check the install

These need no Juice Shop and no API key:

```bash
.venv/bin/python -m pytest -q
.venv/bin/python -m controller --dry-run     # fake model, tools and instances; should end "verdict: ready"
```

Then a short live run proves the key, the model, every scanner and both instances (about 10–20 minutes):

```bash
.venv/bin/python -m controller --model dev --max-rounds 2   # ends "not_ready (maximum rounds (2) reached)"
```

## Running it

```bash
cd ~/CYB_331_Agentic_Secure_Code_Review
scripts/reset_run.sh                          # clean start
.venv/bin/python -m controller --model demo
```

| Option | Default | What it does |
|---|---|---|
| `--model dev\|demo` | `dev` | Uses `DEV_MODEL` or `DEMO_MODEL` from `.env` for every agent |
| `--max-rounds N` | 15 | Overrides `limits.max_rounds` |
| `--fresh` | off | Recreates `work/juice-shop` with `make_work_copy.sh --fresh` before starting |
| `--dry-run` | off | Fake instances, tools, git and model: tests the loop with no Juice Shop or key |
| `--metrics-only RUN_ID` | | Recomputes metrics and the report from a saved run (e.g. after filling in `review.csv`) |

Limits, budget (`max_spend_usd`, `max_minutes`), timeouts and the per-model price table are in `config/settings.json`. Before starting, a preflight checks Node, Docker and the image, the work copy, that port 3001 is free, the scanners, `.env` and the output folders, and stops with the reason if anything is missing. Ctrl-C is safe: `:3001` is stopped, patches exported and the report written.

The run's terminal prints one `run … log …` line at the start and the verdict at the end; everything in between goes to the decision log. To watch it live, in a second terminal:

```bash
tail -f logs/<run_id>.jsonl | jq -c 'select(.event|IN("round","patch","verify","score","refusal","error"))'
```

What you should see:

1. Round 1 scans every target on the original (`:3000`); round 2 triages it and records the baseline score (about 8).
2. The Orchestrator then scans the patched copy and calls fixes, largest penalty first. Each call is logged with its reason.
3. Each fix is applied on `fix/<id>-<attempt>`, rebuilt, re-scanned on `:3001`, smoke-tested, and merged into `hardened` only if every check passes. A failed fix gets one retry, then the agent moves on.
4. A readiness check re-scans the whole catalog; the run finishes **ready** or **not ready** with the reason. Only the controller can declare it ready.

Exit codes: `0` ready, `1` not ready, `2` preflight failed.

### Output

| File | Contents |
|---|---|
| `results/<run_id>/report.md` | Score per round, gates, findings, each fix's explanation and verify results, metrics, cost |
| `results/<run_id>/report.html` | The same report as a styled web page, converted from `report.md` in plain Python (no model call); open it in a browser or print it to PDF |
| `results/<run_id>/*.patch`, `PATCHES.md` | Verified fixes exported with `git format-patch main..hardened` |
| `results/<run_id>/review.csv` | One row per finding for the team's false-positive review |
| `logs/<run_id>.jsonl` | One JSON line per event: rounds, LLM calls, tool requests, refusals, patches, builds, verifications, scores |
| `logs/<run_id>_state.json` | The whole run state (scans, fixes, scores, counters) |
| `logs/<run_id>/raw/` | Raw output of every scan |
| `logs/<run_id>/patched_server.log` | Output of the `:3001` server |

`logs/` and `results/` are gitignored so dry runs don't clutter the repo; add a run you want to keep with `git add -f results/<run_id>`.

## Results

Every run's `report.md` (and `report.html`) opens with the verdict and ends with these metrics:

| Metric | What it measures |
|---|---|
| `score_baseline` → `score_final` | Safety score of the original vs. the final `hardened` build |
| `rounds_used` | Orchestrator rounds until the run stopped |
| `classes_caught` | Which of SQLi, XSS and upload were confirmed |
| `fix_resolved` ÷ `fix_attempted` (`fix_success`) | Share of attempted findings whose fix passed verification |
| `second_try` | Fixes that passed only on the second attempt |
| `ttr_mean_minutes` | Mean time from a target's first scan to its verified fix |
| `fp_rate` | False-positive rate from the team's `review.csv` (shows `pending review` until every row is marked) |
| `coverage`, `missed` | Share of the SQLi and upload targets' Juice Shop challenges the scans triggered on `:3000`, and every related challenge they never triggered |
| `spend_usd` | API cost of the run, total and per agent |

To finish a run's numbers, mark every row of `results/<run_id>/review.csv` (`false_positive` yes/no and `reviewer`), then run `.venv/bin/python -m controller --metrics-only <run_id>`.

## Troubleshooting

| You see | Fix |
|---|---|
| `preflight: …` lines, exit code 2 | Each line names the problem and the fix; all of them are listed at once |
| `npm error Cannot read properties of null (reading 'edgesOut')` during `make_work_copy.sh` | `npm install -g npm@11`, `npm cache verify`, then `scripts/make_work_copy.sh --fresh` |
| `work/ is not gitignored in this repo; refusing …` | The folder is not a git repository (unzipped copy): `git init -q` in it once |
| `docker daemon not reachable: … permission denied` | Log out and back in after joining the docker group |
| `port 3001 is already in use` | `scripts/reset_run.sh` |
| `WARNING: network adapter looks bridged …` on VMware | Only a warning: VMware's NAT uses `192.168.x.x` addresses, which the check doesn't recognize. If `ip route` shows a default gateway ending in `.2`, the VM is on NAT |
| `fuxploider venv missing` | It must be at exactly `~/tools/fuxploider` with its own `.venv` |
| `budget used up (spend or time)` | Raise `budget` in `config/settings.json`, or use `--model dev` while testing |

## Scope and safety

- **Two URLs only.** Tools may target only `http://127.0.0.1:3000` and `http://127.0.0.1:3001`, through catalog target ids. The controller enforces this in code; it doesn't rely on the prompt.
- **No raw commands.** Agents pick tools and preset names (`config/presets.json`); the wrappers build the argument lists.
- **Patches stay in `work/`.** Diffs apply only inside `work/juice-shop`, only on a `fix/` branch, only in `routes/`, `lib/`, `models/` and `frontend/src/app/`, and at most 80 lines. Tests, data, `package.json` and challenge tracking are off limits. `target/juice-shop` is never modified, the `main` branch in `work/` is the untouched baseline, and agent branches never go to GitHub. Only the exported patches and reports are committed.
- **No self-grading.** The controller runs every verification and computes the score; the Orchestrator can't declare ready unless all gates pass on the current `hardened` build.
- **Bounded runs.** There are caps on tool calls per turn, scans per run, fix attempts (two per finding), rounds, spend and time.
- **No secrets in git.** The API key lives in a gitignored `.env` and is redacted from the decision log; only `.env.example` is committed.
- **Keep the VM on NAT.** The Docker original listens on `127.0.0.1` only, but `:3001` is a plain `npm start` that listens on every interface of the VM.

## Team

| Member | Role | Branch |
|---|---|---|
| Chase Hanavan | R1 — Scanning Agent & Environment | `scanning-agent` |
| JT Depke | R2 — Triage Agent & Safety Score | `triage-agent` |
| Kris Kuusik | R3 — Remediation Agent | `remediation-agent` |
| Eric Bucher | R4 — Orchestrator & Controller | `orchestrator` |

Contribution details: [CONTRIBUTIONS.md](CONTRIBUTIONS.md). Work goes through pull requests into `dev`; `main` only gets the milestone tags `v-midpoint` and `v-final`.

Juice Shop is © 2014–2026 Bjoern Kimminich & the OWASP Juice Shop contributors, MIT License ([upstream repo](https://github.com/juice-shop/juice-shop)). An unmodified copy of its v20.4.0 source is included in `target/juice-shop/` under that license (the upstream `LICENSE` file is kept).
