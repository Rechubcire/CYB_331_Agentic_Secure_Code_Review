"""Live check of the remediation path on ONE finding, without the orchestrator.

Run from the repo root inside the lab VM, with :3000 up and work/juice-shop built:

    .venv/bin/python scripts/live_remediation_check.py

Steps:
  1. start :3001 from the hardened branch of work/juice-shop
  2. sqlmap "confirm" on sqli-login against "patched", through the scanning wrapper
  3. triage it with TriageAgent (instance 3001) to get the real finding
  4. remediate() it with DEV_MODEL (up to 2 attempts; verify, merge into hardened on a pass)
  5. print the attempts, the verify results, the cost, and the last 3 commits on hardened

It changes work/juice-shop's LOCAL git (fix/* branches, and a merge into hardened
if the fix verifies). It never pushes. Clean-up is printed at the end, not done.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

from agents.orchestrator import llm  # noqa: E402
from agents.remediation.agent import make_context, remediate  # noqa: E402
from agents.remediation.git_ops import HARDENED, Git  # noqa: E402
from agents.scanning.sqlmap_wrapper import run_sqlmap  # noqa: E402
from agents.scanning.turn import finish_scan, start_scan  # noqa: E402
from agents.triage import TriageAgent  # noqa: E402
from controller import config  # noqa: E402
from controller.envelopes import for_triage, scan_to_envelope, scoreboard_envelope  # noqa: E402
from controller.instances import Instances  # noqa: E402
from controller.log import EventLog, set_current  # noqa: E402
from controller.smoke import SmokeTester  # noqa: E402

TARGET = "sqli-login"


def say(msg: str) -> None:
    print(msg, flush=True)


def preflight() -> list[str]:
    problems = []
    load_dotenv(ROOT / ".env")
    if not os.getenv("ANTHROPIC_API_KEY"):
        problems.append(".env has no ANTHROPIC_API_KEY")
    if not os.getenv("DEV_MODEL"):
        problems.append(".env has no DEV_MODEL")
    if not (config.WORK_DIR / ".git").is_dir():
        problems.append("work/juice-shop is not a git work copy (run scripts/make_work_copy.sh)")
    if not (config.WORK_DIR / "build" / "app.js").exists():
        problems.append("work/juice-shop/build/app.js missing (npm install / build first)")
    return problems


def cost(usage: list[dict]) -> float:
    total = 0.0
    for u in usage:
        p = config.price(u.get("model") or "")
        total += u.get("input_tokens", 0) * p["input"] / 1e6 + u.get("output_tokens", 0) * p["output"] / 1e6
    return total


def main() -> int:
    problems = preflight()
    if problems:
        for p in problems:
            say(f"PREFLIGHT: {p}")
        return 2
    os.environ.pop("ORCH_DEMO", None)  # use DEV_MODEL
    model = llm.model_name()

    run_id = "live-remediation-" + datetime.now().strftime("%Y-%m-%dT%H-%M-%S")
    log = EventLog(run_id)
    set_current(log)
    say(f"run_id {run_id}  model {model}  log {log.path}")

    git = Git()
    if git.current_branch() != HARDENED:
        git.switch(HARDENED)
    hardened_before = git.rev_parse(HARDENED)
    say(f"hardened before: {hardened_before[:10]}")

    instances = Instances(run_id, log=log)
    state: dict = {"run_id": run_id, "scans": [], "counters": {"scans": 0}, "fixes": []}
    raw_root = config.LOGS_DIR / run_id / "raw"
    exit_code = 1
    try:
        say("starting :3001 from hardened ...")
        say(f"  up after {instances.start_patched()} s")

        say(f"sqlmap confirm on {TARGET} (patched) ...")
        scan = start_scan(state, "sqlmap", TARGET, "confirm", "patched", "live check", raw_root)
        try:
            finish_scan(scan, run_sqlmap(TARGET, "confirm", "patched", scan["raw_dir"]))
        except Exception as exc:  # noqa: BLE001
            say(f"  sqlmap failed: {exc}")
        say(f"  {scan['id']} outcome={scan.get('outcome')} summary={json.dumps(scan.get('summary'), default=str)}")

        envs = [scan_to_envelope(scan),
                scoreboard_envelope("patched", build=instances.current_commit())]
        triage = TriageAgent(log=log.callback("triage"))
        report = triage.run_round(for_triage(envs), round_no=1)
        say(f"triage: new={report['new']} errors={report['tool_errors']} warnings={report['warnings']}")
        finding = next((f for f in triage.ranked_open(3001) if f.target_id == TARGET), None)
        if finding is None:
            say("no open sqli-login finding on 3001; nothing to remediate")
            return 1
        say(f"finding: {finding.finding_id} severity={finding.severity} confirmed={finding.confirmed}")

        ctx = make_context(run_id, triage=triage, instances=instances, state=state,
                           smoke=SmokeTester(run_id), log=log, git=git)
        result = remediate(finding, state, ctx=ctx, model=model)

        say("")
        say(f"RESULT: {result['status']}")
        usage = []
        for a in result["attempts"]:
            fix = a.get("fix") or {}
            usage += a["turn"]["usage"]
            say(f"--- attempt {a['attempt']}: {fix.get('status')} branch={fix.get('branch')} "
                f"files={fix.get('files')}")
            say(f"    agent said: {a['turn']['final_text'][:300]}")
            if fix.get("explanation"):
                say(f"    explanation: {json.dumps(fix['explanation'])}")
            v = fix.get("verify")
            if v:
                say(f"    verify: passed={v.get('passed')} scanner_clean={v.get('scanner_clean')} "
                    f"challenge_unsolved={v.get('challenge_unsolved')} smoke_ok={v.get('smoke_ok')}")
                say(f"    details: {json.dumps(v.get('details'), default=str)[:1500]}")
            if fix.get("note"):
                say(f"    note: {fix['note'][:300]}")
        say(f"LLM calls: {sum(a['turn']['llm_calls'] for a in result['attempts'])}, "
            f"cost about ${cost(usage):.3f}")
        if result["status"] == "resolved":
            triage.mark_fixed(3001, finding.finding_id)
            say(f"controller marked {finding.finding_id} fixed")
            exit_code = 0
    finally:
        instances.stop_patched()
        (config.LOGS_DIR / f"{run_id}_state.json").write_text(
            json.dumps(state, indent=1, default=str), encoding="utf-8")
        say("")
        say("$ git -C work/juice-shop log --oneline hardened -3")
        out = subprocess.run(["git", "-C", str(config.WORK_DIR), "log", "--oneline", HARDENED, "-3"],
                             capture_output=True, text=True)
        say(out.stdout.rstrip() or out.stderr.rstrip())
        branches = subprocess.run(["git", "-C", str(config.WORK_DIR), "branch", "--list", "fix/*"],
                                  capture_output=True, text=True).stdout.split()
        say("")
        say(f"hardened before this check: {hardened_before}")
        say(f"fix branches now: {' '.join(b for b in branches if b != '*') or '(none)'}")
        say("Clean-up is NOT done automatically. See the commands in the remediation PR notes.")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
