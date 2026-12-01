"""The real Services: Docker/npm instances, the work copy's local git, the scanning
wrappers, the Scanning/Triage/Remediation agents and the Orchestrator."""
from __future__ import annotations

import os
import subprocess
from typing import Any

from dotenv import load_dotenv

from controller import config
from controller.budget import usage_logger
from controller.log import EventLog
from controller.services import Services
from controller.state import triage_path


def build_services(state: dict, log: EventLog) -> Services:
    from agents.orchestrator import Orchestrator
    from agents.remediation.agent import make_context, remediate
    from agents.remediation.git_ops import HARDENED, Git
    from agents.remediation.rebuild import rebuild_patched
    from agents.scanning.turn import run_scanning_turn
    from agents.triage import TriageAgent
    from controller.instances import Instances
    from controller.smoke import SmokeTester
    from controller.verify import _default_scanners

    load_dotenv(config.PROJECT_ROOT / ".env")
    if os.environ.get("ORCH_DEMO") == "1" and os.environ.get("DEMO_MODEL"):
        # run_scanning_turn reads DEV_MODEL; point it at the demo model for this process
        os.environ["DEV_MODEL"] = os.environ["DEMO_MODEL"]

    run_id = state["run_id"]
    raw_root = config.LOGS_DIR / run_id / "raw"
    triage = TriageAgent.load(triage_path(run_id), log=log.callback("triage"))
    orchestrator = Orchestrator(log=usage_logger(state, log.callback("orchestrator")))
    instances = Instances(run_id, log=log)
    smoke = SmokeTester(run_id)
    git = Git()
    rctx = make_context(run_id, triage=triage, instances=instances, state=state, smoke=smoke,
                        log=log, git=git)

    def scanning_turn(focus, instance, raw_root_, st):
        # A "scan all" turn covers six targets that need 7+ scans between them, so
        # it gets two tool calls per target instead of the one-target budget of 8.
        tools = max(config.limit("max_steps_per_scan_call"), 2 * len(focus))
        llm_calls = max(config.limit("max_llm_calls_per_turn"), tools + 4)
        return run_scanning_turn(focus, instance, raw_root_, state=st,
                                 max_tool_calls=tools, max_llm_calls=llm_calls)

    def on_fresh_work_copy() -> None:
        # make_work_copy.sh --fresh rebuilt hardened from scratch (npm install builds it)
        rctx.built_commit = git.rev_parse(HARDENED)

    def ensure_on_hardened() -> None:
        if git.current_branch() != HARDENED:
            git.discard()
            git.switch(HARDENED)

    def rebuild_hardened() -> dict:
        ensure_on_hardened()
        res = rebuild_patched("both", [], instances=instances, log=log)
        rctx.built_commit = git.rev_parse(HARDENED) if res.get("ok") else None
        return res

    def export_patches(rid: str) -> str:
        res = subprocess.run(["bash", str(config.PROJECT_ROOT / "scripts" / "export_patches.sh"), rid],
                             capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip()[-400:])
        return res.stdout.strip()

    svc = Services(
        log=log, triage=triage, orchestrator=orchestrator, instances=instances, smoke=smoke,
        raw_root=raw_root, scanning_turn=scanning_turn,
        remediate=lambda finding, st: remediate(finding, st, ctx=rctx),
        scanners=_default_scanners(),
        hardened_commit=lambda: git.rev_parse(HARDENED),
        ensure_on_hardened=ensure_on_hardened,
        patched_build=lambda: rctx.built_commit,
        rebuild_hardened=rebuild_hardened,
        export_patches=export_patches,
    )
    svc.extra["on_fresh_work_copy"] = on_fresh_work_copy
    return svc
