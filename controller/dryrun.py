"""--dry-run Services (design doc Section 19): the whole loop with no Juice Shop,
no scanners, no git work copy and no API key.

Fakes:
  model        the real Orchestrator class with a fake client that answers every round
               with policy.fallback() for the RoundState it was sent (scripted, deterministic)
  scanners     "find" every catalog issue on original, and on patched until a fake fix for
               that finding is merged; they write the same raw output the real wrappers do
  scanning     a fake scanning turn: one fixed plan of scans per target
  remediation  resolves each finding (xss-product needs a second attempt)
  git          a hardened commit id that changes on every merge
  instances, smoke tests, scoreboard, patch export

Everything else is the real code: TriageAgent, envelopes, dispatch, readiness,
check_gates, metrics, report.
"""
from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

from agents.orchestrator import Orchestrator, policy
from agents.orchestrator.state import FindingSummary, Gates, RoundState
from agents.scanning.turn import finish_scan, start_scan
from agents.triage import TriageAgent
from agents.triage.catalog import CATALOG as TRIAGE_CATALOG
from agents.triage.models import make_finding_id
from controller import config
from controller.budget import usage_logger
from controller.log import EventLog
from controller.services import Services
from controller.state import now_iso, triage_path

MODEL = "dry-run-model"
USAGE = {"model": MODEL, "input_tokens": 1200, "output_tokens": 300}

SQL_HIT = {
    "sqli-login": "Parameter: JSON email ((custom) POST)\n    Type: boolean-based blind\n"
                  "    Payload: {\"email\":\"' AND 1=1-- x\",\"password\":\"x\"}\n---\n",
    "sqli-search": "Parameter: q (GET)\n    Type: UNION query\n    Payload: q=')) UNION SELECT 1--\n---\n",
}
SQL_CLEAN = "[CRITICAL] all tested parameters do not appear to be injectable\n[*] ending @ 00:00:00\n"

SCAN_PLAN = {
    "sqli-login": [("sqlmap", "confirm")],
    "sqli-search": [("sqlmap", "confirm")],
    "xss-search": [("browser_check", "iframe-alert")],
    "xss-track": [("dalfox", "params"), ("browser_check", "iframe-alert")],
    "xss-product": [("browser_check", "iframe-alert")],
    "upload": [("fuxploider", "types"), ("fuxploider", "size")],
}


def _fid(target_id: str, cwe: int) -> str:
    return make_finding_id(target_id, TRIAGE_CATALOG[target_id].default_param, cwe)


class World:
    """What the fake Juice Shop looks like right now."""

    def __init__(self) -> None:
        self.fixed: set[str] = set()
        self.merges = 0
        self.patched_build: str | None = self.hardened

    @property
    def hardened(self) -> str:
        return f"dry{self.merges:04d}"

    def vulnerable(self, finding_id: str, instance: str) -> bool:
        return instance == "original" or finding_id not in self.fixed

    # fake wrappers: same summaries / raw files as the real ones

    def sqlmap(self, t, preset, inst, scan):
        hit = self.vulnerable(_fid(t, 89), inst)
        (scan["raw_dir"] / "out.txt").write_text(SQL_HIT[t] if hit else SQL_CLEAN, encoding="utf-8")
        return {"injectable": [{"parameter": TRIAGE_CATALOG[t].default_param, "place": "x",
                                "techniques": ["boolean-based blind"]}] if hit else [],
                "dbms": "SQLite", "tables_count": None, "outcome": "finding" if hit else "none"}

    def dalfox(self, t, preset, inst, scan):
        return {"verified": [], "reflected": [], "outcome": "none"}

    def browser_check(self, t, payload_id, inst, scan):
        fired = self.vulnerable(_fid(t, 79), inst)
        return {"fired": fired, "payload_id": payload_id, "outcome": "finding" if fired else "none"}

    def fuxploider(self, t, preset, inst, scan):
        if preset == "size":
            hit = self.vulnerable(_fid(t, 770), inst)
            return {"status": 204 if hit else 413, "outcome": "finding" if hit else "none"}
        hit = self.vulnerable(_fid(t, 434), inst)
        exts = ["pdf", "zip"] + (["php"] if hit else [])
        lines = [f"INFO - Extension {e} seems valid for this form." for e in exts]
        lines.append(f"INFO - ### Tried 4 extensions,  {len(exts)} are valid.")
        (scan["raw_dir"] / "out.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"accepted": exts, "rejected": ["exe"], "bad": ["php"] if hit else [],
                "outcome": "finding" if hit else "none"}

    def scanners(self) -> dict:
        return {"sqlmap": self.sqlmap, "dalfox": self.dalfox, "browser_check": self.browser_check,
                "fuxploider": self.fuxploider}

    def scoreboard(self, instance: str) -> str:
        rows = []
        for tid, entry in TRIAGE_CATALOG.items():
            for cwe, keys in entry.challenges.items():
                solved = self.vulnerable(_fid(tid, cwe), instance)
                rows += [{"key": k, "name": k, "solved": solved} for k in keys]
        return json.dumps({"status": "success", "data": rows})


class FakeInstances:
    def __init__(self, world: World) -> None:
        self.world = world
        self.events: list[str] = []

    def ensure_original(self):
        self.events.append("ensure_original")

    def restart_original(self):
        self.events.append("restart_original")

    def start_patched(self):
        self.events.append("start_patched")

    def stop_patched(self):
        self.events.append("stop_patched")

    def restart_patched_fresh(self):
        self.events.append("restart_patched")

    def is_up(self, instance):
        return True

    def current_commit(self):
        return self.world.hardened


class FakeSmoke:
    def run(self, instance):
        return {"login": True, "search": True, "upload": True, "all_ok": True,
                "details": {"login": "HTTP 200", "search": "HTTP 200, 1 products", "upload": "HTTP 204"}}


class FakeOrchestratorClient:
    """Stands in for anthropic.Anthropic in Orchestrator._ask_llm: reads the RoundState
    JSON from the prompt and answers with the policy's deterministic plan."""

    def __init__(self) -> None:
        self.calls = 0
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    @staticmethod
    def _round_state(prompt: str) -> RoundState:
        data = json.loads(prompt.split("```json\n", 1)[1].split("\n```", 1)[0])
        gates = {k: v for k, v in data["gates"].items() if k != "all_pass"}
        data["gates"] = Gates(**gates)
        data["findings"] = [FindingSummary(**f) for f in data["findings"]]
        return RoundState(**data)

    def _parse(self, **kw):
        self.calls += 1
        rs = self._round_state(kw["messages"][0]["content"])
        decision = policy.fallback(rs)
        decision = decision.model_copy(update={"reason": decision.reason.replace("fallback: ", "")})
        return SimpleNamespace(parsed_output=decision, stop_reason="end_turn", model=MODEL,
                               usage=SimpleNamespace(input_tokens=USAGE["input_tokens"],
                                                     output_tokens=USAGE["output_tokens"],
                                                     cache_read_input_tokens=0))


def build_services(state: dict, log: EventLog) -> Services:
    world = World()
    run_id = state["run_id"]
    raw_root = config.LOGS_DIR / run_id / "raw"
    triage = TriageAgent.load(triage_path(run_id), log=log.callback("triage"))
    orchestrator = Orchestrator(client=FakeOrchestratorClient(), model=MODEL,
                                log=usage_logger(state, log.callback("orchestrator")))
    scanners = world.scanners()

    def scanning_turn(focus, instance, raw_root_, st):
        calls = []
        for tid in focus:
            for tool, preset in SCAN_PLAN[tid]:
                scan = start_scan(st, tool, tid, preset, instance, "dry run", raw_root_)
                scan["build"] = "original" if instance == "original" else world.hardened
                finish_scan(scan, scanners[tool](tid, preset, instance, scan))
                calls.append({"tool": tool, "input": {"target_id": tid, "preset": preset},
                              "result": scan["summary"]})
        return {"calls": calls, "final_text": "DONE", "usage": [dict(USAGE)]}

    def remediate(finding, st):
        fid = finding.finding_id
        tries = 2 if finding.target_id == "xss-product" else 1
        attempts = []
        for n in range(1, tries + 1):
            ok = n == tries
            rec = {"finding_id": fid, "attempt": n, "branch": f"fix/{fid}-{n}",
                   "files": config.target(finding.target_id)["files"][:1],
                   "explanation": {"what_was_wrong": f"dry run: {finding.vuln_class} in {finding.target_id}",
                                   "what_changed": "dry run fix",
                                   "why_it_closes_the_gap": "dry run"},
                   "commit": f"{fid}-{n}", "patch_file": f"logs/{run_id}/patches/fix/{fid}-{n}.diff",
                   "verify": {"passed": ok, "scanner_clean": ok, "challenge_unsolved": True,
                              "smoke_ok": True, "advisory": None, "scan_ids": [],
                              "details": {} if ok else {"scanner": "payload still fired"}},
                   "status": "resolved" if ok else "failed", "started_at": now_iso(),
                   "resolved_at": now_iso() if ok else None}
            st["fixes"].append(rec)
            attempts.append({"attempt": n, "turn": {"usage": [dict(USAGE)], "final_text": "done",
                                                    "llm_calls": 1}, "fix": rec})
        world.fixed.add(fid)
        world.merges += 1
        world.patched_build = world.hardened
        log.log_event("patch", "remediation", finding=fid, merged=True, dry_run=True)
        return {"status": "resolved", "finding_id": fid, "attempts": attempts}

    def rebuild_hardened():
        world.patched_build = world.hardened
        return {"ok": True, "kind": "both", "seconds": 0.0}

    def export_patches(rid):
        out = config.RESULTS_DIR / rid
        out.mkdir(parents=True, exist_ok=True)
        rows = [f"| (dry run, no patch file) | {f['finding_id']} | {', '.join(f['files'])} |"
                for f in state["fixes"] if f.get("status") == "resolved"]
        (out / "PATCHES.md").write_text(
            f"# Verified patches for run {rid}\n\nDry run: no real patches.\n\n"
            "| Patch | Finding | Files changed |\n|---|---|---|\n" + "\n".join(rows) + "\n",
            encoding="utf-8")
        return "dry run"

    svc = Services(
        log=log, triage=triage, orchestrator=orchestrator, instances=FakeInstances(world),
        smoke=FakeSmoke(), raw_root=raw_root, scanning_turn=scanning_turn, remediate=remediate,
        scanners=scanners, hardened_commit=lambda: world.hardened,
        ensure_on_hardened=lambda: None, patched_build=lambda: world.patched_build,
        rebuild_hardened=rebuild_hardened, fetch_scoreboard=world.scoreboard,
        export_patches=export_patches)
    svc.extra["world"] = world
    return svc
