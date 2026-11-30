"""
Triage Agent: parse, de-duplicate, map, rank and keep finding state across rounds.

How the controller uses it:

    agent = TriageAgent.load(state_path)                 
    report = agent.run_round(envelopes, round_no=3)      # scans of :3000 or the hardened build on :3001
    agent.save(state_path)
    ranked = report["ranked_open"]                       # Orchestrator picks fixes from the top

    # Fix verification on a fix/<id> branch build:
    check = agent.verify_fix(envelopes, instance=3001, finding_id="sqli-login-email-cwe89")
    # check["scanner_clean"] and check["challenge_unsolved"] are two of the three
    # README checks; the controller adds the smoke test result itself.

Status values:
    open            confirmed or suspected, seen in the latest completed scan
    not_reproduced  the same scanner finished on this target and did not find it again
    fixed           set only by the controller (mark_fixed) after all three checks pass
"""
from __future__ import annotations
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable
from .catalog import CATALOG, CATALOG_ORDER
from .dedupe import dedupe
from .models import Finding, ParseResult, RawFinding, make_finding_id
from .parsers import parse_envelope, parse_scoreboard, read_envelope_output
from .severity import penalty, severity_rank

Envelope = tuple[dict[str, Any], Path | None]
LogFn = Callable[[dict[str, Any]], None]


@dataclass
class Coverage:
    instance: int
    target_id: str
    build: str | None
    round: int
    tools_ok: list[str] = field(default_factory=list)
    tools_failed: list[str] = field(default_factory=list)


def _key_str(instance: int, name: str) -> str:
    return f"{instance}:{name}"


class TriageAgent:
    def __init__(self, log: LogFn | None = None) -> None:
        self.findings: dict[str, Finding] = {}
        self.coverage: dict[str, Coverage] = {}
        self._log = log or (lambda event: None)

    # persistence
    @classmethod
    def load(cls, path: Path, log: LogFn | None = None) -> "TriageAgent":
        agent = cls(log=log)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            agent.findings = {k: Finding.from_dict(v) for k, v in data.get("findings", {}).items()}
            agent.coverage = {k: Coverage(**v) for k, v in data.get("coverage", {}).items()}
        return agent

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {"findings": {k: f.to_dict() for k, f in self.findings.items()},
                "coverage": {k: asdict(c) for k, c in self.coverage.items()}}
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # parsing
    def _parse_all(self, envelopes: list[Envelope]) -> tuple[list[ParseResult], dict[int, dict[str, bool]], list[str]]:
        results: list[ParseResult] = []
        solved: dict[int, dict[str, bool]] = {}
        warnings: list[str] = []
        for env, base in envelopes:
            if env.get("tool") == "scoreboard":
                try:
                    board = parse_scoreboard(read_envelope_output(env, base))
                    solved.setdefault(int(env["instance"]), {}).update(board)
                except (OSError, ValueError, KeyError) as exc:
                    warnings.append(f"scoreboard for :{env.get('instance')} unreadable: {exc}")
                continue
            res = parse_envelope(env, base)
            results.append(res)
            self._log({"event": "triage_parse", "tool": res.tool, "target_id": res.target_id,
                       "instance": res.instance, "build": res.build, "completed": res.completed,
                       "raw_findings": len(res.findings), "error": res.error})
            warnings += [f"{res.tool}/{res.target_id}:{res.instance}: {w}" for w in res.warnings]
        # Catches typos early.
        for inst, board in solved.items():
            for entry in CATALOG.values():
                for keys in entry.challenges.values():
                    for k in keys:
                        if k not in board:
                            warnings.append(f"challenge key {k!r} ({entry.target_id}) not on :{inst} scoreboard; "
                                            "check catalog.py")
        return results, solved, warnings

    @staticmethod
    def _challenge_only(solved: dict[int, dict[str, bool]], seen: set[tuple[int, str]],
                        builds: dict[int, str | None]) -> list[RawFinding]:
        """A solved challenge with no matching tool hit still proves the bug."""
        out = []
        for inst, board in solved.items():
            for entry in CATALOG.values():
                for cwe, keys in entry.challenges.items():
                    hit = [k for k in keys if board.get(k)]
                    fid = make_finding_id(entry.target_id, entry.default_param, cwe)
                    if hit and not any(s[0] == inst and s[1].startswith(f"{entry.target_id}-") and
                                       s[1].endswith(f"cwe{cwe}") for s in seen):
                        out.append(RawFinding(
                            tool="scoreboard", target_id=entry.target_id, instance=inst,
                            vuln_class=entry.vuln_class, cwe=cwe, param=entry.default_param,
                            confirmed=True, technique="challenge-solved",
                            evidence="solved: " + ", ".join(hit), build=builds.get(inst)))
                        seen.add((inst, fid))
        return out

    # main entry
    def run_round(self, envelopes: list[Envelope], round_no: int) -> dict[str, Any]:
        results, solved, warnings = self._parse_all(envelopes)
        errors = [f"{r.tool}/{r.target_id}:{r.instance}: {r.error}" for r in results if not r.completed]

        raw = [f for r in results for f in r.findings]
        builds = {r.instance: r.build for r in results}
        fresh = dedupe(raw, solved, round_no)
        for extra_key, extra in dedupe(self._challenge_only(solved, set(fresh), builds),
                                       solved, round_no).items():
            fresh.setdefault(extra_key, extra)

        new_ids, reproduced, regressions, not_reproduced, unverified = [], [], [], [], []

        # Merge what we saw this round
        for (inst, fid), f in fresh.items():
            k = _key_str(inst, fid)
            old = self.findings.get(k)
            if old is None:
                self.findings[k] = f
                new_ids.append(k)
                continue
            if old.status == "fixed":
                regressions.append(k)
            for attr in ("tools", "techniques", "payloads", "evidence"):
                merged = getattr(old, attr)
                for v in getattr(f, attr):
                    if v not in merged:
                        merged.append(v)
                setattr(old, attr, merged[-20:] if attr in ("tools", "techniques") else merged[-5:])
            old.confirmed = old.confirmed or f.confirmed
            old.challenge_solved = f.challenge_solved
            old.severity, old.severity_reason = f.severity, f.severity_reason
            old.status, old.last_seen_round, old.build = "open", round_no, f.build
            reproduced.append(k)
        # Old open findings that this round's scans did not find again
        ran_ok: dict[tuple[int, str], set[str]] = {}
        ran_failed: dict[tuple[int, str], set[str]] = {}
        for r in results:
            bucket = ran_ok if r.completed else ran_failed
            bucket.setdefault((r.instance, r.target_id), set()).add(r.tool)
        scoreboard_seen = set(solved)

        for k, f in self.findings.items():
            if f.status != "open" or (f.instance, f.finding_id) in fresh:
                continue
            ok_tools = ran_ok.get((f.instance, f.target_id), set())
            if "scoreboard" in f.tools and f.instance in scoreboard_seen:
                ok_tools = ok_tools | {"scoreboard"}
            if ok_tools & set(f.tools):
                f.status = "not_reproduced"
                not_reproduced.append(k)
            elif ran_failed.get((f.instance, f.target_id), set()) & set(f.tools):
                unverified.append(k)
                warnings.append(f"{k}: its scanner failed this round, finding stays open")

        if regressions:
            warnings.append("regression: previously fixed finding(s) found again: " + ", ".join(regressions))

        # Coverage
        for r in results:
            k = _key_str(r.instance, r.target_id)
            cov = self.coverage.get(k)
            if cov is None or cov.build != r.build:
                cov = Coverage(r.instance, r.target_id, r.build, round_no)
                self.coverage[k] = cov
            cov.round = round_no
            lst = cov.tools_ok if r.completed else cov.tools_failed
            if r.tool not in lst:
                lst.append(r.tool)

        report = {
            "round": round_no,
            "new": new_ids,
            "reproduced": reproduced,
            "not_reproduced": not_reproduced,
            "unverified": unverified,
            "regressions": regressions,
            "tool_errors": errors,
            "warnings": warnings,
            "ranked_open": [self._summary(f) for f in self.ranked_open()],
            "suspected": [self._summary(f) for f in self.findings.values()
                          if f.status == "open" and not f.confirmed],
        }
        self._log({"event": "triage_round", **{k: v for k, v in report.items() if k != "ranked_open"},
                   "open_ids": [s["finding_id"] for s in report["ranked_open"]]})
        return report

    # fix verification (read only)
    def verify_fix(self, envelopes: list[Envelope], instance: int, finding_id: str) -> dict[str, Any]:
        """Re-scan check for one finding on a fix/<id> build. Does not touch state."""
        f = self.findings.get(_key_str(instance, finding_id)) or \
            next((x for x in self.findings.values() if x.finding_id == finding_id), None)
        if f is None:
            raise KeyError(f"unknown finding {finding_id}")
        results, solved, warnings = self._parse_all(envelopes)
        same_tool = [r for r in results if r.instance == instance and r.target_id == f.target_id
                     and r.tool in f.tools]
        completed = [r for r in same_tool if r.completed]
        still_there = any(make_finding_id(x.target_id, x.param, x.cwe) == finding_id
                          for r in completed for x in r.findings)
        board = solved.get(instance)
        challenge_unsolved = None if board is None or not f.challenge_keys else \
            not any(board.get(k) for k in f.challenge_keys)
        return {
            "finding_id": finding_id,
            "instance": instance,
            "scanner_ran": bool(completed),
            "scanner_clean": bool(completed) and not still_there,
            "challenge_unsolved": challenge_unsolved,
            "tool_errors": [r.error for r in same_tool if not r.completed],
            "warnings": warnings,
        }

    def mark_fixed(self, instance: int, finding_id: str) -> None:
        """Called by the controller after all three checks pass and the fix is merged."""
        self.findings[_key_str(instance, finding_id)].status = "fixed"

    # ranking
    def ranked_open(self, instance: int | None = None) -> list[Finding]:
        def sort_key(f: Finding):
            return (not f.confirmed, -penalty(f.severity), severity_rank(f.severity),
                    not f.challenge_solved,
                    CATALOG_ORDER.index(f.target_id) if f.target_id in CATALOG_ORDER else 99,
                    f.finding_id)
        items = [f for f in self.findings.values() if f.status == "open"
                 and (instance is None or f.instance == instance)]
        return sorted(items, key=sort_key)

    def open_findings(self, instance: int) -> list[Finding]:
        return [f for f in self.findings.values() if f.instance == instance and f.status == "open"]

    @staticmethod
    def _summary(f: Finding) -> dict[str, Any]:
        return {"finding_id": f.finding_id, "instance": f.instance, "target_id": f.target_id,
                "cwe": f"CWE-{f.cwe}", "owasp": f.owasp + ("" if f.owasp_official else " (closest fit, unofficial)"),
                "severity": f.severity, "penalty": penalty(f.severity), "confirmed": f.confirmed,
                "challenge_solved": f.challenge_solved, "param": f.param, "tools": f.tools,
                "reason": f.severity_reason}
