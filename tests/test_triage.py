"""
Tests for the Triage Agent and the safety score. Run from the repo root:

    .venv/bin/python -m pytest tests/test_triage.py -q
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from agents.triage import TriageAgent, make_finding_id
from agents.triage.parsers import load_envelopes, parse_dalfox, parse_fuxploider, parse_sqlmap
from controller.safety_score import check_gates, safety_score, stop_reason

SAMPLES = Path(__file__).parent / "samples" / "triage" / "baseline"

SQLMAP_CLEAN = """[*] starting @ 11:00:00 /2026-11-29/
[11:00:30] [WARNING] (custom) POST parameter 'JSON email' does not seem to be injectable
[11:00:31] [CRITICAL] all tested parameters do not appear to be injectable. Try to increase values for '--level'/'--risk' options
[*] ending @ 11:00:31 /2026-11-29/
"""
SQLMAP_DOWN = """[*] starting @ 11:00:00 /2026-11-29/
[11:00:01] [CRITICAL] unable to connect to the target URL ('Connection refused')
[*] ending @ 11:00:01 /2026-11-29/
"""


def baseline_agent() -> tuple[TriageAgent, dict]:
    agent = TriageAgent()
    report = agent.run_round(load_envelopes([SAMPLES / "round1_envelopes.json"]), round_no=1)
    return agent, report


def env(tool, target_id, output, instance=3001, build="h1", exit_code=0):
    return ({"tool": tool, "target_id": target_id, "instance": instance, "build": build,
             "exit_code": exit_code, "output": output}, None)


def reproduce_all_but(agent: TriageAgent, skip: set[str], build: str = "h1"):
    """Envelopes for :3001 that re-find every baseline finding except targets in `skip`."""
    out = []
    for e, base in load_envelopes([SAMPLES / "round1_envelopes.json"]):
        if e["tool"] == "scoreboard" or e["target_id"] in skip:
            continue
        e = dict(e, instance=3001, build=build)
        out.append((e, base))
    return out


# baseline

def test_baseline_score_matches_readme():
    agent, report = baseline_agent()
    assert report["tool_errors"] == []
    assert safety_score(agent.findings.values(), 3000) == 8   # README: "about 8"


def test_baseline_findings_and_mapping():
    agent, _ = baseline_agent()
    by_id = {f.finding_id: f for f in agent.findings.values()}
    assert set(by_id) == {
        "sqli-login-email-cwe89", "sqli-search-q-cwe89", "xss-track-id-cwe79",
        "xss-search-q-cwe79", "xss-product-description-cwe79",
        "upload-file-cwe434", "upload-file-cwe770"}
    assert by_id["sqli-login-email-cwe89"].severity == "critical"
    assert by_id["xss-product-description-cwe79"].severity == "high"
    assert by_id["sqli-search-q-cwe89"].owasp == "A05:2025 Injection"
    assert by_id["upload-file-cwe434"].owasp == "A06:2025 Insecure Design"
    assert by_id["upload-file-cwe770"].owasp_official is False
    assert by_id["sqli-login-email-cwe89"].challenge_solved is True
    assert all(f.confirmed for f in by_id.values())


def test_ranking_is_largest_penalty_first():
    _, report = baseline_agent()
    sev = [r["severity"] for r in report["ranked_open"]]
    assert sev[:2] == ["critical", "critical"]
    assert sev[2] == "high"
    assert sev[-1] == "low"


def test_finding_ids_are_branch_safe():
    agent, _ = baseline_agent()
    for f in agent.findings.values():
        assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", f.finding_id)
    assert make_finding_id("xss-track", "id[]", 79) == "xss-track-id-cwe79"


# parsers

def test_sqlmap_clean_vs_crashed_are_different():
    clean = parse_sqlmap(SQLMAP_CLEAN, "sqli-login", 3001, "h1", 0)
    down = parse_sqlmap(SQLMAP_DOWN, "sqli-login", 3001, "h1", 0)
    assert clean.completed and not clean.findings
    assert not down.completed and "unable to connect" in down.error


def test_sqlmap_heuristic_only_is_suspected():
    text = ("[10:00:02] [INFO] heuristic (basic) test shows that GET parameter 'q' might be injectable\n"
            "[10:00:40] [CRITICAL] all tested parameters do not appear to be injectable.\n")
    res = parse_sqlmap(text, "sqli-search", 3001, "h1", 0)
    assert res.completed and len(res.findings) == 1 and res.findings[0].confirmed is False


def test_sqlmap_resumed_session_warns():
    text = (SAMPLES / "raw" / "sqlmap-sqli-login.log").read_text().replace(
        "sqlmap identified the following injection point(s) with a total of 54 HTTP(s) requests:",
        "sqlmap resumed the following injection point(s) from stored session:")
    res = parse_sqlmap(text, "sqli-login", 3001, "h1", 0)
    assert any("flush-session" in w for w in res.warnings)


def test_dalfox_reflected_is_unconfirmed_and_grep_ignored():
    out = json.dumps([{"type": "R", "param": "id", "payload": "x"}, {"type": "G", "param": "id"}])
    res = parse_dalfox(out, "xss-track", 3001, "h1", 0)
    assert len(res.findings) == 1 and res.findings[0].confirmed is False


def test_dalfox_empty_output_needs_exit_code():
    assert parse_dalfox("", "xss-track", 3001, "h1", 0).completed
    assert not parse_dalfox("", "xss-track", 3001, "h1", None).completed


def test_fuxploider_only_pdf_zip_is_clean():
    text = "[INFO] - Extension .pdf seems valid for this form.\n[INFO] - Extension .zip seems valid for this form.\n"
    res = parse_fuxploider(text, "upload", 3001, "h1", 0)
    assert res.completed and not res.findings


def test_off_catalog_target_is_refused():
    agent = TriageAgent()
    report = agent.run_round([env("sqlmap", "evil-site", SQLMAP_CLEAN)], round_no=1)
    assert agent.findings == {} and "not in the catalog" in report["tool_errors"][0]


# state across rounds

def test_fixed_target_becomes_not_reproduced_and_score_rises():
    agent, _ = baseline_agent()
    envs = reproduce_all_but(agent, {"sqli-login"}) + [env("sqlmap", "sqli-login", SQLMAP_CLEAN)]
    report = agent.run_round(envs, round_no=2)
    assert "3001:sqli-login-email-cwe89" not in [f"{r['instance']}:{r['finding_id']}" for r in report["ranked_open"]]
    assert safety_score(agent.findings.values(), 3001) == 8 + 25


def test_crashed_rescan_keeps_finding_open():
    agent, _ = baseline_agent()
    agent.run_round(reproduce_all_but(agent, set()), round_no=2)           # :3001 baseline
    report = agent.run_round([env("sqlmap", "sqli-login", SQLMAP_DOWN)], round_no=3)
    assert "3001:sqli-login-email-cwe89" in report["unverified"]
    assert agent.findings["3001:sqli-login-email-cwe89"].status == "open"


def test_verify_fix_is_read_only():
    agent, _ = baseline_agent()
    agent.run_round(reproduce_all_but(agent, set()), round_no=2)
    before = {k: f.status for k, f in agent.findings.items()}
    ok = agent.verify_fix([env("sqlmap", "sqli-login", SQLMAP_CLEAN, build="fix1")], 3001, "sqli-login-email-cwe89")
    bad = agent.verify_fix([env("sqlmap", "sqli-login", SQLMAP_DOWN, build="fix1")], 3001, "sqli-login-email-cwe89")
    assert ok["scanner_clean"] is True
    assert bad["scanner_clean"] is False and bad["scanner_ran"] is False
    assert {k: f.status for k, f in agent.findings.items()} == before


def test_regression_is_flagged():
    agent, _ = baseline_agent()
    agent.run_round(reproduce_all_but(agent, set()), round_no=2)
    agent.mark_fixed(3001, "sqli-login-email-cwe89")
    report = agent.run_round(reproduce_all_but(agent, set(), build="h2"), round_no=3)
    assert "3001:sqli-login-email-cwe89" in report["regressions"]


# gates and stop rules

def test_gates_fail_at_baseline():
    agent, _ = baseline_agent()
    g = check_gates(agent.findings.values(), agent.coverage, 3000, "baseline", smoke_ok=True)
    assert not g.ready and not g.gates["score"][0] and not g.gates["no_critical_or_high"][0]
    assert g.gates["full_rescan"][0]


def test_gates_pass_when_everything_is_clean_on_current_build():
    agent, _ = baseline_agent()
    agent.run_round(reproduce_all_but(agent, set()), round_no=2)
    clean = [env("sqlmap", "sqli-login", SQLMAP_CLEAN, build="h9"),
             env("sqlmap", "sqli-search", SQLMAP_CLEAN, build="h9"),
             env("dalfox", "xss-track", "[]", build="h9"),
             env("browser", "xss-search", '[{"executed": false}]', build="h9"),
             env("browser", "xss-product", '[{"executed": false}]', build="h9"),
             env("fuxploider", "upload", "[INFO] - Extension .pdf seems valid for this form.", build="h9"),
             env("upload-size", "upload", '[{"accepted": false, "cwe": 770}]', build="h9")]
    agent.run_round(clean, round_no=3)
    g = check_gates(agent.findings.values(), agent.coverage, 3001, "h9", smoke_ok=True)
    assert g.ready, g.reasons
    assert g.score == 100
    stale = check_gates(agent.findings.values(), agent.coverage, 3001, "h10", smoke_ok=True)
    assert not stale.gates["full_rescan"][0]


@pytest.mark.parametrize("history,rounds,budget,expected", [
    ([8, 33, 50], 3, False, None),
    ([8, 33, 50, 50, 49, 50], 6, False, "no score improvement"),
    ([8] * 2, 15, False, "15 round cap"),
    ([8], 1, True, "budget"),
])
def test_stop_reason(history, rounds, budget, expected):
    r = stop_reason(history, rounds, budget)
    assert (r is None) if expected is None else (expected in r)
