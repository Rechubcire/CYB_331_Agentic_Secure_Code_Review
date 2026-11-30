import pytest

from agents.orchestrator import Action, Decision, policy
from agents.triage import Coverage, TriageAgent
from agents.triage.models import Finding
from controller import config
from controller import round_state as rs
from controller import state as cstate


@pytest.fixture
def st(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    return cstate.new_state(run_id="r1")


def F(fid, target, inst, sev="critical", cwe=89, status="open", confirmed=True):
    return Finding(finding_id=fid, instance=inst, target_id=target, vuln_class="sqli", param="q",
                   cwe=cwe, cwe_name="", owasp="", owasp_official=True, severity=sev,
                   severity_reason="", confirmed=confirmed, status=status, tools=["sqlmap"])


def triage_with(*findings, covered=()):
    t = TriageAgent()
    for f in findings:
        t.findings[f"{f.instance}:{f.finding_id}"] = f
    for tid in covered:
        t.coverage[f"3001:{tid}"] = Coverage(3001, tid, "sha", 1, ["sqlmap"])
    return t


def test_before_anything_score_is_none_and_all_targets_unscanned(st):
    r = rs.build_round_state(st, TriageAgent(), "sha", 1)
    assert r.score is None and r.findings == []
    assert sorted(r.unscanned_targets) == sorted(config.target_ids())
    assert policy.fallback(r) == Decision(action=Action.SCAN, target_id="all",
                                          reason=policy.fallback(r).reason)


def test_original_findings_count_until_the_target_is_triaged_on_3001(st):
    st["triaged_upto"] = 1
    st["score"]["baseline"] = 50
    t = triage_with(F("sqli-search-q-cwe89", "sqli-search", 3000),
                    F("sqli-login-email-cwe89", "sqli-login", 3000))
    assert rs.current_score(st, t) == 50
    # sqli-search re-scanned on 3001 and not found there: only sqli-login still counts
    t2 = triage_with(F("sqli-search-q-cwe89", "sqli-search", 3000),
                     F("sqli-login-email-cwe89", "sqli-login", 3000), covered=["sqli-search"])
    assert rs.current_score(st, t2) == 75
    # a fixed 3001 copy wins over the 3000 one
    t3 = triage_with(F("sqli-login-email-cwe89", "sqli-login", 3000),
                     F("sqli-login-email-cwe89", "sqli-login", 3001, status="fixed"))
    assert rs.current_score(st, t3) == 100
    assert rs.find_finding(t3, "sqli-login-email-cwe89").instance == 3001


def test_finding_summaries_cwe_form_attempts_and_abandoned(st):
    st["fixes"] = [{"finding_id": "a"}, {"finding_id": "a"}, {"finding_id": "b"}]
    t = triage_with(F("a", "sqli-login", 3001), F("b", "sqli-search", 3001, sev="high"),
                    F("c", "upload", 3001, sev="low", cwe=770, status="not_reproduced"),
                    F("d", "upload", 3001, confirmed=False))
    r = rs.build_round_state(st, t, "sha", 3)
    by = {f.finding_id: f for f in r.findings}
    assert set(by) == {"a", "b", "c"}               # unconfirmed d is left out
    assert by["a"].status == "abandoned" and by["a"].fix_attempts == 2
    assert by["b"].cwe == "CWE-89" and by["b"].fix_attempts == 1
    assert by["c"].status == "not_reproduced"
    assert [f.finding_id for f in r.open_findings] == ["b"]


def test_unscanned_switches_to_patched_after_baseline_and_ignores_verify_scans(st):
    st["scans"] = [{"target_id": t, "instance": "original"} for t in config.target_ids()]
    assert rs.unscanned_targets(st) == []
    st["score"]["baseline"] = 8
    st["scans"].append({"target_id": "sqli-login", "instance": "patched", "purpose": "verify"})
    st["scans"].append({"target_id": "upload", "instance": "patched"})
    assert "sqli-login" in rs.unscanned_targets(st) and "upload" not in rs.unscanned_targets(st)
    st["triaged_upto"] = 6
    assert rs.untriaged_count(st) == 1


def test_gates_only_count_for_the_current_hardened_commit(st):
    st["score"]["gates"] = {"score": True, "no_critical_or_high": True, "full_rescan": True,
                            "smoke_tests": True}
    st["score"]["gates_build"] = "old"
    assert not rs.build_round_state(st, TriageAgent(), "new", 9).gates.all_pass
    assert rs.build_round_state(st, TriageAgent(), "old", 9).gates.all_pass


def test_policy_limits_come_from_config():
    assert policy.MAX_ROUNDS == config.limit("max_rounds")
    assert policy.MAX_FIX_ATTEMPTS == config.limit("max_fix_attempts")
    assert policy.TARGET_IDS == frozenset(config.target_ids())
