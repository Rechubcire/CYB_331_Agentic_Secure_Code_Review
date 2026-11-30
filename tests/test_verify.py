"""controller/verify.py with fake instances, fake scanners, fake smoke and the real TriageAgent."""
import json
from pathlib import Path

from agents.triage import TriageAgent
from agents.triage.models import Finding
from controller.verify import plan_rescans, verify

SAMPLES = Path(__file__).parent / "samples"
SQL_FOUND = (SAMPLES / "sqlmap_finding.txt").read_text(encoding="utf-8")
SQL_CLEAN = "[CRITICAL] all tested parameters do not appear to be injectable\n[*] ending @ 10:00\n"


class FakeInstances:
    def __init__(self, fail=False):
        self.restarts = 0
        self.fail = fail

    def restart_patched_fresh(self):
        if self.fail:
            from controller.instances import InstanceDown
            raise InstanceDown("patched did not answer within 120 s")
        self.restarts += 1
        return 1.0

    def current_commit(self):
        return "fixsha"


class FakeSmoke:
    def __init__(self, ok=True):
        self.ok = ok
        self.calls = []

    def run(self, instance):
        self.calls.append(instance)
        return {"login": self.ok, "search": True, "upload": True, "all_ok": self.ok,
                "details": {"login": "HTTP 200" if self.ok else "HTTP 401"}}


def board(**solved):
    return lambda inst: json.dumps({"data": [{"key": k, "solved": v} for k, v in solved.items()]})


def finding(fid, target, vclass, cwe, param, tools, keys):
    return Finding(finding_id=fid, instance=3001, target_id=target, vuln_class=vclass, param=param,
                   cwe=cwe, cwe_name="", owasp="", owasp_official=True, severity="critical",
                   severity_reason="", confirmed=True, tools=tools, challenge_keys=keys)


def triage_with(f):
    t = TriageAgent()
    t.findings[f"3001:{f.finding_id}"] = f
    return t


SQLI = finding("sqli-search-q-cwe89", "sqli-search", "sqli", 89, "q", ["sqlmap"],
               ["unionSqlInjectionChallenge", "dbSchemaChallenge"])
XSS = finding("xss-search-q-cwe79", "xss-search", "xss", 79, "q", ["browser"], ["localXssChallenge"])


def state():
    return {"scans": [{"id": "S-001", "tool": "sqlmap", "target_id": "sqli-search",
                       "preset_or_payload_id": "deep", "outcome": "finding"}],
            "counters": {"scans": 1}}


def fake_scanners(sqlmap_text, fired=False, calls=None):
    calls = calls if calls is not None else []

    def sqlmap(t, p, inst, scan):
        calls.append(("sqlmap", t, p, inst))
        (scan["raw_dir"] / "out.txt").write_text(sqlmap_text, encoding="utf-8")
        return {"injectable": [], "outcome": "finding" if "Parameter:" in sqlmap_text else "none"}

    def browser(t, p, inst, scan):
        calls.append(("browser_check", t, p, inst))
        return {"fired": fired, "payload_id": p, "outcome": "finding" if fired else "none"}

    def dalfox(t, p, inst, scan):
        calls.append(("dalfox", t, p, inst))
        return {"verified": [], "reflected": [], "outcome": "none"}

    def boom(*a):
        raise AssertionError("not expected")

    return {"sqlmap": sqlmap, "browser_check": browser, "dalfox": dalfox, "fuxploider": boom}


def run(f, tmp_path, scanners, smoke=None, inst=None, sb=None, st=None):
    st = st or state()
    return verify(f, triage=triage_with(f), instances=inst or FakeInstances(), state=st,
                  raw_root=tmp_path / "raw", smoke=smoke or FakeSmoke(), scanners=scanners,
                  fetch_scoreboard=sb or board(unionSqlInjectionChallenge=False,
                                               dbSchemaChallenge=False,
                                               localXssChallenge=False)), st


def test_plan_reuses_the_original_preset_and_all_payloads_for_xss():
    assert plan_rescans(SQLI, state()["scans"]) == [("sqlmap", "deep")]
    assert plan_rescans(XSS, []) == [("browser_check", p) for p in
                                     ("iframe-alert", "img-onerror", "script-tag")]
    track = finding("xss-track-id-cwe79", "xss-track", "xss", 79, "id", ["dalfox"], [])
    assert plan_rescans(track, [])[0] == ("dalfox", "params")
    size = finding("upload-file-cwe770", "upload", "upload", 770, "file", ["upload-size"], [])
    assert plan_rescans(size, []) == [("fuxploider", "size")]


def test_clean_fix_passes_all_three_checks(tmp_path):
    calls = []
    res, st = run(SQLI, tmp_path, fake_scanners(SQL_CLEAN, calls=calls))
    assert res["passed"] and res["scanner_clean"] and res["challenge_unsolved"] and res["smoke_ok"]
    assert calls == [("sqlmap", "sqli-search", "deep", "patched")]
    assert res["scan_ids"] == ["S-002"]
    assert st["scans"][-1]["purpose"] == "verify"
    assert st["counters"]["scans"] == 1 and st["counters"]["verify_scans"] == 1


def test_still_injectable_fails(tmp_path):
    res, _ = run(SQLI, tmp_path, fake_scanners(SQL_FOUND))
    assert not res["passed"] and not res["scanner_clean"]


def test_strict_challenge_solved_fails(tmp_path):
    res, _ = run(SQLI, tmp_path, fake_scanners(SQL_CLEAN),
                 sb=board(unionSqlInjectionChallenge=True, dbSchemaChallenge=False))
    assert res["scanner_clean"] and not res["challenge_unsolved"] and not res["passed"]


def test_unreadable_scoreboard_fails_a_strict_target(tmp_path):
    def down(inst):
        raise OSError("refused")
    res, _ = run(SQLI, tmp_path, fake_scanners(SQL_CLEAN), sb=down)
    assert not res["challenge_unsolved"] and not res["passed"]


def test_broken_feature_fails_smoke(tmp_path):
    res, _ = run(SQLI, tmp_path, fake_scanners(SQL_CLEAN), smoke=FakeSmoke(ok=False))
    assert res["scanner_clean"] and not res["smoke_ok"] and not res["passed"]


def test_scanner_crash_is_not_clean(tmp_path):
    scanners = fake_scanners(SQL_CLEAN)

    def crash(*a):
        raise TimeoutError("sqlmap timed out after 300s")
    scanners["sqlmap"] = crash
    res, _ = run(SQLI, tmp_path, scanners)
    assert not res["scanner_clean"] and not res["passed"]
    assert "timed out" in res["details"]["scan_errors"][0]


def test_xss_runs_every_payload_and_advisory_challenge_is_recorded(tmp_path):
    calls = []
    res, _ = run(XSS, tmp_path, fake_scanners(SQL_CLEAN, calls=calls),
                 sb=board(localXssChallenge=True))
    assert [c[2] for c in calls] == ["iframe-alert", "img-onerror", "script-tag"]
    assert res["challenge_unsolved"] is True          # advisory mode
    assert res["advisory"]["challenge_unsolved"] is False
    assert res["passed"]


def test_xss_any_payload_firing_fails(tmp_path):
    res, _ = run(XSS, tmp_path, fake_scanners(SQL_CLEAN, fired=True))
    assert not res["scanner_clean"] and not res["passed"]


def test_patched_not_coming_up_fails_without_scanning(tmp_path):
    calls = []
    res, _ = run(SQLI, tmp_path, fake_scanners(SQL_CLEAN, calls=calls),
                 inst=FakeInstances(fail=True))
    assert not res["passed"] and calls == [] and "did not come up" in res["details"]["restart"]
