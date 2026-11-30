"""controller/envelopes.py: scan records in, triage envelopes out, checked through the
real triage parsers and TriageAgent."""
import json
from pathlib import Path

from agents.scanning.dalfox_parser import parse_dalfox_output
from agents.triage import TriageAgent
from agents.triage.parsers import parse_envelope
from controller.envelopes import for_triage, scan_to_envelope, scoreboard_envelope

SAMPLES = Path(__file__).parent / "samples"

FUX_STDOUT = (
    "2026-11-28 19:56:38 INFO - ### Starting detection of valid extensions ...\n"
    "2026-11-28 19:56:38 INFO - \x1b[1m\x1b[42mExtension pdf seems valid for this form.\x1b[m\n"
    "2026-11-28 19:56:38 INFO - \x1b[1m\x1b[42mExtension php seems valid for this form.\x1b[m\n"
    "2026-11-28 19:56:39 INFO - ### Tried 3 extensions,  2 are valid.\n"
)


def scan(tmp_path, tool, target_id, preset, instance="original", summary=None, raw=None,
         finished=True, sid="S-001"):
    raw_dir = tmp_path / sid
    raw_dir.mkdir(parents=True, exist_ok=True)
    if raw is not None:
        (raw_dir / "out.txt").write_text(raw, encoding="utf-8")
    s = {"id": sid, "tool": tool, "target_id": target_id, "preset_or_payload_id": preset,
         "instance": instance, "build": "original" if instance == "original" else "abc123",
         "raw_dir": raw_dir}
    if finished:
        s["summary"] = summary or {}
        s["outcome"] = (summary or {}).get("outcome", "none")
    return s


def parsed(env):
    return parse_envelope(env, None)


def test_sqlmap_uses_saved_console_output(tmp_path):
    text = (SAMPLES / "sqlmap_json_body_finding.txt").read_text(encoding="utf-8")
    env = scan_to_envelope(scan(tmp_path, "sqlmap", "sqli-login", "confirm", raw=text,
                                summary={"outcome": "finding"}))
    assert env["tool"] == "sqlmap" and env["instance"] == 3000 and env["exit_code"] == 0
    res = parsed(env)
    assert res.completed and res.findings and res.findings[0].param == "email"


def test_sqlmap_clean_summary_without_raw_file_counts_as_clean(tmp_path):
    env = scan_to_envelope(scan(tmp_path, "sqlmap", "sqli-search", "deep", instance="patched",
                                summary={"injectable": [], "outcome": "none"}))
    res = parsed(env)
    assert env["instance"] == 3001 and res.completed and not res.findings


def test_sqlmap_summary_rebuilt_when_raw_missing(tmp_path):
    summary = {"injectable": [{"parameter": "q", "place": "GET", "techniques": ["UNION query"]}],
               "outcome": "finding"}
    res = parsed(scan_to_envelope(scan(tmp_path, "sqlmap", "sqli-search", "confirm",
                                       summary=summary)))
    assert res.completed and res.findings[0].param == "q" and res.findings[0].confirmed


def test_unfinished_scan_is_a_failed_run_not_a_clean_one(tmp_path):
    for tool, tid, preset in [("sqlmap", "sqli-login", "confirm"), ("dalfox", "xss-track", "params"),
                              ("fuxploider", "upload", "types"), ("fuxploider", "upload", "size"),
                              ("browser_check", "xss-search", "img-onerror")]:
        env = scan_to_envelope(scan(tmp_path, tool, tid, preset, finished=False, sid=f"S-{tool}{preset}"))
        assert env["exit_code"] == 1
        assert not parsed(env).completed, tool


def test_dalfox_clean_v3_report(tmp_path):
    report = (SAMPLES / "dalfox_clean_api_target.json").read_text(encoding="utf-8")
    summary = parse_dalfox_output(report)
    res = parsed(scan_to_envelope(scan(tmp_path, "dalfox", "xss-track", "params", summary=summary)))
    assert res.completed and not res.findings


def test_dalfox_verified_record_is_confirmed(tmp_path):
    rec = {"type": "V", "param": "id", "payload": "<img src=x onerror=alert(1)>",
           "message_str": "Triggered XSS Payload"}
    summary = parse_dalfox_output(json.dumps({"findings": [rec]}))
    res = parsed(scan_to_envelope(scan(tmp_path, "dalfox", "xss-track", "params", summary=summary)))
    assert res.findings and res.findings[0].confirmed and res.findings[0].param == "id"


def test_fuxploider_types_strips_ansi_so_triage_sees_php(tmp_path):
    env = scan_to_envelope(scan(tmp_path, "fuxploider", "upload", "types", raw=FUX_STDOUT,
                                summary={"outcome": "finding"}))
    assert "\x1b" not in env["output"]
    res = parsed(env)
    assert res.completed and res.findings[0].cwe == 434 and "php" in res.findings[0].technique


def test_fuxploider_size_becomes_upload_size(tmp_path):
    env = scan_to_envelope(scan(tmp_path, "fuxploider", "upload", "size",
                                summary={"status": 204, "outcome": "finding"}))
    assert env["tool"] == "upload-size"
    res = parsed(env)
    assert res.completed and res.findings[0].cwe == 770

    env2 = scan_to_envelope(scan(tmp_path, "fuxploider", "upload", "size", sid="S-002",
                                 summary={"status": 413, "outcome": "none"}))
    res2 = parsed(env2)
    assert res2.completed and not res2.findings


def test_browser_check_becomes_browser_with_real_payload(tmp_path):
    env = scan_to_envelope(scan(tmp_path, "browser_check", "xss-product", "iframe-alert",
                                summary={"fired": True, "payload_id": "iframe-alert",
                                         "outcome": "finding"}))
    assert env["tool"] == "browser"
    [rec] = json.loads(env["output"])
    assert rec["param"] == "description" and rec["executed"] is True
    assert "iframe" in rec["payload"]
    res = parsed(env)
    assert res.findings[0].cwe == 79 and res.findings[0].confirmed


def test_scoreboard_envelope_wraps_raw_challenge_json():
    raw = json.dumps({"status": "success", "data": [{"key": "loginAdminChallenge", "solved": True}]})
    env = scoreboard_envelope("patched", build="abc", fetch=lambda inst: raw)
    assert env == {"tool": "scoreboard", "instance": 3001, "build": "abc", "exit_code": 0,
                   "output": raw}


def test_scoreboard_fetch_failure_is_reported_not_raised():
    def boom(inst):
        raise OSError("connection refused")
    env = scoreboard_envelope("original", fetch=boom)
    assert env["exit_code"] == 1 and "refused" in env["error"]


def test_full_baseline_round_through_triage(tmp_path):
    sql = (SAMPLES / "sqlmap_finding.txt").read_text(encoding="utf-8")
    scans = [
        scan(tmp_path, "sqlmap", "sqli-search", "confirm", raw=sql, summary={"outcome": "finding"},
             sid="S-001"),
        scan(tmp_path, "browser_check", "xss-search", "iframe-alert", sid="S-002",
             summary={"fired": True, "payload_id": "iframe-alert", "outcome": "finding"}),
        scan(tmp_path, "fuxploider", "upload", "size", sid="S-003",
             summary={"status": 204, "outcome": "finding"}),
    ]
    board = json.dumps({"data": [{"key": "localXssChallenge", "solved": True},
                                 {"key": "unionSqlInjectionChallenge", "solved": False}]})
    envs = [scan_to_envelope(s) for s in scans]
    envs.append(scoreboard_envelope("original", fetch=lambda i: board))
    agent = TriageAgent()
    report = agent.run_round(for_triage(envs), round_no=1)
    ids = {f["finding_id"] for f in report["ranked_open"]}
    assert {"sqli-search-q-cwe89", "xss-search-q-cwe79", "upload-file-cwe770"} <= ids
    assert not report["tool_errors"]
