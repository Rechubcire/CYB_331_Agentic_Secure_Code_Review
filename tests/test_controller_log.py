import json

from controller import log as clog


def _lines(path):
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def test_log_event_writes_one_json_line_with_required_fields(tmp_path):
    log = clog.EventLog("2026-11-30T10-00-00", tmp_path)
    log.log_event("scan", "scanning", id="S-001", tool="sqlmap")
    [line] = _lines(tmp_path / "2026-11-30T10-00-00.jsonl")
    assert line["event"] == "scan" and line["agent"] == "scanning"
    assert line["run_id"] == "2026-11-30T10-00-00"
    assert line["id"] == "S-001" and "time" in line


def test_api_key_is_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-1234567890")
    log = clog.EventLog("r", tmp_path)
    log.log_event("error", message="bad key sk-ant-test-1234567890 rejected")
    text = (tmp_path / "r.jsonl").read_text(encoding="utf-8")
    assert "sk-ant-test-1234567890" not in text
    assert clog.REDACTED in text


def test_write_error_never_raises(tmp_path, capsys):
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x")
    log = clog.EventLog("r", blocker)  # logs dir is a file -> write fails
    log.log_event("round", round=1)
    assert "warning" in capsys.readouterr().err


def test_unserializable_fields_are_stringified(tmp_path):
    log = clog.EventLog("r", tmp_path)
    log.log_event("scan", raw_dir=tmp_path)
    assert _lines(tmp_path / "r.jsonl")[0]["raw_dir"] == str(tmp_path)


def test_callback_matches_orchestrator_and_triage_log_argument(tmp_path):
    log = clog.EventLog("r", tmp_path)
    cb = log.callback("triage")
    cb({"event": "triage_round", "round": 2, "new": ["a"]})
    [line] = _lines(tmp_path / "r.jsonl")
    assert line["agent"] == "triage" and line["event"] == "triage_round" and line["round"] == 2


def test_module_level_log_event_uses_current_log(tmp_path):
    log = clog.EventLog("r", tmp_path)
    clog.set_current(log)
    try:
        clog.log_event("instance", which="patched", action="up")
    finally:
        clog.set_current(clog.NullLog())
    assert _lines(tmp_path / "r.jsonl")[0]["which"] == "patched"
