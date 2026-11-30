import json

import pytest

from agents.scanning.envelope import scan_to_envelope


def _base_scan(tool, target_id, preset_or_payload_id, instance, raw_dir, outcome="none"):
    return {
        "id": "S-001",
        "tool": tool,
        "target_id": target_id,
        "preset_or_payload_id": preset_or_payload_id,
        "instance": instance,
        "build": "original" if instance == "original" else "abc123",
        "reason": "test",
        "raw_dir": raw_dir,
        "raw_root": raw_dir.parent,
        "summary": {},
        "outcome": outcome,
        "duration_s": 1.0,
    }


def test_unfinished_scan_raises(tmp_path):
    scan = _base_scan("sqlmap", "sqli-search", "confirm", "original", tmp_path)
    del scan["outcome"]
    with pytest.raises(ValueError, match="never finished"):
        scan_to_envelope(scan)


def test_sqlmap_envelope_maps_instance_and_build_and_reads_raw_text(tmp_path):
    (tmp_path / "out.txt").write_text("sqlmap raw console text", encoding="utf-8")
    scan = _base_scan("sqlmap", "sqli-search", "deep", "patched", tmp_path, outcome="finding")
    scan["build"] = "abc123"
    env = scan_to_envelope(scan)
    assert env["tool"] == "sqlmap"
    assert env["target_id"] == "sqli-search"
    assert env["instance"] == 3001
    assert env["build"] == "abc123"
    assert env["output"] == "sqlmap raw console text"


def test_sqlmap_envelope_baseline_build_for_original_instance(tmp_path):
    (tmp_path / "out.txt").write_text("", encoding="utf-8")
    scan = _base_scan("sqlmap", "sqli-search", "confirm", "original", tmp_path, outcome="none")
    env = scan_to_envelope(scan)
    assert env["instance"] == 3000
    assert env["build"] == "baseline"


def test_dalfox_envelope_reads_raw_text(tmp_path):
    (tmp_path / "out.txt").write_text('{"findings": []}', encoding="utf-8")
    scan = _base_scan("dalfox", "xss-search", "params", "original", tmp_path, outcome="none")
    env = scan_to_envelope(scan)
    assert env["tool"] == "dalfox"
    assert env["output"] == '{"findings": []}'


def test_fuxploider_types_envelope_reads_raw_text(tmp_path):
    (tmp_path / "out.txt").write_text("fuxploider console text", encoding="utf-8")
    scan = _base_scan("fuxploider", "upload", "types", "original", tmp_path, outcome="finding")
    env = scan_to_envelope(scan)
    assert env["tool"] == "fuxploider"
    assert env["output"] == "fuxploider console text"


def test_fuxploider_size_envelope_becomes_upload_size_tool(tmp_path):
    scan = _base_scan("fuxploider", "upload", "size", "original", tmp_path, outcome="finding")
    scan["summary"] = {"status": 204, "outcome": "finding"}
    env = scan_to_envelope(scan)
    assert env["tool"] == "upload-size"
    records = json.loads(env["output"])
    assert records == [{
        "target_id": "upload",
        "accepted": True,
        "cwe": 770,
        "evidence": "oversized (150000-byte) PDF POST to /file-upload returned HTTP 204",
    }]


def test_fuxploider_size_envelope_not_accepted_when_outcome_none(tmp_path):
    scan = _base_scan("fuxploider", "upload", "size", "original", tmp_path, outcome="none")
    scan["summary"] = {"status": 413, "outcome": "none"}
    env = scan_to_envelope(scan)
    record = json.loads(env["output"])[0]
    assert record["accepted"] is False


def test_browser_envelope_includes_real_payload_text_and_executed_flag(tmp_path):
    scan = _base_scan("browser_check", "xss-search", "iframe-alert", "original", tmp_path, outcome="finding")
    scan["summary"] = {"fired": True, "payload_id": "iframe-alert", "outcome": "finding"}
    env = scan_to_envelope(scan)
    assert env["tool"] == "browser"
    record = json.loads(env["output"])[0]
    assert record["executed"] is True
    assert record["target_id"] == "xss-search"
    assert record["payload"]


def test_unknown_tool_raises(tmp_path):
    scan = _base_scan("nope", "sqli-search", "confirm", "original", tmp_path, outcome="none")
    with pytest.raises(ValueError, match="no envelope converter"):
        scan_to_envelope(scan)
