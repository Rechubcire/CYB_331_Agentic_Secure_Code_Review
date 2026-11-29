from unittest.mock import patch

from agents.scanning.turn import _execute_tool, MAX_SCANS


def test_rejects_unknown_tool_name(tmp_path):
    result = _execute_tool("run_nope", {}, "original", tmp_path, 1)
    assert "error" in result


def test_run_sqlmap_rejects_bad_target(tmp_path):
    result = _execute_tool(
        "run_sqlmap", {"target_id": "upload", "preset": "confirm"},
        "original", tmp_path, 1,
    )
    assert "error" in result


def test_run_dalfox_rejects_bad_preset(tmp_path):
    result = _execute_tool(
        "run_dalfox", {"target_id": "xss-search", "preset": "nope"},
        "original", tmp_path, 1,
    )
    assert "error" in result


def test_run_fuxploider_rejects_bad_target(tmp_path):
    result = _execute_tool(
        "run_fuxploider", {"target_id": "sqli-login", "preset": "types"},
        "original", tmp_path, 1,
    )
    assert "error" in result


@patch("agents.scanning.turn.run_dalfox")
def test_run_dalfox_dispatches_and_merges_summary(mock_run_dalfox, tmp_path):
    mock_run_dalfox.return_value = {"verified": [], "reflected": [], "outcome": "none"}
    result = _execute_tool(
        "run_dalfox", {"target_id": "xss-search", "preset": "params"},
        "original", tmp_path, 1,
    )
    assert result["tool"] == "dalfox"
    assert result["outcome"] == "none"
    mock_run_dalfox.assert_called_once_with("xss-search", "params", "original", "D-001")


@patch("agents.scanning.turn.run_fuxploider")
def test_run_fuxploider_dispatches_and_merges_summary(mock_run_fuxploider, tmp_path):
    mock_run_fuxploider.return_value = {
        "accepted": ["php"], "rejected": [], "bad": ["php"], "outcome": "finding",
    }
    result = _execute_tool(
        "run_fuxploider", {"target_id": "upload", "preset": "types"},
        "original", tmp_path, 1,
    )
    assert result["tool"] == "fuxploider"
    assert result["bad"] == ["php"]
    mock_run_fuxploider.assert_called_once_with("upload", "types", "original")


def test_browser_xss_check_rejects_bad_target(tmp_path):
    result = _execute_tool(
        "browser_xss_check", {"target_id": "upload", "payload_id": "img-onerror"},
        "original", tmp_path, 1,
    )
    assert "error" in result


def test_browser_xss_check_rejects_bad_payload(tmp_path):
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-search", "payload_id": "nope"},
        "original", tmp_path, 1,
    )
    assert "error" in result


@patch("agents.scanning.turn.run_browser_check")
def test_browser_xss_check_reports_finding_when_fired(mock_check, tmp_path):
    mock_check.return_value = {"fired": True, "payload_id": "iframe-alert", "outcome": "finding"}
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-search", "payload_id": "iframe-alert"},
        "original", tmp_path, 1,
    )
    assert result["outcome"] == "finding"


@patch("agents.scanning.turn.run_browser_check")
def test_browser_xss_check_handles_exception(mock_check, tmp_path):
    mock_check.side_effect = RuntimeError("click timed out")
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-product", "payload_id": "img-onerror"},
        "original", tmp_path, 1,
    )
    assert "error" in result


def test_get_state_summary_reports_focus_instance_and_catalog(tmp_path):
    result = _execute_tool(
        "get_state_summary", {}, "original", tmp_path, 1,
        focus=["sqli-search"], calls=[],
    )
    assert result["focus"] == ["sqli-search"]
    assert result["instance"] == "original"
    assert "sqli-search" in result["catalog"]
    assert result["scans_so_far"] == []
    assert result["scans_left"] == MAX_SCANS


def test_get_state_summary_counts_completed_scans_and_excludes_errors(tmp_path):
    calls = [
        {
            "tool": "run_sqlmap",
            "input": {"target_id": "sqli-search", "preset": "confirm"},
            "reason": "trying confirm first",
            "result": {
                "tool": "sqlmap", "target_id": "sqli-search",
                "preset": "confirm", "outcome": "none",
            },
        },
        {
            "tool": "run_sqlmap",
            "input": {"target_id": "upload", "preset": "confirm"},
            "reason": "oops wrong target",
            "result": {"error": "target not allowed for run_sqlmap: upload"},
        },
    ]
    result = _execute_tool(
        "get_state_summary", {}, "original", tmp_path, 1,
        focus=["sqli-search"], calls=calls,
    )
    assert len(result["scans_so_far"]) == 1
    assert result["scans_so_far"][0]["outcome"] == "none"
    assert result["scans_left"] == MAX_SCANS - 1
