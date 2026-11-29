from unittest.mock import patch

from agents.scanning.turn import _execute_tool
from agents.scanning.tool_result import ToolResult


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
        "run_fuxploider", {"target_id": "sqli-login", "preset": "common-extensions"},
        "original", tmp_path, 1,
    )
    assert "error" in result


@patch("agents.scanning.turn.run_dalfox")
def test_run_dalfox_dispatches_and_summarizes(mock_run_dalfox, tmp_path):
    mock_run_dalfox.return_value = ToolResult(
        tool="dalfox", status="completed", findings=[],
        stdout='{"findings": [], "meta": {}}', stderr="", return_code=0,
    )
    result = _execute_tool(
        "run_dalfox", {"target_id": "xss-search", "preset": "params"},
        "original", tmp_path, 1,
    )
    assert result["tool"] == "dalfox"
    assert result["status"] == "completed"
    mock_run_dalfox.assert_called_once_with("xss-search", "params", "original", "D-001")


@patch("agents.scanning.turn.run_fuxploider")
def test_run_fuxploider_dispatches_and_summarizes(mock_run_fuxploider, tmp_path):
    # _execute_tool re-parses result.stdout through process_scan_output
    # (same double-parse pattern as sqlmap/dalfox), so the mocked
    # ToolResult.findings field is never read -- stdout must contain a
    # real "seems valid" line for the real parser to find anything.
    mock_run_fuxploider.return_value = ToolResult(
        tool="fuxploider", status="completed", findings=[],
        stdout=(
            "2026-11-28 19:56:38 DEBUG - Sending file tmpabc.php with mime type: application/x-httpd-php\n"
            "2026-11-28 19:56:38 INFO - \x1b[1m\x1b[42mExtension php seems valid for this form.\x1b[m\n"
            "2026-11-28 19:56:39 INFO - ### Tried 1 extensions,  1 are valid.\n"
        ),
        stderr="", return_code=0,
    )
    result = _execute_tool(
        "run_fuxploider", {"target_id": "upload", "preset": "common-extensions"},
        "original", tmp_path, 1,
    )
    assert result["tool"] == "fuxploider"
    assert result["status"] == "completed"
    assert len(result["findings"]) == 1
    assert result["findings"][0]["extension"] == "php"
    mock_run_fuxploider.assert_called_once_with("upload", "common-extensions", "original")


def test_run_browser_check_rejects_bad_target(tmp_path):
    result = _execute_tool(
        "run_browser_check", {"target_id": "upload", "payload_id": "img-onerror"},
        "original", tmp_path, 1,
    )
    assert "error" in result


def test_run_browser_check_rejects_bad_payload(tmp_path):
    result = _execute_tool(
        "run_browser_check", {"target_id": "xss-search", "payload_id": "nope"},
        "original", tmp_path, 1,
    )
    assert "error" in result


@patch("agents.scanning.turn.run_browser_check")
def test_run_browser_check_reports_finding_when_fired(mock_check, tmp_path):
    mock_check.return_value = {"fired": True, "payload_id": "iframe-alert", "outcome": "finding"}
    result = _execute_tool(
        "run_browser_check", {"target_id": "xss-search", "payload_id": "iframe-alert"},
        "original", tmp_path, 1,
    )
    assert result["status"] == "completed"
    assert len(result["findings"]) == 1


@patch("agents.scanning.turn.run_browser_check")
def test_run_browser_check_reports_no_finding_when_not_fired(mock_check, tmp_path):
    mock_check.return_value = {"fired": False, "payload_id": "iframe-alert", "outcome": "none"}
    result = _execute_tool(
        "run_browser_check", {"target_id": "xss-search", "payload_id": "iframe-alert"},
        "original", tmp_path, 1,
    )
    assert result["status"] == "completed"
    assert result["findings"] == []


@patch("agents.scanning.turn.run_browser_check")
def test_run_browser_check_handles_playwright_exception(mock_check, tmp_path):
    mock_check.side_effect = RuntimeError("click timed out")
    result = _execute_tool(
        "run_browser_check", {"target_id": "xss-product", "payload_id": "img-onerror"},
        "original", tmp_path, 1,
    )
    assert result["status"] == "failed"
    assert "error" in result
