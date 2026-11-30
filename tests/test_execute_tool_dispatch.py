from unittest.mock import patch

from agents.scanning.turn import _execute_tool, _new_state, MAX_SCANS


def test_rejects_unknown_tool_name(tmp_path):
    state = _new_state()
    result = _execute_tool("run_nope", {}, state, "original", tmp_path, "reason", [])
    assert "error" in result


def test_run_sqlmap_rejects_bad_target(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "run_sqlmap", {"target_id": "upload", "preset": "confirm"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result


def test_run_dalfox_rejects_bad_preset(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "run_dalfox", {"target_id": "xss-search", "preset": "nope"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result


def test_run_fuxploider_rejects_bad_target(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "run_fuxploider", {"target_id": "sqli-login", "preset": "types"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result


def test_validation_failure_never_consumes_a_scan_id(tmp_path):
    state = _new_state()
    _execute_tool(
        "run_sqlmap", {"target_id": "upload", "preset": "confirm"},
        state, "original", tmp_path, "reason", [],
    )
    assert state["scans"] == []
    assert state["counters"]["scans"] == 0


@patch("agents.scanning.turn.run_dalfox")
def test_run_dalfox_dispatches_records_scan_and_merges_summary(mock_run_dalfox, tmp_path):
    mock_run_dalfox.return_value = {"verified": [], "reflected": [], "outcome": "none"}
    state = _new_state()
    result = _execute_tool(
        "run_dalfox", {"target_id": "xss-search", "preset": "params"},
        state, "original", tmp_path, "checking reflected xss", [],
    )
    assert result["tool"] == "dalfox"
    assert result["outcome"] == "none"
    assert len(state["scans"]) == 1
    assert state["scans"][0]["id"] == "S-001"
    assert state["scans"][0]["outcome"] == "none"
    assert state["scans"][0]["duration_s"] >= 0
    called_args, called_kwargs = mock_run_dalfox.call_args
    assert called_args == ("xss-search", "params", "original", "S-001")
    assert called_kwargs["raw_dir"] == tmp_path / "S-001"


@patch("agents.scanning.turn.run_fuxploider")
def test_run_fuxploider_dispatches_and_passes_raw_dir(mock_run_fuxploider, tmp_path):
    mock_run_fuxploider.return_value = {
        "accepted": ["php"], "rejected": [], "bad": ["php"], "outcome": "finding",
    }
    state = _new_state()
    result = _execute_tool(
        "run_fuxploider", {"target_id": "upload", "preset": "types"},
        state, "original", tmp_path, "reason", [],
    )
    assert result["tool"] == "fuxploider"
    assert result["bad"] == ["php"]
    called_args, called_kwargs = mock_run_fuxploider.call_args
    assert called_args[:3] == ("upload", "types", "original")
    assert called_kwargs["raw_dir"] == tmp_path / "S-001"


def test_shared_scan_id_counter_crosses_tool_types(tmp_path):
    state = _new_state()
    with patch("agents.scanning.turn.run_sqlmap") as mock_sqlmap, \
         patch("agents.scanning.turn.run_dalfox") as mock_dalfox:
        mock_sqlmap.return_value = {
            "injectable": [], "dbms": None, "tables_count": None, "outcome": "none",
        }
        mock_dalfox.return_value = {"verified": [], "reflected": [], "outcome": "none"}

        _execute_tool(
            "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"},
            state, "original", tmp_path, "reason", [],
        )
        _execute_tool(
            "run_dalfox", {"target_id": "xss-search", "preset": "params"},
            state, "original", tmp_path, "reason", [],
        )

    assert state["scans"][0]["id"] == "S-001"
    assert state["scans"][1]["id"] == "S-002"


def test_browser_xss_check_rejects_bad_target(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "browser_xss_check", {"target_id": "upload", "payload_id": "img-onerror"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result


def test_browser_xss_check_rejects_bad_payload(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-search", "payload_id": "nope"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result


@patch("agents.scanning.turn.run_browser_check")
def test_browser_xss_check_reports_finding_when_fired(mock_check, tmp_path):
    mock_check.return_value = {"fired": True, "payload_id": "iframe-alert", "outcome": "finding"}
    state = _new_state()
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-search", "payload_id": "iframe-alert"},
        state, "original", tmp_path, "reason", [],
    )
    assert result["outcome"] == "finding"


@patch("agents.scanning.turn.run_browser_check")
def test_browser_xss_check_exception_leaves_scan_started_but_unfinished(mock_check, tmp_path):
    mock_check.side_effect = RuntimeError("click timed out")
    state = _new_state()
    result = _execute_tool(
        "browser_xss_check", {"target_id": "xss-product", "payload_id": "img-onerror"},
        state, "original", tmp_path, "reason", [],
    )
    assert "error" in result
    assert len(state["scans"]) == 1
    assert "outcome" not in state["scans"][0]


def test_get_state_summary_reports_focus_instance_and_catalog(tmp_path):
    state = _new_state()
    result = _execute_tool(
        "get_state_summary", {}, state, "original", tmp_path, "reason",
        ["sqli-search"],
    )
    assert result["focus"] == ["sqli-search"]
    assert result["instance"] == "original"
    assert "sqli-search" in result["catalog"]
    assert result["scans_so_far"] == []
    assert result["scans_left"] == MAX_SCANS


@patch("agents.scanning.turn.run_sqlmap")
def test_get_state_summary_counts_completed_scans_and_excludes_errors(mock_run_sqlmap, tmp_path):
    mock_run_sqlmap.return_value = {
        "injectable": [], "dbms": None, "tables_count": None, "outcome": "none",
    }
    state = _new_state()
    _execute_tool(
        "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"},
        state, "original", tmp_path, "trying confirm", ["sqli-search"],
    )
    _execute_tool(
        "run_sqlmap", {"target_id": "upload", "preset": "confirm"},
        state, "original", tmp_path, "oops wrong target", ["sqli-search"],
    )
    result = _execute_tool(
        "get_state_summary", {}, state, "original", tmp_path, "reason",
        ["sqli-search"],
    )
    assert len(result["scans_so_far"]) == 1
    assert result["scans_so_far"][0]["outcome"] == "none"
    assert result["scans_left"] == MAX_SCANS - 1


def test_start_scan_records_build_original_for_original_instance(tmp_path):
    from agents.scanning.turn import start_scan

    state = _new_state()
    scan = start_scan(state, "sqlmap", "sqli-login", "confirm", "original", "reason", tmp_path)
    assert scan["build"] == "original"


def test_current_build_never_raises_for_patched_instance():
    from agents.scanning.turn import _current_build

    # work/juice-shop may not exist yet on this machine (R3/R4's own
    # script output) -- this must return a string either way, never raise.
    result = _current_build("patched")
    assert isinstance(result, str)
    assert result != ""


def test_scan_budget_uses_state_limits_max_scans_when_present(tmp_path):
    """controller/state.py's new_state() populates state["limits"]["max_scans"]
    from the real config/settings.json -- that must win over this module's
    own MAX_SCANS default."""
    from unittest.mock import patch

    state = _new_state()
    state["limits"] = {"max_scans": 1}
    with patch("agents.scanning.turn.run_sqlmap") as mock_sqlmap:
        mock_sqlmap.return_value = {
            "injectable": [], "dbms": None, "tables_count": None, "outcome": "none",
        }
        first = _execute_tool(
            "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"},
            state, "original", tmp_path, "reason", [],
        )
        second = _execute_tool(
            "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"},
            state, "original", tmp_path, "reason", [],
        )
    assert "error" not in first
    assert second == {"error": "scan budget used up"}
    assert len(state["scans"]) == 1


def test_scan_budget_falls_back_to_module_default_without_state_limits(tmp_path):
    """A turn-local _new_state() has no "limits" key -- MAX_SCANS still
    applies as before (regression check for existing standalone callers)."""
    state = _new_state()
    assert "limits" not in state
    state["counters"]["scans"] = MAX_SCANS
    result = _execute_tool(
        "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"},
        state, "original", tmp_path, "reason", [],
    )
    assert result == {"error": "scan budget used up"}
