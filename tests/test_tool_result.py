import pytest

from agents.scanning.tool_result import ToolResult
from agents.scanning.output_parser import classify_observation


def test_successful_result():
    result = ToolResult(
        tool="sample-tool",
        status="completed",
        findings=["Sample finding"],
    )

    assert classify_observation(
        result.to_observation()
    ) == "finding"


def test_empty_result():
    result = ToolResult(
        tool="sample-tool",
        status="completed",
    )

    assert classify_observation(
        result.to_observation()
    ) == "none"


def test_failed_result():
    result = ToolResult(
        tool="sample-tool",
        status="failed",
        stderr="Sample execution error",
        return_code=1,
    )

    assert classify_observation(
        result.to_observation()
    ) == "error"


def test_timeout_result():
    result = ToolResult(
        tool="sample-tool",
        status="timeout",
    )

    assert classify_observation(
        result.to_observation()
    ) == "error"


def test_invalid_status():
    with pytest.raises(ValueError):
        ToolResult(
            tool="sample-tool",
            status="unknown",
        )


def test_raw_output_preserved():
    result = ToolResult(
        tool="sample-tool",
        status="completed",
        stdout="Example raw output",
    )

    assert result.to_observation()["stdout"] == (
        "Example raw output"
    )
