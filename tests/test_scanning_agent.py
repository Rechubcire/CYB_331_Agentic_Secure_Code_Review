import pytest

from agents.scanning.agent import ScanningAgent
from agents.scanning.tool_result import ToolResult


def test_record_result(tmp_path):
    agent = ScanningAgent(tmp_path)

    result = ToolResult(
        tool="sample-tool",
        status="completed",
        findings=["Sample observation"],
    )

    record = agent.record_result(
        result,
        target_id="sample-target",
        preset="sample-preset",
        reason="Testing agent integration",
    )

    assert record["outcome"] == "finding"
    assert record["step"] == 1
    assert len(agent.get_history()) == 1


def test_multiple_observations(tmp_path):
    agent = ScanningAgent(tmp_path)

    result = ToolResult(
        tool="sample-tool",
        status="completed",
    )

    for _ in range(2):
        agent.record_result(
            result,
            "sample-target",
            "sample-preset",
            "Testing history",
        )

    history = agent.get_history()

    assert len(history) == 2
    assert history[0]["step"] == 1
    assert history[1]["step"] == 2


def test_failed_observation(tmp_path):
    agent = ScanningAgent(tmp_path)

    result = ToolResult(
        tool="sample-tool",
        status="failed",
        return_code=1,
    )

    record = agent.record_result(
        result,
        "sample-target",
        "sample-preset",
        "Testing failure handling",
    )

    assert record["outcome"] == "error"


def test_invalid_result(tmp_path):
    agent = ScanningAgent(tmp_path)

    with pytest.raises(TypeError):
        agent.record_result(
            None,
            "sample-target",
            "sample-preset",
            "Testing invalid input",
        )


def test_history_protection(tmp_path):
    agent = ScanningAgent(tmp_path)

    agent.record_result(
        ToolResult("sample-tool", "completed"),
        "sample-target",
        "sample-preset",
        "Testing history protection",
    )

    history = agent.get_history()
    history[0]["outcome"] = "invalid"

    assert agent.get_history()[0]["outcome"] == "none"
def test_empty_summary(tmp_path):
    agent = ScanningAgent(tmp_path)

    assert agent.summarize_results() == {
        "total_scans": 0,
        "findings": 0,
        "none": 0,
        "errors": 0,
    }


def test_mixed_summary(tmp_path):
    agent = ScanningAgent(tmp_path)

    results = [
        ToolResult("sample-tool", "completed", ["Sample finding"]),
        ToolResult("sample-tool", "completed"),
        ToolResult("sample-tool", "failed"),
    ]

    for result in results:
        agent.record_result(
            result,
            "sample-target",
            "sample-preset",
            "Testing results summary",
        )

    assert agent.summarize_results() == {
        "total_scans": 3,
        "findings": 1,
        "none": 1,
        "errors": 1,
    }
