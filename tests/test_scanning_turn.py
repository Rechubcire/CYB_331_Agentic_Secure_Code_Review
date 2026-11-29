from types import SimpleNamespace

from agents.scanning.tool_result import ToolResult
import agents.scanning.turn as turn_module
from agents.scanning.turn import run_scanning_turn


class FakeMessages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self._responses.pop(0)


class FakeClient:
    def __init__(self, responses):
        self.messages = FakeMessages(responses)


def text_block(text):
    return SimpleNamespace(type="text", text=text)


def tool_use_block(tool_id, name, tool_input):
    return SimpleNamespace(type="tool_use", id=tool_id, name=name, input=tool_input)


def response(blocks):
    return SimpleNamespace(content=blocks, stop_reason="end_turn")


NO_FINDING_STDOUT = "all tested parameters do not appear to be injectable"
FINDING_STDOUT = """
sqlmap identified the following injection point(s):
---
Parameter: q (GET)
    Type: boolean-based blind
---
back-end DBMS: SQLite
"""


def fake_run_sqlmap(target_id, preset, instance, raw_dir):
    stdout = FINDING_STDOUT if preset == "deep" else NO_FINDING_STDOUT
    return ToolResult(tool="sqlmap", status="completed", findings=[], stdout=stdout)


def test_escalates_from_confirm_to_deep_after_empty_result(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    fake_client = FakeClient([
        response([
            text_block("Starting with the cheapest check on sqli-search."),
            tool_use_block("t1", "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"}),
        ]),
        response([
            text_block("Confirm found nothing; escalating to deep on the same target."),
            tool_use_block("t2", "run_sqlmap", {"target_id": "sqli-search", "preset": "deep"}),
        ]),
        response([
            text_block("Deep confirmed the injection. Stopping here."),
        ]),
    ])

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
    )

    assert len(result["calls"]) == 2
    assert result["calls"][0]["input"]["preset"] == "confirm"
    assert result["calls"][0]["result"]["status"] == "completed"
    assert result["calls"][0]["result"]["findings"] == []
    assert result["calls"][1]["input"]["preset"] == "deep"
    assert len(result["calls"][1]["result"]["findings"]) == 1
    assert "Deep confirmed" in result["final_text"]


def test_rejects_disallowed_target(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    fake_client = FakeClient([
        response([
            text_block("Trying an out-of-scope target."),
            tool_use_block("t1", "run_sqlmap", {"target_id": "upload", "preset": "confirm"}),
        ]),
        response([text_block("Stopping.")]),
    ])

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
    )

    assert result["calls"][0]["result"]["error"].startswith("target not allowed")


def test_stops_at_tool_call_budget(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    scripted = [
        response([
            text_block(f"Call number {i}"),
            tool_use_block(f"t{i}", "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"}),
        ])
        for i in range(5)
    ]
    scripted.append(response([text_block("Done.")]))
    fake_client = FakeClient(scripted)

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
        max_tool_calls=2,
    )

    assert len(result["calls"]) == 2
