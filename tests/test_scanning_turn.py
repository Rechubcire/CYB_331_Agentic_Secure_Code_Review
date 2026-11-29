from types import SimpleNamespace

import agents.scanning.turn as turn_module
from agents.scanning.turn import run_scanning_turn


class FakeMessages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        snapshot = dict(kwargs)
        snapshot["messages"] = list(kwargs["messages"])  # freeze: messages keeps mutating after this call
        self.calls.append(snapshot)
        return self._responses.pop(0)


class FakeClient:
    def __init__(self, responses):
        self.messages = FakeMessages(responses)


def text_block(text):
    return SimpleNamespace(type="text", text=text)


def tool_use_block(tool_id, name, tool_input):
    return SimpleNamespace(type="tool_use", id=tool_id, name=name, input=tool_input)


def response(blocks, stop_reason="end_turn"):
    return SimpleNamespace(content=blocks, stop_reason=stop_reason)


def fake_run_sqlmap(target_id, preset, instance, raw_dir):
    if preset == "deep":
        return {
            "injectable": [{"parameter": "q", "place": "GET", "techniques": ["boolean-based blind"]}],
            "dbms": "SQLite",
            "tables_count": None,
            "outcome": "finding",
        }
    return {"injectable": [], "dbms": None, "tables_count": None, "outcome": "none"}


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
    assert result["calls"][0]["result"]["outcome"] == "none"
    assert result["calls"][1]["input"]["preset"] == "deep"
    assert result["calls"][1]["result"]["outcome"] == "finding"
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


def test_initial_message_includes_status_block(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    fake_client = FakeClient([
        response([text_block("Nothing to check, stopping immediately.")]),
    ])

    run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
    )

    first_message_content = fake_client.messages.calls[0]["messages"][0]["content"]
    assert "STATUS:" in first_message_content
    assert "sqli-search" in first_message_content


def test_retries_for_brevity_when_cut_off_with_no_tool_call(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    cut_off_response = response(
        [text_block("Rambling on without ever getting to the point " * 20)],
        stop_reason="max_tokens",
    )

    fake_client = FakeClient([
        cut_off_response,
        response([text_block("Okay, done. Nothing found.")]),
    ])

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
    )

    assert len(fake_client.messages.calls) == 2
    second_call_messages = fake_client.messages.calls[1]["messages"]
    assert second_call_messages[-1]["content"] == "Your reply was cut off. Be shorter."
    assert "done" in result["final_text"].lower()


def test_get_state_summary_tool_is_dispatchable_mid_turn(monkeypatch, tmp_path):
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    fake_client = FakeClient([
        response([
            text_block("Let me check my budget first."),
            tool_use_block("t1", "get_state_summary", {}),
        ]),
        response([text_block("Fine, stopping here.")]),
    ])

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        client=fake_client,
    )

    assert result["calls"][0]["tool"] == "get_state_summary"
    assert result["calls"][0]["result"]["focus"] == ["sqli-search"]
