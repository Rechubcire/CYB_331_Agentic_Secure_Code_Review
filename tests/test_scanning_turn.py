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


from unittest.mock import MagicMock


def _text_block(text):
    block = MagicMock()
    block.type = "text"
    block.text = text
    return block


def _tool_use_block(id_, name, tool_input):
    block = MagicMock()
    block.type = "tool_use"
    block.id = id_
    block.name = name
    block.input = tool_input
    return block


def test_multiple_tool_calls_in_one_reply_combine_into_one_user_message(tmp_path):
    """Section 6.2: 'APPEND one user message with all results to
    messages' -- if the model ever ignores one_tool_per_reply and
    returns two tool_use blocks in a single response, both results
    must land in ONE combined user message, not two separate ones.
    """
    from agents.scanning.turn import run_scanning_turn

    first_response = MagicMock(stop_reason="tool_use")
    first_response.content = [
        _text_block("checking two things at once"),
        _tool_use_block("call_1", "get_state_summary", {}),
        _tool_use_block("call_2", "get_state_summary", {}),
    ]

    second_response = MagicMock(stop_reason="end_turn")
    second_response.content = [_text_block("DONE")]

    responses = [first_response, second_response]
    seen_messages = []

    def fake_create(**kwargs):
        seen_messages.append(list(kwargs["messages"]))
        return responses.pop(0)

    client = MagicMock()
    client.messages.create.side_effect = fake_create

    run_scanning_turn(
        focus=["sqli-login"], instance="original", raw_root=tmp_path, client=client,
    )

    messages_at_second_call = seen_messages[1]
    last_user_message = messages_at_second_call[-1]
    assert last_user_message["role"] == "user"
    assert len(last_user_message["content"]) == 2
    assert {b["tool_use_id"] for b in last_user_message["content"]} == {"call_1", "call_2"}
    rejected = next(b for b in last_user_message["content"] if b["tool_use_id"] == "call_2")
    assert "one tool per reply" in rejected["content"]


def test_scan_ids_persist_across_calls_sharing_one_state(monkeypatch, tmp_path):
    """Section 9.7/14.3: scanning_turn(state, focus, instance) takes one
    shared state object meant to live for the whole run, not just one
    call -- so a second call reusing the same state must continue the
    scan id counter (S-003, ...) instead of resetting to S-001. Reusing
    the same raw_root across both calls also proves the fix is load-
    bearing: with the old always-fresh state, the second call's first
    scan would collide on raw_root/S-001, which already exists.
    """
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    shared_state = turn_module._new_state()

    first_client = FakeClient([
        response([
            text_block("Checking sqli-search."),
            tool_use_block("t1", "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"}),
        ]),
        response([
            text_block("Escalating."),
            tool_use_block("t2", "run_sqlmap", {"target_id": "sqli-search", "preset": "deep"}),
        ]),
        response([text_block("Done with sqli-search.")]),
    ])

    first_result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        state=shared_state,
        client=first_client,
    )

    assert [c["result"]["tool"] for c in first_result["calls"]] == ["sqlmap", "sqlmap"]
    assert [s["id"] for s in shared_state["scans"]] == ["S-001", "S-002"]

    second_client = FakeClient([
        response([
            text_block("Checking sqli-login too."),
            tool_use_block("t3", "run_sqlmap", {"target_id": "sqli-login", "preset": "confirm"}),
        ]),
        response([text_block("Done with sqli-login.")]),
    ])

    run_scanning_turn(
        focus=["sqli-login"],
        instance="original",
        raw_root=tmp_path,
        state=shared_state,
        client=second_client,
    )

    assert len(shared_state["scans"]) == 3
    assert shared_state["scans"][-1]["id"] == "S-003"


def test_scan_budget_refuses_before_running_when_counters_at_max(monkeypatch, tmp_path):
    """Section 5's execute(): 'IF tool is a scanner AND counters.scans
    >= limits.max_scans: REFUSE "scan budget used up"' -- a whole-run
    ceiling (Section 3.1: limits.max_scans = 60), separate from the
    per-turn tool-call budget, and listed by name in Section 19's test
    table ("execute(): wrong agent, bad args, scan budget, no attempts
    left"). Must refuse BEFORE start_scan, so no scan id is consumed.
    """
    monkeypatch.setattr(turn_module, "run_sqlmap", fake_run_sqlmap)

    shared_state = turn_module._new_state()
    shared_state["counters"]["scans"] = turn_module.MAX_SCANS

    fake_client = FakeClient([
        response([
            text_block("Trying one more scan."),
            tool_use_block("t1", "run_sqlmap", {"target_id": "sqli-search", "preset": "confirm"}),
        ]),
        response([text_block("Stopping.")]),
    ])

    result = run_scanning_turn(
        focus=["sqli-search"],
        instance="original",
        raw_root=tmp_path,
        state=shared_state,
        client=fake_client,
    )

    assert result["calls"][0]["result"]["error"] == "scan budget used up"
    assert shared_state["scans"] == []




def test_state_summary_excludes_other_instances_scans():
    """A target scanned only on original must not look already-covered
    when the LLM is asked to scan it on patched -- this was the real
    bug: xss-search had 3 scans on :3000 and was never scanned on
    :3001 across a full 14-round run, because this leak made every
    later request for it on patched look redundant.
    """
    state = {
        "scans": [
            {"tool": "dalfox", "target_id": "xss-search", "preset_or_payload_id": "params",
             "instance": "original", "outcome": "none"},
            {"tool": "browser_check", "target_id": "xss-search", "preset_or_payload_id": "iframe-alert",
             "instance": "original", "outcome": "finding"},
        ],
        "counters": {"scans": 2},
    }
    summary = turn_module._state_summary(["xss-search"], "patched", state)
    assert summary["scans_so_far"] == []


def test_state_summary_includes_only_matching_instance_scans():
    state = {
        "scans": [
            {"tool": "dalfox", "target_id": "xss-search", "preset_or_payload_id": "params",
             "instance": "original", "outcome": "none"},
            {"tool": "browser_check", "target_id": "xss-search", "preset_or_payload_id": "iframe-alert",
             "instance": "patched", "outcome": "finding"},
        ],
        "counters": {"scans": 2},
    }
    summary = turn_module._state_summary(["xss-search"], "patched", state)
    assert summary["scans_so_far"] == [
        {"tool": "browser_check", "target_id": "xss-search", "preset": "iframe-alert", "outcome": "finding"},
    ]
