from anthropic.types import TextBlock, ThinkingBlock, ToolUseBlock

from agents.orchestrator import llm
from agents.scanning.turn import MAX_TOKENS, _assistant_block


def test_fallback_only_for_models_that_accept_it():
    assert llm.fallback_kwargs("claude-opus-5-5")["betas"] == [llm.FALLBACK_BETA]
    assert llm.fallback_kwargs("claude-sonnet-5-5")["extra_body"] == {"fallbacks": "default"}
    assert llm.fallback_kwargs("claude-haiku-5-5") == {}
    assert llm.fallback_kwargs("claude-opus-4-8") == {}
    assert llm.fallback_kwargs_plain("claude-opus-5-5")["extra_headers"] == {
        "anthropic-beta": llm.FALLBACK_BETA}


def test_scanning_turn_passes_thinking_blocks_back_unchanged():
    class R:
        content = [ThinkingBlock(type="thinking", thinking="", signature="sig123"),
                   TextBlock(type="text", text="Run sqlmap first."),
                   ToolUseBlock(type="tool_use", id="tu1", name="run_sqlmap",
                                input={"target_id": "sqli-login", "preset": "confirm"})]
    msg = _assistant_block(R)
    assert [b["type"] for b in msg["content"]] == ["thinking", "text", "tool_use"]
    assert msg["content"][0]["signature"] == "sig123"


def test_scanning_turn_leaves_room_for_thinking():
    assert MAX_TOKENS >= 8000
