"""The Scanning Agent's own tool-calling turn.

Section 9.7 describes scanning_turn() as a thin wrapper around a
SHARED run_agent_turn() living in controller/agent_loop.py (Section
6.2), with every tool call routed through controller/execute.py
(Section 5) -- both R4's files, neither built yet. Until they exist,
this module stands in for both: run_scanning_turn() below mirrors
Section 6.2's loop shape (and Section 5's execute() error handling) on
its own, scoped to just the Scanning Agent's four tools plus
get_state_summary. Once controller/agent_loop.py and execute.py land,
this should collapse into the thin wrapper the doc actually specifies.
"""

import json
import os
from pathlib import Path

from anthropic import Anthropic, APIError
from dotenv import load_dotenv

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.sqlmap_wrapper import run_sqlmap
from agents.scanning.dalfox_wrapper import run_dalfox
from agents.scanning.fuxploider_wrapper import run_fuxploider
from agents.scanning.browser_check import run_browser_check
from agents.scanning.tools import (
    SCANNING_TOOLS,
    SQLI_TARGETS,
    SQLMAP_PRESETS,
    DALFOX_TARGETS,
    DALFOX_PRESETS,
    UPLOAD_TARGETS,
    FUXPLOIDER_PRESETS,
    BROWSER_TARGETS,
    PAYLOAD_IDS,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Section 3.1: limits.max_steps_per_scan_call / .max_llm_calls_per_turn.
# config/settings.json doesn't exist yet (R4's shared-config file), so
# these are hardcoded to the doc's own documented values (8 / 12).
MAX_STEPS_PER_SCAN_CALL = 8
MAX_LLM_CALLS_PER_TURN = 12

# limits.max_scans -- a whole-run budget. Without controller/state.py's
# cross-turn counters, this can only be approximated turn-locally (see
# _state_summary below) -- a real, documented limitation, not a guess
# dressed up as the real thing.
MAX_SCANS = 60

SYSTEM_PROMPT = """\
You are the Scanning Agent for a university software security lab.
You test a deliberately vulnerable training app (OWASP Juice Shop)
that the team runs locally. You may only act on the catalog targets
you are given for this turn, and only with the tools made available
to you.

For each tool call, first give one sentence of reasoning that cites
what you have seen so far in this turn. Call exactly one tool per
reply.

Adaptation rule: if a tool finds nothing on a target you still
suspect, try a deeper preset (or a different payload, for the browser
check) on the SAME target before moving on. Do not repeat an
identical call that already ran. If you are unsure how much budget
you have left, call get_state_summary.

When every target in your focus has a confirmed result, or you have
tried all presets available to you on it, stop calling tools and
reply DONE with a short summary of what you found.
"""


def _state_summary(focus, instance, calls):
    """Section 3.2's summary_for(), scanning branch:
    { focus + instance, catalog entries in focus,
      scans so far on these targets (tool, preset, outcome),
      scans left }.

    Turn-local only -- see the MAX_SCANS comment above.
    """
    scans_so_far = [
        {
            "tool": call["tool"],
            "target_id": call["input"].get("target_id"),
            "preset": call["input"].get("preset", call["input"].get("payload_id")),
            "outcome": call["result"].get("outcome"),
        }
        for call in calls
        if "outcome" in call["result"]
    ]

    return {
        "focus": focus,
        "instance": instance,
        "catalog": {
            target_id: TARGET_CATALOG[target_id]
            for target_id in focus
            if target_id in TARGET_CATALOG
        },
        "scans_so_far": scans_so_far,
        "scans_left": max(0, MAX_SCANS - len(scans_so_far)),
    }


def _tool_result_block(tool_use_id, summary):
    return {
        "role": "user",
        "content": [
            {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "content": json.dumps(summary),
                "is_error": "error" in summary,
            }
        ],
    }


def _assistant_block(response):
    content = []
    for block in response.content:
        if block.type == "text":
            content.append({"type": "text", "text": block.text})
        elif block.type == "tool_use":
            content.append({
                "type": "tool_use",
                "id": block.id,
                "name": block.name,
                "input": block.input,
            })
    return {"role": "assistant", "content": content}


def _execute_tool(name, tool_input, instance, raw_root, step, focus=None, calls=None):
    """The one gate every tool call passes through in this turn --
    this turn's local stand-in for controller/execute's TRY/ON
    timeout/ON exception handling (Section 5), which belongs to the
    shared controller, not the Scanning Agent.
    """
    target_id = tool_input.get("target_id")

    try:
        if name == "run_sqlmap":
            preset = tool_input.get("preset")
            if target_id not in SQLI_TARGETS:
                return {"error": f"target not allowed for run_sqlmap: {target_id}"}
            if preset not in SQLMAP_PRESETS:
                return {"error": f"unknown preset: {preset}"}
            raw_dir = raw_root / f"S-{step:03d}"
            raw_dir.mkdir(parents=True, exist_ok=False)
            summary = run_sqlmap(target_id, preset, instance, raw_dir)
            return {"tool": "sqlmap", "target_id": target_id, "preset": preset, **summary}

        if name == "run_dalfox":
            preset = tool_input.get("preset")
            if target_id not in DALFOX_TARGETS:
                return {"error": f"target not allowed for run_dalfox: {target_id}"}
            if preset not in DALFOX_PRESETS:
                return {"error": f"unknown preset: {preset}"}
            run_id = f"D-{step:03d}"
            summary = run_dalfox(target_id, preset, instance, run_id)
            return {"tool": "dalfox", "target_id": target_id, "preset": preset, **summary}

        if name == "run_fuxploider":
            preset = tool_input.get("preset")
            if target_id not in UPLOAD_TARGETS:
                return {"error": f"target not allowed for run_fuxploider: {target_id}"}
            if preset not in FUXPLOIDER_PRESETS:
                return {"error": f"unknown preset: {preset}"}
            summary = run_fuxploider(target_id, preset, instance)
            return {"tool": "fuxploider", "target_id": target_id, "preset": preset, **summary}

        if name == "browser_xss_check":
            payload_id = tool_input.get("payload_id")
            if target_id not in BROWSER_TARGETS:
                return {"error": f"target not allowed for browser_xss_check: {target_id}"}
            if payload_id not in PAYLOAD_IDS:
                return {"error": f"unknown payload_id: {payload_id}"}
            summary = run_browser_check(target_id, payload_id, instance)
            return {"tool": "browser_check", "target_id": target_id, **summary}

        if name == "get_state_summary":
            return _state_summary(focus or [], instance, calls or [])

        return {"error": f"unknown tool: {name}"}

    except Exception as exc:
        return {"tool": name, "target_id": target_id, "error": str(exc)}


def run_scanning_turn(
    focus,
    instance,
    raw_root,
    client=None,
    max_tool_calls=MAX_STEPS_PER_SCAN_CALL,
    max_llm_calls=MAX_LLM_CALLS_PER_TURN,
):
    """Run one Scanning Agent turn over the given catalog targets.

    focus: list of target_ids to scan this turn (e.g. ["sqli-search"]).
    instance: "original" or "patched".
    raw_root: Path; each tool call's raw output goes under here.
    client: injected Anthropic client for tests; real one built if None.
    Returns {"calls": [...], "final_text": str}.
    """
    if client is None:
        load_dotenv(PROJECT_ROOT / ".env")
        model = os.getenv("DEV_MODEL")
        if not model:
            raise ValueError("DEV_MODEL is not configured")
        client = Anthropic(timeout=120.0, max_retries=1)
    else:
        model = os.getenv("DEV_MODEL", "test-model")

    raw_root = Path(raw_root)
    raw_root.mkdir(parents=True, exist_ok=True)

    calls = []

    task = (
        f"Scan these targets on the {instance} app: {focus}. Before "
        "each tool call, give a one-sentence reason. Call one tool "
        "per reply. When each target has a result or two failed "
        "attempts, reply DONE with a short summary."
    )
    status = json.dumps(_state_summary(focus, instance, calls), indent=2)
    messages = [{"role": "user", "content": f"{task}\n\nSTATUS:\n{status}"}]

    step = 0
    llm_calls = 0

    while True:
        llm_calls += 1
        if llm_calls > max_llm_calls:
            return {"calls": calls, "final_text": "turn did not finish (llm call budget)"}

        try:
            response = client.messages.create(
                model=model,
                max_tokens=1024,
                system=SYSTEM_PROMPT,
                tools=SCANNING_TOOLS,
                messages=messages,
            )
        except APIError as exc:
            return {"calls": calls, "final_text": f"LLM API error: {exc}"}

        messages.append(_assistant_block(response))

        tool_uses = [b for b in response.content if b.type == "tool_use"]
        reason_blocks = [b.text for b in response.content if b.type == "text" and b.text.strip()]
        reason = reason_blocks[0] if reason_blocks else ""

        if not tool_uses:
            if getattr(response, "stop_reason", None) == "max_tokens":
                # Section 6.2: cut off at the output limit with nothing
                # usable yet -- ask for brevity and keep going, rather
                # than treating a truncated ramble as the final answer.
                messages.append({
                    "role": "user",
                    "content": "Your reply was cut off. Be shorter.",
                })
                continue
            return {"calls": calls, "final_text": reason or "(no summary given)"}

        first_call, *rest = tool_uses
        tool_result_messages = []

        if step >= max_tool_calls:
            summary = {"error": "tool budget used up — give your final answer"}
        else:
            step += 1
            summary = _execute_tool(
                first_call.name, first_call.input, instance, raw_root, step,
                focus=focus, calls=calls,
            )
            calls.append({
                "tool": first_call.name,
                "input": first_call.input,
                "reason": reason,
                "result": summary,
            })

        tool_result_messages.append(_tool_result_block(first_call.id, summary))

        for extra in rest:
            tool_result_messages.append(
                _tool_result_block(extra.id, {"error": "one tool per reply — not run"})
            )

        for msg in tool_result_messages:
            messages.append(msg)
