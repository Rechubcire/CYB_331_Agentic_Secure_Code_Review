"""The Scanning Agent's own tool-calling turn.

This is the agentic piece: given a focus (which targets to look at) and
an instance, the LLM chooses which tool to call next, on which target,
with which preset -- based on what earlier calls in the same turn
returned. One tool call per model reply. The turn ends when the model
replies with no tool call, or when max_tool_calls is reached.
"""

import json
import os
from pathlib import Path

from anthropic import Anthropic, APIError
from dotenv import load_dotenv

from agents.scanning.scanner import process_scan_output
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
identical call that already ran.

When every target in your focus has a confirmed result, or you have
tried all presets available to you on it, stop calling tools and
reply with a short plain-text summary of what you found instead.
"""


def _tool_result_block(tool_use_id, summary):
    return {
        "role": "user",
        "content": [
            {
                "type": "tool_result",
                "tool_use_id": tool_use_id,
                "content": json.dumps(summary),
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


def _cli_tool_summary(result, target_id, preset):
    """Shared tail for the three subprocess-backed tools (sqlmap,
    dalfox, fuxploider), which all return a ToolResult carrying raw
    stdout/stderr that process_scan_output re-parses into findings.
    """
    outcome = process_scan_output(
        tool=result.tool,
        stdout=result.stdout,
        stderr=result.stderr,
        return_code=result.return_code,
    )
    return {
        "tool": result.tool,
        "target_id": target_id,
        "preset": preset,
        "status": outcome.status,
        "findings": outcome.findings,
    }


def _execute_tool(name, tool_input, instance, raw_root, step):
    """The one gate every tool call passes through in this turn."""
    target_id = tool_input.get("target_id")

    if name == "run_sqlmap":
        preset = tool_input.get("preset")
        if target_id not in SQLI_TARGETS:
            return {"error": f"target not allowed for run_sqlmap: {target_id}"}
        if preset not in SQLMAP_PRESETS:
            return {"error": f"unknown preset: {preset}"}

        raw_dir = raw_root / f"S-{step:03d}"
        raw_dir.mkdir(parents=True, exist_ok=False)

        result = run_sqlmap(target_id, preset, instance, raw_dir)
        return _cli_tool_summary(result, target_id, preset)

    if name == "run_dalfox":
        preset = tool_input.get("preset")
        if target_id not in DALFOX_TARGETS:
            return {"error": f"target not allowed for run_dalfox: {target_id}"}
        if preset not in DALFOX_PRESETS:
            return {"error": f"unknown preset: {preset}"}

        run_id = f"D-{step:03d}"
        result = run_dalfox(target_id, preset, instance, run_id)
        return _cli_tool_summary(result, target_id, preset)

    if name == "run_fuxploider":
        preset = tool_input.get("preset")
        if target_id not in UPLOAD_TARGETS:
            return {"error": f"target not allowed for run_fuxploider: {target_id}"}
        if preset not in FUXPLOIDER_PRESETS:
            return {"error": f"unknown preset: {preset}"}

        result = run_fuxploider(target_id, preset, instance)
        return _cli_tool_summary(result, target_id, preset)

    if name == "run_browser_check":
        payload_id = tool_input.get("payload_id")
        if target_id not in BROWSER_TARGETS:
            return {"error": f"target not allowed for run_browser_check: {target_id}"}
        if payload_id not in PAYLOAD_IDS:
            return {"error": f"unknown payload_id: {payload_id}"}

        try:
            check = run_browser_check(target_id, payload_id, instance)
        except Exception as exc:
            return {
                "tool": "browser_check",
                "target_id": target_id,
                "payload_id": payload_id,
                "status": "failed",
                "findings": [],
                "error": str(exc),
            }

        findings = (
            [{
                "vulnerability": "XSS payload executed in browser",
                "payload_id": payload_id,
            }]
            if check["fired"] else []
        )
        return {
            "tool": "browser_check",
            "target_id": target_id,
            "payload_id": payload_id,
            "status": "completed",
            "findings": findings,
        }

    return {"error": f"unknown tool: {name}"}


def run_scanning_turn(
    focus,
    instance,
    raw_root,
    client=None,
    max_tool_calls=6,
    max_llm_calls=10,
):
    """Run one Scanning Agent turn over the given catalog targets.

    focus: list of target_ids to scan this turn (e.g. ["sqli-search"]).
    instance: "original" or "patched".
    raw_root: Path; each tool call's raw sqlmap output goes under here.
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

    task = (
        f"Scan these targets on the {instance} app: {focus}. "
        "Give one sentence of reasoning, then call one tool."
    )
    messages = [{"role": "user", "content": task}]

    calls = []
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
            return {"calls": calls, "final_text": reason or "(no summary given)"}

        first_call, *rest = tool_uses
        tool_result_messages = []

        if step >= max_tool_calls:
            summary = {"error": "tool budget used up — give your final answer"}
        else:
            step += 1
            summary = _execute_tool(
                first_call.name, first_call.input, instance, raw_root, step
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
