"""The Scanning Agent's own tool-calling turn.

Section 9.7 describes scanning_turn() as a thin wrapper around a
SHARED run_agent_turn() living in controller/agent_loop.py (Section
6.2), with every tool call routed through controller/execute.py
(Section 5), and start_scan/finish_scan (also Section 9.7) recording
each scan against controller/state.py's shared state.scans. None of
those three controller files exist yet (confirmed: orchestrator's own
branch doesn't have them either -- see agents/orchestrator/* instead).
Until they exist, this module stands in for all of it: run_scanning_turn
mirrors Section 6.2's loop shape, _execute_tool mirrors Section 5's
execute() error handling, and start_scan/finish_scan/_new_state mirror
Section 9.7/3.2's state-tracking. Sections 9.7 and 14.3 both show the
real scanning_turn(state, focus, instance) taking ONE shared state
object, built once per run and reused across many calls -- so
run_scanning_turn below accepts an optional external `state` for the
same purpose: scan ids then keep incrementing across calls instead of
resetting to S-001 each time. A fresh, turn-local state is still built
when none is passed, so existing single-call callers are unaffected.
"""

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from anthropic import Anthropic, APIError
from dotenv import load_dotenv

from agents.orchestrator.llm import fallback_kwargs_plain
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

# Section 8: "GIT [...] means RUN git inside work/juice-shop" -- the
# patched working copy scripts/make_work_copy.sh builds. R3/R4 own that
# script; it may not exist yet on a given machine, so _current_build()
# below must never crash a real scan over this being absent.
WORK_JUICE_SHOP_DIR = PROJECT_ROOT / "work" / "juice-shop"

# Section 3.1: limits.max_steps_per_scan_call / .max_llm_calls_per_turn.
# config/settings.json doesn't exist yet (R4's shared-config file), so
# these are hardcoded to the doc's own documented values (8 / 12).
MAX_STEPS_PER_SCAN_CALL = 8
MAX_LLM_CALLS_PER_TURN = 12

# limits.max_scans -- a whole-run budget. controller/state.py's new_state()
# (merged into dev via PR #9, after this module was written) now populates
# state["limits"]["max_scans"] from the real config/settings.json -- see
# _max_scans() below. MAX_SCANS stays as the default for this module's own
# turn-local _new_state(), which has no "limits" key.
MAX_SCANS = 60

# Output tokens per reply, thinking included.
MAX_TOKENS = 8000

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


def _max_scans(state):
    """Section 3.1's limits.max_scans. Reads state["limits"]["max_scans"]
    when running under the real controller (controller/state.py's
    new_state() populates this from config/settings.json); falls back to
    this module's MAX_SCANS default when state has no "limits" key, which
    is true of this module's own turn-local _new_state().
    """
    return state.get("limits", {}).get("max_scans", MAX_SCANS)


def _new_state():
    """A turn-local stand-in for controller/state.py's shared state
    object (Section 3.2) -- only the two fields start_scan/finish_scan/
    get_state_summary actually touch.
    """
    return {"scans": [], "counters": {"scans": 0}}


def _current_build(instance):
    """Section 9.7: scan.build records what the scan actually ran
    against -- the patched working copy's commit, or the literal
    string "original" for the baseline instance that's never patched.
    Section 11.2's readiness check later gates coverage on
    "every target has a scan with build = build", so this has to be a
    real, stable value, not a placeholder -- but work/juice-shop
    (R3/R4's own script output) may not exist yet on a given machine,
    so this must never raise.
    """
    if instance != "patched":
        return "original"
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=WORK_JUICE_SHOP_DIR,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return "unknown"


def start_scan(state, tool, target_id, preset_or_payload_id, instance, reason, raw_root):
    """Section 9.7: record a scan before running it. One shared
    sequential id counter across every tool (a sqlmap scan can be
    S-001 and the very next scan, even if it's dalfox, is S-002) --
    not a separate counter per tool.
    """
    scan_id = f"S-{len(state['scans']) + 1:03d}"
    raw_dir = raw_root / scan_id
    raw_dir.mkdir(parents=True, exist_ok=False)
    scan = {
        "id": scan_id,
        "tool": tool,
        "target_id": target_id,
        "preset_or_payload_id": preset_or_payload_id,
        "instance": instance,
        "build": _current_build(instance),
        "reason": reason,
        "started_at": datetime.now(timezone.utc),
        "raw_dir": raw_dir,
        "raw_root": raw_root,
    }
    state["counters"]["scans"] += 1
    state["scans"].append(scan)
    return scan


def finish_scan(scan, summary):
    """Section 9.7: record the result after running a scan, and log it
    to a local JSONL file -- our stand-in for controller/log.py's
    shared log_event() (Section 3.3's 'scan' row), which doesn't exist
    yet.

    Returns `summary` unchanged (the flat per-tool shape from Section
    9.2-9.5), not the doc's literal {summary, raw} wrapper -- that
    unwrapping is run_agent_turn's job (Section 6.2: "APPEND tool_result
    ... r.summary ... // the agent sees the summary, never raw output"),
    and since this turn.py plays both execute()'s and run_agent_turn's
    role for now, collapsing the two here is a faithful simplification,
    not a shortcut around the real contract.
    """
    scan["summary"] = summary
    scan["outcome"] = summary.get("outcome")
    scan["duration_s"] = (datetime.now(timezone.utc) - scan["started_at"]).total_seconds()

    log_line = {
        "id": scan["id"],
        "tool": scan["tool"],
        "target_id": scan["target_id"],
        "preset": scan["preset_or_payload_id"],
        "instance": scan["instance"],
        "build": scan["build"],
        "outcome": scan["outcome"],
        "duration_s": scan["duration_s"],
        "reason": scan["reason"],
    }
    with (scan["raw_root"] / "scans.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(log_line) + "\n")

    return summary


def _state_summary(focus, instance, state):
    """Section 3.2's summary_for(), scanning branch:
    { focus + instance, catalog entries in focus,
      scans so far on these targets (tool, preset, outcome),
      scans left }. Turn-local only -- see _new_state()'s docstring.
    """
    scans_so_far = [
        {
            "tool": scan["tool"],
            "target_id": scan["target_id"],
            "preset": scan["preset_or_payload_id"],
            "outcome": scan.get("outcome"),
        }
        for scan in state["scans"]
        # Only this instance's own scan history: a scan on :3000
        # (original) says nothing about whether this target has been
        # checked on :3001 (patched) yet. Mixing instances here made
        # the model think a target already covered on one instance
        # was covered on both, so it silently skipped re-scanning it
        # on the other -- the whole point of having two instances.
        if scan.get("instance") == instance and "outcome" in scan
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
        "scans_left": max(0, _max_scans(state) - state["counters"]["scans"]),
    }


def _tool_result_content_block(tool_use_id, summary):
    """One content block for one tool call's result. Section 6.2:
    multiple of these (one per request in a single reply) get combined
    into ONE user message -- see run_scanning_turn's main loop. This
    used to build a whole separate user message per call, which would
    have sent multiple consecutive user-role messages to the API if the
    model ever returned more than one tool_use in a single reply.
    """
    return {
        "type": "tool_result",
        "tool_use_id": tool_use_id,
        "content": json.dumps(summary),
        "is_error": "error" in summary,
    }


def _assistant_block(response):
    """The assistant turn as sent back next request. Real SDK blocks are passed
    back whole (thinking blocks must be returned unchanged, or the API may
    reject the next request); plain test doubles keep the old text/tool_use path.
    """
    content = []
    for block in response.content:
        if hasattr(block, "model_dump"):
            content.append(block.model_dump(mode="json", exclude_none=True))
        elif block.type == "text":
            content.append({"type": "text", "text": block.text})
        elif block.type == "tool_use":
            content.append({
                "type": "tool_use",
                "id": block.id,
                "name": block.name,
                "input": block.input,
            })
    return {"role": "assistant", "content": content}


def _execute_tool(name, tool_input, state, instance, raw_root, reason, focus):
    """The one gate every tool call passes through in this turn -- this
    turn's local stand-in for controller/execute's TRY/ON timeout/ON
    exception handling (Section 5), plus each wrapper's own
    start_scan/finish_scan call (Section 9.7). A validation failure
    (bad target/preset, or the whole-run scan budget from Section 5/
    3.1's limits.max_scans) never reaches start_scan, matching
    execute()'s own REFUSE-before-running semantics -- it never
    consumes a scan id. If the wrapper itself raises, the scan stays
    started-but-unfinished (no outcome/duration recorded), mirroring
    the doc's own ordering (start_scan runs before the part of the
    wrapper that can fail).
    """
    target_id = tool_input.get("target_id")

    if name == "run_sqlmap":
        preset = tool_input.get("preset")
        if target_id not in SQLI_TARGETS:
            return {"error": f"target not allowed for run_sqlmap: {target_id}"}
        if preset not in SQLMAP_PRESETS:
            return {"error": f"unknown preset: {preset}"}
        if state["counters"]["scans"] >= _max_scans(state):
            return {"error": "scan budget used up"}
        scan = start_scan(state, "sqlmap", target_id, preset, instance, reason, raw_root)
        try:
            summary = run_sqlmap(target_id, preset, instance, scan["raw_dir"])
        except Exception as exc:
            return {"tool": name, "target_id": target_id, "error": str(exc)}
        result = finish_scan(scan, summary)
        return {"tool": "sqlmap", "target_id": target_id, "preset": preset, **result}

    if name == "run_dalfox":
        preset = tool_input.get("preset")
        if target_id not in DALFOX_TARGETS:
            return {"error": f"target not allowed for run_dalfox: {target_id}"}
        if preset not in DALFOX_PRESETS:
            return {"error": f"unknown preset: {preset}"}
        if state["counters"]["scans"] >= _max_scans(state):
            return {"error": "scan budget used up"}
        scan = start_scan(state, "dalfox", target_id, preset, instance, reason, raw_root)
        try:
            # Dalfox is installed via snap; strict confinement forces its
            # own -o output into DALFOX_OUTPUT_ROOT (home dir), not
            # scan.raw_dir/out.json as Section 9.3 literally shows -- a
            # verified, real constraint (see dalfox_wrapper.py), not a
            # guess. scan["id"] is still used as the run_id so the two
            # stay traceable to each other.
            summary = run_dalfox(target_id, preset, instance, scan["id"], raw_dir=scan["raw_dir"])
        except Exception as exc:
            return {"tool": name, "target_id": target_id, "error": str(exc)}
        result = finish_scan(scan, summary)
        return {"tool": "dalfox", "target_id": target_id, "preset": preset, **result}

    if name == "run_fuxploider":
        preset = tool_input.get("preset")
        if target_id not in UPLOAD_TARGETS:
            return {"error": f"target not allowed for run_fuxploider: {target_id}"}
        if preset not in FUXPLOIDER_PRESETS:
            return {"error": f"unknown preset: {preset}"}
        if state["counters"]["scans"] >= _max_scans(state):
            return {"error": "scan budget used up"}
        scan = start_scan(state, "fuxploider", target_id, preset, instance, reason, raw_root)
        try:
            summary = run_fuxploider(target_id, preset, instance, raw_dir=scan["raw_dir"])
        except Exception as exc:
            return {"tool": name, "target_id": target_id, "error": str(exc)}
        result = finish_scan(scan, summary)
        return {"tool": "fuxploider", "target_id": target_id, "preset": preset, **result}

    if name == "browser_xss_check":
        payload_id = tool_input.get("payload_id")
        if target_id not in BROWSER_TARGETS:
            return {"error": f"target not allowed for browser_xss_check: {target_id}"}
        if payload_id not in PAYLOAD_IDS:
            return {"error": f"unknown payload_id: {payload_id}"}
        if state["counters"]["scans"] >= _max_scans(state):
            return {"error": "scan budget used up"}
        scan = start_scan(state, "browser_check", target_id, payload_id, instance, reason, raw_root)
        try:
            summary = run_browser_check(target_id, payload_id, instance, raw_dir=scan["raw_dir"])
        except Exception as exc:
            return {"tool": name, "target_id": target_id, "error": str(exc)}
        result = finish_scan(scan, summary)
        return {"tool": "browser_check", "target_id": target_id, **result}

    if name == "get_state_summary":
        return _state_summary(focus or [], instance, state)

    return {"error": f"unknown tool: {name}"}


def run_scanning_turn(
    focus,
    instance,
    raw_root,
    state=None,
    client=None,
    max_tool_calls=MAX_STEPS_PER_SCAN_CALL,
    max_llm_calls=MAX_LLM_CALLS_PER_TURN,
):
    """Run one Scanning Agent turn over the given catalog targets.

    focus: list of target_ids to scan this turn (e.g. ["sqli-search"]).
    instance: "original" or "patched".
    raw_root: Path; each scan's raw output goes under here (by scan id).
    state: optional shared state dict (Section 9.7/14.3's
        scanning_turn(state, focus, instance)) -- pass the SAME object
        across multiple calls in one run so scan ids keep incrementing
        instead of resetting. A fresh, turn-local one is built if
        omitted, matching this function's previous single-call-only
        behavior.
    client: injected Anthropic client for tests; real one built if None.
    Returns {"calls": [...], "final_text": str, "usage": [{model, input_tokens, output_tokens}]}.
    """
    if client is None:
        load_dotenv(PROJECT_ROOT / ".env")
        model = os.getenv("DEV_MODEL")
        if not model:
            raise ValueError("DEV_MODEL is not configured")
        client = Anthropic(timeout=300.0, max_retries=2)  # replies up to MAX_TOKENS
    else:
        model = os.getenv("DEV_MODEL", "test-model")

    raw_root = Path(raw_root)
    raw_root.mkdir(parents=True, exist_ok=True)

    if state is None:
        state = _new_state()
    calls = []

    task = (
        f"Scan these targets on the {instance} app: {focus}. Before "
        "each tool call, give a one-sentence reason. Call one tool "
        "per reply. When each target has a result or two failed "
        "attempts, reply DONE with a short summary."
    )
    status = json.dumps(_state_summary(focus, instance, state), indent=2)
    messages = [{"role": "user", "content": f"{task}\n\nSTATUS:\n{status}"}]

    step = 0
    llm_calls = 0
    usage = []

    while True:
        llm_calls += 1
        if llm_calls > max_llm_calls:
            return {"calls": calls, "final_text": "turn did not finish (llm call budget)", "usage": usage}

        try:
            response = client.messages.create(
                model=model,
                # thinking counts toward max_tokens on current models; 1024
                # could be used up before the model reaches its tool call
                max_tokens=MAX_TOKENS,
                system=SYSTEM_PROMPT,
                tools=SCANNING_TOOLS,
                messages=messages,
                **fallback_kwargs_plain(model),
            )
        except APIError as exc:
            return {"calls": calls, "final_text": f"LLM API error: {exc}", "usage": usage}

        u = getattr(response, "usage", None)
        usage.append({"model": getattr(response, "model", model),
                      "input_tokens": getattr(u, "input_tokens", 0) or 0,
                      "output_tokens": getattr(u, "output_tokens", 0) or 0})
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
            return {"calls": calls, "final_text": reason or "(no summary given)", "usage": usage}

        first_call, *rest = tool_uses

        if step >= max_tool_calls:
            summary = {"error": "tool budget used up — give your final answer"}
        else:
            step += 1
            summary = _execute_tool(
                first_call.name, first_call.input, state, instance, raw_root, reason, focus,
            )
            calls.append({
                "tool": first_call.name,
                "input": first_call.input,
                "reason": reason,
                "result": summary,
            })

        # Section 6.2: "APPEND one user message with all results to
        # messages" -- every request in this reply gets its own
        # tool_result content block, but they all land in ONE user
        # message, not one message per call.
        content_blocks = [_tool_result_content_block(first_call.id, summary)]
        for extra in rest:
            content_blocks.append(
                _tool_result_content_block(extra.id, {"error": "one tool per reply — not run"})
            )
        messages.append({"role": "user", "content": content_blocks})
