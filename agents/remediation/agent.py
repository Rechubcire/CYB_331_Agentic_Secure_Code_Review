"""The Remediation Agent (design doc Section 12): one tool-calling turn per fix attempt,
and the remediation cycle around it.

    run_remediation_turn(finding, state, attempt, last_failure, client=None, ctx=...)
        a tool loop shaped like agents/scanning/turn.py: one tool call per reply,
        at most max_tool_calls_per_turn tool calls and max_llm_calls_per_turn LLM
        calls, and every tool_use gets exactly one tool_result.

    remediate(finding, state, ctx=..., client=None)
        up to max_fix_attempts attempts (Section 12.5). A fix is merged into
        hardened only when the controller's verify step passes. The agent never
        marks a finding fixed; the controller calls TriageAgent.mark_fixed after
        the merge.
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import anthropic

from agents.orchestrator import llm
from agents.remediation import prompts
from agents.remediation.git_ops import HARDENED, Git, GitError
from agents.remediation.patcher import branch_name, write_patch
from agents.remediation.rebuild import kind_for, needed_kinds, rebuild_patched
from agents.remediation.source import read_source
from agents.remediation.tools import REMEDIATION_TOOLS
from controller import config
from controller.log import EventLog, NullLog

MAX_TOKENS = 8000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _get(obj: Any, name: str, default: Any = None) -> Any:
    return obj.get(name, default) if isinstance(obj, dict) else getattr(obj, name, default)


@dataclass
class RemediationContext:
    """What a remediation turn needs from the controller. `verify(finding)` is
    controller.verify.verify with the run's triage, instances and smoke tester bound."""
    run_id: str
    git: Git
    instances: Any
    verify: Callable[[Any], dict]
    log: EventLog = field(default_factory=NullLog)
    work_dir: Path = field(default_factory=lambda: Path(config.WORK_DIR))
    logs_dir: Path = field(default_factory=lambda: Path(config.LOGS_DIR))
    rebuild: Callable[..., dict] = rebuild_patched
    built_commit: str | None = None   # commit whose build :3001 is running

    def __post_init__(self) -> None:
        if self.built_commit is None:
            try:
                self.built_commit = self.git.rev_parse(HARDENED)
            except (GitError, OSError):  # no work copy yet (e.g. before --fresh builds it)
                self.built_commit = None


def make_context(run_id: str, *, triage: Any, instances: Any, state: dict, smoke: Any,
                 log: EventLog | None = None, git: Git | None = None) -> RemediationContext:
    from controller.verify import verify as controller_verify

    log = log or NullLog()
    raw_root = Path(config.LOGS_DIR) / run_id / "raw"

    def _verify(finding: Any) -> dict:
        return controller_verify(finding, triage=triage, instances=instances, state=state,
                                 raw_root=raw_root, smoke=smoke, log=log)

    return RemediationContext(run_id=run_id, git=git or Git(), instances=instances,
                              verify=_verify, log=log)


# message plumbing

def _block_param(block: Any) -> dict[str, Any]:
    if hasattr(block, "model_dump"):
        return block.model_dump(mode="json", exclude_none=True)
    if block.type == "text":
        return {"type": "text", "text": block.text}
    if block.type == "tool_use":
        return {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
    return {k: v for k, v in vars(block).items()}


def _tool_result(tool_use_id: str, result: dict[str, Any]) -> dict[str, Any]:
    return {"type": "tool_result", "tool_use_id": tool_use_id,
            "content": json.dumps(result, default=str)[:20000], "is_error": "error" in result}


def _current_fix(state: dict, finding_id: str, attempt: int) -> dict | None:
    return next((f for f in state.get("fixes", []) if f.get("finding_id") == finding_id
                 and f.get("attempt") == attempt and f.get("branch")), None)


def _ensure_built(ctx: RemediationContext, fix: dict) -> dict | None:
    """Make :3001 run this fix's build. Returns the failed rebuild result, or None."""
    if ctx.built_commit == fix["commit"]:
        return None
    res = ctx.rebuild(kind_for(needed_kinds(fix["files"])), fix["files"], instances=ctx.instances,
                      log=ctx.log, work_dir=ctx.work_dir)
    if res.get("ok"):
        ctx.built_commit = fix["commit"]
        return None
    ctx.built_commit = None
    return res


def _verify_summary(result: dict) -> dict:
    keys = ("passed", "scanner_clean", "challenge_unsolved", "smoke_ok", "advisory", "details")
    return {k: result.get(k) for k in keys}


def _state_summary(finding: Any, state: dict, attempt: int, last_failure: Any,
                   calls_left: int, ctx: RemediationContext) -> dict:
    fid = _get(finding, "finding_id")
    fix = _current_fix(state, fid, attempt)
    return {"finding": prompts.finding_brief(finding),
            "files": config.target(_get(finding, "target_id")).get("files", []),
            "attempt": attempt, "max_attempts": config.limit("max_fix_attempts"),
            "last_failure": last_failure, "tool_calls_left": calls_left,
            "patch": {k: fix.get(k) for k in ("branch", "files", "commit")} if fix else None,
            "built": bool(fix) and ctx.built_commit == fix.get("commit"),
            "verified": (fix or {}).get("verify") is not None}


def _execute(name: str, args: dict, *, finding: Any, state: dict, attempt: int, last_failure: Any,
             calls_left: int, ctx: RemediationContext) -> dict:
    fid = _get(finding, "finding_id")
    if name == "read_source":
        return read_source(args, ctx.work_dir)
    if name == "write_patch":
        return write_patch(args, state, finding_id=fid, attempt=attempt, git=ctx.git,
                           run_id=ctx.run_id, log=ctx.log, work_dir=ctx.work_dir,
                           logs_dir=ctx.logs_dir)
    if name == "rebuild_patched":
        fix = _current_fix(state, fid, attempt)
        if fix is None:
            return {"error": "no patch yet: call write_patch first"}
        res = ctx.rebuild(args.get("kind", "server"), fix["files"], instances=ctx.instances,
                          log=ctx.log, work_dir=ctx.work_dir)
        ctx.built_commit = fix["commit"] if res.get("ok") else None
        return res
    if name == "request_verify":
        if args.get("finding_id") != fid:
            return {"error": f"this turn is for finding {fid}"}
        fix = _current_fix(state, fid, attempt)
        if fix is None:
            return {"error": "no patch yet: call write_patch first"}
        if fix.get("verify") is not None and fix.get("verified_commit") == fix["commit"]:
            return {"note": "already verified this patch", **_verify_summary(fix["verify"])}
        failed = _ensure_built(ctx, fix)
        if failed:
            return {"error": "the patch does not build, so it cannot be verified",
                    "tail": failed.get("tail", ""), "build_error": failed.get("error")}
        result = ctx.verify(finding)
        fix["verify"], fix["verified_commit"] = result, fix["commit"]
        return _verify_summary(result)
    if name == "get_state_summary":
        return _state_summary(finding, state, attempt, last_failure, calls_left, ctx)
    return {"error": f"unknown tool: {name}"}


def run_remediation_turn(finding: Any, state: dict, attempt: int, last_failure: Any,
                         client: Any = None, *, ctx: RemediationContext | None = None,
                         model: str | None = None) -> dict[str, Any]:
    if ctx is None:
        raise ValueError("run_remediation_turn needs ctx (see make_context)")
    client = client or llm.make_client()
    model = model or llm.model_name()
    max_tool_calls = config.limit("max_tool_calls_per_turn")
    max_llm_calls = config.limit("max_llm_calls_per_turn")
    fid = _get(finding, "finding_id")
    files = config.target(_get(finding, "target_id")).get("files", [])

    task = prompts.task_message(finding, files, attempt, config.limit("max_fix_attempts"),
                                last_failure)
    messages: list[dict] = [{"role": "user", "content": task}]
    turn: dict[str, Any] = {"finding_id": fid, "attempt": attempt, "calls": [], "usage": [],
                            "final_text": "", "llm_calls": 0}
    steps = 0

    while True:
        turn["llm_calls"] += 1
        if turn["llm_calls"] > max_llm_calls:
            turn["final_text"] = "turn did not finish (llm call budget)"
            break
        t0 = time.monotonic()
        try:
            response = client.beta.messages.create(
                model=model, max_tokens=MAX_TOKENS,
                **llm.fallback_kwargs(model),
                system=[{"type": "text", "text": prompts.SYSTEM_PROMPT,
                         "cache_control": {"type": "ephemeral"}}],
                tools=REMEDIATION_TOOLS, messages=messages)
        except anthropic.APIError as exc:
            turn["final_text"] = f"LLM API error: {exc}"
            ctx.log.log_event("error", "remediation", where="llm", message=str(exc))
            break

        usage = getattr(response, "usage", None)
        turn["usage"].append({"model": getattr(response, "model", model),
                              "input_tokens": getattr(usage, "input_tokens", 0),
                              "output_tokens": getattr(usage, "output_tokens", 0)})
        ctx.log.log_event("llm_call", "remediation", model=getattr(response, "model", model),
                          stop_reason=response.stop_reason, finding=fid, attempt=attempt,
                          input_tokens=getattr(usage, "input_tokens", 0),
                          output_tokens=getattr(usage, "output_tokens", 0),
                          seconds=round(time.monotonic() - t0, 2))
        if response.stop_reason == "refusal":
            turn["final_text"] = f"model refused: {getattr(response, 'stop_details', None)}"
            break

        messages.append({"role": "assistant", "content": [_block_param(b) for b in response.content]})
        tool_uses = [b for b in response.content if b.type == "tool_use"]
        texts = [b.text for b in response.content if b.type == "text" and b.text.strip()]
        reason = texts[0] if texts else ""

        if not tool_uses:
            if response.stop_reason == "max_tokens":
                messages.append({"role": "user", "content": "Your reply was cut off. Be shorter."})
                continue
            turn["final_text"] = reason or "(no summary given)"
            break

        first, *rest = tool_uses
        if steps >= max_tool_calls:
            result = {"error": "tool budget used up - give your final answer"}
        else:
            steps += 1
            ctx.log.log_event("tool_request", "remediation", tool=first.name, finding=fid)
            try:
                result = _execute(first.name, dict(first.input or {}), finding=finding,
                                  state=state, attempt=attempt, last_failure=last_failure,
                                  calls_left=max_tool_calls - steps, ctx=ctx)
            except Exception as exc:  # noqa: BLE001 - the agent sees the error, the run goes on
                result = {"error": f"tool failed: {exc}"}
                ctx.log.log_event("error", "remediation", where=first.name, message=str(exc))
            turn["calls"].append({"tool": first.name, "input": first.input, "reason": reason,
                                  "result": result})
        blocks = [_tool_result(first.id, result)]
        blocks += [_tool_result(x.id, {"error": "one tool per reply - not run"}) for x in rest]
        messages.append({"role": "user", "content": blocks})

    turn["fix"] = _current_fix(state, fid, attempt)
    ctx.log.log_event("decision", "remediation", finding=fid, attempt=attempt,
                      final_text=turn["final_text"][:500], patched=turn["fix"] is not None)
    return turn


def _back_to_hardened(ctx: RemediationContext, branch: str | None = None) -> None:
    git = ctx.git
    if git.current_branch() != HARDENED:
        git.discard()
        git.switch(HARDENED)
    if branch:
        git.delete_branch(branch)


def _restore_hardened_build(ctx: RemediationContext, files: list[str]) -> dict | None:
    hardened = ctx.git.rev_parse(HARDENED)
    if ctx.built_commit == hardened:
        return None
    res = ctx.rebuild(kind_for(needed_kinds(files) or {"server"}), files, instances=ctx.instances,
                      log=ctx.log, work_dir=ctx.work_dir)
    ctx.built_commit = hardened if res.get("ok") else None
    return res


def remediate(finding: Any, state: dict, *, ctx: RemediationContext, client: Any = None,
              model: str | None = None) -> dict[str, Any]:
    fid = _get(finding, "finding_id")
    max_attempts = config.limit("max_fix_attempts")
    attempts: list[dict] = []
    last_failure: Any = None
    used = sum(1 for f in state.get("fixes", []) if f.get("finding_id") == fid)

    while used < max_attempts:
        attempt = used + 1
        started = _now()
        turn = run_remediation_turn(finding, state, attempt, last_failure, client, ctx=ctx,
                                    model=model)
        attempts.append({"attempt": attempt, "turn": {k: turn[k] for k in
                                                      ("final_text", "llm_calls", "usage")}})
        fix = turn["fix"]
        used += 1

        if fix is None:
            _back_to_hardened(ctx, branch_name(fid, attempt))
            last_failure = "no patch was written: " + (turn["final_text"] or "")[:1000]
            record = {"finding_id": fid, "attempt": attempt, "branch": None, "files": [],
                      "explanation": None, "verify": None, "status": "failed",
                      "started_at": started, "resolved_at": None, "note": last_failure}
            state.setdefault("fixes", []).append(record)
            attempts[-1]["fix"] = record
            _restore_hardened_build(ctx, [])
            continue

        fix.setdefault("started_at", started)
        result = fix["verify"] if fix.get("verified_commit") == fix["commit"] else None
        if result is None:
            failed = _ensure_built(ctx, fix)
            if failed:
                result = {"passed": False, "details": {"build": failed.get("error"),
                                                       "tail": failed.get("tail", "")}}
            else:
                result = ctx.verify(finding)
            fix["verify"], fix["verified_commit"] = result, fix["commit"]
        attempts[-1]["fix"] = fix

        if result.get("passed"):
            _back_to_hardened(ctx)
            merged = ctx.git.merge_no_ff(fix["branch"], f"Verified: {fid}")
            fix.update(status="resolved", resolved_at=_now(), merged_into_hardened=True,
                       hardened_commit=merged)
            ctx.log.log_event("patch", "remediation", finding=fid, branch=fix["branch"],
                              merged=True, commit=merged)
            # hardened now has exactly the fix branch's tree, which :3001 already runs
            if ctx.built_commit == fix["commit"] and not ctx.git.changed_files(fix["branch"]):
                ctx.built_commit = merged
            else:
                _restore_hardened_build(ctx, fix["files"])
            return {"status": "resolved", "finding_id": fid, "attempts": attempts}

        fix["status"] = "failed"
        last_failure = {"verify": _verify_summary(result), "patch": fix["explanation"],
                        "files": fix["files"]}
        _back_to_hardened(ctx)
        _restore_hardened_build(ctx, fix["files"])

    ctx.log.log_event("finding", "remediation", id=fid, status="unresolved",
                      last_failure=last_failure)
    return {"status": "unresolved", "finding_id": fid, "attempts": attempts,
            "last_failure": last_failure}
