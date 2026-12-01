"""write_patch (design doc Section 12.3), with exact-match edits instead of a raw diff.

Models often produce unified diffs that do not apply, so the agent sends
edits [{path, old, new}] where `old` must occur exactly once in the file. The
patcher:

    1. checks every path with allowed_patch_path
    2. cuts fix/<finding_id>-<attempt> from hardened in work/juice-shop
       (an earlier patch for the same attempt is replaced)
    3. applies the edits, then takes the REAL diff from `git diff`
    4. runs allowed_patch_path on every changed file and diff_guard on that diff
    5. refusal -> discard, switch back to hardened, delete the branch, return the error
       success -> commit "<finding_id>: <what_changed>", save the diff to
                  logs/<run_id>/patches/<branch>.diff, record the fix in state["fixes"]
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.remediation.git_ops import HARDENED, Git, GitError
from controller import config
from controller.log import EventLog, NullLog
from controller.scope import allowed_patch_path, diff_guard

EXPLANATION_KEYS = ("what_was_wrong", "what_changed", "why_it_closes_the_gap")


def branch_name(finding_id: str, attempt: int) -> str:
    return f"fix/{finding_id}-{attempt}"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _apply_edits(work_dir: Path, edits: list[dict[str, Any]]) -> str | None:
    """Apply edits in order. Returns an error message, or None."""
    for i, edit in enumerate(edits, start=1):
        path, old, new = edit.get("path"), edit.get("old"), edit.get("new")
        if not isinstance(path, str) or not isinstance(old, str) or not isinstance(new, str):
            return f"edit {i}: path, old and new must all be strings"
        if not old:
            return f"edit {i}: old must not be empty"
        file = work_dir / path
        try:
            with file.open(encoding="utf-8", newline="") as f:
                text = f.read()
        except FileNotFoundError:
            return f"edit {i}: no such file {path}"
        crlf = "\r\n" in text
        if crlf:  # match what the model saw (read_source shows plain lines)
            text = text.replace("\r\n", "\n")
            old, new = old.replace("\r\n", "\n"), new.replace("\r\n", "\n")
        count = text.count(old)
        if count != 1:
            where = "not found" if count == 0 else f"found {count} times"
            return (f"edit {i}: `old` text {where} in {path}; copy it exactly from read_source "
                    "(no line numbers) and include enough lines to make it unique")
        text = text.replace(old, new, 1)
        if crlf:
            text = text.replace("\n", "\r\n")
        with file.open("w", encoding="utf-8", newline="") as f:
            f.write(text)
    return None


def _refuse(git: Git, branch: str, error: str, log: EventLog, finding_id: str) -> dict[str, Any]:
    try:
        git.discard()
        git.switch(HARDENED)
        git.delete_branch(branch)
    except GitError as exc:
        error += f" (cleanup problem: {exc})"
    log.log_event("refusal", "remediation", tool="write_patch", finding=finding_id, reason=error)
    return {"error": error}


def write_patch(args: dict[str, Any], state: dict[str, Any], *, finding_id: str, attempt: int,
                git: Git, run_id: str, log: EventLog | None = None,
                work_dir: Path | None = None, logs_dir: Path | None = None) -> dict[str, Any]:
    log = log or NullLog()
    work_dir = Path(work_dir or config.WORK_DIR)
    logs_dir = Path(logs_dir or config.LOGS_DIR)

    if args.get("finding_id") != finding_id:
        return {"error": f"this turn is for finding {finding_id}, not {args.get('finding_id')!r}"}
    edits = args.get("edits")
    if not isinstance(edits, list) or not edits:
        return {"error": "edits must be a non-empty list of {path, old, new}"}
    explanation = args.get("explanation") or {}
    missing = [k for k in EXPLANATION_KEYS if not str(explanation.get(k) or "").strip()]
    if missing:
        return {"error": f"explanation is missing {', '.join(missing)}"}
    for edit in edits:
        if not allowed_patch_path(str(edit.get("path") or ""), work_dir=work_dir):
            reason = f"patch outside allowed files: {edit.get('path')!r}"
            log.log_event("refusal", "remediation", tool="write_patch", finding=finding_id, reason=reason)
            return {"error": reason}

    branch = branch_name(finding_id, attempt)
    fixes = state.setdefault("fixes", [])
    try:
        if git.current_branch() != HARDENED:
            git.discard()
            git.switch(HARDENED)
        git.delete_branch(branch)  # a second write_patch in the same attempt starts over
        fixes[:] = [x for x in fixes if not (x.get("finding_id") == finding_id
                                              and x.get("attempt") == attempt)]
        git.create_branch(branch, HARDENED)
    except GitError as exc:
        return {"error": f"could not prepare {branch}: {exc}"}

    err = _apply_edits(work_dir, edits)
    if err:
        return _refuse(git, branch, err, log, finding_id)

    # Only the edited files: anything else a build or the server left dirty in
    # the work copy must not end up in the diff, the guards or the commit.
    edited = sorted({str(e["path"]).replace("\\", "/") for e in edits})
    diff = git.diff_paths(edited)
    files = git.changed_files_in(edited)
    if not files:
        return _refuse(git, branch, "the edits changed nothing", log, finding_id)
    for f in files:
        if not allowed_patch_path(f, work_dir=work_dir):
            return _refuse(git, branch, f"patch outside allowed files: {f}", log, finding_id)
    guard = diff_guard(diff)
    if guard:
        return _refuse(git, branch, guard, log, finding_id)

    what = " ".join(str(explanation["what_changed"]).split())[:200]
    try:
        commit = git.commit_paths(files, f"{finding_id}: {what}")
    except GitError as exc:
        return _refuse(git, branch, f"commit failed: {exc}", log, finding_id)

    patch_file = logs_dir / run_id / "patches" / f"{branch}.diff"
    try:
        patch_file.parent.mkdir(parents=True, exist_ok=True)
        patch_file.write_text(diff, encoding="utf-8")
    except OSError:
        pass
    diff_stat = git.diff_stat(HARDENED, branch)

    fix = {"finding_id": finding_id, "attempt": attempt, "branch": branch, "files": files,
           "explanation": {k: explanation[k] for k in EXPLANATION_KEYS}, "commit": commit,
           "patch_file": str(patch_file), "verify": None, "status": "pending",
           "started_at": now(), "resolved_at": None}
    fixes.append(fix)
    log.log_event("patch", "remediation", finding=finding_id, branch=branch, files=files,
                  commit=commit)
    return {"branch": branch, "files": files, "diff_stat": diff_stat}
