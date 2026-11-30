"""Scope guard (design doc Section 4). Enforced in code, never in a prompt.

Four checks:
    allowed_url(url)                          only the two lab instances
    resolve_target(target_id, instance, tool) only catalog targets, with their own tools
    allowed_patch_path(path)                  which files in work/juice-shop a fix may touch
    diff_guard(diff)                          what a fix may not do
"""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from controller import config

ALLOWED = {"127.0.0.1:3000", "127.0.0.1:3001"}

PATCH_DIRS = ("routes/", "lib/", "models/", "frontend/src/app/")
PATCH_FILES = ("server.ts",)
PATCH_BLOCK_FILES = {"lib/challengeUtils.ts", "routes/verify.ts", "package.json", "package-lock.json"}
PATCH_BLOCK_DIRS = ("test/", "data/")

CHALLENGE_TOKENS = ("challengeUtils", "solveIf", "solve(", "isChallengeEnabled")

_IMPORT_RE = re.compile(
    r"""(?:\bimport\b[^'"]*?\bfrom\s*|\bimport\s*\(?\s*|\brequire\s*\(\s*)['"](?P<mod>[^'"]+)['"]""")


class ScopeError(ValueError):
    """A request outside the lab scope. The message is shown to the agent."""


# URLs and targets

def allowed_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
        if parts.scheme != "http" or not parts.hostname or parts.port is None:
            return False
        if parts.username or parts.password:
            return False
        host = "127.0.0.1" if parts.hostname == "localhost" else parts.hostname
        return f"{host}:{parts.port}" in ALLOWED
    except ValueError:
        return False


def _target_path(endpoint: dict, tool: str) -> str:
    if tool == "browser_check" and "browser_page" in endpoint:
        return endpoint["browser_page"]
    for key in ("path", "page", "form_action", "browser_page", "product_path"):
        if key in endpoint:
            return endpoint[key]
    return "/"


def resolve_target(target_id: str, instance: str, tool: str) -> str:
    targets = config.targets()
    if target_id not in targets:
        raise ScopeError(f"unknown target {target_id!r}")
    entry = targets[target_id]
    if tool not in entry["tools"]:
        raise ScopeError(f"{tool} is not used on {target_id}")
    try:
        base = config.instance_url(instance)
    except KeyError:
        raise ScopeError(f"unknown instance {instance!r}") from None
    url = base + _target_path(entry["endpoint"], tool)
    if not allowed_url(url):
        raise ScopeError("out of scope")
    return url


# Patch paths

def _rel_inside(path: str, work_dir: Path) -> str | None:
    """Resolve `path` inside work_dir (".." and symlinks followed) and return it
    relative, POSIX style; None if it escapes."""
    if not path or PurePosixPath(path.replace("\\", "/")).is_absolute() or Path(path).is_absolute():
        return None
    root = Path(work_dir).resolve()
    full = (root / path).resolve()
    try:
        return full.relative_to(root).as_posix()
    except ValueError:
        return None


def allowed_patch_path(path: str, work_dir: Path | None = None) -> bool:
    rel = _rel_inside(path, Path(work_dir or config.WORK_DIR))
    if rel is None:
        return False
    if not (rel in PATCH_FILES or rel.startswith(PATCH_DIRS)):
        return False
    parts = rel.split("/")
    if rel in PATCH_BLOCK_FILES or parts[-1] in ("package.json", "package-lock.json"):
        return False
    if rel.startswith(PATCH_BLOCK_DIRS) or "test" in parts[:-1] or "data" in parts[:-1]:
        return False
    if rel.endswith(".spec.ts"):
        return False
    return True


# Diffs

def files_in_diff(diff: str) -> list[str]:
    out: list[str] = []
    for line in diff.splitlines():
        if line.startswith("+++ "):
            name = line[4:].strip()
            if name == "/dev/null":
                continue
            if name.startswith("b/"):
                name = name[2:]
            if name not in out:
                out.append(name)
    return out


def _changed_lines(diff: str) -> tuple[list[str], list[str]]:
    removed, added = [], []
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("diff --git") or line.startswith("--- ") or line.startswith("+++ "):
            in_hunk = False
            continue
        if line.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            removed.append(line[1:])
        elif line.startswith("+"):
            added.append(line[1:])
    return removed, added


def _modules(lines: list[str]) -> set[str]:
    return {m.group("mod") for line in lines for m in _IMPORT_RE.finditer(line)}


def diff_guard(diff: str, max_lines: int | None = None) -> str | None:
    """None if the diff is acceptable, otherwise the refusal message."""
    removed, added = _changed_lines(diff)

    # Stops a "fix" that switches off challenge tracking to fake the scoreboard check.
    for line in removed:
        if any(tok in line for tok in CHALLENGE_TOKENS):
            return "patch may not change challenge tracking"

    already = _modules(removed)
    for mod in sorted(_modules(added) - already):
        if not mod.startswith((".", "/")):
            return f"no new dependencies (import of {mod!r})"

    limit = max_lines if max_lines is not None else config.limit("max_diff_lines")
    if len(removed) + len(added) > limit:
        return (f"patch too large ({len(removed) + len(added)} changed lines, max {limit}) "
                "- fix only the vulnerable function")
    return None
