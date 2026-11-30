"""read_source (design doc Section 12.2): numbered, windowed reads of work/juice-shop.

Same path rule as patches (controller.scope.allowed_patch_path), so the agent
only ever reads code it would be allowed to change.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from controller import config
from controller.scope import allowed_patch_path

MAX_LINES = 250
HEAD_LINES = 120
HALF_WINDOW = 60


def _numbered(lines: list[str], start: int) -> str:
    width = len(str(start + len(lines)))
    return "\n".join(f"{i:>{width}}  {line}" for i, line in enumerate(lines, start=start))


def read_source(args: dict[str, Any], work_dir: Path | None = None) -> dict[str, Any]:
    work_dir = Path(work_dir or config.WORK_DIR)
    path = str(args.get("path") or "")
    if not allowed_patch_path(path, work_dir=work_dir):
        return {"error": f"path not allowed: {path!r} (only routes/, lib/, models/, server.ts, "
                         "frontend/src/app/; never tests, data or challenge code)"}
    file = work_dir / path
    try:
        lines = file.read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return {"error": f"no such file: {path}"}
    except OSError as exc:
        return {"error": f"could not read {path}: {exc}"}

    n = len(lines)
    if n <= MAX_LINES:
        return {"path": path, "header": f"lines 1-{n} of {n}", "text": _numbered(lines, 1)}

    centre = None
    find = args.get("find")
    if find:
        centre = next((i for i, line in enumerate(lines, start=1) if find in line), None)
        if centre is None:
            return {"error": f"{find!r} not found in {path} ({n} lines)"}
    elif args.get("around_line"):
        try:
            centre = min(max(1, int(args["around_line"])), n)
        except (TypeError, ValueError):
            return {"error": "around_line must be a line number"}

    if centre is None:
        return {"path": path, "header": f"lines 1-{HEAD_LINES} of {n}",
                "text": _numbered(lines[:HEAD_LINES], 1),
                "note": f"file has {n} lines; use find or around_line to see the rest"}

    a = max(1, centre - HALF_WINDOW)
    b = min(n, centre + HALF_WINDOW, a + MAX_LINES - 1)
    return {"path": path, "header": f"lines {a}-{b} of {n}", "text": _numbered(lines[a - 1:b], a)}
