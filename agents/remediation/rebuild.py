"""rebuild_patched (design doc Section 12.4).

    frontend/ changed   -> npm run build:frontend   (timeouts.build_frontend, 1200 s)
    anything else       -> npm run build:server     (tsc, timeouts.build_server, 180 s)

:3001 is stopped first and started again after a good build. On a failed
build it stays down and the last 40 lines of output come back; the
remediation cycle then restores hardened.
"""
from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from controller import config
from controller.log import EventLog, NullLog

TAIL_LINES = 40
KINDS = {"server": {"server"}, "frontend": {"frontend"}, "both": {"server", "frontend"}}


def needed_kinds(files: list[str]) -> set[str]:
    out = set()
    for f in files:
        out.add("frontend" if f.startswith("frontend/") else "server")
    return out


def kind_for(parts: set[str]) -> str:
    if parts == {"server", "frontend"}:
        return "both"
    return next(iter(parts), "server")


def _tail(text: str) -> str:
    return "\n".join(text.splitlines()[-TAIL_LINES:])


def rebuild_patched(kind: str, changed_files: list[str], *, instances: Any,
                    log: EventLog | None = None, work_dir: Path | None = None,
                    run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
                    clock: Callable[[], float] = time.monotonic) -> dict[str, Any]:
    log = log or NullLog()
    work_dir = Path(work_dir or config.WORK_DIR)
    asked = KINDS.get(kind, set())
    needs = needed_kinds(changed_files)
    parts = asked | needs or {"server"}
    final = kind_for(parts)
    note = None
    if not needs <= asked:
        note = f"kind widened from {kind!r} to {final!r} to cover the changed files"

    instances.stop_patched()
    npm = shutil.which("npm") or "npm"
    start = clock()
    steps = [("server", "build:server", config.timeout("build_server")),
             ("frontend", "build:frontend", config.timeout("build_frontend"))]
    for part, script, limit in steps:
        if part not in parts:
            continue
        try:
            res = run([npm, "run", script], cwd=work_dir, capture_output=True, text=True,
                      timeout=limit)
            failed = res.returncode != 0
            output = (res.stdout or "") + "\n" + (res.stderr or "")
        except subprocess.TimeoutExpired as exc:
            failed = True
            out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            output = out + f"\n{script} timed out after {limit} s"
        if failed:
            seconds = round(clock() - start, 1)
            log.log_event("build", "remediation", kind=final, ok=False, step=script, seconds=seconds)
            return {"ok": False, "kind": final, "error": f"npm run {script} failed",
                    "tail": _tail(output), "note": note}

    seconds = round(clock() - start, 1)
    try:
        instances.start_patched()
    except Exception as exc:  # noqa: BLE001 - the agent should see this, not crash
        log.log_event("build", "remediation", kind=final, ok=False, step="start", seconds=seconds)
        return {"ok": False, "kind": final, "error": f"build ok but :3001 did not start: {exc}",
                "tail": "", "note": note}
    log.log_event("build", "remediation", kind=final, ok=True, seconds=seconds)
    return {"ok": True, "kind": final, "seconds": seconds, "note": note}
