"""Decision log (design doc Section 3.3).

    log_event(event, agent, **fields)   -> one JSON line in logs/<run_id>.jsonl

The API key is replaced with "[redacted]" anywhere in the line, and a write
error only prints a warning: logging never crashes the run.

The Orchestrator and the TriageAgent take a `log=` callback that receives one
dict with an "event" key. `EventLog.callback(agent)` returns exactly that.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from controller import config

REDACTED = "[redacted]"
_SECRET_ENV = ("ANTHROPIC_API_KEY",)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _secrets() -> list[str]:
    out = []
    for name in _SECRET_ENV:
        value = os.environ.get(name)
        if value and len(value) >= 8:
            out.append(value)
    return out


def redact(text: str) -> str:
    for secret in _secrets():
        text = text.replace(secret, REDACTED)
    return text


class EventLog:
    def __init__(self, run_id: str, logs_dir: Path | None = None) -> None:
        self.run_id = run_id
        self.path = Path(logs_dir or config.LOGS_DIR) / f"{run_id}.jsonl"

    def log_event(self, event: str, agent: str = "controller", **fields: Any) -> None:
        try:
            line = {"time": _now(), "run_id": self.run_id, "agent": agent, "event": event}
            line.update(fields)
            text = redact(json.dumps(line, default=str))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as f:
                f.write(text + "\n")
                f.flush()
        except Exception as exc:  # noqa: BLE001 - logging must never crash the run
            print(f"warning: could not write log event {event!r}: {exc}", file=sys.stderr)

    def callback(self, agent: str) -> Callable[[dict[str, Any]], None]:
        """Adapter for `log=` arguments: takes {"event": ..., **fields}."""
        def _log(record: dict[str, Any]) -> None:
            try:
                fields = dict(record)
                event = str(fields.pop("event", "event"))
                fields.pop("agent", None)
                self.log_event(event, agent, **fields)
            except Exception as exc:  # noqa: BLE001
                print(f"warning: bad log record from {agent}: {exc}", file=sys.stderr)
        return _log


class NullLog(EventLog):
    """For code paths that run without a run log (unit tests, one-off scripts)."""

    def __init__(self) -> None:
        self.run_id = "none"
        self.path = Path(os.devnull)

    def log_event(self, event: str, agent: str = "controller", **fields: Any) -> None:
        return None


_current: EventLog = NullLog()


def set_current(log: EventLog) -> None:
    global _current
    _current = log


def current() -> EventLog:
    return _current


def log_event(event: str, agent: str = "controller", **fields: Any) -> None:
    """Module-level shortcut that writes to the run's current log."""
    _current.log_event(event, agent, **fields)
