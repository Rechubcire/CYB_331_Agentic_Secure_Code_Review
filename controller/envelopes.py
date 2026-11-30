"""Adapter between the Scanning Agent's scan records and the Triage Agent's envelopes.

Scanning (agents/scanning/turn.py start_scan/finish_scan) records each scan as

    {id, tool, target_id, preset_or_payload_id, instance: "original"|"patched",
     build, raw_dir, summary, outcome}           # summary/outcome only once finished

with tool in sqlmap | dalfox | fuxploider | browser_check. Triage
(agents/triage/README.md) wants

    {tool, target_id, instance: 3000|3001, build, exit_code, output | output_file}

with tool in sqlmap | dalfox | fuxploider | browser | upload-size | scoreboard.

Per tool:
    sqlmap        raw_dir/out.txt (console output); the summary rebuilt as text if missing
    dalfox        the summary's verified + reflected records as {"findings": [...]}
                  (the wrapper's ~/dalfox_runs/<scan_id>.json is reused across runs, so it
                  can be stale; the summary is what this scan actually read from it)
    fuxploider    types: raw_dir/out.txt with ANSI colour codes removed
                  size:  tool "upload-size", a one-record JSON list with "accepted"
    browser_check tool "browser", a one-record JSON list with "executed"

A scan that never finished (the wrapper raised) gets exit_code 1 and empty
output, which triage reports as a failed run, never as a clean one.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable
from urllib.request import urlopen

from agents.triage.catalog import CATALOG as TRIAGE_CATALOG
from controller import config
from controller.scope import allowed_url

PORTS = {"original": 3000, "patched": 3001}
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def port(instance: str | int) -> int:
    if isinstance(instance, int):
        return instance
    return PORTS[instance]


def _default_param(target_id: str) -> str:
    entry = TRIAGE_CATALOG.get(target_id)
    return entry.default_param if entry else "unknown"


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _sqlmap_text(scan: dict[str, Any]) -> str:
    raw = _read(Path(scan["raw_dir"]) / "out.txt")
    if raw is not None:
        return raw
    summary = scan.get("summary") or {}
    lines = []
    for inj in summary.get("injectable") or []:
        lines.append(f"Parameter: {inj.get('parameter')} ({inj.get('place')})")
        lines += [f"    Type: {t}" for t in inj.get("techniques") or []]
        lines.append("---")
    if not lines:
        lines.append("[CRITICAL] all tested parameters do not appear to be injectable")
    return "\n".join(lines) + "\n"


def _dalfox_text(scan: dict[str, Any]) -> str:
    summary = scan.get("summary") or {}
    records = list(summary.get("verified") or []) + list(summary.get("reflected") or [])
    return json.dumps({"findings": records})


def _fuxploider_text(scan: dict[str, Any]) -> str:
    raw = _read(Path(scan["raw_dir"]) / "out.txt")
    if raw is None:
        summary = scan.get("summary") or {}
        accepted = summary.get("accepted") or []
        raw = "\n".join(f"Extension .{e.lstrip('.')} seems valid for this form." for e in accepted)
        raw += f"\nTried {len(accepted) + len(summary.get('rejected') or [])} extensions, " \
               f"{len(accepted)} are valid.\n"
    return ANSI_RE.sub("", raw)


def _size_records(scan: dict[str, Any]) -> str:
    summary = scan.get("summary") or {}
    status = summary.get("status")
    accepted = summary.get("outcome") == "finding"
    size = None
    try:
        from agents.scanning.fuxploider_wrapper import SIZE_PROBE_PDF
        size = SIZE_PROBE_PDF.stat().st_size
    except (ImportError, OSError):
        pass
    limit = config.settings()["upload"]["max_bytes"]
    return json.dumps([{
        "target_id": scan["target_id"], "param": _default_param(scan["target_id"]), "cwe": 770,
        "accepted": accepted, "status": status, "bytes": size,
        "evidence": f"{size or 'oversized'}-byte PDF (limit {limit}) got HTTP {status}",
    }])


def _browser_records(scan: dict[str, Any]) -> str:
    summary = scan.get("summary") or {}
    payload_id = summary.get("payload_id") or scan.get("preset_or_payload_id")
    fired = bool(summary.get("fired"))
    return json.dumps([{
        "target_id": scan["target_id"], "param": _default_param(scan["target_id"]),
        "payload_id": payload_id, "payload": config.payloads().get(payload_id),
        "executed": fired,
        "evidence": f"payload {payload_id} {'fired a JS dialog' if fired else 'did not execute'} "
                    f"on {scan['instance']}",
    }])


def triage_tool(scan: dict[str, Any]) -> str:
    tool = scan["tool"]
    if tool == "browser_check":
        return "browser"
    if tool == "fuxploider" and scan.get("preset_or_payload_id") == "size":
        return "upload-size"
    return tool


def scan_to_envelope(scan: dict[str, Any]) -> dict[str, Any]:
    tool = triage_tool(scan)
    env: dict[str, Any] = {
        "tool": tool,
        "target_id": scan["target_id"],
        "instance": port(scan["instance"]),
        "build": scan.get("build"),
        "scan_id": scan.get("id"),
    }
    if "outcome" not in scan:
        env.update(exit_code=1, output="")
        return env
    makers: dict[str, Callable[[dict[str, Any]], str]] = {
        "sqlmap": _sqlmap_text, "dalfox": _dalfox_text, "fuxploider": _fuxploider_text,
        "upload-size": _size_records, "browser": _browser_records,
    }
    env.update(exit_code=0, output=makers[tool](scan))
    return env


def _fetch_challenges_raw(instance: str) -> str:
    url = config.instance_url(instance) + "/api/Challenges"
    if not allowed_url(url):
        raise ValueError("out of scope")
    with urlopen(url, timeout=config.timeout("http")) as resp:  # noqa: S310
        return resp.read().decode("utf-8", errors="replace")


def scoreboard_envelope(instance: str, build: str | None = None,
                        fetch: Callable[[str], str] = _fetch_challenges_raw) -> dict[str, Any]:
    """The raw GET /api/Challenges JSON for one instance, as a triage envelope."""
    env: dict[str, Any] = {"tool": "scoreboard", "instance": port(instance), "build": build}
    try:
        env.update(exit_code=0, output=fetch(instance))
    except Exception as exc:  # noqa: BLE001 - triage turns this into a warning
        env.update(exit_code=1, output="", error=str(exc))
    return env


def for_triage(envelopes: list[dict[str, Any]]) -> list[tuple[dict[str, Any], None]]:
    """TriageAgent.run_round / verify_fix take (envelope, base_dir) pairs."""
    return [(env, None) for env in envelopes]
