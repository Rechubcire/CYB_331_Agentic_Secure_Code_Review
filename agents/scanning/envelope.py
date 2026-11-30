"""Convert a finished Scanning Agent scan dict (agents/scanning/turn.py's
start_scan/finish_scan shape) into the envelope format agents/triage/parsers.py
expects (see that module's own docstring for the canonical shape: tool,
target_id, instance, build, exit_code, output/output_file).

Nothing in the 31-page pseudocode doc defines this translation -- the
"envelope" is a format the Triage side invented on its own branch, not
something Section 9 or Section 3.1 describes. This module is the one place
that bridges the two agents' real, as-built formats, built by tracing actual
raw tool output from a live run through Triage's real parse_*() functions,
not by guessing from either side's pseudocode.
"""
from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PAYLOADS_PATH = PROJECT_ROOT / "config" / "payloads.json"
PAYLOADS = json.loads(PAYLOADS_PATH.read_text(encoding="utf-8"))

_INSTANCE_TO_INT = {"original": 3000, "patched": 3001}
_BUILD_TO_BASELINE = {"original": "baseline"}


def _instance_int(instance):
    return _INSTANCE_TO_INT[instance]


def _build_value(scan):
    # _current_build() already returns the literal string "original" for
    # the baseline instance -- Triage's own convention for that case is
    # "baseline" (a real git sha for the patched instance passes through
    # unchanged).
    build = scan.get("build")
    return _BUILD_TO_BASELINE.get(build, build or "unknown")


def _read_raw_text(scan, filename="out.txt"):
    path = Path(scan["raw_dir"]) / filename
    return path.read_text(encoding="utf-8") if path.exists() else ""


def _envelope_base(scan, tool):
    return {
        "tool": tool,
        "target_id": scan["target_id"],
        "instance": _instance_int(scan["instance"]),
        "build": _build_value(scan),
        "exit_code": 0,
    }


def _sqlmap_envelope(scan):
    return {**_envelope_base(scan, "sqlmap"), "output": _read_raw_text(scan)}


def _dalfox_envelope(scan):
    return {**_envelope_base(scan, "dalfox"), "output": _read_raw_text(scan)}


def _fuxploider_envelope(scan):
    preset = scan["preset_or_payload_id"]
    if preset == "types":
        return {**_envelope_base(scan, "fuxploider"), "output": _read_raw_text(scan)}
    if preset == "size":
        # size_probe() is a direct HTTP POST -- it never writes a raw file,
        # so there is no console text to point at. Synthesize the attempt
        # record straight from the structured result turn.py already has.
        summary = scan.get("summary", {})
        status = summary.get("status")
        record = {
            "target_id": scan["target_id"],
            "accepted": summary.get("outcome") == "finding",
            "cwe": 770,
            "evidence": f"oversized (150000-byte) PDF POST to /file-upload returned HTTP {status}",
        }
        return {**_envelope_base(scan, "upload-size"), "output": json.dumps([record])}
    raise ValueError(f"unknown fuxploider preset for envelope conversion: {preset!r}")


def _browser_envelope(scan):
    summary = scan.get("summary", {})
    payload_id = summary.get("payload_id", scan.get("preset_or_payload_id"))
    fired = summary.get("fired")
    record = {
        "target_id": scan["target_id"],
        "payload": PAYLOADS.get(payload_id),
        "executed": bool(fired),
        "evidence": f"browser_xss_check payload_id={payload_id} fired={fired}",
    }
    return {**_envelope_base(scan, "browser"), "output": json.dumps([record])}


_CONVERTERS = {
    "sqlmap": _sqlmap_envelope,
    "dalfox": _dalfox_envelope,
    "fuxploider": _fuxploider_envelope,
    "browser_check": _browser_envelope,
}


def scan_to_envelope(scan):
    """Convert one finished scan (must have "outcome" set by finish_scan)
    into the envelope dict agents/triage/parsers.py's parse_envelope()
    expects. Raises ValueError for a scan that never finished (the wrapper
    raised before finish_scan ran) -- there is nothing meaningful to report
    for that case, and emitting a clean-looking envelope for a scan that
    actually errored out would be worse than refusing outright.
    """
    if "outcome" not in scan:
        raise ValueError(
            f"scan {scan.get('id')} never finished (no outcome recorded) -- "
            "not converting to an envelope"
        )
    tool = scan["tool"]
    if tool not in _CONVERTERS:
        raise ValueError(f"no envelope converter for tool: {tool!r}")
    return _CONVERTERS[tool](scan)
