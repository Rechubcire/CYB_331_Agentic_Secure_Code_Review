import json
import subprocess
from pathlib import Path

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.scope import base_url
from agents.scanning.dalfox_parser import parse_dalfox_output

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PRESETS_PATH = PROJECT_ROOT / "config" / "presets.json"
DALFOX_PRESETS = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))["dalfox"]

DALFOX_TIMEOUT_S = 300
XSS_TARGETS = {"xss-search", "xss-track"}

# Dalfox is installed via snap; strict confinement blocks writes outside
# the home directory (confirmed: /tmp is rejected with FILE_READ_ERROR).
# Raw output must be written somewhere under the user's home.
DALFOX_OUTPUT_ROOT = Path.home() / "dalfox_runs"


def build_dalfox_command(target_id, preset, instance, output_path):
    """Build the dalfox argument list. Never a shell string."""
    if target_id not in XSS_TARGETS:
        raise ValueError(f"dalfox is not used on target: {target_id}")
    if preset not in DALFOX_PRESETS:
        raise ValueError(f"Unknown dalfox preset: {preset}")

    endpoint = TARGET_CATALOG[target_id]["endpoint"]
    url = base_url(instance) + endpoint["page"]

    return (
        ["dalfox", "scan", url]
        + ["--inject-marker", "FUZZ"]
        + DALFOX_PRESETS[preset]
        + ["-f", "json", "-o", str(output_path), "--silence"]
    )


def run_dalfox(target_id, preset, instance, run_id):
    """Run dalfox and return a ToolResult.

    run_id: a unique string (e.g. a scan id) used to name the output
    file under DALFOX_OUTPUT_ROOT, which must exist under the home
    directory for the snap sandbox to allow the write.
    """
    DALFOX_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    output_path = DALFOX_OUTPUT_ROOT / f"{run_id}.json"

    argv = build_dalfox_command(target_id, preset, instance, output_path)

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=DALFOX_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        return parse_dalfox_output(
            stdout=(exc.stdout or ""),
            stderr=(exc.stderr or ""),
            return_code=-1,
            timed_out=True,
        )

    report_text = output_path.read_text(encoding="utf-8") if output_path.exists() else ""

    return parse_dalfox_output(
        stdout=report_text,
        stderr=completed.stderr,
        return_code=completed.returncode,
    )
