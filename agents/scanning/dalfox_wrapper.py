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


def run_dalfox(target_id, preset, instance, run_id, raw_dir=None):
    """Run dalfox and return the Section 9.3 summary shape. Raises
    TimeoutError if dalfox does not finish within DALFOX_TIMEOUT_S.
    """
    DALFOX_OUTPUT_ROOT.mkdir(parents=True, exist_ok=True)
    output_path = DALFOX_OUTPUT_ROOT / f"{run_id}.json"
    # Scan ids (S-001, ...) repeat every run: never read an earlier run's report
    # if this dalfox run fails to write one.
    output_path.unlink(missing_ok=True)

    argv = build_dalfox_command(target_id, preset, instance, output_path)

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=DALFOX_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"dalfox timed out after {DALFOX_TIMEOUT_S}s") from exc

    report_text = output_path.read_text(encoding="utf-8") if output_path.exists() else ""

    # Persisted for the Scanning->Triage envelope adapter: dalfox's own -o
    # JSON lives outside raw_root (DALFOX_OUTPUT_ROOT -- see turn.py's own
    # note on snap confinement), so copy it under raw_dir too when given one.
    if raw_dir is not None:
        Path(raw_dir).joinpath("out.txt").write_text(report_text, encoding="utf-8")

    return parse_dalfox_output(
        stdout=report_text,
        stderr=completed.stderr,
        return_code=completed.returncode,
    )
