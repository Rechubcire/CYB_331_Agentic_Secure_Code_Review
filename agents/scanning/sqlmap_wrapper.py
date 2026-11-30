import json
import subprocess
from pathlib import Path

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.scope import base_url
from agents.scanning.sqlmap_parser import parse_sqlmap_output

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PRESETS_PATH = PROJECT_ROOT / "config" / "presets.json"
SQLMAP_PRESETS = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))["sqlmap"]

SQLMAP_TIMEOUT_S = 300
SQLI_TARGETS = {"sqli-login", "sqli-search"}


def build_sqlmap_command(target_id, preset, instance, raw_dir):
    """Build the sqlmap argument list. Never a shell string."""
    if target_id not in SQLI_TARGETS:
        raise ValueError(f"sqlmap is not used on target: {target_id}")
    if preset not in SQLMAP_PRESETS:
        raise ValueError(f"Unknown sqlmap preset: {preset}")

    endpoint = TARGET_CATALOG[target_id]["endpoint"]
    url = base_url(instance) + endpoint["path"]

    if endpoint["method"] == "POST":
        body = json.dumps(endpoint["body"])
        target_args = [
            "-u", url,
            "--method", "POST",
            "-H", "Content-Type: application/json",
            "--data", body,
            "--ignore-code", "401",
        ]
    else:
        url = f"{url}?{endpoint['param']}={endpoint['sample_value']}"
        target_args = ["-u", url, "-p", endpoint["param"]]

    return (
        ["sqlmap"]
        + target_args
        + SQLMAP_PRESETS[preset]
        + [
            "--batch",
            "--flush-session",
            "--dbms=SQLite",
            "--output-dir", str(raw_dir),
        ]
    )


def run_sqlmap(target_id, preset, instance, raw_dir):
    """Run sqlmap and return the Section 9.2 summary shape. raw_dir
    must already exist. Raises TimeoutError if sqlmap does not finish
    within SQLMAP_TIMEOUT_S.
    """
    argv = build_sqlmap_command(target_id, preset, instance, raw_dir)

    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=SQLMAP_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"sqlmap timed out after {SQLMAP_TIMEOUT_S}s") from exc

    # Persisted so the Scanning->Triage envelope adapter has real raw text to
    # hand Triage's parse_sqlmap(): sqlmap's own --output-dir log file
    # (raw_dir/127.0.0.1/log) does not include the console summary lines
    # ("all tested parameters do not appear to be injectable", "[*] ending
    # @...") that parse_sqlmap() checks for on a clean / no-finding run.
    Path(raw_dir).joinpath("out.txt").write_text(
        completed.stdout + "\n" + completed.stderr, encoding="utf-8"
    )

    return parse_sqlmap_output(
        stdout=completed.stdout,
        stderr=completed.stderr,
        return_code=completed.returncode,
    )
