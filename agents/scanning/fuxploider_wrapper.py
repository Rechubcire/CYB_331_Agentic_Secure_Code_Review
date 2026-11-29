import json
import subprocess
from pathlib import Path

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.scope import base_url
from agents.scanning.fuxploider_parser import parse_fuxploider_output

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PRESETS_PATH = PROJECT_ROOT / "config" / "presets.json"
FUXPLOIDER_PRESETS = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))["fuxploider"]

FUXPLOIDER_TIMEOUT_S = 180
UPLOAD_TARGETS = {"upload"}

# fuxploider must be run with its own install dir as cwd: it loads
# templates.json via a path relative to its own cwd (confirmed live via
# FileNotFoundError when run from elsewhere). Using the absolute path to
# its venv's python removes any PATH ambiguity.
FUXPLOIDER_DIR = Path.home() / "tools" / "fuxploider"
FUXPLOIDER_PYTHON = FUXPLOIDER_DIR / ".venv" / "bin" / "python"

# fuxploider asks two interactive yes/no questions on stdin regardless of
# the flags passed (confirmed live): whether to use the true-regex for
# code-execution detection, and whether to proceed to the payload-upload
# phase. We answer "n" to both -- we only want the extension-detection
# phase, not actual payload/RCE attempts.
FUXPLOIDER_STDIN = "n\nn\n"


def build_fuxploider_command(target_id, preset, instance):
    """Build the fuxploider argument list. Never a shell string."""
    if target_id not in UPLOAD_TARGETS:
        raise ValueError(f"fuxploider is not used on target: {target_id}")
    if preset not in FUXPLOIDER_PRESETS:
        raise ValueError(f"Unknown fuxploider preset: {preset}")

    endpoint = TARGET_CATALOG[target_id]["endpoint"]
    url = base_url(instance) + "/"

    return (
        [str(FUXPLOIDER_PYTHON), "fuxploider.py",
         "-u", url,
         "-m",
         "--input-name", endpoint["input_name"],
         "--form-action", endpoint["form_action"]]
        + FUXPLOIDER_PRESETS[preset]
        + ["-vvv"]
    )


def run_fuxploider(target_id, preset, instance):
    """Run fuxploider and return a ToolResult."""
    argv = build_fuxploider_command(target_id, preset, instance)

    try:
        completed = subprocess.run(
            argv,
            cwd=FUXPLOIDER_DIR,
            input=FUXPLOIDER_STDIN,
            capture_output=True,
            text=True,
            timeout=FUXPLOIDER_TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        return parse_fuxploider_output(
            stdout=(exc.stdout or ""),
            stderr=(exc.stderr or ""),
            return_code=-1,
            timed_out=True,
        )

    return parse_fuxploider_output(
        stdout=completed.stdout,
        stderr=completed.stderr,
        return_code=completed.returncode,
    )
