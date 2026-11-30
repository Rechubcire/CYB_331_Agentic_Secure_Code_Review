import json
import subprocess
from pathlib import Path

import requests

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.scope import base_url
from agents.scanning.fuxploider_parser import parse_fuxploider_output

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PRESETS_PATH = PROJECT_ROOT / "config" / "presets.json"
FUXPLOIDER_PRESETS = json.loads(PRESETS_PATH.read_text(encoding="utf-8"))["fuxploider"]

FUXPLOIDER_TIMEOUT_S = 180
UPLOAD_TARGETS = {"upload"}

FUXPLOIDER_DIR = Path.home() / "tools" / "fuxploider"
FUXPLOIDER_PYTHON = FUXPLOIDER_DIR / ".venv" / "bin" / "python"
FUXPLOIDER_STDIN = "n\nn\n"

# Section 9.4: "a valid PDF padded to 150,000 bytes (made once, kept in
# tests/)". Generated once by tests/fixtures/make_oversized_pdf.py.
SIZE_PROBE_PDF = PROJECT_ROOT / "tests" / "fixtures" / "oversized_upload.pdf"
SIZE_PROBE_TIMEOUT_S = 30


def build_fuxploider_command(target_id, preset, instance):
    """Build the fuxploider argument list for the 'types' preset. Never
    a shell string. The 'size' preset never reaches this function --
    run_fuxploider routes it straight to size_probe() instead.
    """
    if target_id not in UPLOAD_TARGETS:
        raise ValueError(f"fuxploider is not used on target: {target_id}")
    if preset not in FUXPLOIDER_PRESETS:
        raise ValueError(f"Unknown fuxploider preset: {preset}")
    if preset == "size":
        raise ValueError("the 'size' preset has no CLI command -- call run_fuxploider directly")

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


def size_probe(instance):
    """Section 9.4: fuxploider has no size test of its own, so POST the
    pre-made oversized PDF directly to the upload endpoint and check
    whether the server accepts something above the configured limit.
    """
    pdf_bytes = SIZE_PROBE_PDF.read_bytes()
    url = base_url(instance) + "/file-upload"

    response = requests.post(
        url,
        files={"file": ("oversized.pdf", pdf_bytes, "application/pdf")},
        timeout=SIZE_PROBE_TIMEOUT_S,
    )

    status = response.status_code
    return {
        "status": status,
        "outcome": "finding" if 200 <= status < 300 else "none",
    }


def run_fuxploider(target_id, preset, instance, raw_dir=None):
    """Run fuxploider (or the direct size probe) and return the
    Section 9.4 summary shape. Raises TimeoutError on a timeout.

    raw_dir, if given, gets the raw stdout/stderr saved to
    raw_dir/out.txt (Section 9.4: "output to scan.raw_dir/out.txt") --
    only for the real fuxploider run, not the size probe (the doc's
    size_probe pseudocode doesn't mention raw output at all).
    """
    if target_id not in UPLOAD_TARGETS:
        raise ValueError(f"fuxploider is not used on target: {target_id}")
    if preset not in FUXPLOIDER_PRESETS:
        raise ValueError(f"Unknown fuxploider preset: {preset}")

    if preset == "size":
        return size_probe(instance)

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
        raise TimeoutError(f"fuxploider timed out after {FUXPLOIDER_TIMEOUT_S}s") from exc

    if raw_dir is not None:
        (Path(raw_dir) / "out.txt").write_text(
            completed.stdout + "\n" + completed.stderr, encoding="utf-8"
        )

    return parse_fuxploider_output(
        stdout=completed.stdout,
        stderr=completed.stderr,
        return_code=completed.returncode,
    )
