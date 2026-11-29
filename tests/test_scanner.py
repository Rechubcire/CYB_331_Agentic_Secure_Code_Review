import json
from pathlib import Path

import pytest

from agents.scanning.scanner import process_scan_output


def test_sqlmap_finding():
    sample = Path(
        "tests/samples/sqlmap_finding.txt"
    ).read_text()

    result = process_scan_output("sqlmap", sample)

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert result.findings[0]["parameter"] == "q"


def test_dalfox_finding():
    # Real Dalfox v3 JSON envelope shape, confirmed live against two
    # clean targets this session ({"findings": [...], "meta": {...}}).
    # No real non-empty "findings" entry has been observed, so the
    # parser passes a finding through unmodified rather than assuming
    # field names -- this is a plausible entry in the confirmed envelope.
    sample = json.dumps({
        "findings": [
            {"type": "G", "param": "q", "payload": "<script>alert(1)</script>"}
        ],
        "meta": {"startTime": "2026-11-28", "endTime": "2026-11-28"},
    })

    result = process_scan_output("dalfox", sample)

    assert result.status == "completed"
    assert len(result.findings) == 1


def test_fuxploider_finding():
    # Real fuxploider log format, confirmed live and by reading
    # UploadForm.py's source: an accepted extension gets an ANSI-colored
    # "seems valid" INFO line plus the "### Tried N extensions, M are
    # valid." summary. There is no distinct "rejected" log line.
    sample = (
        "2026-11-28 19:56:38 INFO - ### Starting detection of valid extensions ...\n"
        "2026-11-28 19:56:38 DEBUG - Sending file tmpabc.php with mime type: application/x-httpd-php\n"
        "2026-11-28 19:56:38 INFO - \x1b[1m\x1b[42mExtension php seems valid for this form.\x1b[m\n"
        "2026-11-28 19:56:39 INFO - ### Tried 1 extensions,  1 are valid.\n"
    )

    result = process_scan_output("fuxploider", sample)

    assert result.status == "completed"
    assert len(result.findings) == 1
    assert result.findings[0]["extension"] == "php"


def test_fuxploider_no_findings():
    sample = (
        "2026-11-28 19:56:38 INFO - ### Starting detection of valid extensions ...\n"
        "2026-11-28 19:56:38 DEBUG - Sending file tmpabc.php with mime type: application/x-httpd-php\n"
        "2026-11-28 19:56:39 INFO - ### Tried 1 extensions,  0 are valid.\n"
    )

    result = process_scan_output("fuxploider", sample)

    assert result.status == "completed"
    assert result.findings == []


@pytest.mark.parametrize(
    "tool", ["sqlmap", "dalfox", "fuxploider"]
)
def test_timeout(tool):
    result = process_scan_output(
        tool, "", timed_out=True
    )

    assert result.status == "timeout"


@pytest.mark.parametrize(
    "tool", ["sqlmap", "dalfox", "fuxploider"]
)
def test_execution_failure(tool):
    result = process_scan_output(
        tool, "", return_code=1
    )

    assert result.status == "failed"


def test_unsupported_tool():
    with pytest.raises(ValueError):
        process_scan_output("unknown", "")
