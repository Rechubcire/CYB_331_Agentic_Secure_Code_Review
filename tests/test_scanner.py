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
    sample = json.dumps({
        "version": "2.1.0",
        "runs": [{
            "results": [{
                "ruleId": "sample-xss",
                "level": "warning",
                "message": {"text": "Synthetic finding"}
            }]
        }]
    })

    result = process_scan_output("dalfox", sample)

    assert result.status == "completed"
    assert len(result.findings) == 1


def test_fuxploider_finding():
    sample = "1 entry point(s) found using 20 HTTP requests."

    result = process_scan_output("fuxploider", sample)

    assert result.status == "completed"
    assert len(result.findings) == 1


def test_fuxploider_no_findings():
    sample = "0 entry point(s) found using 20 HTTP requests."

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
