import json
from pathlib import Path

from agents.scanning.dalfox_parser import parse_dalfox_output


def test_clean_api_target_is_completed_with_no_findings():
    stdout = Path("tests/samples/dalfox_clean_api_target.json").read_text()
    result = parse_dalfox_output(stdout)

    assert result.status == "completed"
    assert result.findings == []


def test_clean_angular_target_is_completed_with_no_findings():
    stdout = Path("tests/samples/dalfox_clean_angular_target.json").read_text()
    result = parse_dalfox_output(stdout)

    assert result.status == "completed"
    assert result.findings == []


def test_non_empty_findings_are_passed_through():
    stdout = json.dumps({
        "findings": [{"type": "V", "param": "q"}],
        "meta": {"findings_count": 1},
    })
    result = parse_dalfox_output(stdout)

    assert result.status == "completed"
    assert result.findings == [{"type": "V", "param": "q"}]


def test_invalid_json_is_failed():
    result = parse_dalfox_output("not json")
    assert result.status == "failed"
    assert result.findings == []


def test_nonzero_return_code_is_failed():
    stdout = Path("tests/samples/dalfox_clean_api_target.json").read_text()
    result = parse_dalfox_output(stdout, return_code=1)
    assert result.status == "failed"


def test_timeout():
    result = parse_dalfox_output("", timed_out=True)
    assert result.status == "timeout"
