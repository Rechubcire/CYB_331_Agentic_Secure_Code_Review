import json

import pytest

from agents.scanning.dalfox_parser import parse_dalfox_output


def test_clean_envelope_is_outcome_none():
    sample = json.dumps({"findings": [], "meta": {"startTime": "x", "endTime": "y"}})
    result = parse_dalfox_output(sample)
    assert result == {"verified": [], "reflected": [], "outcome": "none"}


def test_verified_finding_is_outcome_finding():
    sample = json.dumps({
        "findings": [{"type": "V", "param": "q", "payload": "<script>alert(1)</script>"}],
        "meta": {},
    })
    result = parse_dalfox_output(sample)
    assert len(result["verified"]) == 1
    assert result["reflected"] == []
    assert result["outcome"] == "finding"


def test_reflected_only_is_outcome_weak():
    sample = json.dumps({
        "findings": [{"type": "R", "param": "q", "payload": "<script>alert(1)</script>"}],
        "meta": {},
    })
    result = parse_dalfox_output(sample)
    assert result["verified"] == []
    assert len(result["reflected"]) == 1
    assert result["outcome"] == "weak"


def test_invalid_json_raises():
    with pytest.raises(RuntimeError):
        parse_dalfox_output("not json")


def test_missing_findings_key_raises():
    with pytest.raises(RuntimeError):
        parse_dalfox_output(json.dumps({"meta": {}}))


def test_nonzero_return_code_raises():
    with pytest.raises(RuntimeError):
        parse_dalfox_output("{}", return_code=1)
