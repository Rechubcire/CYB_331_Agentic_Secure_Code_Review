from agents.scanning.output_parser import classify_observation


def test_finding():
    data = {
        "status": "completed",
        "findings": ["Synthetic finding"]
    }

    assert classify_observation(data) == "finding"


def test_no_findings():
    data = {
        "status": "completed",
        "findings": []
    }

    assert classify_observation(data) == "none"


def test_failed_operation():
    data = {
        "status": "failed",
        "findings": []
    }

    assert classify_observation(data) == "error"


def test_missing_findings():
    data = {"status": "completed"}

    assert classify_observation(data) == "error"


def test_invalid_findings():
    data = {
        "status": "completed",
        "findings": "invalid"
    }

    assert classify_observation(data) == "error"


def test_invalid_input():
    assert classify_observation(None) == "error"
