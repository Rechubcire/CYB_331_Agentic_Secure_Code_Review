import pytest

from agents.scanning.records import ScanRecord


def sample_record(**overrides):
    data = {
        "step": 1,
        "tool": "browser",
        "target_id": "sample-target",
        "preset": "sample-preset",
        "reason": "Synthetic test observation",
        "started_at": "2026-11-28T00:00:00",
        "duration_s": 1.5,
        "raw_file": "sample.json",
        "outcome": "none",
    }

    data.update(overrides)
    return ScanRecord(**data)


def test_valid_record():
    record = sample_record()
    assert record.to_dict()["outcome"] == "none"
    assert record.to_dict()["step"] == 1


def test_invalid_outcome():
    with pytest.raises(ValueError):
        sample_record(outcome="invalid")


def test_negative_duration():
    with pytest.raises(ValueError):
        sample_record(duration_s=-1)


def test_invalid_step():
    with pytest.raises(ValueError):
        sample_record(step=0)
