import pytest
from pathlib import Path

from agents.scanning.observation_handler import process_observation
from agents.scanning.evidence import load_evidence


def process_sample(tmp_path, observation):
    return process_observation(
        step=1,
        tool="sample-tool",
        target_id="sample-target",
        preset="sample-preset",
        reason="Testing observation processing",
        observation=observation,
        evidence_dir=tmp_path,
        duration_s=1.5,
    )


def test_process_finding(tmp_path):
    observation = {
        "status": "completed",
        "findings": ["Synthetic observation"],
    }

    record = process_sample(tmp_path, observation)

    assert record["outcome"] == "finding"
    assert record["step"] == 1
    assert Path(record["raw_file"]).exists()
    assert load_evidence(record["raw_file"]) == observation


def test_process_no_finding(tmp_path):
    observation = {
        "status": "completed",
        "findings": [],
    }

    record = process_sample(tmp_path, observation)

    assert record["outcome"] == "none"


def test_process_error(tmp_path):
    observation = {
        "status": "failed",
        "findings": [],
    }

    record = process_sample(tmp_path, observation)

    assert record["outcome"] == "error"


def test_preserve_existing_evidence(tmp_path):
    observation = {
        "status": "completed",
        "findings": [],
    }

    process_sample(tmp_path, observation)

    with pytest.raises(FileExistsError):
        process_sample(tmp_path, observation)
