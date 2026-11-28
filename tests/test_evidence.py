import pytest

from agents.scanning.evidence import (
    save_evidence,
    load_evidence,
)


def test_save_and_load(tmp_path):
    data = {"outcome": "none", "message": "Sample observation"}

    path = save_evidence(tmp_path, "sample.json", data)

    assert load_evidence(path) == data


def test_invalid_filename(tmp_path):
    with pytest.raises(ValueError):
        save_evidence(tmp_path, "../sample.json", {})


def test_invalid_extension(tmp_path):
    with pytest.raises(ValueError):
        save_evidence(tmp_path, "sample.txt", {})


def test_prevent_overwrite(tmp_path):
    save_evidence(tmp_path, "sample.json", {"value": 1})

    with pytest.raises(FileExistsError):
        save_evidence(tmp_path, "sample.json", {"value": 2})
