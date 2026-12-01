import pytest

import subprocess as sp
from unittest.mock import patch

from agents.scanning.dalfox_wrapper import build_dalfox_command, run_dalfox


def test_search_command_targets_the_angular_route():
    argv = build_dalfox_command("xss-search", "js-analysis", "original", "/tmp/out.json")
    assert argv[0:2] == ["dalfox", "scan"]
    assert "http://127.0.0.1:3000/#/search?q=FUZZ" in argv
    assert "--analyze-external-js" in argv
    assert "--inject-marker" in argv and "FUZZ" in argv


def test_track_command_targets_the_api_route():
    argv = build_dalfox_command("xss-track", "params", "original", "/tmp/out.json")
    assert "http://127.0.0.1:3000/rest/track-order/FUZZ" in argv
    assert "--analyze-external-js" not in argv


def test_rejects_unknown_target():
    with pytest.raises(ValueError):
        build_dalfox_command("upload", "params", "original", "/tmp/out.json")


def test_rejects_unknown_preset():
    with pytest.raises(ValueError):
        build_dalfox_command("xss-search", "nonexistent", "original", "/tmp/out.json")


@patch("agents.scanning.dalfox_wrapper.parse_dalfox_output")
@patch("agents.scanning.dalfox_wrapper.subprocess.run")
def test_run_dalfox_persists_raw_output_to_raw_dir(mock_run, mock_parse, tmp_path, monkeypatch):
    output_root = tmp_path / "dalfox_runs"
    output_root.mkdir()
    monkeypatch.setattr("agents.scanning.dalfox_wrapper.DALFOX_OUTPUT_ROOT", output_root)

    def fake_run(argv, **kwargs):
        # The real dalfox CLI writes its -o report to this path itself;
        # fake that here since we never actually invoke the real binary.
        (output_root / "S-001.json").write_text('{"results": []}', encoding="utf-8")
        return sp.CompletedProcess(args=argv, returncode=0, stdout="", stderr="")

    mock_run.side_effect = fake_run
    mock_parse.return_value = {"verified": [], "reflected": [], "outcome": "none"}

    raw_dir = tmp_path / "S-001"
    raw_dir.mkdir()
    run_dalfox("xss-search", "params", "original", "S-001", raw_dir=raw_dir)

    out_file = raw_dir / "out.txt"
    assert out_file.exists()
    assert out_file.read_text(encoding="utf-8") == '{"results": []}'


@patch("agents.scanning.dalfox_wrapper.parse_dalfox_output")
@patch("agents.scanning.dalfox_wrapper.subprocess.run")
def test_run_dalfox_without_raw_dir_does_not_raise(mock_run, mock_parse, tmp_path, monkeypatch):
    output_root = tmp_path / "dalfox_runs"
    output_root.mkdir()
    monkeypatch.setattr("agents.scanning.dalfox_wrapper.DALFOX_OUTPUT_ROOT", output_root)
    mock_run.return_value = sp.CompletedProcess(args=["dalfox"], returncode=0, stdout="", stderr="")
    mock_parse.return_value = {"verified": [], "reflected": [], "outcome": "none"}

    run_dalfox("xss-search", "params", "original", "S-002")  # raw_dir omitted
