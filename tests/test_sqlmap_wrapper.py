import pytest

from agents.scanning.sqlmap_wrapper import build_sqlmap_command


def test_search_command_uses_get_param():
    argv = build_sqlmap_command("sqli-search", "confirm", "original", "/tmp/out")
    assert argv[0] == "sqlmap"
    assert "-u" in argv and "http://127.0.0.1:3000/rest/products/search?q=apple" in argv
    assert "-p" in argv and "q" in argv
    assert "--flush-session" in argv


def test_login_command_uses_post_body():
    argv = build_sqlmap_command("sqli-login", "confirm", "original", "/tmp/out")
    assert "--method" in argv and "POST" in argv
    assert any('"email": "*"' in a for a in argv)


def test_rejects_unknown_target():
    with pytest.raises(ValueError):
        build_sqlmap_command("upload", "confirm", "original", "/tmp/out")


def test_rejects_unknown_preset():
    with pytest.raises(ValueError):
        build_sqlmap_command("sqli-search", "nonexistent", "original", "/tmp/out")


import subprocess as sp
from unittest.mock import patch

import pytest

from agents.scanning.sqlmap_wrapper import run_sqlmap


@patch("agents.scanning.sqlmap_wrapper.subprocess.run")
def test_run_sqlmap_handles_timeout(mock_run):
    mock_run.side_effect = sp.TimeoutExpired(cmd="sqlmap", timeout=1, output="", stderr="")
    with pytest.raises(TimeoutError):
        run_sqlmap("sqli-search", "confirm", "original", "/tmp")


@patch("agents.scanning.sqlmap_wrapper.parse_sqlmap_output")
@patch("agents.scanning.sqlmap_wrapper.subprocess.run")
def test_run_sqlmap_persists_raw_output_to_raw_dir(mock_run, mock_parse, tmp_path):
    mock_run.return_value = sp.CompletedProcess(
        args=["sqlmap"], returncode=0, stdout="some stdout", stderr="some stderr",
    )
    mock_parse.return_value = {
        "injectable": [], "dbms": None, "tables_count": None, "outcome": "none",
    }
    run_sqlmap("sqli-search", "confirm", "original", tmp_path)
    out_file = tmp_path / "out.txt"
    assert out_file.exists()
    content = out_file.read_text(encoding="utf-8")
    assert "some stdout" in content
    assert "some stderr" in content
