import subprocess as sp
from unittest.mock import patch, MagicMock

import pytest

from agents.scanning.fuxploider_wrapper import (
    build_fuxploider_command,
    run_fuxploider,
    FUXPLOIDER_DIR,
    FUXPLOIDER_STDIN,
)


def test_build_command_rejects_unknown_target():
    with pytest.raises(ValueError):
        build_fuxploider_command("sqli-login", "common-extensions", "original")


def test_build_command_rejects_unknown_preset():
    with pytest.raises(ValueError):
        build_fuxploider_command("upload", "nope", "original")


def test_build_command_shape():
    argv = build_fuxploider_command("upload", "common-extensions", "original")
    assert argv[0].endswith("python")
    assert argv[1] == "fuxploider.py"
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:3000/"
    assert "-m" in argv
    assert argv[argv.index("--input-name") + 1] == "file"
    assert argv[argv.index("--form-action") + 1] == "/file-upload"
    assert "-n" in argv and "15" in argv


def test_build_command_uses_patched_instance():
    argv = build_fuxploider_command("upload", "common-extensions", "patched")
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:3001/"


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_feeds_stdin_and_sets_cwd(mock_run):
    mock_run.return_value = MagicMock(
        stdout="### Tried 1 extensions,  1 are valid.",
        stderr="",
        returncode=0,
    )
    result = run_fuxploider("upload", "common-extensions", "original")
    _, kwargs = mock_run.call_args
    assert kwargs["cwd"] == FUXPLOIDER_DIR
    assert kwargs["input"] == FUXPLOIDER_STDIN
    assert kwargs["timeout"] > 0
    assert result.status == "completed"  # summary line matches even with no per-extension lines


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_handles_timeout(mock_run):
    mock_run.side_effect = sp.TimeoutExpired(cmd="fuxploider", timeout=1, output="", stderr="")
    result = run_fuxploider("upload", "common-extensions", "original")
    assert result.status == "timeout"
