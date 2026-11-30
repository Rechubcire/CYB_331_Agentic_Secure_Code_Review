import subprocess as sp
from unittest.mock import patch, MagicMock

import pytest

from agents.scanning.fuxploider_wrapper import (
    build_fuxploider_command,
    run_fuxploider,
    size_probe,
    FUXPLOIDER_DIR,
    FUXPLOIDER_STDIN,
)


def test_build_command_rejects_unknown_target():
    with pytest.raises(ValueError):
        build_fuxploider_command("sqli-login", "types", "original")


def test_build_command_rejects_unknown_preset():
    with pytest.raises(ValueError):
        build_fuxploider_command("upload", "nope", "original")


def test_build_command_rejects_size_preset():
    with pytest.raises(ValueError):
        build_fuxploider_command("upload", "size", "original")


def test_build_command_shape():
    argv = build_fuxploider_command("upload", "types", "original")
    assert argv[0].endswith("python")
    assert argv[1] == "fuxploider.py"
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:3000/"
    assert "-m" in argv
    assert argv[argv.index("--input-name") + 1] == "file"
    assert argv[argv.index("--form-action") + 1] == "/file-upload"


def test_build_command_uses_patched_instance():
    argv = build_fuxploider_command("upload", "types", "patched")
    assert argv[argv.index("-u") + 1] == "http://127.0.0.1:3001/"


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_feeds_stdin_and_sets_cwd(mock_run):
    mock_run.return_value = MagicMock(
        stdout=(
            "DEBUG - Sending file tmpabc.php with mime type: application/x-httpd-php\n"
            "INFO - \x1b[1m\x1b[42mExtension php seems valid for this form.\x1b[m\n"
            "### Tried 1 extensions,  1 are valid.\n"
        ),
        stderr="", returncode=0,
    )
    result = run_fuxploider("upload", "types", "original")
    _, kwargs = mock_run.call_args
    assert kwargs["cwd"] == FUXPLOIDER_DIR
    assert kwargs["input"] == FUXPLOIDER_STDIN
    assert result["outcome"] == "finding"
    assert result["bad"] == ["php"]


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_handles_timeout(mock_run):
    mock_run.side_effect = sp.TimeoutExpired(cmd="fuxploider", timeout=1, output="", stderr="")
    with pytest.raises(TimeoutError):
        run_fuxploider("upload", "types", "original")


@patch("agents.scanning.fuxploider_wrapper.requests.post")
def test_size_probe_oversized_pdf_accepted_is_a_finding(mock_post):
    mock_post.return_value = MagicMock(status_code=204)
    result = run_fuxploider("upload", "size", "original")
    assert result == {"status": 204, "outcome": "finding"}


@patch("agents.scanning.fuxploider_wrapper.requests.post")
def test_size_probe_rejected_is_outcome_none(mock_post):
    mock_post.return_value = MagicMock(status_code=413)
    result = run_fuxploider("upload", "size", "original")
    assert result["outcome"] == "none"


@patch("agents.scanning.fuxploider_wrapper.requests.post")
def test_size_probe_posts_the_real_150kb_fixture(mock_post):
    mock_post.return_value = MagicMock(status_code=204)
    size_probe("original")
    args, kwargs = mock_post.call_args
    assert args[0] == "http://127.0.0.1:3000/file-upload"
    filename, content, mime = kwargs["files"]["file"]
    assert mime == "application/pdf"
    assert len(content) == 150_000


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_writes_raw_output_when_raw_dir_given(mock_run, tmp_path):
    mock_run.return_value = MagicMock(
        stdout=(
            "DEBUG - Sending file tmpabc.pdf with mime type: application/pdf\n"
            "INFO - \x1b[1m\x1b[42mExtension pdf seems valid for this form.\x1b[m\n"
            "### Tried 1 extensions,  1 are valid.\n"
        ),
        stderr="", returncode=0,
    )
    run_fuxploider("upload", "types", "original", raw_dir=tmp_path)
    out_file = tmp_path / "out.txt"
    assert out_file.exists()
    assert "seems valid" in out_file.read_text()


@patch("agents.scanning.fuxploider_wrapper.subprocess.run")
def test_run_fuxploider_raw_dir_is_optional(mock_run):
    mock_run.return_value = MagicMock(
        stdout="INFO - ### Tried 0 extensions,  0 are valid.\n", stderr="", returncode=0,
    )
    result = run_fuxploider("upload", "types", "original")
    assert "outcome" in result
