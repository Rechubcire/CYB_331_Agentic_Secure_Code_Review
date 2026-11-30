import subprocess
from unittest.mock import patch

from agents.scanning.sqlmap_wrapper import run_sqlmap


@patch("agents.scanning.sqlmap_wrapper.subprocess.run")
def test_run_sqlmap_saves_console_output_to_raw_dir(mock_run, tmp_path):
    stdout = ("[INFO] testing\n[CRITICAL] all tested parameters do not appear to be injectable\n"
              "[*] ending @ 10:00:00\n")
    mock_run.return_value = subprocess.CompletedProcess([], 0, stdout, "")
    summary = run_sqlmap("sqli-search", "confirm", "patched", tmp_path)
    assert summary["outcome"] == "none"
    saved = (tmp_path / "out.txt").read_text(encoding="utf-8")
    assert "do not appear to be injectable" in saved
