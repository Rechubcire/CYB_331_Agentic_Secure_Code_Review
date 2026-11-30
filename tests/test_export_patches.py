"""scripts/export_patches.sh against a throwaway git repo (needs bash and git)."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "export_patches.sh"


def _bash():
    if os.name == "nt":  # WSL's bash.exe cannot see C:/ paths; use Git Bash if present
        git = shutil.which("git")
        if git:
            for cand in (Path(git).parents[1] / "bin" / "bash.exe",
                         Path(git).parents[1] / "usr" / "bin" / "bash.exe"):
                if cand.exists():
                    return str(cand)
        return None
    return shutil.which("bash")


BASH = _bash()

pytestmark = pytest.mark.skipif(not BASH or not shutil.which("git"), reason="needs bash and git")


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@lab.test",
                    *args], check=True, capture_output=True)


def make_repo(tmp_path):
    repo = tmp_path / "juice-shop"
    (repo / "routes").mkdir(parents=True)
    (repo / "data").mkdir()
    (repo / "routes" / "login.ts").write_text("a\n")
    (repo / "data" / "users.yml").write_text("x\n")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "Baseline")
    git(repo, "switch", "-q", "-c", "hardened")
    return repo


def run(repo, tmp_path, run_id="2026-11-30T10-00-00"):
    env = dict(os.environ, JUICE_WORK_DIR=repo.as_posix(), RESULTS_DIR=(tmp_path / "results").as_posix())
    res = subprocess.run([BASH, SCRIPT.as_posix(), run_id], capture_output=True, text=True, env=env)
    return res, tmp_path / "results" / run_id


def fix(repo, branch, path, text, msg):
    git(repo, "switch", "-q", "-c", branch, "hardened")
    (repo / path).write_text(text)
    git(repo, "commit", "-q", "-am", msg)
    git(repo, "switch", "-q", "hardened")
    git(repo, "merge", "-q", "--no-ff", branch, "-m", "Verified: " + msg.split(":")[0])


def test_no_fixes(tmp_path):
    repo = make_repo(tmp_path)
    res, out = run(repo, tmp_path)
    assert res.returncode == 0, res.stderr
    assert (out / "PATCHES.md").read_text().strip() == "no verified fixes in this run"


def test_one_patch_per_fix_with_table(tmp_path):
    repo = make_repo(tmp_path)
    fix(repo, "fix/sqli-login-email-cwe89-1", "routes/login.ts", "b\n",
        "sqli-login-email-cwe89: bind the email")
    res, out = run(repo, tmp_path)
    assert res.returncode == 0, res.stderr
    patches = sorted(out.glob("*.patch"))
    assert len(patches) == 1
    table = (out / "PATCHES.md").read_text()
    assert "| sqli-login-email-cwe89 | `routes/login.ts` |" in table
    assert "warning" not in res.stderr


def test_warns_on_path_outside_patch_dirs(tmp_path):
    repo = make_repo(tmp_path)
    fix(repo, "fix/x-1", "data/users.yml", "y\n", "x: touched data")
    res, out = run(repo, tmp_path)
    assert "outside PATCH_DIRS" in res.stderr
    assert "OUTSIDE PATCH_DIRS" in (out / "PATCHES.md").read_text()


def test_rejects_a_bad_run_id(tmp_path):
    repo = make_repo(tmp_path)
    res, _ = run(repo, tmp_path, run_id="../../etc")
    assert res.returncode == 2
