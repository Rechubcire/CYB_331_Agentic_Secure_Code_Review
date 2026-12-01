"""The few git commands the Remediation Agent uses, all through one runner.

Every command runs with cwd=work/juice-shop (its LOCAL git: main = baseline,
hardened = verified fixes, fix/* = attempts). The runner refuses any other
directory, and nothing here ever pushes. Tests pass a FakeGit runner instead.
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable

from controller import config

HARDENED = "hardened"
BASELINE = "main"

Runner = Callable[[list[str]], subprocess.CompletedProcess]


class GitError(RuntimeError):
    pass


def subprocess_runner(work_dir: Path) -> Runner:
    work_dir = Path(work_dir)

    def run(args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(["git", *args], cwd=work_dir, capture_output=True, text=True,
                              timeout=60)
    return run


class Git:
    def __init__(self, work_dir: Path | None = None, runner: Runner | None = None) -> None:
        self.work_dir = Path(work_dir or config.WORK_DIR)
        if self.work_dir.resolve() != Path(config.WORK_DIR).resolve():
            raise GitError(f"refusing to run git outside {config.WORK_DIR}: {self.work_dir}")
        self.runner = runner or subprocess_runner(self.work_dir)

    def run(self, *args: str, check: bool = True) -> str:
        if args and args[0] in ("push", "remote", "fetch", "pull", "clone"):
            raise GitError(f"git {args[0]} is not allowed on the work copy")
        res = self.runner(list(args))
        if check and res.returncode != 0:
            msg = (res.stderr or res.stdout or "").strip().splitlines()
            raise GitError(f"git {' '.join(args)} failed: {msg[0] if msg else res.returncode}")
        return res.stdout or ""

    # queries

    def current_branch(self) -> str:
        return self.run("rev-parse", "--abbrev-ref", "HEAD").strip()

    def rev_parse(self, ref: str = "HEAD") -> str:
        return self.run("rev-parse", ref).strip()

    def branch_exists(self, name: str) -> bool:
        return bool(self.run("branch", "--list", name).strip())

    def diff(self, base: str | None = None) -> str:
        return self.run("diff", base) if base else self.run("diff")

    def changed_files(self, base: str | None = None) -> list[str]:
        out = self.run("diff", "--name-only", base) if base else self.run("diff", "--name-only")
        return [line.strip() for line in out.splitlines() if line.strip()]

    def diff_stat(self, base: str, head: str = "HEAD") -> str:
        return self.run("diff", "--stat", f"{base}..{head}").strip()

    # changes

    def switch(self, branch: str) -> None:
        self.run("switch", branch)

    def create_branch(self, name: str, start: str = HARDENED) -> None:
        self.run("switch", "-c", name, start)

    def delete_branch(self, name: str) -> None:
        if self.branch_exists(name):
            self.run("branch", "-D", name)

    def discard(self, paths: list[str] | None = None) -> None:
        """Throw away uncommitted edits to tracked files."""
        self.run("checkout", "--", *(paths or ["."]))

    def diff_paths(self, paths: list[str]) -> str:
        return self.run("diff", "--", *paths)

    def changed_files_in(self, paths: list[str]) -> list[str]:
        out = self.run("diff", "--name-only", "--", *paths)
        return [line.strip() for line in out.splitlines() if line.strip()]

    def commit_paths(self, paths: list[str], message: str) -> str:
        """Commit only these files, whatever else the build left dirty."""
        self.run("add", "--", *paths)
        self.run("commit", "-m", message, "--", *paths)
        return self.rev_parse()

    def commit_all(self, message: str) -> str:
        self.run("add", "-u")  # tracked files only: edits never create files
        self.run("commit", "-m", message)
        return self.rev_parse()

    def merge_no_ff(self, branch: str, message: str) -> str:
        self.run("merge", "--no-ff", branch, "-m", message)
        return self.rev_parse()
