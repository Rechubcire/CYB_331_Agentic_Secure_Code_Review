"""Environment checks before a live run (design doc Section 18).

run_preflight() returns a list of problems that abort the run (empty = go).
Warnings (bridged network adapter) are printed and logged but do not abort.
Every external command goes through `run` so tests can fake it.
"""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable

from dotenv import dotenv_values

from controller import config
from controller.log import EventLog, NullLog

Runner = Callable[..., subprocess.CompletedProcess]


def _run(run: Runner, argv: list[str], **kw) -> subprocess.CompletedProcess | None:
    try:
        return run(argv, capture_output=True, text=True, timeout=kw.pop("timeout", 30), **kw)
    except (OSError, subprocess.SubprocessError):
        return None


def check_node(run: Runner) -> str | None:
    res = _run(run, ["node", "--version"])
    if res is None or res.returncode != 0:
        return "node not found: nvm install 22"
    m = re.match(r"v(\d+)", res.stdout.strip())
    if not m or not 22 <= int(m.group(1)) <= 26:
        return f"node {res.stdout.strip()} is not 22-26: nvm install 22"
    return None


def check_docker(run: Runner) -> str | None:
    res = _run(run, ["docker", "info", "--format", "{{.ServerVersion}}"])
    if res is None or res.returncode != 0:
        return f"docker daemon not reachable: {(res.stderr.strip() if res else 'docker not found')[:200]}"
    image = config.settings()["juice_shop"]["image"]
    res = _run(run, ["docker", "image", "inspect", image])
    if res is None or res.returncode != 0:
        pull = _run(run, ["docker", "pull", image], timeout=600)
        if pull is None or pull.returncode != 0:
            return f"docker image {image} missing and could not be pulled"
    return None


def check_work_copy(run: Runner, work: Path) -> str | None:
    fix = "run scripts/make_work_copy.sh"
    if not (work / ".git").exists():
        return f"{work} has no local git: {fix}"
    for branch in ("main", "hardened"):
        res = _run(run, ["git", "rev-parse", "--verify", "--quiet", branch], cwd=work)
        if res is None or res.returncode != 0:
            return f"work copy has no {branch} branch: {fix}"
    if not (work / "node_modules").is_dir():
        return f"work copy has no node_modules: {fix}"
    if not (work / "build" / "app.js").exists():
        return f"work copy is not built (build/app.js missing): {fix}"
    return None


def port_free(port: int = 3001) -> str | None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        if s.connect_ex(("127.0.0.1", port)) == 0:
            return f"port {port} is already in use: run scripts/reset_run.sh"
    return None


def check_scanners(run: Runner) -> list[str]:
    problems = []
    res = _run(run, ["sqlmap", "--version"])
    if res is None or res.returncode != 0:
        problems.append("sqlmap does not run")
    if not shutil.which("dalfox"):  # presence only: dalfox's version subcommand differs by release
        problems.append("dalfox is not on PATH")
    fux_python = Path.home() / "tools" / "fuxploider" / ".venv" / "bin" / "python"
    if not fux_python.exists():
        problems.append(f"fuxploider venv missing ({fux_python})")
    res = _run(run, [sys.executable, "-c",
                     "from playwright.sync_api import sync_playwright\n"
                     "with sync_playwright() as p: p.chromium.launch(headless=True).close()"],
               timeout=60)
    if res is None or res.returncode != 0:
        problems.append("Playwright Chromium does not start: .venv/bin/playwright install chromium")
    return problems


def check_network(run: Runner) -> str | None:
    """Warn on a bridged adapter: :3001 listens on every interface."""
    res = _run(run, ["ip", "-o", "-4", "addr", "show"])
    if res is None or res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        m = re.search(r"inet (\d+)\.(\d+)\.\d+\.\d+", line)
        if not m or " lo " in line or "docker" in line or "br-" in line:
            continue
        a, b = int(m.group(1)), int(m.group(2))
        if (a, b) != (10, 0):  # VirtualBox/VMware NAT hands out 10.0.x.x
            return f"network adapter looks bridged ({line.split()[1]} {m.group(0)}); keep the VM on NAT"
    return None


def check_env(env_file: Path) -> str | None:
    values = {**dotenv_values(env_file), **{k: v for k, v in os.environ.items()
                                             if k in ("ANTHROPIC_API_KEY", "DEV_MODEL", "DEMO_MODEL")}}
    missing = [k for k in ("ANTHROPIC_API_KEY", "DEV_MODEL", "DEMO_MODEL") if not values.get(k)]
    return f".env is missing {', '.join(missing)}: fill in .env" if missing else None


def check_budget() -> str | None:
    b = config.settings().get("budget", {})
    if not b.get("max_spend_usd") or not b.get("max_minutes"):
        return "budget.max_spend_usd and budget.max_minutes must be set in config/settings.json"
    return None


def check_folders() -> list[str]:
    problems = []
    for d in (config.LOGS_DIR, config.RESULTS_DIR):
        try:
            d.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=d):
                pass
        except OSError as exc:
            problems.append(f"{d} is not writable: {exc}")
    return problems


def run_preflight(log: EventLog | None = None, run: Runner = subprocess.run,
                  work: Path | None = None, env_file: Path | None = None,
                  skip_work_copy: bool = False) -> list[str]:
    """skip_work_copy: --fresh rebuilds work/juice-shop right after preflight."""
    log = log or NullLog()
    work = Path(work or config.WORK_DIR)
    env_file = Path(env_file or config.PROJECT_ROOT / ".env")
    problems: list[str] = []
    for p in (check_node(run), check_docker(run),
              None if skip_work_copy else check_work_copy(run, work), port_free(),
              check_env(env_file), check_budget()):
        if p:
            problems.append(p)
    problems += check_scanners(run)
    problems += check_folders()
    warning = check_network(run)
    if warning:
        print(f"WARNING: {warning}", file=sys.stderr)
    log.log_event("preflight", problems=problems, warning=warning,
                  tools={t: bool(shutil.which(t)) for t in ("node", "docker", "sqlmap", "dalfox")})
    return problems
