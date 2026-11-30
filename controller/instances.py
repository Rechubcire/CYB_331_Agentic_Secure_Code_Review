"""The two Juice Shop instances (design doc Section 7).

    original  Docker container "juice-shop" on 127.0.0.1:3000, never patched
    patched   `npm start` in work/juice-shop with PORT=3001, our working copy

Juice Shop rebuilds its database on every start, so a restart is how we get a
clean scoreboard. Its start script is `node build/app`, so the patched copy
must already be built (rebuild_patched in the Remediation Agent does that).

Every external call goes through `self.run` / `self.popen` / `self.http_get`,
so tests replace them with fakes.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable
from urllib.error import URLError
from urllib.request import urlopen

from controller import config
from controller.log import EventLog, NullLog

VERSION_PATH = "/rest/admin/application-version"
PATCHED_PORT = "3001"


class InstanceDown(RuntimeError):
    pass


class InstanceError(RuntimeError):
    pass


def _http_status(url: str, timeout: float) -> int:
    try:
        with urlopen(url, timeout=timeout) as resp:  # noqa: S310 - URL is one of our two bases
            return resp.status
    except URLError:
        return 0
    except Exception:  # noqa: BLE001
        return 0


class Instances:
    def __init__(self, run_id: str, log: EventLog | None = None, work_dir: Path | None = None,
                 logs_dir: Path | None = None,
                 run: Callable[..., subprocess.CompletedProcess] = subprocess.run,
                 popen: Callable[..., Any] = subprocess.Popen,
                 http_get: Callable[[str, float], int] = _http_status,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.run_id = run_id
        self.log = log or NullLog()
        self.work_dir = Path(work_dir or config.WORK_DIR)
        self.logs_dir = Path(logs_dir or config.LOGS_DIR)
        self.run = run
        self.popen = popen
        self.http_get = http_get
        self.sleep = sleep
        self.clock = clock
        self.container = config.settings()["juice_shop"]["container"]
        self.image = config.settings()["juice_shop"]["image"]
        self._proc: Any = None

    # health

    def url(self, instance: str) -> str:
        return config.instance_url(instance)

    def is_up(self, instance: str) -> bool:
        return self.http_get(self.url(instance) + VERSION_PATH, 5) == 200

    def wait_until_up(self, instance: str, limit: float | None = None) -> float:
        limit = config.timeout("boot") if limit is None else limit
        start = self.clock()
        while True:
            if self.is_up(instance):
                return round(self.clock() - start, 1)
            if self.clock() - start >= limit:
                raise InstanceDown(f"{instance} did not answer within {limit} s")
            self.sleep(2)

    # original (:3000, Docker)

    def _docker_state(self) -> str | None:
        """'running', 'exited', ... or None if the container does not exist."""
        res = self.run(["docker", "inspect", "-f", "{{.State.Status}}", self.container],
                       capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            return None
        return (res.stdout or "").strip() or None

    def ensure_original(self) -> float:
        state = self._docker_state()
        if state is None:
            script = config.PROJECT_ROOT / "scripts" / "start_original.sh"
            if script.exists():
                argv = ["bash", str(script)]
            else:
                # Published on 127.0.0.1 only (Section 7 network note).
                argv = ["docker", "run", "-d", "--name", self.container,
                        "-p", "127.0.0.1:3000:3000", self.image]
            res = self.run(argv, capture_output=True, text=True, timeout=300)
            if res.returncode != 0:
                raise InstanceError(f"could not start the original instance: {res.stderr.strip()[-400:]}")
        elif state != "running":
            self.run(["docker", "start", self.container], capture_output=True, text=True, timeout=60,
                     check=True)
        waited = self.wait_until_up("original")
        self.log.log_event("instance", which="original", action="up", seconds=waited)
        return waited

    def restart_original(self) -> float:
        self.run(["docker", "restart", self.container], capture_output=True, text=True, timeout=120,
                 check=True)
        waited = self.wait_until_up("original")
        self.log.log_event("instance", which="original", action="restarted", seconds=waited)
        return waited

    # patched (:3001, npm start in work/juice-shop)

    def current_commit(self) -> str | None:
        try:
            res = self.run(["git", "rev-parse", "HEAD"], cwd=self.work_dir, capture_output=True,
                           text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        return res.stdout.strip() if res.returncode == 0 else None

    def server_log_path(self) -> Path:
        return self.logs_dir / self.run_id / "patched_server.log"

    def start_patched(self) -> float:
        if self._proc is not None and self._proc.poll() is None:
            raise InstanceError("patched instance is already running")
        if self.is_up("patched"):
            raise InstanceError("port 3001 is already in use by another process")
        if not (self.work_dir / "build" / "app.js").exists():
            raise InstanceError(f"{self.work_dir}/build/app.js is missing: build the work copy first")

        npm = shutil.which("npm") or "npm"
        env = dict(os.environ, PORT=PATCHED_PORT)
        log_path = self.server_log_path()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        out = log_path.open("ab")
        kwargs: dict[str, Any] = {"cwd": self.work_dir, "env": env, "stdout": out,
                                  "stderr": subprocess.STDOUT, "stdin": subprocess.DEVNULL}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True  # own process group, so stop kills node too
        self._proc = self.popen([npm, "start"], **kwargs)
        self._out = out
        try:
            waited = self.wait_until_up("patched")
        except InstanceDown:
            self.stop_patched()
            raise
        self.log.log_event("instance", which="patched", action="up", seconds=waited,
                           commit=self.current_commit())
        return waited

    def _kill_group(self, sig: int) -> None:
        proc = self._proc
        if sys.platform == "win32":
            if sig == signal.SIGTERM:
                proc.terminate()
            else:
                self.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True)
            return
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except ProcessLookupError:
            pass

    def stop_patched(self) -> None:
        proc = self._proc
        if proc is None:
            return
        if proc.poll() is None:
            self._kill_group(signal.SIGTERM)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._kill_group(getattr(signal, "SIGKILL", signal.SIGTERM))
                proc.wait(timeout=10)
        self._proc = None
        out = getattr(self, "_out", None)
        if out is not None:
            try:
                out.close()
            except OSError:
                pass
        self.log.log_event("instance", which="patched", action="stopped")

    def restart_patched_fresh(self) -> float:
        self.stop_patched()
        return self.start_patched()

    @property
    def patched_running(self) -> bool:
        return self._proc is not None and self._proc.poll() is None
