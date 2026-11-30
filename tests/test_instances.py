import subprocess
from types import SimpleNamespace

import pytest

from controller.instances import InstanceDown, InstanceError, Instances


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


class FakeProc:
    def __init__(self):
        self.pid = 4242
        self.alive = True
        self.terminated = False

    def poll(self):
        return None if self.alive else 0

    def wait(self, timeout=None):
        self.alive = False
        return 0

    def terminate(self):
        self.terminated = True
        self.alive = False


def ok(stdout=""):
    return subprocess.CompletedProcess([], 0, stdout, "")


def make(tmp_path, up=None, run=None, popen=None, built=True):
    clock = FakeClock()
    up = up if up is not None else {"original": True, "patched": False}
    work = tmp_path / "work"
    if built:
        (work / "build").mkdir(parents=True)
        (work / "build" / "app.js").write_text("")

    def http_get(url, timeout):
        inst = "original" if ":3000" in url else "patched"
        val = up[inst]
        return 200 if (val() if callable(val) else val) else 0

    inst = Instances("r1", work_dir=work, logs_dir=tmp_path / "logs",
                     run=run or (lambda *a, **k: ok()), popen=popen or (lambda *a, **k: FakeProc()),
                     http_get=http_get, sleep=clock.sleep, clock=clock)
    return inst, clock, up


def test_wait_until_up_returns_seconds(tmp_path):
    calls = {"n": 0}

    def original_up():
        calls["n"] += 1
        return calls["n"] >= 3

    inst, clock, _ = make(tmp_path, up={"original": original_up, "patched": False})
    assert inst.wait_until_up("original", 60) == 4.0


def test_wait_until_up_raises_after_limit(tmp_path):
    inst, _, _ = make(tmp_path, up={"original": False, "patched": False})
    with pytest.raises(InstanceDown):
        inst.wait_until_up("original", 10)


def test_ensure_original_starts_a_stopped_container(tmp_path):
    seen = []

    def run(argv, **kw):
        seen.append(argv)
        return ok("exited\n") if argv[1] == "inspect" else ok()

    inst, _, _ = make(tmp_path, run=run)
    inst.ensure_original()
    assert ["docker", "start", "juice-shop"] in seen


def test_ensure_original_creates_the_container_on_localhost_only(tmp_path, monkeypatch):
    seen = []

    def run(argv, **kw):
        seen.append(argv)
        if argv[1] == "inspect":
            return subprocess.CompletedProcess(argv, 1, "", "No such object")
        return ok()

    monkeypatch.setattr("controller.config.PROJECT_ROOT", tmp_path)  # no start_original.sh
    inst, _, _ = make(tmp_path, run=run)
    inst.ensure_original()
    docker_run = next(a for a in seen if a[:2] == ["docker", "run"])
    assert "127.0.0.1:3000:3000" in docker_run


def test_start_patched_uses_port_3001_and_its_own_log(tmp_path):
    seen = {}
    state = {"started": False}

    def popen(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        state["started"] = True
        return FakeProc()

    inst, _, up = make(tmp_path, popen=popen)
    up["patched"] = lambda: state["started"]
    inst.start_patched()
    assert seen["argv"][-1] == "start"
    assert seen["kw"]["env"]["PORT"] == "3001"
    assert seen["kw"]["cwd"] == tmp_path / "work"
    assert inst.server_log_path() == tmp_path / "logs" / "r1" / "patched_server.log"
    assert inst.patched_running


def test_start_patched_refuses_when_not_built(tmp_path):
    inst, _, _ = make(tmp_path, built=False)
    with pytest.raises(InstanceError, match="build"):
        inst.start_patched()


def test_start_patched_refuses_when_3001_is_taken(tmp_path):
    inst, _, up = make(tmp_path)
    up["patched"] = True
    with pytest.raises(InstanceError, match="already in use"):
        inst.start_patched()


def test_stop_then_restart_fresh(tmp_path, monkeypatch):
    procs = []
    state = {"up": False}

    def popen(argv, **kw):
        p = FakeProc()
        procs.append(p)
        state["up"] = True
        return p

    inst, _, up = make(tmp_path, popen=popen)
    up["patched"] = lambda: state["up"] and any(p.alive for p in procs)
    monkeypatch.setattr("controller.instances.os.killpg", lambda pgid, sig: procs[-1].terminate(),
                        raising=False)
    monkeypatch.setattr("controller.instances.os.getpgid", lambda pid: pid, raising=False)
    inst.start_patched()
    inst.restart_patched_fresh()
    assert len(procs) == 2
    assert not procs[0].alive and procs[1].alive
    inst.stop_patched()
    assert not inst.patched_running


def test_current_commit_reads_git_in_work_dir(tmp_path):
    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["cwd"] = argv, kw.get("cwd")
        return ok("abc123\n")

    inst, _, _ = make(tmp_path, run=run)
    assert inst.current_commit() == "abc123"
    assert seen["argv"] == ["git", "rev-parse", "HEAD"] and seen["cwd"] == tmp_path / "work"
