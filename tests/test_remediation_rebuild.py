import subprocess

from agents.remediation.rebuild import needed_kinds, rebuild_patched
from remediation_fakes import FakeInstances


def runner(fail=None, calls=None):
    calls = calls if calls is not None else []

    def run(argv, **kw):
        calls.append((argv[-1], kw["timeout"]))
        if argv[-1] == fail:
            out = "\n".join(f"error line {i}" for i in range(100))
            return subprocess.CompletedProcess(argv, 2, out, "")
        return subprocess.CompletedProcess(argv, 0, "ok", "")
    return run, calls


def test_needed_kinds():
    assert needed_kinds(["routes/login.ts"]) == {"server"}
    assert needed_kinds(["frontend/src/app/x.ts"]) == {"frontend"}
    assert needed_kinds(["models/product.ts", "frontend/src/app/x.ts"]) == {"server", "frontend"}


def test_server_build_restarts_3001(tmp_path):
    inst = FakeInstances()
    run, calls = runner()
    out = rebuild_patched("server", ["routes/login.ts"], instances=inst, work_dir=tmp_path, run=run)
    assert out["ok"] and out["kind"] == "server" and out["note"] is None
    assert calls == [("build:server", 180)]
    assert inst.events == ["stop", "start"]


def test_kind_is_widened_to_cover_frontend_files(tmp_path):
    run, calls = runner()
    out = rebuild_patched("server", ["frontend/src/app/track-result/track-result.component.ts",
                                     "routes/trackOrder.ts"],
                          instances=FakeInstances(), work_dir=tmp_path, run=run)
    assert out["kind"] == "both" and "widened" in out["note"]
    assert calls == [("build:server", 180), ("build:frontend", 1200)]


def test_failed_build_leaves_3001_down_with_40_line_tail(tmp_path):
    inst = FakeInstances()
    run, _ = runner(fail="build:server")
    out = rebuild_patched("server", ["routes/login.ts"], instances=inst, work_dir=tmp_path, run=run)
    assert not out["ok"] and "build:server failed" in out["error"]
    assert len(out["tail"].splitlines()) == 40 and out["tail"].endswith("error line 99")
    assert inst.events == ["stop"] and not inst.up


def test_timeout_counts_as_failure(tmp_path):
    def run(argv, **kw):
        raise subprocess.TimeoutExpired(argv, kw["timeout"], output=b"partial")
    out = rebuild_patched("frontend", ["frontend/src/app/a.ts"], instances=FakeInstances(),
                          work_dir=tmp_path, run=run)
    assert not out["ok"] and "timed out after 1200 s" in out["tail"]
