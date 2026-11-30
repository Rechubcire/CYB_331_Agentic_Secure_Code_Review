import subprocess

from controller import preflight


def fake_run(answers):
    """answers: {first two argv words: (returncode, stdout)}; missing -> FileNotFoundError."""
    def run(argv, **kw):
        key = " ".join(argv[:2])
        if key not in answers:
            raise FileNotFoundError(argv[0])
        rc, out = answers[key]
        return subprocess.CompletedProcess(argv, rc, out, "")
    return run


def test_node_version_range():
    assert preflight.check_node(fake_run({"node --version": (0, "v22.11.0\n")})) is None
    assert "not 22-26" in preflight.check_node(fake_run({"node --version": (0, "v20.1.0\n")}))
    assert "nvm install 22" in preflight.check_node(fake_run({}))


def test_docker_needs_daemon_and_image():
    ok = fake_run({"docker info": (0, "27.0"), "docker image": (0, "[]")})
    assert preflight.check_docker(ok) is None
    no_image = fake_run({"docker info": (0, "27.0"), "docker image": (1, ""), "docker pull": (1, "")})
    assert "could not be pulled" in preflight.check_docker(no_image)
    assert "not reachable" in preflight.check_docker(fake_run({}))


def test_work_copy_checks(tmp_path):
    run = fake_run({"git rev-parse": (0, "sha")})
    assert "no local git" in preflight.check_work_copy(run, tmp_path)
    (tmp_path / ".git").mkdir()
    assert "node_modules" in preflight.check_work_copy(run, tmp_path)
    (tmp_path / "node_modules").mkdir()
    assert "not built" in preflight.check_work_copy(run, tmp_path)
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "app.js").write_text("")
    assert preflight.check_work_copy(run, tmp_path) is None
    assert "hardened" in preflight.check_work_copy(fake_run({"git rev-parse": (1, "")}), tmp_path) \
        or "main" in preflight.check_work_copy(fake_run({"git rev-parse": (1, "")}), tmp_path)


def test_env_file_must_have_key_and_both_models(tmp_path, monkeypatch):
    for k in ("ANTHROPIC_API_KEY", "DEV_MODEL", "DEMO_MODEL"):
        monkeypatch.delenv(k, raising=False)
    env = tmp_path / ".env"
    env.write_text("ANTHROPIC_API_KEY=x\nDEV_MODEL=claude-sonnet-5-5\n")
    assert "DEMO_MODEL" in preflight.check_env(env)
    env.write_text("ANTHROPIC_API_KEY=x\nDEV_MODEL=a\nDEMO_MODEL=b\n")
    assert preflight.check_env(env) is None


def test_bridged_adapter_is_only_a_warning():
    nat = fake_run({"ip -o": (0, "2: enp0s3    inet 10.0.2.15/24 brd 10.0.2.255 scope global\n")})
    assert preflight.check_network(nat) is None
    bridged = fake_run({"ip -o": (0, "2: enp0s3    inet 192.168.1.40/24 brd 192.168.1.255\n")})
    assert "bridged" in preflight.check_network(bridged)


def test_budget_and_folders(tmp_path, monkeypatch):
    assert preflight.check_budget() is None
    monkeypatch.setattr("controller.config.LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr("controller.config.RESULTS_DIR", tmp_path / "results")
    assert preflight.check_folders() == []
