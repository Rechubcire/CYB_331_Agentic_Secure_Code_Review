"""A full --dry-run: every controller piece, fake model/tools/instances/git."""
import csv
import json

import pytest

from controller import config
from controller.run import main


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    return tmp_path


def test_full_dry_run_reaches_ready_and_writes_everything(dirs, capsys):
    code = main(["--dry-run", "--run-id", "dry-1"])
    assert code == 0, capsys.readouterr()

    state = json.loads((dirs / "logs" / "dry-1_state.json").read_text())
    assert state["stop"]["verdict"] == "ready", state["stop"]
    sc = state["score"]
    assert sc["baseline"] == 8
    assert sc["history"][0] == 8 and sc["history"][-1] == 100
    assert all(sc["gates"].values())
    assert len(state["rounds"]) <= config.limit("max_rounds")
    actions = [r["action"] for r in state["rounds"]]
    assert actions[:2] == ["scan", "triage"]
    assert actions.count("remediate") == 7
    assert "readiness_check" in actions and actions[-1] == "finish"
    resolved = [f for f in state["fixes"] if f["status"] == "resolved"]
    assert len(resolved) == 7
    assert state["metrics"]["second_try"] == 1
    assert state["counters"]["spend_usd"] > 0
    assert set(state["usage_by_agent"]) == {"orchestrator", "scanning", "remediation"}

    events = [json.loads(x)["event"] for x in (dirs / "logs" / "dry-1.jsonl").read_text().splitlines()]
    for e in ("run_start", "round", "score", "run_end"):
        assert e in events
    assert (dirs / "logs" / "dry-1_triage.json").exists()

    out = dirs / "results" / "dry-1"
    report = (out / "report.md").read_text()
    assert "**Verdict: ready**" in report and "(report incomplete)" not in report
    assert "## Verified fixes" in report and "sqli-login-email-cwe89" in report
    rows = list(csv.DictReader((out / "review.csv").open()))
    assert {r["finding_id"] for r in rows} >= {"sqli-login-email-cwe89", "upload-file-cwe770"}
    assert (out / "PATCHES.md").exists()
    page = (out / "report.html").read_text()
    assert '<strong class="ok">Verdict: ready</strong>' in page and "<h2>Verified fixes</h2>" in page


def test_metrics_only_rebuilds_the_report(dirs):
    main(["--dry-run", "--run-id", "dry-2"])
    report = dirs / "results" / "dry-2" / "report.md"
    report.unlink()
    assert main(["--metrics-only", "dry-2"]) == 0
    assert "Verdict: ready" in report.read_text()
    assert report.with_suffix(".html").exists()


def test_too_few_rounds_stops_not_ready_with_a_report(dirs):
    assert main(["--dry-run", "--run-id", "dry-3", "--max-rounds", "4"]) == 1
    state = json.loads((dirs / "logs" / "dry-3_state.json").read_text())
    assert state["stop"]["verdict"] == "not_ready" and "maximum rounds" in state["stop"]["reason"]
    assert (dirs / "results" / "dry-3" / "report.md").exists()
