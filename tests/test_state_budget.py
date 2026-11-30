import json
from datetime import datetime, timedelta, timezone

import pytest

from controller import budget, config
from controller import state as cstate


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "LOGS_DIR", tmp_path / "logs")
    monkeypatch.setattr(config, "RESULTS_DIR", tmp_path / "results")
    return tmp_path


def test_new_state_shape_and_folders(dirs):
    s = cstate.new_state({"model": "dev"}, run_id="r1", max_rounds=20)
    assert s["limits"]["max_rounds"] == 20 and s["limits"]["max_scans"] == 60
    assert s["score"] == {"baseline": None, "current": None, "best": None, "history": [],
                          "gates": {}, "gate_details": {}, "gates_build": None}
    assert (dirs / "logs" / "r1").is_dir() and (dirs / "results" / "r1").is_dir()


def test_save_state_is_atomic_json_and_saves_triage(dirs):
    s = cstate.new_state(run_id="r1")
    s["scans"].append({"id": "S-001", "raw_dir": dirs / "x", "started_at": datetime.now(timezone.utc)})

    class T:
        def save(self, path):
            path.write_text("{}")
    path = cstate.save_state(s, T())
    assert json.loads(path.read_text())["scans"][0]["id"] == "S-001"
    assert not path.with_suffix(".json.tmp").exists()
    assert cstate.triage_path("r1").exists()
    assert cstate.load_state("r1")["run_id"] == "r1"


def test_stop_keeps_the_first_reason(dirs):
    s = cstate.new_state(run_id="r1")
    cstate.stop(s, "not_ready", "budget")
    cstate.stop(s, "ready", "later")
    assert s["stop"]["reason"] == "budget"


def test_add_usage_uses_the_price_table(dirs):
    s = cstate.new_state(run_id="r1")
    cost = budget.add_usage(s, "claude-opus-5-5", 1_000_000, 100_000, "remediation")
    assert cost == pytest.approx(4.0 + 2.0)
    assert s["counters"]["tokens_in"] == 1_000_000
    assert s["usage_by_agent"]["remediation"]["calls"] == 1


def test_usage_logger_counts_orchestrator_calls(dirs):
    s = cstate.new_state(run_id="r1")
    seen = []
    log = budget.usage_logger(s, seen.append)
    log({"event": "llm_call", "model": "claude-sonnet-5-5", "input_tokens": 1000, "output_tokens": 100})
    log({"event": "orchestrator_decision"})
    assert len(seen) == 2 and s["counters"]["tokens_out"] == 100
    assert s["usage_by_agent"]["orchestrator"]["calls"] == 1


def test_budget_gone_on_spend_or_time(dirs):
    s = cstate.new_state(run_id="r1")
    assert not budget.budget_gone(s)
    s["counters"]["spend_usd"] = 5.0
    assert budget.budget_gone(s)
    s["counters"]["spend_usd"] = 0
    later = datetime.fromisoformat(s["started_at"]) + timedelta(minutes=121)
    assert budget.budget_gone(s, now=later)
    assert budget.budget_left(s)["rounds"] == 15
