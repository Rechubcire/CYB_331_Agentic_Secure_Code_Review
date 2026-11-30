"""Offline tests for the orchestrator's hard rules and control flow (no API calls)."""

from __future__ import annotations

from types import SimpleNamespace

from agents.orchestrator import Action, Decision, FindingSummary, Gates, Orchestrator, RoundState
from agents.orchestrator import policy

GATES_FAIL = Gates(score_ok=False, no_open_crit_high=False, catalog_rescanned=False, smoke_ok=True)


def make_state(**over) -> RoundState:
    base = dict(
        run_id="test",
        round=3,
        score=40,
        score_history=[8, 40],
        gates=GATES_FAIL,
        findings=[
            FindingSummary("F-1", "sqli-login", "CWE-89", "critical", "open"),
            FindingSummary("F-2", "xss-track", "CWE-79", "medium", "open"),
            FindingSummary("F-3", "upload", "CWE-434", "high", "fixed"),
        ],
        unscanned_targets=[],
        untriaged_raw=0,
        rounds_without_improvement=0,
        budget_left_usd=5.0,
    )
    base.update(over)
    return RoundState(**base)


# ---- policy -------------------------------------------------------------

def test_hard_stop_limits():
    assert policy.hard_stop(make_state()) is None
    assert "round limit" in policy.hard_stop(make_state(round=16))
    assert "no score improvement" in policy.hard_stop(make_state(rounds_without_improvement=3))
    assert "budget" in policy.hard_stop(make_state(budget_left_usd=0))


def test_validate_rejects_out_of_catalog_target():
    d = Decision(action=Action.SCAN, target_id="http://evil.example", reason="x")
    assert policy.validate(d, make_state())


def test_validate_rejects_closed_or_exhausted_finding():
    s = make_state(findings=[FindingSummary("F-1", "sqli-login", "CWE-89", "critical", "open", fix_attempts=2)])
    assert policy.validate(Decision(action=Action.REMEDIATE, finding_id="F-1", reason="x"), s)
    assert policy.validate(Decision(action=Action.REMEDIATE, finding_id="F-3", reason="x"), make_state())


def test_validate_accepts_good_remediate():
    d = Decision(action=Action.REMEDIATE, finding_id="F-1", reason="critical SQLi first")
    assert policy.validate(d, make_state()) == []


def test_fallback_order():
    assert policy.fallback(make_state(unscanned_targets=["xss-search"])).action is Action.SCAN
    assert policy.fallback(make_state(untriaged_raw=4)).action is Action.TRIAGE
    d = policy.fallback(make_state())
    assert d.action is Action.REMEDIATE and d.finding_id == "F-1"  # critical beats medium
    assert policy.fallback(make_state(findings=[])).action is Action.READINESS_CHECK


# ---- orchestrator control flow (fake client) ----------------------------

class FakeClient:
    """Mimics client.beta.messages.parse, returning queued Decisions."""

    def __init__(self, *outputs):
        self.outputs = list(outputs)
        self.calls = 0
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    def _parse(self, **kwargs):
        self.calls += 1
        out = self.outputs.pop(0)
        return SimpleNamespace(
            model="fake",
            stop_reason="end_turn" if out else "refusal",
            parsed_output=out,
            usage=SimpleNamespace(input_tokens=1, output_tokens=1, cache_read_input_tokens=0),
        )


def test_llm_decision_used_when_valid():
    good = Decision(action=Action.REMEDIATE, finding_id="F-1", reason="critical first")
    plan = Orchestrator(client=FakeClient(good), model="fake").decide(make_state())
    assert plan.source == "llm" and plan.decision.finding_id == "F-1"


def test_invalid_then_retry():
    bad = Decision(action=Action.SCAN, target_id="nope", reason="x")
    good = Decision(action=Action.REMEDIATE, finding_id="F-2", reason="y")
    client = FakeClient(bad, good)
    plan = Orchestrator(client=client, model="fake").decide(make_state())
    assert plan.source == "llm_retry" and client.calls == 2


def test_refusal_falls_back():
    events = []
    plan = Orchestrator(client=FakeClient(None), model="fake", log=events.append).decide(make_state())
    assert plan.source == "fallback"
    assert any(e["event"] == "orchestrator_llm_error" for e in events)


def test_hard_stop_skips_llm():
    client = FakeClient()
    plan = Orchestrator(client=client, model="fake").decide(make_state(round=16))
    assert plan.decision.action is Action.FINISH and plan.source == "rule" and client.calls == 0
