"""Spend and time budget (design doc Section 3.4).

Every agent's LLM usage goes through add_usage: the scanning turn and the
remediation turn return a "usage" list, and the Orchestrator's llm_call log
events are captured by usage_logger().
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from controller import config


def add_usage(state: dict, model: str, tokens_in: int, tokens_out: int, agent: str = "?") -> float:
    price = config.price(model or "")
    cost = tokens_in * price["input"] / 1e6 + tokens_out * price["output"] / 1e6
    c = state["counters"]
    c["tokens_in"] += int(tokens_in or 0)
    c["tokens_out"] += int(tokens_out or 0)
    c["spend_usd"] = round(c["spend_usd"] + cost, 6)
    by = state.setdefault("usage_by_agent", {}).setdefault(
        agent, {"calls": 0, "tokens_in": 0, "tokens_out": 0, "spend_usd": 0.0})
    by["calls"] += 1
    by["tokens_in"] += int(tokens_in or 0)
    by["tokens_out"] += int(tokens_out or 0)
    by["spend_usd"] = round(by["spend_usd"] + cost, 6)
    return cost


def add_usage_list(state: dict, usage: list[dict] | None, agent: str) -> None:
    for u in usage or []:
        add_usage(state, u.get("model") or "", u.get("input_tokens", 0) or 0,
                  u.get("output_tokens", 0) or 0, agent)


def usage_logger(state: dict, log: Callable[[dict], None], agent: str = "orchestrator") -> Callable[[dict], None]:
    """Wrap a `log=` callback so llm_call events also count toward the budget."""
    def _log(event: dict[str, Any]) -> None:
        if event.get("event") == "llm_call":
            add_usage(state, event.get("model") or "", event.get("input_tokens", 0) or 0,
                      event.get("output_tokens", 0) or 0, agent)
        log(event)
    return _log


def minutes_used(state: dict, now: datetime | None = None) -> float:
    start = datetime.fromisoformat(state["started_at"])
    now = now or datetime.now(timezone.utc)
    return (now - start).total_seconds() / 60


def budget_left(state: dict, now: datetime | None = None) -> dict[str, float]:
    b, c = state["budget"], state["counters"]
    return {"spend": round(b["max_spend_usd"] - c["spend_usd"], 4),
            "minutes": round(b["max_minutes"] - minutes_used(state, now), 1),
            "rounds": state["limits"]["max_rounds"] - len(state["rounds"]),
            "scans": state["limits"]["max_scans"] - c["scans"]}


def budget_gone(state: dict, now: datetime | None = None) -> bool:
    left = budget_left(state, now)
    return left["spend"] <= 0 or left["minutes"] <= 0
