"""Orchestrator Agent.

Each round the controller builds a ``RoundState`` snapshot (score, gates, open
findings, budget) and asks the orchestrator what to do next. The orchestrator
returns ONE ``Decision`` (which specialist to call, on what, and a one-line
reason). The controller then runs that specialist, re-scans, re-scores and
logs everything. The orchestrator never runs tools and never grades work.

Module layout
-------------
state.py         RoundState / FindingSummary / Gates: read-only input from the controller
actions.py       Action enum + Decision schema (the LLM's structured output)
policy.py        Hard rules in plain Python: stop conditions, decision validation,
                 deterministic fallback when the LLM is unavailable or wrong
prompts.py       System prompt and the per-round user message
llm.py           Thin Anthropic client wrapper (model choice, refusal fallback)
orchestrator.py  Orchestrator.decide(state) -> RoundPlan: ties the above together

Usage from the controller::

    from agents.orchestrator import Orchestrator
    orch = Orchestrator(log=decision_log.write)
    plan = orch.decide(state)       # plan.decision.action, plan.source
"""

from .actions import Action, Decision
from .orchestrator import Orchestrator, RoundPlan
from .state import FindingSummary, Gates, RoundState

__all__ = [
    "Action",
    "Decision",
    "FindingSummary",
    "Gates",
    "Orchestrator",
    "RoundPlan",
    "RoundState",
]
