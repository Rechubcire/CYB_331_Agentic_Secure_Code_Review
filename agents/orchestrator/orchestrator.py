"""Orchestrator.decide(): one decision per round.

Flow:
  1. policy.hard_stop  -> FINISH without calling the LLM
  2. ask the LLM for a Decision (structured output)
  3. policy.validate   -> on errors, retry once with the errors as feedback
  4. still invalid, refused, or API error -> policy.fallback
Every step is reported through the ``log`` callback (the controller writes it
to logs/<run_id>.jsonl).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Literal

import anthropic

from . import llm, policy, prompts
from .actions import Action, Decision
from .state import RoundState

LogFn = Callable[[dict[str, Any]], None]
Source = Literal["llm", "llm_retry", "fallback", "rule"]


@dataclass(frozen=True)
class RoundPlan:
    decision: Decision
    source: Source      # who chose it: the LLM, the fallback, or a hard rule


class LLMUnavailable(Exception):
    """The model refused, hit max_tokens, or returned nothing parseable."""


class Orchestrator:
    def __init__(
        self,
        client: anthropic.Anthropic | None = None,
        model: str | None = None,
        log: LogFn | None = None,
        effort: str = "medium",
        max_validation_retries: int = 1,
    ) -> None:
        self.client = client or llm.make_client()
        self.model = model or llm.model_name()
        self.log: LogFn = log or (lambda _event: None)
        self.effort = effort
        self.max_validation_retries = max_validation_retries

    # ---- public ---------------------------------------------------------

    def decide(self, state: RoundState) -> RoundPlan:
        stop = policy.hard_stop(state)
        if stop:
            return self._done(state, Decision(action=Action.FINISH, reason=stop), "rule")

        errors: list[str] = []
        for attempt in range(self.max_validation_retries + 1):
            try:
                decision = policy.clean(self._ask_llm(state, errors))
            except (LLMUnavailable, anthropic.APIError) as exc:
                self.log({"event": "orchestrator_llm_error", "round": state.round, "error": repr(exc)})
                break
            errors = policy.validate(decision, state)
            if not errors:
                return self._done(state, decision, "llm" if attempt == 0 else "llm_retry")
            self.log({
                "event": "orchestrator_rejected",
                "round": state.round,
                "decision": decision.model_dump(mode="json"),
                "errors": errors,
            })

        return self._done(state, policy.fallback(state), "fallback")

    # ---- internals ------------------------------------------------------

    def _ask_llm(self, state: RoundState, errors: list[str]) -> Decision:
        t0 = time.monotonic()
        response = self.client.beta.messages.parse(
            model=self.model,
            max_tokens=16000,
            betas=[llm.FALLBACK_BETA],
            extra_body=llm.FALLBACK_BODY,
            output_config={"effort": self.effort},
            system=[{"type": "text", "text": prompts.SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            messages=[{"role": "user", "content": prompts.round_message(state, errors)}],
            output_format=Decision,
        )
        self.log({
            "event": "llm_call",
            "agent": "orchestrator",
            "round": state.round,
            "model": response.model,
            "stop_reason": response.stop_reason,
            "input_tokens": response.usage.input_tokens,
            "output_tokens": response.usage.output_tokens,
            "cache_read_tokens": response.usage.cache_read_input_tokens,
            "seconds": round(time.monotonic() - t0, 2),
        })
        if response.stop_reason == "refusal":
            raise LLMUnavailable(f"refusal: {getattr(response, 'stop_details', None)}")
        if response.stop_reason == "max_tokens" or response.parsed_output is None:
            raise LLMUnavailable(f"no parsed output (stop_reason={response.stop_reason})")
        return response.parsed_output

    def _done(self, state: RoundState, decision: Decision, source: Source) -> RoundPlan:
        self.log({
            "event": "orchestrator_decision",
            "round": state.round,
            "source": source,
            **decision.model_dump(mode="json"),
        })
        return RoundPlan(decision=decision, source=source)
