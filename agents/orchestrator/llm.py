"""Anthropic client setup for the orchestrator.

Model comes from .env: DEMO_MODEL when ORCH_DEMO=1, otherwise DEV_MODEL,
otherwise the default below.
"""

from __future__ import annotations

import os

import anthropic
from dotenv import load_dotenv

DEFAULT_MODEL = "claude-opus-5-5"

# Server-side refusal fallback: if a safety classifier declines (likely on a
# security project), the API re-runs the same request on a fallback model.
# Passed via extra_body so it works on SDK versions that predate the keyword.
FALLBACK_BETA = "server-side-fallback-2026-07-01"
FALLBACK_BODY = {"fallbacks": "default"}

# Models that accept the server-side "fallbacks" parameter. Others (e.g. Haiku)
# get plain requests, so a cheaper DEV_MODEL never fails on an unknown parameter.
FALLBACK_MODELS = ("claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5",
                   "claude-fable-5-1", "claude-fable-5-2")


def supports_fallback(model: str) -> bool:
    return any(model == m or model.startswith(m + "-") for m in FALLBACK_MODELS) \
        and not model.startswith("claude-opus-5-1")


def fallback_kwargs(model: str) -> dict:
    """Extra kwargs for client.beta.messages.* calls."""
    if not supports_fallback(model):
        return {}
    return {"betas": [FALLBACK_BETA], "extra_body": dict(FALLBACK_BODY)}


def fallback_kwargs_plain(model: str) -> dict:
    """Same for the non-beta client.messages.create (beta passed as a header)."""
    if not supports_fallback(model):
        return {}
    return {"extra_headers": {"anthropic-beta": FALLBACK_BETA}, "extra_body": dict(FALLBACK_BODY)}


def make_client() -> anthropic.Anthropic:
    load_dotenv()
    return anthropic.Anthropic(max_retries=3)  # reads ANTHROPIC_API_KEY


def model_name() -> str:
    load_dotenv()
    key = "DEMO_MODEL" if os.getenv("ORCH_DEMO") == "1" else "DEV_MODEL"
    return (os.getenv(key) or "").strip() or DEFAULT_MODEL
