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


def make_client() -> anthropic.Anthropic:
    load_dotenv()
    return anthropic.Anthropic(max_retries=3)  # reads ANTHROPIC_API_KEY


def model_name() -> str:
    load_dotenv()
    key = "DEMO_MODEL" if os.getenv("ORCH_DEMO") == "1" else "DEV_MODEL"
    return (os.getenv(key) or "").strip() or DEFAULT_MODEL
