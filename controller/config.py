"""Load config/settings.json and config/targets.json (design doc Section 3.1).

Everything is read once and cached. Paths that other controller modules share
(repo root, work copy, logs, results) live here too, so tests can point them
somewhere else with monkeypatch.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = PROJECT_ROOT / "config"
WORK_DIR = PROJECT_ROOT / "work" / "juice-shop"
LOGS_DIR = PROJECT_ROOT / "logs"
RESULTS_DIR = PROJECT_ROOT / "results"


def _read_json(name: str) -> Any:
    with (CONFIG_DIR / name).open(encoding="utf-8") as f:
        return json.load(f)


@lru_cache(maxsize=None)
def settings() -> dict[str, Any]:
    return _read_json("settings.json")


@lru_cache(maxsize=None)
def targets() -> dict[str, Any]:
    return _read_json("targets.json")


@lru_cache(maxsize=None)
def presets() -> dict[str, Any]:
    return _read_json("presets.json")


@lru_cache(maxsize=None)
def payloads() -> dict[str, str]:
    return _read_json("payloads.json")


def limits() -> dict[str, int]:
    return settings()["limits"]


def limit(name: str) -> int:
    return settings()["limits"][name]


def timeout(name: str) -> int:
    return settings()["timeouts"][name]


def instance_url(instance: str) -> str:
    """Base URL for "original" or "patched"; anything else is a KeyError."""
    return settings()["instances"][instance]


def target(target_id: str) -> dict[str, Any]:
    return targets()[target_id]


def target_ids() -> list[str]:
    return list(targets())


def price(model: str) -> dict[str, float]:
    table = settings()["prices_per_million_tokens"]
    return table.get(model) or table["default"]


def reload() -> None:
    """Drop the caches (tests that rewrite config files)."""
    for fn in (settings, targets, presets, payloads):
        fn.cache_clear()
