"""Everything dispatch/readiness/run call out to, in one place.

controller.run builds the real one (Docker, npm, git, the agents); the dry run
(controller.dryrun) builds one from fakes. Nothing else in the loop knows the
difference.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from controller.log import EventLog


@dataclass
class Services:
    log: EventLog
    triage: Any                                   # agents.triage.TriageAgent
    orchestrator: Any                             # agents.orchestrator.Orchestrator
    instances: Any                                # controller.instances.Instances (or fake)
    smoke: Any                                    # has .run(instance) -> {all_ok, ...}
    raw_root: Path
    # (focus, instance, raw_root, state) -> {"calls", "final_text", "usage"}
    scanning_turn: Callable[..., dict]
    # (finding, state) -> {"status": "resolved"|"unresolved", "attempts": [...]}
    remediate: Callable[[Any, dict], dict]
    # scanning tool -> fn(target_id, preset_or_payload, instance, scan) -> summary
    scanners: dict[str, Callable[..., dict]]
    hardened_commit: Callable[[], str | None]
    ensure_on_hardened: Callable[[], None]
    patched_build: Callable[[], str | None]       # commit whose build :3001 runs
    rebuild_hardened: Callable[[], dict]          # build hardened (both kinds), start :3001
    fetch_scoreboard: Callable[[str], str] | None = None
    export_patches: Callable[[str], str] | None = None
    extra: dict[str, Any] = field(default_factory=dict)
