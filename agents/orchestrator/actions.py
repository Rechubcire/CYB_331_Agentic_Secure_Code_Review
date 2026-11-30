"""What the orchestrator is allowed to ask for. This is the LLM's output schema."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class Action(str, Enum):
    SCAN = "scan"                         # Scanning Agent on one catalog target
    TRIAGE = "triage"                     # Triage Agent on all untriaged raw hits
    REMEDIATE = "remediate"               # Remediation Agent on one open finding
    READINESS_CHECK = "readiness_check"   # controller re-scans the whole catalog
    FINISH = "finish"                     # stop; controller decides ready / not ready


class Decision(BaseModel):
    """One step per round. Exactly one specialist (or the controller) acts on it."""

    model_config = ConfigDict(extra="forbid")

    action: Action
    target_id: str | None = Field(
        default=None,
        description="Catalog target id, or 'all' for every unscanned target. Required for 'scan', otherwise null.",
    )
    finding_id: str | None = Field(
        default=None, description="Open finding id. Required for 'remediate', otherwise null."
    )
    reason: str = Field(description="One short sentence explaining why this step is next.")
