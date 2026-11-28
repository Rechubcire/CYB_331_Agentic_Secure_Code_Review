from dataclasses import dataclass, asdict

from agents.scanning.catalog import validate_selection


@dataclass(frozen=True)
class EvidenceRequest:
    """Identify scanner evidence requiring review."""

    tool: str
    target_id: str
    preset: str
    reason: str
    instance: str = "original"

    def __post_init__(self):
        validate_selection(self.tool, self.target_id)

        if self.instance not in ("original", "patched"):
            raise ValueError("Invalid lab instance")

        if not self.preset.strip():
            raise ValueError("Missing preset")

        if not self.reason.strip():
            raise ValueError("Missing reason")

    def to_dict(self):
        return asdict(self)
