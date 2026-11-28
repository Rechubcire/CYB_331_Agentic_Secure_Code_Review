from dataclasses import dataclass, asdict


@dataclass
class ScanRecord:
    """Represents an observation in the shared scan history."""

    step: int
    tool: str
    target_id: str
    preset: str
    reason: str
    started_at: str
    duration_s: float
    raw_file: str
    outcome: str

    def __post_init__(self):
        if self.outcome not in ("finding", "none", "error"):
            raise ValueError("Invalid scan outcome")

        if self.step < 1:
            raise ValueError("Step must be positive")

        if self.duration_s < 0:
            raise ValueError("Duration cannot be negative")

    def to_dict(self):
        """Convert the record into a JSON-compatible dictionary."""
        return asdict(self)
