from dataclasses import dataclass, field


@dataclass
class ToolResult:
    """Standardized result from a tool operation."""

    tool: str
    status: str
    findings: list = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    return_code: int = 0

    def __post_init__(self):
        if self.status not in ("completed", "failed", "timeout"):
            raise ValueError("Invalid tool status")

        if not isinstance(self.findings, list):
            raise ValueError("Findings must be a list")

    def to_observation(self):
        """Convert the result into a structured observation."""

        return {
            "tool": self.tool,
            "status": self.status,
            "findings": self.findings,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "return_code": self.return_code,
        }
