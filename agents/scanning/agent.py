from pathlib import Path

from agents.scanning.observation_handler import process_observation
from agents.scanning.tool_result import ToolResult


class ScanningAgent:
    """Processes and maintains structured scan observations."""

    def __init__(self, evidence_dir):
        self.evidence_dir = Path(evidence_dir)
        self.scan_history = []

    def record_result(
        self,
        result,
        target_id,
        preset,
        reason,
        duration_s=0.0,
    ):
        """Process a completed tool result."""

        if not isinstance(result, ToolResult):
            raise TypeError("Expected a ToolResult")

        record = process_observation(
            step=len(self.scan_history) + 1,
            tool=result.tool,
            target_id=target_id,
            preset=preset,
            reason=reason,
            observation=result.to_observation(),
            evidence_dir=self.evidence_dir,
            duration_s=duration_s,
        )

        self.scan_history.append(record)

        return record

    def get_history(self):
        """Return the recorded observations."""

        return [record.copy() for record in self.scan_history]

    def summarize_results(self):
        """Summarize the agent's recorded observations."""

        summary = {
            "total_scans": len(self.scan_history),
            "findings": 0,
            "none": 0,
            "errors": 0,
        }

        for record in self.scan_history:
            outcome = record["outcome"]

            if outcome == "finding":
                summary["findings"] += 1
            elif outcome == "none":
                summary["none"] += 1
            elif outcome == "error":
                summary["errors"] += 1

        return summary
