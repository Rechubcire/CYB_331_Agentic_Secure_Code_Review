from pathlib import Path

from agents.scanning.observation_handler import process_observation
from agents.scanning.tool_result import ToolResult
from agents.scanning.llm import analyze_observations
from agents.scanning.evidence import load_evidence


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

        return record.copy()

    def get_history(self):
        return [record.copy() for record in self.scan_history]

    def summarize_results(self):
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

    def collect_observations(self):
        """Collect records and their supporting evidence."""

        observations = []

        for record in self.get_history():
            evidence = load_evidence(record["raw_file"])

            observations.append({
                "record": record,
                "evidence": {
                    "status": evidence.get("status"),
                    "findings": evidence.get("findings", []),
                    "return_code": evidence.get("return_code"),
                },
            })

        return observations

    def analyze_results(self, client=None):
        if not self.scan_history:
            return "No observations available for analysis."

        return analyze_observations(
            self.collect_observations(),
            client=client,
        )
