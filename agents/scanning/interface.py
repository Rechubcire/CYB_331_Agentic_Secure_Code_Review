from agents.scanning.agent import ScanningAgent
from agents.scanning.scanner import process_scan_output
from agents.scanning.catalog import (
    TARGET_CATALOG,
    validate_selection,
    get_coverage,
)


class ScanningInterface:
    """Interface between the Controller and Scanning Agent."""

    def __init__(self, evidence_dir):
        self.agent = ScanningAgent(evidence_dir)

    def get_target(self, target_id):
        """Return the configuration for an assigned target."""

        if target_id not in TARGET_CATALOG:
            raise ValueError("Unknown target identifier")

        target = TARGET_CATALOG[target_id]

        return {
            "target_id": target_id,
            "category": target["category"],
            "tools": list(target["tools"]),
        }

    def get_target_report(self, target_id):
        """Return collected evidence for one catalog target."""

        target = self.get_target(target_id)

        observations = [
            item
            for item in self.agent.collect_observations()
            if item["record"]["target_id"] == target_id
        ]

        coverage = [
            item
            for item in get_coverage(self.agent.get_history())
            if item["target_id"] == target_id
        ]

        return {
            "target": target,
            "observations": observations,
            "coverage": coverage,
            "review_complete": all(
                item["reviewed"] for item in coverage
            ),
        }

    def submit_result(
        self,
        tool,
        target_id,
        preset,
        reason,
        stdout,
        stderr="",
        return_code=0,
        timed_out=False,
        duration_s=0.0,
    ):
        validate_selection(tool, target_id)

        result = process_scan_output(
            tool=tool,
            stdout=stdout,
            stderr=stderr,
            return_code=return_code,
            timed_out=timed_out,
        )

        return self.agent.record_result(
            result=result,
            target_id=target_id,
            preset=preset,
            reason=reason,
            duration_s=duration_s,
        )

    def request_decision(self, client=None):
        return self.agent.decide(client=client)

    def get_report(self):
        return {
            "agent": "scanning",
            "summary": self.agent.summarize_results(),
            "coverage": get_coverage(self.agent.get_history()),
            "scan_history": self.agent.get_history(),
            "observations": self.agent.collect_observations(),
            "decisions": self.agent.get_decisions(),
        }
