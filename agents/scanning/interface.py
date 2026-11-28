from agents.scanning.agent import ScanningAgent
from agents.scanning.scanner import process_scan_output
from agents.scanning.catalog import validate_selection, get_coverage


class ScanningInterface:
    """Interface between the Controller and Scanning Agent."""

    def __init__(self, evidence_dir):
        self.agent = ScanningAgent(evidence_dir)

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
