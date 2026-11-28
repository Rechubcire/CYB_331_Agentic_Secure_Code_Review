import json

from agents.scanning.tool_result import ToolResult


def parse_dalfox_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Process an existing Dalfox SARIF report."""

    findings = []
    status = "failed"

    if timed_out:
        status = "timeout"

    elif return_code == 0:
        try:
            report = json.loads(stdout)

            if not isinstance(report, dict):
                raise ValueError("Invalid report")

            runs = report.get("runs")

            if not isinstance(runs, list) or not runs:
                raise ValueError("Missing SARIF runs")

            for run in runs:
                results = run.get("results", [])

                if not isinstance(results, list):
                    raise ValueError("Invalid results")

                for result in results:
                    findings.append({
                        "category": "XSS-related observation",
                        "rule_id": result.get("ruleId"),
                        "level": result.get("level"),
                        "message": result.get(
                            "message", {}
                        ).get("text"),
                        "verification": "requires review",
                    })

            status = "completed" if findings else "failed"

        except (ValueError, TypeError, AttributeError):
            status = "failed"

    return ToolResult(
        tool="dalfox",
        status=status,
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
