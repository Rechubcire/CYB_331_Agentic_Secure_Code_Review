import json

from agents.scanning.tool_result import ToolResult


def parse_browser_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Process a browser connectivity report."""

    status = "failed"

    if timed_out:
        status = "timeout"
    elif return_code == 0:
        try:
            report = json.loads(stdout)

            if isinstance(report, dict):
                if report.get("loaded") is True:
                    if report.get("status_code") == 200:
                        status = "completed"

        except (ValueError, TypeError):
            pass

    return ToolResult(
        tool="browser_check",
        status=status,
        findings=[],
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
