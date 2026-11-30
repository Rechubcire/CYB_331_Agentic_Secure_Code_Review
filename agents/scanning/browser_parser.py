from agents.scanning.tool_result import ToolResult


def parse_browser_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Preserve browser evidence without claiming XSS verification."""

    return ToolResult(
        tool="browser_check",
        status="timeout" if timed_out else "failed",
        findings=[],
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
