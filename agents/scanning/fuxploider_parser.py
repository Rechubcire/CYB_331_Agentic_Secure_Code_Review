import re

from agents.scanning.tool_result import ToolResult


def parse_fuxploider_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Process previously collected Fuxploider output."""

    output = stdout + "\n" + stderr

    output = re.sub(
        r"\x1b\[[0-9;]*m",
        "",
        output,
    )

    findings = []

    summary = re.search(
        r"(\d+) entry point\(s\) found using "
        r"(\d+) HTTP requests",
        output,
        re.IGNORECASE,
    )

    if summary:
        entry_points = int(summary.group(1))
        requests = int(summary.group(2))

        if entry_points > 0:
            findings.append({
                "vulnerability": "Potential unsafe file upload",
                "reported_entry_points": entry_points,
                "http_requests": requests,
                "verification": "requires review",
            })

    if timed_out:
        status = "timeout"
    elif return_code != 0:
        status = "failed"
    elif summary:
        status = "completed"
    else:
        status = "failed"

    return ToolResult(
        tool="fuxploider",
        status=status,
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
