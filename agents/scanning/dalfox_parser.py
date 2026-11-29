import json

from agents.scanning.tool_result import ToolResult


def parse_dalfox_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Parse a Dalfox v3 JSON report (dalfox scan -f json).

    Confirmed against real Dalfox v3.3.0 output on two "clean" targets
    (a raw JSON API endpoint and an Angular #/ route). The shape of a
    non-empty "findings" entry has not been observed against our
    catalog targets, so a finding is passed through unmodified rather
    than re-keyed into assumed field names.
    """
    if timed_out:
        return ToolResult(
            tool="dalfox", status="timeout", findings=[],
            stdout=stdout, stderr=stderr, return_code=return_code,
        )

    if return_code != 0:
        return ToolResult(
            tool="dalfox", status="failed", findings=[],
            stdout=stdout, stderr=stderr, return_code=return_code,
        )

    try:
        report = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return ToolResult(
            tool="dalfox", status="failed", findings=[],
            stdout=stdout, stderr=stderr, return_code=return_code,
        )

    findings = report.get("findings")
    if not isinstance(findings, list):
        return ToolResult(
            tool="dalfox", status="failed", findings=[],
            stdout=stdout, stderr=stderr, return_code=return_code,
        )

    return ToolResult(
        tool="dalfox",
        status="completed",
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
