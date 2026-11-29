import re

from agents.scanning.tool_result import ToolResult


def parse_sqlmap_output(
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Convert existing SQLMap output into a ToolResult."""

    findings = []

    database = re.search(
        r"back-end DBMS:\s*([^\r\n]+)",
        stdout,
        re.IGNORECASE,
    )

    parameters = list(re.finditer(
        r"Parameter:\s*(.+?)\s*\((.+)\)\s*$",
        stdout,
        re.MULTILINE,
    ))

    for index, parameter in enumerate(parameters):
        start = parameter.end()

        end = (
            parameters[index + 1].start()
            if index + 1 < len(parameters)
            else len(stdout)
        )

        section = stdout[start:end]

        injection_types = re.findall(
            r"Type:\s*([^\r\n]+)",
            section,
        )

        for injection_type in injection_types:
            findings.append({
                "vulnerability": "SQL injection",
                "parameter": parameter.group(1),
                "method": parameter.group(2),
                "injection_type": injection_type.strip(),
                "database": (
                    database.group(1).strip()
                    if database else None
                ),
            })

    if timed_out:
        status = "timeout"
    elif return_code != 0:
        status = "failed"
    elif findings:
        status = "completed"
    elif "all tested parameters do not appear" in stdout.lower():
        status = "completed"
    else:
        status = "failed"

    return ToolResult(
        tool="sqlmap",
        status=status,
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
