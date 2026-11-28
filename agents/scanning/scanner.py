from agents.scanning.sqlmap_parser import parse_sqlmap_output
from agents.scanning.dalfox_parser import parse_dalfox_output
from agents.scanning.fuxploider_parser import parse_fuxploider_output
from agents.scanning.browser_parser import parse_browser_output


PARSERS = {
    "sqlmap": parse_sqlmap_output,
    "dalfox": parse_dalfox_output,
    "fuxploider": parse_fuxploider_output,
    "browser_check": parse_browser_output,
}


def process_scan_output(
    tool,
    stdout,
    stderr="",
    return_code=0,
    timed_out=False,
):
    """Route collected scanner output to its corresponding parser."""

    if tool not in PARSERS:
        raise ValueError(f"Unsupported scanning tool: {tool}")

    return PARSERS[tool](
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
        timed_out=timed_out,
    )
