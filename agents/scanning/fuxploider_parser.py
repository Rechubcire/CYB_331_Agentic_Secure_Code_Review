import re

from agents.scanning.tool_result import ToolResult

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

REQUESTED_EXT_RE = re.compile(r"Sending file tmp\w+\.([A-Za-z0-9]+) with mime type")
VALID_EXT_RE = re.compile(r"Extension (\S+) seems valid for this form")
SUMMARY_RE = re.compile(r"Tried (\d+) extensions,\s*(\d+) are valid")

# Extensions whose acceptance is worth flagging loudly (capable of script
# execution, or markup/XML-based attacks) vs. the harmless image/text
# extensions fuxploider's built-in "-n" list mostly consists of. Every
# accepted extension is still reported as a finding; this only sets a flag.
NOTABLE_RISK_EXTENSIONS = {
    "php", "php3", "php4", "php5", "phtml", "asp", "aspx", "jsp", "jspx",
    "exe", "sh", "bat", "cgi", "pl", "svg", "svgz", "htm", "html", "xml",
}


def parse_fuxploider_output(stdout, stderr="", return_code=0, timed_out=False):
    """Parse fuxploider's extension-detection phase.

    Confirmed against a real run against the Juice Shop /file-upload
    endpoint (fuxploider v1.0.0, "-n 15" mode) and against UploadForm.py's
    source directly: an accepted extension logs "Extension <ext> seems
    valid for this form." wrapped in raw ANSI color escapes
    (UploadForm.py detectValidExtension/isASuccessfulUpload); a rejected
    extension logs nothing at all -- it is only visible as present in a
    "Sending file tmpXXX.<ext>" debug line but absent from the valid set.
    There is no distinct "invalid"/"rejected" log line in the real tool.
    """
    if timed_out:
        return ToolResult(tool="fuxploider", status="timeout", findings=[],
                           stdout=stdout, stderr=stderr, return_code=return_code)

    combined = ANSI_RE.sub("", (stdout or "") + "\n" + (stderr or ""))

    summary = SUMMARY_RE.search(combined)
    if return_code != 0 or not summary:
        return ToolResult(tool="fuxploider", status="failed", findings=[],
                           stdout=stdout, stderr=stderr, return_code=return_code)

    requested = list(dict.fromkeys(REQUESTED_EXT_RE.findall(combined)))
    valid = list(dict.fromkeys(VALID_EXT_RE.findall(combined)))

    findings = [
        {
            "vulnerability": "Unsafe file upload: extension accepted",
            "extension": ext,
            "notable_risk": ext.lower() in NOTABLE_RISK_EXTENSIONS,
        }
        for ext in valid
    ]

    return ToolResult(
        tool="fuxploider",
        status="completed",
        findings=findings,
        stdout=stdout,
        stderr=stderr,
        return_code=return_code,
    )
