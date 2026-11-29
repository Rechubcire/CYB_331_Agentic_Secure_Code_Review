from agents.scanning.fuxploider_parser import parse_fuxploider_output


def _line(ext, valid):
    """One fuxploider-style extension-check log fragment.

    Matches the real log format confirmed by reading UploadForm.py
    directly: a "Sending file ..." debug line always appears for every
    extension tried; a separate "seems valid" INFO line (wrapped in raw
    ANSI color escapes) only appears when the upload was accepted.
    """
    sent = f"2026-11-28 19:56:38 DEBUG - Sending file tmpabc123.{ext} with mime type: application/octet-stream\n"
    if not valid:
        return sent
    valid_line = (
        "2026-11-28 19:56:38 INFO - "
        f"\x1b[1m\x1b[42mExtension {ext} seems valid for this form.\x1b[m\n"
    )
    return sent + valid_line


SAMPLE_STDOUT = (
    "2026-11-28 19:56:38 INFO - ### Starting detection of valid extensions ...\n"
    + _line("bmp", valid=True)
    + _line("jpeg", valid=True)
    + _line("svg", valid=True)
    + _line("php", valid=False)
    + "2026-11-28 19:56:39 INFO - ### Tried 4 extensions,  3 are valid.\n"
    "Extensions detection: 0:00:00.128214\n"
)


def test_parses_valid_and_rejected_extensions():
    result = parse_fuxploider_output(stdout=SAMPLE_STDOUT, return_code=0)
    assert result.status == "completed"
    accepted = {f["extension"] for f in result.findings}
    assert accepted == {"bmp", "jpeg", "svg"}
    assert "php" not in accepted


def test_flags_notable_risk_extensions():
    result = parse_fuxploider_output(stdout=SAMPLE_STDOUT, return_code=0)
    by_ext = {f["extension"]: f for f in result.findings}
    assert by_ext["svg"]["notable_risk"] is True
    assert by_ext["bmp"]["notable_risk"] is False
    assert by_ext["jpeg"]["notable_risk"] is False


def test_strips_ansi_codes_before_matching():
    assert "\x1b[" in SAMPLE_STDOUT
    result = parse_fuxploider_output(stdout=SAMPLE_STDOUT, return_code=0)
    assert all("\x1b" not in f["extension"] for f in result.findings)


def test_timeout_short_circuits():
    result = parse_fuxploider_output(stdout="", return_code=-1, timed_out=True)
    assert result.status == "timeout"
    assert result.findings == []


def test_no_summary_line_is_failed():
    result = parse_fuxploider_output(stdout="garbage, no summary here", return_code=0)
    assert result.status == "failed"
    assert result.findings == []


def test_nonzero_return_code_without_summary_is_failed():
    result = parse_fuxploider_output(stdout="", stderr="boom", return_code=1)
    assert result.status == "failed"
