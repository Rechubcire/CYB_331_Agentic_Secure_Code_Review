import pytest

from agents.scanning.fuxploider_parser import parse_fuxploider_output


def _line(ext, valid):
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
    + _line("pdf", valid=True)
    + _line("zip", valid=True)
    + _line("php", valid=True)
    + _line("exe", valid=False)
    + "2026-11-28 19:56:39 INFO - ### Tried 4 extensions,  3 are valid.\n"
)


def test_bad_extension_beyond_allowed_types_is_a_finding():
    result = parse_fuxploider_output(SAMPLE_STDOUT, return_code=0)
    assert set(result["accepted"]) == {"pdf", "zip", "php"}
    assert result["rejected"] == ["exe"]
    assert result["bad"] == ["php"]
    assert result["outcome"] == "finding"


def test_only_allowed_types_accepted_is_outcome_none():
    sample = (
        "2026-11-28 19:56:38 INFO - ### Starting detection of valid extensions ...\n"
        + _line("pdf", valid=True)
        + _line("zip", valid=True)
        + "2026-11-28 19:56:39 INFO - ### Tried 2 extensions,  2 are valid.\n"
    )
    result = parse_fuxploider_output(sample, return_code=0)
    assert result["bad"] == []
    assert result["outcome"] == "none"


def test_strips_ansi_codes_before_matching():
    assert "\x1b[" in SAMPLE_STDOUT
    result = parse_fuxploider_output(SAMPLE_STDOUT, return_code=0)
    assert all("\x1b" not in e for e in result["accepted"])


def test_no_summary_line_raises():
    with pytest.raises(RuntimeError):
        parse_fuxploider_output("garbage, no summary here", return_code=0)


def test_nonzero_return_code_raises():
    with pytest.raises(RuntimeError):
        parse_fuxploider_output("", return_code=1)


def test_nonzero_return_code_with_valid_summary_does_not_raise():
    """fuxploider itself can exit nonzero even after a fully successful
    extension-detection run -- confirmed live against Juice Shop: exit 1
    with a complete, valid summary line (15 extensions tried, 15 valid).
    The return code alone must never be treated as failure; only a
    missing summary line should be.
    """
    result = parse_fuxploider_output(SAMPLE_STDOUT, return_code=1)
    assert set(result["accepted"]) == {"pdf", "zip", "php"}
    assert result["outcome"] == "finding"
