from pathlib import Path

import pytest

from agents.scanning.sqlmap_parser import parse_sqlmap_output


def test_parses_basic_get_finding():
    stdout = Path("tests/samples/sqlmap_finding.txt").read_text()
    result = parse_sqlmap_output(stdout)

    assert result["outcome"] == "finding"
    assert len(result["injectable"]) == 1
    assert result["injectable"][0]["parameter"] == "q"
    assert result["injectable"][0]["place"] == "GET"
    assert "boolean-based blind" in result["injectable"][0]["techniques"]
    assert result["dbms"] == "SQLite"


def test_no_injection_found_is_outcome_none():
    stdout = "all tested parameters do not appear to be injectable"
    result = parse_sqlmap_output(stdout)
    assert result["outcome"] == "none"
    assert result["injectable"] == []


def test_nonzero_return_code_raises():
    with pytest.raises(RuntimeError):
        parse_sqlmap_output("", return_code=1)
