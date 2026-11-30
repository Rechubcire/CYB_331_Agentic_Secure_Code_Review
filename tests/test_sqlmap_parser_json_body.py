from pathlib import Path

from agents.scanning.sqlmap_parser import parse_sqlmap_output


def test_parses_custom_json_post_parameter():
    stdout = Path("tests/samples/sqlmap_json_body_finding.txt").read_text()
    result = parse_sqlmap_output(stdout)

    assert result["outcome"] == "finding"
    assert len(result["injectable"]) == 1
    finding = result["injectable"][0]
    assert finding["parameter"] == "JSON #1*"
    assert "boolean-based blind" in finding["techniques"]
    assert result["dbms"] == "SQLite"
