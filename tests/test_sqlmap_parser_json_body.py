from pathlib import Path

from agents.scanning.sqlmap_parser import parse_sqlmap_output


def test_parses_custom_json_post_parameter():
    stdout = Path("tests/samples/sqlmap_json_body_finding.txt").read_text()
    result = parse_sqlmap_output(stdout)

    assert result.status == "completed"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding["vulnerability"] == "SQL injection"
    assert finding["parameter"] == "JSON #1*"
    assert finding["injection_type"] == "boolean-based blind"
    assert finding["database"] == "SQLite"
