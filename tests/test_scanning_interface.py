from pathlib import Path

import pytest

from agents.scanning.interface import ScanningInterface


def test_interface_report(tmp_path):
    scanner = ScanningInterface(tmp_path)

    scanner.submit_result(
        tool="sqlmap",
        target_id="sqli-search",
        preset="sqlmap",
        reason="Review saved test evidence",
        stdout=Path(
            "tests/samples/sqlmap_finding.txt"
        ).read_text(),
    )

    report = scanner.get_report()

    assert report["agent"] == "scanning"
    assert report["summary"]["findings"] == 1
    assert len(report["scan_history"]) == 1
    assert len(report["observations"]) == 1
    assert len(report["coverage"]) == 8
    assert sum(
        item["reviewed"]
        for item in report["coverage"]
    ) == 1


def test_invalid_target(tmp_path):
    scanner = ScanningInterface(tmp_path)

    with pytest.raises(ValueError):
        scanner.submit_result(
            tool="sqlmap",
            target_id="invalid-target",
            preset="sqlmap",
            reason="Test invalid target",
            stdout="",
        )


def test_invalid_tool_target_pair(tmp_path):
    scanner = ScanningInterface(tmp_path)

    with pytest.raises(ValueError):
        scanner.submit_result(
            tool="sqlmap",
            target_id="upload",
            preset="sqlmap",
            reason="Test invalid combination",
            stdout="",
        )
