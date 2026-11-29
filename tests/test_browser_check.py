import pytest

from agents.scanning.browser_check import run_browser_check


def test_rejects_unknown_target():
    with pytest.raises(ValueError):
        run_browser_check("upload", "iframe-alert", "original")


def test_rejects_unknown_payload():
    with pytest.raises(ValueError):
        run_browser_check("xss-search", "nonexistent", "original")
