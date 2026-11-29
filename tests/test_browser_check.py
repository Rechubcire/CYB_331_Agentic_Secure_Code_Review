import pytest

from agents.scanning.browser_check import run_browser_check


def test_rejects_unknown_target():
    with pytest.raises(ValueError):
        run_browser_check("upload", "iframe-alert", "original")


def test_rejects_unknown_payload():
    with pytest.raises(ValueError):
        run_browser_check("xss-search", "nonexistent", "original")


from unittest.mock import patch, MagicMock

from agents.scanning.browser_check import run_browser_check


@patch("agents.scanning.browser_check.sync_playwright")
def test_saves_screenshot_when_raw_dir_given(mock_sync_playwright, tmp_path):
    mock_page = MagicMock()
    mock_page.locator.return_value.count.return_value = 0
    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page
    mock_playwright_obj = MagicMock()
    mock_playwright_obj.chromium.launch.return_value = mock_browser
    mock_sync_playwright.return_value.__enter__.return_value = mock_playwright_obj

    result = run_browser_check("xss-search", "iframe-alert", "original", raw_dir=tmp_path)

    mock_page.screenshot.assert_called_once()
    _, kwargs = mock_page.screenshot.call_args
    assert str(tmp_path) in kwargs["path"]
    assert "fired" in result


@patch("agents.scanning.browser_check.sync_playwright")
def test_skips_screenshot_when_raw_dir_is_none(mock_sync_playwright):
    mock_page = MagicMock()
    mock_page.locator.return_value.count.return_value = 0
    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page
    mock_playwright_obj = MagicMock()
    mock_playwright_obj.chromium.launch.return_value = mock_browser
    mock_sync_playwright.return_value.__enter__.return_value = mock_playwright_obj

    run_browser_check("xss-search", "iframe-alert", "original")

    mock_page.screenshot.assert_not_called()
