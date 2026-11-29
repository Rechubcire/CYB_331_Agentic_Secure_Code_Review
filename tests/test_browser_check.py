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
    mock_page.evaluate.return_value = False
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
    mock_page.evaluate.return_value = False
    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page
    mock_playwright_obj = MagicMock()
    mock_playwright_obj.chromium.launch.return_value = mock_browser
    mock_sync_playwright.return_value.__enter__.return_value = mock_playwright_obj

    run_browser_check("xss-search", "iframe-alert", "original")

    mock_page.screenshot.assert_not_called()


from agents.scanning.browser_check import _build_fuzz_url


def test_build_fuzz_url_encodes_special_characters():
    url = _build_fuzz_url("original", "/#/search?q=FUZZ", "<script>alert(1)</script>")
    assert "<script>" not in url
    assert "%3Cscript%3E" in url


@patch("agents.scanning.browser_check.sync_playwright")
def test_fallback_detector_confirms_execution_when_dialog_listener_misses_it(mock_sync_playwright):
    """Section 9.5's secondary path: if the native dialog listener
    somehow never fires but the injected alert-override flag shows the
    handler ran, outcome must still be a finding.
    """
    mock_page = MagicMock()
    mock_page.locator.return_value.count.return_value = 0
    mock_page.evaluate.return_value = True  # fallback detector saw it fire
    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page
    mock_playwright_obj = MagicMock()
    mock_playwright_obj.chromium.launch.return_value = mock_browser
    mock_sync_playwright.return_value.__enter__.return_value = mock_playwright_obj

    result = run_browser_check("xss-search", "iframe-alert", "original")

    mock_page.add_init_script.assert_called_once()
    assert result["fired"] is True
    assert result["outcome"] == "finding"


@patch("agents.scanning.browser_check.sync_playwright")
def test_fallback_not_consulted_when_dialog_already_fired(mock_sync_playwright):
    """If the native dialog listener already confirmed execution, the
    fallback check shouldn't even run.
    """
    mock_page = MagicMock()
    mock_page.locator.return_value.count.return_value = 0

    def trigger_dialog_on_registration(event_name, handler):
        if event_name == "dialog":
            handler(MagicMock())

    mock_page.on.side_effect = trigger_dialog_on_registration
    mock_browser = MagicMock()
    mock_browser.new_page.return_value = mock_page
    mock_playwright_obj = MagicMock()
    mock_playwright_obj.chromium.launch.return_value = mock_browser
    mock_sync_playwright.return_value.__enter__.return_value = mock_playwright_obj

    result = run_browser_check("xss-search", "iframe-alert", "original")

    mock_page.evaluate.assert_not_called()
    assert result["fired"] is True
