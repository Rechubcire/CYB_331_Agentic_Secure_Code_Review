"""Playwright-based XSS browser check.

Loads a target page with a fixed payload and reports whether the
payload actually EXECUTED (a dialog fired), not merely whether it
appears in the page. For xss-product, the payload is first PUT into
the product description (using a freshly registered lab user, via
juice_shop_client); Juice Shop only renders a product's description
inside its quick-view dialog (not the search list), and loading any
page shows a dismissible CDK overlay (welcome banner / cookie
consent) that must be closed before a click will land. The product
is always restored to its original description afterward.
"""

import json
from pathlib import Path
from urllib.parse import quote

from playwright.sync_api import sync_playwright

from agents.scanning.catalog import TARGET_CATALOG
from agents.scanning.scope import base_url
from agents.scanning.juice_shop_client import (
    register_smoke_user, login, get_product, set_product_description,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
PAYLOADS_PATH = PROJECT_ROOT / "config" / "payloads.json"
PAYLOADS = json.loads(PAYLOADS_PATH.read_text(encoding="utf-8"))

BROWSER_CHECK_TIMEOUT_MS = 10_000
XSS_TARGETS = {"xss-search", "xss-track", "xss-product"}

# Section 9.5's secondary confirmation path ("IF NOT fired AND the
# payload's element is in the live DOM AND its handler/src ran: fired
# <- true"): override window.alert/confirm/prompt at the JS level
# before navigation, so a real execution is confirmed even in the rare
# case the native dialog event doesn't reach Playwright's own listener
# in time. All three payloads (config/payloads.json) are alert-based,
# so this directly confirms "the handler ran" rather than approximating
# it with a DOM-presence check, which would be weaker evidence.
_FALLBACK_DETECTOR_SCRIPT = """
window.__xssFallbackFired = false;
['alert', 'confirm', 'prompt'].forEach(function(name) {
    var original = window[name];
    window[name] = function() {
        window.__xssFallbackFired = true;
        try { return original.apply(window, arguments); } catch (e) { return undefined; }
    };
});
"""


def _dismiss_overlay(page):
    """Dismiss any Angular CDK overlay (welcome banner / cookie consent)."""
    for _ in range(3):
        if page.locator(".cdk-overlay-backdrop").count() > 0:
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)
        else:
            break


def _watch_for_dialog(page):
    """Attach a dialog listener (primary path). Call before navigating."""
    fired = {"value": False}

    def on_dialog(dialog):
        fired["value"] = True
        dialog.dismiss()

    page.on("dialog", on_dialog)
    return fired


def _install_fallback_detector(page):
    """Secondary confirmation path. Call before navigating, alongside
    _watch_for_dialog.
    """
    page.add_init_script(_FALLBACK_DETECTOR_SCRIPT)


def _fallback_fired(page):
    try:
        return bool(page.evaluate("window.__xssFallbackFired === true"))
    except Exception:
        return False


def _save_screenshot(page, raw_dir):
    """Section 9.5: SAVE screenshot to scan.raw_dir/page.png. Best
    effort -- a screenshot failure (page/browser already in a bad
    state) should never be the reason a real result gets lost.
    """
    if raw_dir is None:
        return
    try:
        page.screenshot(path=str(Path(raw_dir) / "page.png"))
    except Exception:
        pass


def _build_fuzz_url(instance, page_template, payload):
    """Section 9.5: 'page <- b + ... + encode(payload)'. Exposed on its
    own so the encoding can be tested directly, without mocking
    Playwright just to check a string.
    """
    return base_url(instance) + page_template.replace("FUZZ", quote(payload, safe=""))


def run_browser_check(target_id, payload_id, instance, raw_dir=None):
    """Run the browser check. Returns a dict: fired, payload_id, outcome."""
    if target_id not in XSS_TARGETS:
        raise ValueError(f"browser_check is not used on target: {target_id}")
    if payload_id not in PAYLOADS:
        raise ValueError(f"Unknown payload id: {payload_id}")

    payload = PAYLOADS[payload_id]
    endpoint = TARGET_CATALOG[target_id]["endpoint"]

    if target_id == "xss-product":
        product_path = endpoint["product_path"]
        original = get_product(instance, product_path)
        restore_description = original["description"]
        product_name = original["name"]

        email, password = register_smoke_user(instance)
        token = login(instance, email, password)
        set_product_description(instance, product_path, token, payload)

        url = base_url(instance) + endpoint["browser_page"]

        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                try:
                    page = browser.new_page()
                    fired = _watch_for_dialog(page)
                    _install_fallback_detector(page)
                    page.goto(url, timeout=BROWSER_CHECK_TIMEOUT_MS, wait_until="networkidle")
                    _dismiss_overlay(page)
                    page.get_by_text(product_name).first.click(timeout=5000)
                    page.wait_for_timeout(1500)
                    if not fired["value"]:
                        fired["value"] = _fallback_fired(page)
                    _save_screenshot(page, raw_dir)
                finally:
                    browser.close()
        finally:
            set_product_description(instance, product_path, token, restore_description)

        return {
            "fired": fired["value"],
            "payload_id": payload_id,
            "outcome": "finding" if fired["value"] else "none",
        }

    # xss-search / xss-track: the payload is injected directly in the URL
    page_template = endpoint["browser_page"]
    url = _build_fuzz_url(instance, page_template, payload)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            fired = _watch_for_dialog(page)
            _install_fallback_detector(page)
            try:
                page.goto(url, timeout=BROWSER_CHECK_TIMEOUT_MS, wait_until="networkidle")
            except Exception:
                pass
            # networkidle tracks network activity, not JS execution -- a
            # failed <img> load can satisfy "no network for 500ms" a few ms
            # before the browser actually dispatches its error event and
            # runs onerror (which calls alert()). Confirmed live: the exact
            # same payload/URL/listeners fired reliably once this wait was
            # added, and consistently did not without it. Matches the
            # xss-product branch above, which already waits before checking.
            page.wait_for_timeout(1500)
            if not fired["value"]:
                fired["value"] = _fallback_fired(page)
            _save_screenshot(page, raw_dir)
        finally:
            browser.close()

    return {
        "fired": fired["value"],
        "payload_id": payload_id,
        "outcome": "finding" if fired["value"] else "none",
    }
