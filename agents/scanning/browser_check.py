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


def _dismiss_overlay(page):
    """Dismiss any Angular CDK overlay (welcome banner / cookie consent)."""
    for _ in range(3):
        if page.locator(".cdk-overlay-backdrop").count() > 0:
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)
        else:
            break


def _watch_for_dialog(page):
    """Attach a dialog listener. Call before navigating/clicking."""
    fired = {"value": False}

    def on_dialog(dialog):
        fired["value"] = True
        dialog.dismiss()

    page.on("dialog", on_dialog)
    return fired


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
                    page.goto(url, timeout=BROWSER_CHECK_TIMEOUT_MS, wait_until="networkidle")
                    _dismiss_overlay(page)
                    page.get_by_text(product_name).first.click(timeout=5000)
                    page.wait_for_timeout(1500)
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
    url = base_url(instance) + page_template.replace("FUZZ", payload)

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        try:
            page = browser.new_page()
            fired = _watch_for_dialog(page)
            try:
                page.goto(url, timeout=BROWSER_CHECK_TIMEOUT_MS, wait_until="networkidle")
            except Exception:
                pass
            _save_screenshot(page, raw_dir)
        finally:
            browser.close()

    return {
        "fired": fired["value"],
        "payload_id": payload_id,
        "outcome": "finding" if fired["value"] else "none",
    }
