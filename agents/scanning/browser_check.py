"""Playwright-based XSS browser check.

Loads a target page with a fixed payload and reports whether the
payload actually EXECUTED (a dialog fired), not merely whether it
appears in the page. For xss-product, the payload is first PUT into
the product description (using a freshly registered lab user, via
juice_shop_client), then restored afterward regardless of outcome.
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


def _load_and_watch_for_dialog(page, url):
    """Navigate to url; return True if any dialog fires while loading."""
    fired = {"value": False}

    def on_dialog(dialog):
        fired["value"] = True
        dialog.dismiss()

    page.on("dialog", on_dialog)
    try:
        page.goto(url, timeout=BROWSER_CHECK_TIMEOUT_MS, wait_until="networkidle")
    except Exception:
        # A page that hangs or errors still may have fired a dialog first;
        # fall through and report what we saw rather than masking it.
        pass
    return fired["value"]


def run_browser_check(target_id, payload_id, instance):
    """Run the browser check. Returns a dict: fired, payload_id, outcome."""
    if target_id not in XSS_TARGETS:
        raise ValueError(f"browser_check is not used on target: {target_id}")
    if payload_id not in PAYLOADS:
        raise ValueError(f"Unknown payload id: {payload_id}")

    payload = PAYLOADS[payload_id]
    endpoint = TARGET_CATALOG[target_id]["endpoint"]

    restore_description = None
    product_path = None

    if target_id == "xss-product":
        product_path = endpoint["product_path"]
        original = get_product(instance, product_path)
        restore_description = original["description"]

        email, password = register_smoke_user(instance)
        token = login(instance, email, password)
        set_product_description(instance, product_path, token, payload)

        url = base_url(instance) + endpoint["browser_page"]
    else:
        page_template = endpoint["browser_page"]
        url = base_url(instance) + page_template.replace("FUZZ", payload)

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                fired = _load_and_watch_for_dialog(page, url)
            finally:
                browser.close()
    finally:
        if target_id == "xss-product":
            set_product_description(instance, product_path, token, restore_description)

    return {
        "fired": fired,
        "payload_id": payload_id,
        "outcome": "finding" if fired else "none",
    }
