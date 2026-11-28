from playwright.sync_api import sync_playwright


ALLOWED_INSTANCES = {
    "original": "http://127.0.0.1:3000",
    "patched": "http://127.0.0.1:3001",
}


def check_browser(instance="original"):
    """Verify browser connectivity to a local Juice Shop instance."""

    if instance not in ALLOWED_INSTANCES:
        raise ValueError("Invalid Juice Shop instance")

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)

        try:
            page = browser.new_page()

            response = page.goto(
                ALLOWED_INSTANCES[instance],
                timeout=15000,
                wait_until="domcontentloaded",
            )

            return {
                "instance": instance,
                "status_code": response.status if response else None,
                "title": page.title(),
                "loaded": response is not None and response.ok,
            }

        finally:
            browser.close()
