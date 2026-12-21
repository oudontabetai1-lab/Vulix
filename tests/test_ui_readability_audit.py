"""Headless readability measurements using the isolated application harness."""
import json

import pytest

from tests.ui_harness import UIHarness, require_browser, ui_harness


@pytest.mark.parametrize("width", [1440, 1280, 768, 720, 640, 384])
def test_readability_measurements(ui_harness: UIHarness, width, tmp_path):
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(width=width, height=1000)
    results = []
    try:
        for route in ["portal", "monitor", "findings", "crawl", "setup", "agent-skills", "settings", "history", "audit"]:
            page.goto(f"{ui_harness.server_url}/app#/{route}")
            page.wait_for_selector("main")
            if route == "setup":
                page.wait_for_selector("#setupSurface")
            page.wait_for_timeout(300)
            result = page.evaluate("""() => {
                const visible = e => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden';
                const clipped = [...document.querySelectorAll('label, button, .setup-check-name')].filter(visible).filter(e => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).textOverflow !== 'ellipsis').map(e => ({text:e.textContent.trim(),class:e.className}));
                return {overflow:document.documentElement.scrollWidth > document.documentElement.clientWidth, clipped};
            }""")
            results.append(dict(route=route, width=width, **result))
        (tmp_path / "readability.json").write_text(json.dumps(results, ensure_ascii=False))
        print(json.dumps(results, ensure_ascii=False))
    finally:
        page.close()
