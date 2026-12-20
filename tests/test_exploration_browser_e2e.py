"""Opt-in local Chromium test for deterministic SPA state observation."""
import os
from pathlib import Path

import pytest

from wscan.browser import BrowserManager
from wscan.exploration_adapters import exclusion_reason, page_state_key

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 required")


@pytest.mark.asyncio
async def test_fixture_spa_states_are_distinct_and_mutations_are_excluded():
    url = (Path(__file__).parent / "fixtures" / "exploration_spa.html").resolve().as_uri()
    browser = BrowserManager(headless=True, target_url=url)
    try:
        await browser.init()
        # Local fixture navigation is the only browser navigation in this test.
        await browser.page.goto(url)
        states = []
        for selector, expected in (("[data-view=tab]", "tab"), ("[data-view=modal]", "dialog"),
                                   ("[data-view=menu]", "menu")):
            await browser.page.locator(selector).click()
            text = await browser.page.locator("#view").inner_text()
            if expected == "dialog":
                text = await browser.page.locator("dialog").inner_text()
            states.append(page_state_key(url, {"view": text}))
            if expected == "dialog":
                await browser.page.locator("dialog").evaluate("node => node.close()")
        assert len(set(states)) == 3
        assert exclusion_reason(explicitly_approved=True, in_scope=True, method="POST", operation="submit") == "unsafe_or_unknown_method"
        assert exclusion_reason(explicitly_approved=True, in_scope=True, method="GET", operation="delete") == "unsafe_or_unknown_operation"
    finally:
        await browser.close()
