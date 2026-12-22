"""/app Setup のスコープ制限・TLS チェックが送信値に届くこと（headless・loopback のみ）。

WebSocket はモックし、スキャンは起動しない。
"""
from __future__ import annotations

import json

import pytest

from tests.ui_harness import UIHarness, require_browser

_KEYS = ("header_scope_enforce", "popup_header_intercept", "tls_verify")
_IDS = ("#cfgHeaderScopeEnforce", "#cfgPopupHeaderIntercept", "#field_toggles_tls_verify")


@pytest.fixture(scope="module")
def harness():
    require_browser()
    with UIHarness(seed_fixtures=False) as h:
        yield h


@pytest.mark.parametrize("mode", ["normal", "hybrid"])
@pytest.mark.parametrize("checked", [None, True, False], ids=["default", "on", "off"])
def test_scope_toggles_reach_start_payload(harness, mode, checked):
    page = harness.new_page()
    frames: list[dict] = []

    def on_message(message):
        data = json.loads(message)
        if data.get("action") == "start_scan":
            frames.append(data["config"])

    try:
        page.route_web_socket("**/ws", lambda ws: ws.on_message(on_message))
        page.goto(f"{harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.wait_for_selector("#setupSurface")
        page.wait_for_function("() => document.querySelector('#monitorFrame')?.contentWindow?.state?.ws?.readyState === 1")
        page.locator("#cfgInputUrl").fill("http://127.0.0.1:18080")
        page.locator(f'.setup-mode-btn[data-mode="{mode}"]').click()
        page.locator(".setup-tab").filter(has_text="認証・ネットワーク").click()
        page.evaluate("() => document.querySelectorAll('details').forEach(d => d.open = true)")
        assert page.locator('input[data-toggle="tls_verify"]').count() == 1
        if checked is not None:
            for selector in _IDS:
                page.locator(selector).set_checked(checked)
        page.locator("#setupStartScanBtn").click()
        for _ in range(100):
            if frames:
                break
            page.wait_for_timeout(50)
        assert frames, "start_scan was not sent"
        expected = [True, False, False] if checked is None else [checked] * 3
        assert [frames[0][key] for key in _KEYS] == expected
    finally:
        page.close()
