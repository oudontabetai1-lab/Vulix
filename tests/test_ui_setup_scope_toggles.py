"""/app Setup のスコープ制限・TLS チェックが送信値に届くこと（headless・loopback のみ）。

WebSocket はモックし、スキャンは起動しない。
"""
from __future__ import annotations

import json

import pytest

from tests.ui_harness import UIHarness, require_browser
from wscan.url_scope import redact_config_urls, restore_config_urls, unrestored_config_url_keys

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

    # 基準より緩い側は確認ダイアログが出る（承認して送る）。
    page.on("dialog", lambda dialog: dialog.accept())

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
        assert frames[0].get("confirm") == (["header_scope_enforce"] if checked is False else None)
    finally:
        page.close()


_URL_CFG = {
    "proxy": "http://puser:Dummy-Pw@127.0.0.1:18081",
    "login_url": "http://127.0.0.1:18080/login?token=Dummy-Tok&code=1",
    "openai_base_url": "http://key:Dummy-Key@127.0.0.1:18082/v1",
    "exclude_urls": "\n".join([
        "http://localhost:3000/@vite",
        "http://localhost:3000/@fs",
        "http://u:Dummy@App.test/logout?pass=Dummy#frag=Dummy",
        "http://app.test:80?code=1",
        "http://app.test:80?code=2",
    ]),
}


def test_monitor_reload_sends_redacted_urls_that_restore(harness):
    """/monitor で未編集のまま 読み込み → 開始 → 再読み込み → 開始 しても実値に戻る。"""
    page = harness.new_page()
    frames: list[dict] = []
    keys = tuple(_URL_CFG)

    def on_message(message):
        data = json.loads(message)
        if data.get("action") == "start_scan":
            frames.append(data["config"])

    def defaults(route):
        body = route.fetch().json()
        route.fulfill(json={**body, "llm": "openai_compatible", **redact_config_urls(_URL_CFG)})

    try:
        page.route_web_socket("**/ws", lambda ws: ws.on_message(on_message))
        page.route("**/api/config/defaults", defaults)
        page.goto(f"{harness.server_url}/monitor", wait_until="networkidle")
        for attempt in range(1, 4):
            if attempt > 1:
                page.reload(wait_until="networkidle")
            page.evaluate("""() => {
                document.getElementById('cfgInputUrl').value = 'http://127.0.0.1:18080';
                submitScanConfig();
            }""")
            for _ in range(100):
                if len(frames) == attempt:
                    break
                page.wait_for_timeout(50)
            assert len(frames) == attempt, "start_scan was not sent"
            resolved = restore_config_urls({k: frames[-1][k] for k in keys}, _URL_CFG)
            assert unrestored_config_url_keys(resolved) == [], (attempt, frames[-1])
            excluded = resolved.pop("exclude_urls")
            excluded = "\n".join(excluded) if isinstance(excluded, list) else excluded
            assert {**resolved, "exclude_urls": excluded} == _URL_CFG, attempt
    finally:
        page.close()
