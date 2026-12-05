"""通常動作スモーク（CI ブロッキング）。

隔離した作業ディレクトリで ``main.py serve`` を起動し、合成した履歴だけを使って
主要 API の応答・/app と Monitor の表示・WebSocket の接続状態を確かめる。
スキャンは開始せず、検査対象への通信も行わない。

CI で Chromium が起動できない場合は skip せず失敗する（``require_browser``）。
"""
from __future__ import annotations

import json
import urllib.request

from tests.ui_harness import UIHarness, ui_harness  # noqa: F401 — fixture

_SCAN_IDS = ("20261026_100000",)
_API_PATHS = (
    "/health",
    "/api/config/defaults",
    "/api/v1/settings/schema",
    "/api/v1/check-catalog",
    "/api/v1/capability-manifest",
    "/api/v1/scan/status",
    "/api/v1/scans",
)
_FRAME = "document.querySelector('#monitorFrame')?.contentWindow"


def _get_json(base: str, path: str):
    # 環境の proxy 設定を無視して loopback へ直接つなぐ。
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(base + path, timeout=10) as response:
        assert response.status == 200, path
        return json.load(response)


def test_main_apis_respond_without_a_scan(ui_harness: UIHarness):
    bodies = {path: _get_json(ui_harness.server_url, path) for path in _API_PATHS}

    assert bodies["/health"]["status"] == "ok"
    assert bodies["/api/v1/scan/status"]["status"] == "idle"
    listed = json.dumps(bodies["/api/v1/scans"])
    assert all(scan_id in listed for scan_id in _SCAN_IDS)


def test_app_and_monitor_render_and_follow_the_live_channel(ui_harness: UIHarness):
    base = ui_harness.server_url
    page = ui_harness.new_page()
    refused: list[str] = []

    def read_only_loopback(route):
        request = route.request
        if request.method == "GET" and request.url.startswith(base + "/"):
            route.continue_()
        else:
            refused.append(f"{request.method} {request.url}")
            route.abort()

    page.context.route("**/*", read_only_loopback)

    page.goto(f"{base}/app#/portal", wait_until="domcontentloaded")
    page.locator("#summarySurface table tbody tr").first.wait_for()
    assert "store.internal.local" in page.locator("#summarySurface table tbody").inner_text()

    page.locator('[data-route="monitor"]').click()
    page.locator("#monitorFrame").wait_for(state="visible")
    page.wait_for_function(f"() => {_FRAME}?._eventStream?.connected === true")
    badge = page.locator("#monitorModule #wsBadge")
    assert "Disconnected" not in badge.inner_text()

    # 切断が表示へ反映され、自動再接続で戻ること。
    page.frame_locator("#monitorFrame").locator("body").evaluate("() => state.ws.close(1000)")
    page.wait_for_function(
        "() => document.querySelector('#monitorModule')?.shadowRoot"
        "?.querySelector('#wsBadge')?.textContent.includes('Disconnected')"
    )
    page.wait_for_function(f"() => {_FRAME}?._eventStream?.connected === true", timeout=10_000)
    page.wait_for_function(
        "() => !document.querySelector('#monitorModule').shadowRoot"
        ".querySelector('#wsBadge').textContent.includes('Disconnected')"
    )

    ui_harness.assert_no_errors(page)
    assert refused == [], "smoke は loopback への GET だけで完結する"
    assert _get_json(base, "/api/v1/scan/status")["status"] == "idle"
