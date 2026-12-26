"""実 serve + 実ブラウザで /app の遠隔ブラウザを通す（Nightly。対象は loopback の小さなページ）。"""
from __future__ import annotations

import http.server
import threading
import urllib.parse

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness  # noqa: F401

TYPED = "dummy-typed-secret"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"

# 入力欄は遠隔ブラウザの画面(1280x800)上の決まった位置に置く。
PAGE = b"""<!doctype html><meta charset="utf-8"><title>target</title>
<form method="post" action="/submit">
<input id="secret" name="secret" type="password" style="position:absolute;left:100px;top:100px;width:600px;height:60px">
</form>
<input id="otp" name="otp" autocomplete="one-time-code" style="position:absolute;left:100px;top:300px;width:600px;height:60px">
"""


def test_remote_browser_end_to_end(ui_harness: UIHarness):
    require_browser()
    received: list[str] = []

    class Target(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(PAGE)

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            received.extend(urllib.parse.parse_qs(body).get("secret", []))
            self.do_GET()

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    screen = page.locator("#manualCrawlRemoteScreen")
    has_image = "() => document.getElementById('manualCrawlRemoteScreen').hasAttribute('src')"

    def click_remote(x: int, y: int) -> None:
        screen.scroll_into_view_if_needed()
        box = screen.bounding_box()
        page.mouse.click(box["x"] + box["width"] * x / 1280, box["y"] + box["height"] * y / 800)

    try:
        page.goto(f"{ui_harness.server_url}/app#/setup?focus=manual-crawl", wait_until="domcontentloaded")
        page.locator("#manualCrawlStartUrl").fill(f"http://127.0.0.1:{server.server_address[1]}/")
        page.evaluate(
            "secret => { document.getElementById('cfgMfaType').value = 'totp';"
            " document.getElementById('cfgMfaTotpSecret').value = secret; }",
            TOTP_SECRET,
        )
        page.locator("#manualCrawlRemoteBtn").click()
        page.wait_for_function(has_image)
        page.wait_for_function("() => document.getElementById('manualCrawlRemoteScreen').naturalWidth === 1280")

        # クリックした位置の欄へ文字が入り、送信した値が対象に届く
        click_remote(400, 130)
        page.locator("#manualCrawlTextInput").fill(TYPED)
        page.keyboard.press("Enter")
        screen.focus()
        page.keyboard.press("Enter")
        for _ in range(300):
            if received:
                break
            page.wait_for_timeout(20)
        assert received == [TYPED]

        # OTP 欄の指定が認証の設定へ入る
        page.locator("#manualCrawlArmMfaBtn").click()
        click_remote(400, 330)
        page.wait_for_function("() => document.getElementById('cfgMfaSelector').value.includes('otp')")

        # 静止したページでも、開き直すと今の画面が届く
        page.locator("[data-route='portal']").click()
        page.wait_for_function("() => !(" + has_image[6:] + ")")
        page.locator("[data-route='setup']").click()
        page.wait_for_function(has_image)

        page.locator("#manualCrawlStopBtn").click()
        page.wait_for_function("() => document.getElementById('manualCrawlStatus').textContent.startsWith('停止済み')")
        assert page.evaluate(has_image) is False
        saved = page.locator("#cfgManualCrawlFile").input_value()
        assert saved.endswith("manual_crawl.json")

        # 入力した文字と秘密は、保存物・監査・ブラウザの保存領域に無い
        stored = page.evaluate("() => JSON.stringify([{...localStorage}, {...sessionStorage}])")
        audit = page.evaluate("async () => await (await fetch('/api/v1/audit')).text()")
        files = [p for p in ui_harness.output_dir.rglob("*") if p.is_file()]
        assert any(p.name == "manual_crawl.json" for p in files), files
        for secret in (TYPED, TOTP_SECRET):
            assert secret not in stored and secret not in audit
            for path in files:
                assert secret.encode() not in path.read_bytes(), path
        ui_harness.assert_no_errors(page)
    finally:
        page.close()
        server.shutdown()
        server.server_close()
