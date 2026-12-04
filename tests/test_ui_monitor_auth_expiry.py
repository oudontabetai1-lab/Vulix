"""認証の失効と一時的な切断の区別を、実 uvicorn と Chromium で確かめる（dummy token、scan は開始しない）。"""
import socket
import threading
import time

import pytest
import uvicorn

from wscan.monitor import MonitorServer

TOKEN = "dummy-token"


class _Server:
    """同じ port で止めて立て直せる、認証つきの MonitorServer。"""

    def __init__(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"

    def start(self):
        app = MonitorServer(port=self.port, auth_token=TOKEN).app
        self.server = uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=self.port, log_level="error", timeout_graceful_shutdown=1))
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            assert time.monotonic() < deadline, "server did not start"
            time.sleep(0.05)

    def stop(self):
        self.server.should_exit = True
        self.thread.join(15)
        assert not self.thread.is_alive()


@pytest.fixture
def server():
    s = _Server()
    s.start()
    yield s
    s.stop()


@pytest.fixture
def page():
    sync_api = pytest.importorskip("playwright.sync_api")
    with sync_api.sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:  # Chromium 不在
            if "Executable doesn't exist" in str(exc):
                pytest.skip("Chromium not available")
            raise
        yield browser.new_page()
        browser.close()


def _login(page, server):
    page.goto(f"{server.url}/login")
    page.fill("input[name=token]", TOKEN)
    with page.expect_navigation():
        page.press("input[name=token]", "Enter")


def _connection(page):
    return page.evaluate("""() => { const f = document.querySelector('#monitorFrame');
      const w = f ? f.contentWindow : window;
      return w.VulixScanPresentation.deriveConnectionState(w._eventStream); }""")


def _wait(page, expected):
    deadline = time.monotonic() + 20
    while (actual := _connection(page)) != expected:
        assert time.monotonic() < deadline, actual
        page.wait_for_timeout(100)


def test_temporary_outage_keeps_reconnecting(page, server):
    _login(page, server)
    page.goto(f"{server.url}/monitor")
    page.wait_for_function("() => window._eventStream && window._eventStream.connected")

    server.stop()
    _wait(page, "reconnecting")
    page.wait_for_timeout(3500)  # 失敗する再接続を 1 回以上挟む
    assert _connection(page) == "reconnecting"
    assert page.locator("#wsAuthErrorBanner").count() == 0

    server.start()
    _wait(page, "connected")


@pytest.mark.parametrize("path", ["/monitor", "/app#/monitor"])
def test_expired_session_asks_for_login_and_stops_retrying(page, server, path):
    sockets = []
    page.on("websocket", lambda ws: sockets.append(ws))
    _login(page, server)
    page.goto(f"{server.url}{path}")
    page.wait_for_function("""() => { const f = document.querySelector('#monitorFrame');
      const w = f ? f.contentWindow : window; return Boolean(w._eventStream && w._eventStream.connected); }""")

    page.context.clear_cookies()
    # 失効後の再接続を起こす。
    page.evaluate("""() => { const f = document.querySelector('#monitorFrame');
      (f ? f.contentWindow : window)._eventStream.ws.close(); }""")
    _wait(page, "auth_required")
    count = len(sockets)
    page.wait_for_timeout(3500)
    assert len(sockets) == count and _connection(page) == "auth_required"

    if path == "/monitor":
        assert "4401" in page.locator("#wsBadge").inner_text()
        assert "/login" in page.locator("#wsAuthErrorBanner a").get_attribute("href")
    else:
        assert page.locator("#scanContext .scan-conn-badge").inner_text() == "⊘ 再ログインが必要"
        # イベント未受信の idle なので unknown。実行状態は完了にならない。
        assert page.locator("#scanContext .scan-freshness-badge").get_attribute("data-freshness") in ("stale", "unknown")
        assert page.locator("#scanContext .scan-state-badge").get_attribute("data-state") == "idle"
        assert page.locator("#message a[href='/login']").is_visible()
