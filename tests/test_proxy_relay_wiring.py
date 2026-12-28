"""中継の配線と、要求・応答の区切りごとの判断。待ち受けもブラウザも起動しない。"""
from __future__ import annotations

import asyncio
import gc
from collections import deque
from types import SimpleNamespace

import pytest

from wscan.browser import BrowserManager, WorkerBrowser
from wscan.engine import ScanEngine
from wscan.proxy_relay import ProxyRelay
from wscan.tls_config import TLSConfig

PROXY = "http://real-user:real-pass@127.0.0.1:9"
ORIGIN = "http://wiring.test/"


class Sink:
    def __init__(self):
        self.data = b""

    def write(self, data):
        self.data += data

    async def drain(self):
        pass


def _reader(data: bytes):
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    reader.feed_eof()
    return reader


@pytest.mark.parametrize("error", [RuntimeError("launch failed"), asyncio.CancelledError()])
def test_launch_gets_only_the_relay_which_is_closed_when_it_fails(monkeypatch, error):
    started, launched, closed = [], [], []

    async def close():
        closed.append(True)

    async def start_relay(proxy, *, ca_cert="", on_error=None, allow_unauthenticated=False):
        started.append((proxy, ca_cert, on_error, allow_unauthenticated))
        return SimpleNamespace(url="http://once-user:once-pass@127.0.0.1:2", close=close)

    async def launch(**kwargs):
        launched.append(kwargs)
        raise error

    async def start_playwright():
        return SimpleNamespace(chromium=SimpleNamespace(launch=launch))

    monkeypatch.setattr("wscan.browser.start_proxy_relay", start_relay)
    monkeypatch.setattr("wscan.browser.async_playwright", lambda: SimpleNamespace(start=start_playwright))
    manager = BrowserManager(proxy=PROXY, tls_config=TLSConfig(ca_cert="lab-ca.pem"))
    notes = []
    manager.on_proxy_error = notes.append
    with pytest.raises(type(error)):
        asyncio.run(manager.init())
    assert started == [(manager.proxy, "lab-ca.pem", notes.append, True)]
    assert launched[0]["proxy"] == {
        "server": "http://127.0.0.1:2", "username": "once-user", "password": "once-pass"}
    assert "real-pass" not in str(launched)
    assert closed == [True] and manager._proxy_relay is None


def test_engine_records_relay_errors_as_scan_notes(tmp_path):
    engine = ScanEngine(url=ORIGIN, checks=["xss"], output_dir=str(tmp_path), llm_provider="none")
    engine.browser.on_proxy_error("proxy_error:auth_rejected")
    assert "proxy_error:auth_rejected" in engine.wave_errors


def test_sqli_verification_browser_gets_the_ca_and_the_note_callback(tmp_path, monkeypatch):
    # target_url を持たない context では、TLS の設定を渡しても中身が変わらない。
    tls = TLSConfig(ca_cert="lab-ca.pem", client_cert="c.pem", client_key="k.pem", verify_tls=True)
    assert BrowserManager(tls_config=tls)._context_options() == BrowserManager()._context_options()

    engine = ScanEngine(url=ORIGIN, checks=["sqli"], output_dir=str(tmp_path), llm_provider="none")
    scanner = engine.scanners["sqli"]
    built = []

    class Fake:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            built.append(self)

        async def init(self):
            raise RuntimeError("no browser here")

    monkeypatch.setattr("wscan.browser.BrowserManager", Fake)
    # 並列ワーカーは通知先を持たないので、親のものを使う。
    scanner.browser = SimpleNamespace(_real=engine.browser, tls_config=tls, proxy=PROXY)
    assert asyncio.run(scanner._verify_auth_bypass_fresh_context(None)) is None
    assert built[0].kwargs["tls_config"] is tls
    assert built[0].on_proxy_error == engine.browser.on_proxy_error


def test_later_requests_on_a_connection_must_authenticate_too():
    async def run():
        relay = ProxyRelay(PROXY)
        first = [b"GET http://t.test/first HTTP/1.1\r\n",
                 f"Proxy-Authorization: Basic {relay._token}\r\n".encode(), b"\r\n"]
        upstream = Sink()
        await relay._requests(_reader(b"GET http://t.test/second HTTP/1.1\r\n\r\n"), Sink(),
                              upstream, first, deque())
        assert b"/first" in upstream.data and b"/second" not in upstream.data

    asyncio.run(run())


@pytest.mark.parametrize("challenge, kept, notes", [
    (b'Proxy-Authenticate: Basic realm="t"\r\n', True, ["proxy_error:auth_rejected"]),
    (b'proxy-authenticate: Digest realm="t"\r\n', False, ["proxy_error:auth_scheme_unsupported"]),
    (b'Proxy-Authenticate: Basic realm="t"\r\nProxy-Authenticate: Negotiate\r\n', False,
     ["proxy_error:auth_rejected"]),
    (b"", True, []),
])
def test_plain_http_407_is_forwarded_and_keeps_only_a_basic_challenge(challenge, kept, notes):
    head, rest = b"HTTP/1.1 407 X\r\n", b"Content-Length: 4\r\n\r\nbodyHTTP/1.1 200 X\r\nContent-Length: 2\r\n\r\nok"

    async def run():
        seen, writer = [], Sink()
        relay = ProxyRelay(PROXY, on_error=seen.append)
        await relay._responses(_reader(head + challenge + rest), writer, deque([b"GET", b"GET"]))
        assert writer.data == head + (challenge if kept else b"") + rest
        assert seen == notes

    asyncio.run(run())


class _CDP:
    def __init__(self):
        self.sent, self.handlers = [], {}

    def on(self, event, handler):
        self.handlers[event] = handler

    async def send(self, method, params=None, *, session_id=""):
        self.sent.append((method, params, session_id))
        return {}


class _Page:
    def __init__(self, context):
        self.context, self.handlers = context, {}

    def once(self, event, handler):
        self.handlers[event] = handler


_RELAY = SimpleNamespace(username="once-user", password="once-pass")
_PLAIN = {"patterns": [{"urlPattern": "*"}]}
_ANSWER = {"response": "ProvideCredentials", "username": "once-user", "password": "once-pass"}


@pytest.mark.parametrize("relay", [None, _RELAY])
def test_header_interception_answers_proxy_auth_only_with_a_relay(relay):
    """追加ヘッダ用の Fetch.enable 2 か所（page の session と popup 用の browser CDP）。"""

    async def run():
        page_cdp, browser_cdp = _CDP(), _CDP()

        async def new_cdp_session(page):
            return page_cdp

        manager = BrowserManager()
        manager._proxy_relay = relay
        manager._context = SimpleNamespace(new_cdp_session=new_cdp_session)
        manager._header_browser_cdp = browser_cdp
        page = _Page(manager._context)
        await manager._attach_header_interception(page)
        await manager._enable_fetch_for_attached_header_target(
            {"targetInfo": {"targetId": "popup", "type": "page"}, "sessionId": "s1"})
        enabled = [p for cdp in (page_cdp, browser_cdp) for m, p, _ in cdp.sent if m == "Fetch.enable"]
        if relay is None:
            assert enabled == [_PLAIN, _PLAIN]
            assert set(page_cdp.handlers) == {"Fetch.requestPaused"}
            return
        assert enabled == [{**_PLAIN, "handleAuthRequests": True}] * 2

        def challenge(source):
            return {"requestId": "r1", "authChallenge": {"source": source}}

        async def settle():
            await asyncio.gather(*list(manager._header_pause_tasks))

        # 同じ要求の 2 回目は打ち切る。session が違えば別の要求。対象の認証は Default。
        for source in ("Proxy", "Proxy", "Server"):
            page_cdp.handlers["Fetch.authRequired"](challenge(source))
        manager._on_header_browser_cdp_event("Fetch.authRequired", challenge("Proxy"), "s1")
        await settle()

        def answers(cdp):
            return [(p["authChallengeResponse"], s) for m, p, s in cdp.sent if m == "Fetch.continueWithAuth"]

        assert answers(page_cdp) == [
            (_ANSWER, ""), ({"response": "CancelAuth"}, ""), ({"response": "Default"}, "")]
        assert answers(browser_cdp) == [(_ANSWER, "s1")]

        # requestId が同じでも session の object が違えば答える。
        other = _CDP()
        manager._dispatch_fetch_auth_required(other, challenge("Proxy"))
        await settle()
        assert answers(other) == [(_ANSWER, "")]
        # 記録は session が閉じたら消える（page は close、popup は detach）。打ち切った要求も残さない。
        assert manager._header_auth_answered == {page_cdp: set(), other: {"r1"}, "s1": {"r1"}}
        page.handlers["close"](page)
        manager._on_header_browser_cdp_event("Target.detachedFromTarget", {"sessionId": "s1"}, "")
        assert manager._header_auth_answered == {other: {"r1"}}

    asyncio.run(run())


def test_worker_shares_the_relay_and_the_auth_state_of_its_browser():
    manager = BrowserManager()
    manager._proxy_relay = _RELAY
    manager._playwright = manager._browser = manager._context = None
    worker = WorkerBrowser(manager, page=None)
    assert worker._active_proxy_relay is _RELAY
    assert worker._header_auth_answered is manager._header_auth_answered
    assert worker._header_pause_tasks is manager._header_pause_tasks


def test_every_new_page_is_intercepted_and_close_drops_only_its_own_records():
    """page の記録を id() で持つと、閉じた page の id を使う新しい page が「設定済み」になる。"""

    async def run():
        sessions = []

        async def new_cdp_session(page):
            sessions.append(_CDP())
            return sessions[-1]

        manager = BrowserManager()
        manager._context = SimpleNamespace(new_cdp_session=new_cdp_session)
        # 解放した object の番地は次の object に使われやすい。毎回新しい session が張られること。
        for count in range(1, 21):
            page = _Page(manager._context)
            await manager._attach_header_interception(page)
            assert len(sessions) == count
            del page
            gc.collect()
        manager._header_attached_pages.clear()
        manager._header_cdp_sessions.clear()
        manager._header_attach_tasks.clear()

        old, new = _Page(manager._context), _Page(manager._context)
        await manager._attach_header_interception(old)
        await manager._attach_header_interception(new)
        # close が遅れて届いても、消えるのは閉じた page の記録だけ。
        old.handlers["close"](old)
        assert manager._header_attached_pages == {new}
        assert list(manager._header_cdp_sessions) == list(manager._header_attach_tasks) == [new]

    asyncio.run(run())
