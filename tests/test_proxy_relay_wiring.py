"""中継の配線と、要求・応答の区切りごとの判断。待ち受けもブラウザも起動しない。"""
from __future__ import annotations

import asyncio
import gc
from collections import deque
from types import SimpleNamespace

import pytest

from wscan.browser import BrowserManager, WorkerBrowser, _header_fetch_enable_params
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


_RELAY = SimpleNamespace(username="once-user", password="once-pass", authenticates=True)
_PLAIN = {"patterns": [{"urlPattern": "*"}]}
_ANSWER = {"response": "ProvideCredentials", "username": "once-user", "password": "once-pass"}


def test_plain_fetch_params_skip_proxy_auth_without_an_authenticating_relay():
    assert _header_fetch_enable_params(SimpleNamespace(authenticates=False)) == _PLAIN
    assert _header_fetch_enable_params(None) == _PLAIN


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


@pytest.mark.parametrize("outcome", ["normal", "error", "cancel"])
def test_agent_browser_scanner_uses_relay_and_closes_on_all_exits(
    monkeypatch, tmp_path, outcome
):
    """AgentBrowserScanner は中継 URL だけを渡して資格情報を渡さず、正常/例外/中止すべてで中継を閉じる。"""
    import sys
    import types
    from wscan.llm_agent_browser import AgentBrowserScanner

    started, closed, profiles, auth_answers, fetch_enables = [], [], [], [], []
    ports = iter([43111, 43222])

    async def start_relay(proxy, *, ca_cert="", on_error=None):
        port = next(ports)
        started.append((proxy, on_error))

        async def close():
            closed.append(port)

        return SimpleNamespace(
            url=f"http://once-u-{port}:once-p-{port}@127.0.0.1:{port}",
            username=f"once-u-{port}",
            password=f"once-p-{port}",
            close=close,
        )

    class ProxySettings:
        def __init__(self, *, server, bypass=None, **credentials):
            self.server = server
            self.bypass = bypass
            self.credentials = credentials
            self.username = credentials.get("username")
            self.password = credentials.get("password")

    class BrowserProfile:
        def __init__(self, **kwargs):
            profiles.append(kwargs)
            self.proxy = kwargs.get("proxy")

    class FakeFetchCommands:
        async def enable(self, *, params, session_id=""):
            fetch_enables.append((params, session_id))

        async def disable(self, *, session_id=""):
            pass

        async def continueRequest(self, *, params, session_id=""):
            pass

        async def failRequest(self, *, params, session_id=""):
            pass

        async def continueWithAuth(self, *, params, session_id=""):
            auth_answers.append((params, session_id))

    class FakeFetchRegistration:
        def __init__(self):
            self.paused_cb = None
            self.auth_cb = None

        def requestPaused(self, cb):
            self.paused_cb = cb

        def authRequired(self, cb):
            self.auth_cb = cb

    class FakeTargetCommands:
        async def setAutoAttach(self, *, params, session_id=""):
            pass

    class FakeTargetRegistration:
        def __init__(self):
            self.cb = None

        def attachedToTarget(self, cb):
            self.cb = cb

    class FakeBrowserSession:
        def __init__(self, *, browser_profile):
            self.browser_profile = browser_profile
            self.agent_focus_target_id = "target-1"
            self.fetch_commands = FakeFetchCommands()
            self.fetch_registration = FakeFetchRegistration()
            self.target_registration = FakeTargetRegistration()
            self._cdp_client_root = SimpleNamespace(
                _event_registry=SimpleNamespace(_handlers={}),
                register=SimpleNamespace(
                    Target=self.target_registration,
                    Fetch=self.fetch_registration,
                ),
                send=SimpleNamespace(
                    Target=FakeTargetCommands(),
                    Fetch=self.fetch_commands,
                ),
            )
            self.killed = False

        async def start(self):
            pass

        async def get_current_page(self):
            return SimpleNamespace(url=ORIGIN)

        async def get_or_create_cdp_session(self, target_id, focus=False):
            return SimpleNamespace(
                cdp_client=self._cdp_client_root,
                session_id="cdp-session-1",
            )

        async def kill(self):
            self.killed = True

    class FakeHistory:
        def final_result(self):
            return "EXPLORATION COMPLETE"

        def extracted_content(self):
            return []

        def is_successful(self):
            return True

        def errors(self):
            return []

    class FakeAgent:
        def __init__(self, *, browser_session, **_kwargs):
            self.browser_session = browser_session

        async def run(self, **_kwargs):
            # 1 回目 Proxy 407 → 中継の使い捨て資格情報、2 回目同一 req → CancelAuth、Server 401 → Default
            auth_cb = self.browser_session.fetch_registration.auth_cb
            assert auth_cb is not None
            auth_cb({"requestId": "req-1", "authChallenge": {"source": "Proxy"}}, "cdp-session-1")
            auth_cb({"requestId": "req-1", "authChallenge": {"source": "Proxy"}}, "cdp-session-1")
            auth_cb({"requestId": "req-2", "authChallenge": {"source": "Server"}}, "cdp-session-1")
            await asyncio.sleep(0)
            if outcome == "error":
                raise RuntimeError("agent boom")
            if outcome == "cancel":
                raise asyncio.CancelledError()
            return FakeHistory()

    from tests.fixtures.agent_eval_fake import FakeController

    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser_use.Agent = FakeAgent
    browser_use.BrowserSession = FakeBrowserSession
    browser_use.Controller = FakeController
    bu_browser = types.ModuleType("browser_use.browser")
    bu_browser.__path__ = []
    bu_profile = types.ModuleType("browser_use.browser.profile")
    bu_profile.BrowserProfile = BrowserProfile
    bu_profile.ProxySettings = ProxySettings
    for name, mod in (
        ("browser_use", browser_use),
        ("browser_use.browser", bu_browser),
        ("browser_use.browser.profile", bu_profile),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr("wscan.llm_agent_browser.start_proxy_relay", start_relay)
    monkeypatch.setattr(
        "wscan.llm_agent_browser._build_llm",
        lambda *_a, **_kw: SimpleNamespace(model="fake-model"),
    )

    out_dir = tmp_path / f"run-{outcome}"
    scanner = AgentBrowserScanner(
        ORIGIN,
        llm_provider="openai_compatible",
        llm_model="fake-model",
        llm_base_url="http://127.0.0.1:8000/v1",
        checks=["xss"],
        max_steps=2,
        agent_vision="off",
        harness_output_dir=out_dir,
        proxy=PROXY,
        extra_headers={"X-Scope": "ok"},
    )
    ctx_before = scanner._auth_context_hash()

    if outcome == "cancel":
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(scanner.run())
    else:
        asyncio.run(scanner.run())

    assert len(started) == 1 and started[0][0] == PROXY
    assert closed == [43111]
    assert scanner._proxy_relay is None
    # Profile には中継の server URL と bypass だけを渡し、資格情報は一切渡さない
    proxy_cfg = profiles[0]["proxy"]
    assert proxy_cfg.server == "http://127.0.0.1:43111"
    assert proxy_cfg.bypass == "<-loopback>"
    assert proxy_cfg.credentials == {}
    assert "real-pass" not in proxy_cfg.server
    assert "once-p-43111" not in proxy_cfg.server
    # Fetch.enable には handleAuthRequests=True、authRequired 応答は中継の使い捨て資格情報のみ
    assert fetch_enables == [({"patterns": [{"urlPattern": "*"}], "handleAuthRequests": True}, "cdp-session-1")]
    responses = [params["authChallengeResponse"] for params, _ in auth_answers]
    expected_triplet = [
        {"response": "ProvideCredentials", "username": "once-u-43111", "password": "once-p-43111"},
        {"response": "CancelAuth"},
        {"response": "Default"},
    ]
    assert responses[:3] == expected_triplet
    assert len(responses) % 3 == 0
    for i in range(0, len(responses), 3):
        assert responses[i : i + 3] == expected_triplet
    assert "real-pass" not in str(auth_answers)
    # 中継の動的ポートは resume の同一性（_auth_context_hash / spec_hash）に入らない
    assert scanner._auth_context_hash() == ctx_before
    if outcome == "normal":
        resumed = AgentBrowserScanner(
            ORIGIN,
            llm_provider="openai_compatible",
            llm_model="fake-model",
            llm_base_url="http://127.0.0.1:8000/v1",
            checks=["xss"],
            max_steps=2,
            agent_vision="off",
            harness_output_dir=out_dir,
            resume=True,
            proxy=PROXY,
            extra_headers={"X-Scope": "ok"},
        )
        # 別ポートの中継（43222）で resume しても spec mismatch にならない
        resumed_result = asyncio.run(resumed.run())
        assert "spec mismatch" not in str(resumed_result.error or "")
        assert closed == [43111, 43222]


@pytest.mark.parametrize(
    "kill_mode",
    [
        "hung_kill",
        "kill_error",
        "cancel_during_kill",
        "swallow_hang",
        "swallow_hang_cancel",
        "abandoned_task_error",
    ],
)
def test_agent_browser_scanner_closes_relay_when_kill_hangs_fails_or_cancels(
    monkeypatch, tmp_path, kill_mode
):
    """browser.kill が応答しない・取り消しを握りつぶす・例外・取り消しのいずれでも中継を必ず閉じる。"""
    import sys
    import types
    import wscan.llm_agent_browser as agent_mod
    from tests.fixtures.agent_eval_fake import FakeController

    closed: list[str] = []
    kill_entered = asyncio.Event()
    never_finish = asyncio.Event()
    stop_swallow = False
    loop_exceptions: list[dict] = []

    async def start_relay(proxy, *, ca_cert="", on_error=None):
        async def close():
            closed.append("closed")

        return SimpleNamespace(
            url="http://once-u:once-p@127.0.0.1:43333",
            username="once-u",
            password="once-p",
            close=close,
        )

    class BrowserSession:
        def __init__(self, *, browser_profile):
            self.browser_profile = browser_profile

        async def kill(self):
            kill_entered.set()
            if kill_mode in ("hung_kill", "cancel_during_kill"):
                await never_finish.wait()
            elif kill_mode in ("swallow_hang", "swallow_hang_cancel"):
                while not stop_swallow:
                    try:
                        await never_finish.wait()
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.01)
                return
            elif kill_mode == "abandoned_task_error":
                try:
                    await never_finish.wait()
                finally:
                    raise RuntimeError("late abandoned kill error")
            raise RuntimeError("synthetic kill failure")

    class FakeHistory:
        def final_result(self):
            return "EXPLORATION COMPLETE"

        def extracted_content(self):
            return []

        def is_successful(self):
            return True

        def errors(self):
            return []

    class FakeAgent:
        def __init__(self, **_kwargs):
            pass

        async def run(self, **_kwargs):
            return FakeHistory()

    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser_use.Agent = FakeAgent
    browser_use.BrowserSession = BrowserSession
    browser_use.Controller = FakeController
    bu_browser = types.ModuleType("browser_use.browser")
    bu_browser.__path__ = []
    bu_profile = types.ModuleType("browser_use.browser.profile")
    bu_profile.BrowserProfile = lambda **kwargs: SimpleNamespace(**kwargs)
    bu_profile.ProxySettings = lambda **kwargs: SimpleNamespace(**kwargs)
    for name, mod in (
        ("browser_use", browser_use),
        ("browser_use.browser", bu_browser),
        ("browser_use.browser.profile", bu_profile),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr(agent_mod, "start_proxy_relay", start_relay)
    monkeypatch.setattr(agent_mod, "_BROWSER_KILL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(
        agent_mod,
        "_build_llm",
        lambda *_a, **_kw: SimpleNamespace(model="fake-model"),
    )

    async def exercise():
        nonlocal stop_swallow
        loop = asyncio.get_running_loop()
        prev_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda _loop, ctx: loop_exceptions.append(ctx))
        scanner = agent_mod.AgentBrowserScanner(
            ORIGIN,
            llm_provider="openai_compatible",
            llm_model="fake-model",
            llm_base_url="http://127.0.0.1:8000/v1",
            checks=["xss"],
            max_steps=1,
            agent_vision="off",
            proxy=PROXY,
        )

        async def ok_guard(_session):
            return True

        scanner._enable_request_scoped_headers = ok_guard
        task = asyncio.create_task(scanner.run())
        try:
            await asyncio.wait_for(kill_entered.wait(), timeout=2.0)
            if kill_mode in ("cancel_during_kill", "swallow_hang_cancel"):
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, timeout=2.0)
            else:
                result = await asyncio.wait_for(task, timeout=2.0)
                assert result.success
            assert closed == ["closed"]
            assert scanner._proxy_relay is None
            assert scanner._proxy_auth_answered == {}
            await asyncio.sleep(0.05)
            assert loop_exceptions == []
        finally:
            stop_swallow = True
            never_finish.set()
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await asyncio.sleep(0.02)
            loop.set_exception_handler(prev_handler)

    asyncio.run(exercise())


def test_agent_browser_scanner_capture_timeout_preserves_cookies_and_records_note(
    monkeypatch,
):
    """storage 取得が期限切れでも取得済み Cookie・秘密登録を保ち、観測記録を残して中継を閉じる。"""
    import sys
    import types
    import wscan.llm_agent_browser as agent_mod
    from tests.fixtures.agent_eval_fake import FakeController

    closed: list[str] = []
    never_finish = asyncio.Event()
    cookie_secret = "dummy-session-cookie-secret-999"

    async def start_relay(proxy, *, ca_cert="", on_error=None):
        async def close():
            closed.append("closed")

        return SimpleNamespace(
            url="http://once-u:once-p@127.0.0.1:43334",
            username="once-u",
            password="once-p",
            close=close,
        )

    class BrowserSession:
        def __init__(self, *, browser_profile):
            self.browser_profile = browser_profile

        async def cookies(self):
            return [
                {
                    "name": "sid",
                    "value": cookie_secret,
                    "domain": "wiring.test",
                    "path": "/",
                }
            ]

        async def export_storage_state(self):
            await never_finish.wait()

        async def kill(self):
            return None

    class FakeHistory:
        def final_result(self):
            return "EXPLORATION COMPLETE"

        def extracted_content(self):
            return []

        def is_successful(self):
            return True

        def errors(self):
            return []

    class FakeAgent:
        def __init__(self, **_kwargs):
            pass

        async def run(self, **_kwargs):
            return FakeHistory()

    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser_use.Agent = FakeAgent
    browser_use.BrowserSession = BrowserSession
    browser_use.Controller = FakeController
    bu_browser = types.ModuleType("browser_use.browser")
    bu_browser.__path__ = []
    bu_profile = types.ModuleType("browser_use.browser.profile")
    bu_profile.BrowserProfile = lambda **kwargs: SimpleNamespace(**kwargs)
    bu_profile.ProxySettings = lambda **kwargs: SimpleNamespace(**kwargs)
    for name, mod in (
        ("browser_use", browser_use),
        ("browser_use.browser", bu_browser),
        ("browser_use.browser.profile", bu_profile),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr(agent_mod, "start_proxy_relay", start_relay)
    monkeypatch.setattr(agent_mod, "_BROWSER_KILL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(
        agent_mod,
        "_build_llm",
        lambda *_a, **_kw: SimpleNamespace(model="fake-model"),
    )

    async def exercise():
        scanner = agent_mod.AgentBrowserScanner(
            ORIGIN,
            llm_provider="openai_compatible",
            llm_model="fake-model",
            llm_base_url="http://127.0.0.1:8000/v1",
            checks=["xss"],
            max_steps=1,
            agent_vision="off",
            proxy=PROXY,
        )

        async def ok_guard(_session):
            return True

        scanner._enable_request_scoped_headers = ok_guard
        try:
            result = await asyncio.wait_for(scanner.run(), timeout=2.0)
            assert result.success
            assert closed == ["closed"]
            assert scanner._proxy_relay is None
            assert len(scanner.captured_cookies) == 1
            assert scanner.captured_cookies[0]["name"] == "sid"
            assert result.cookies == scanner.captured_cookies
            assert cookie_secret in scanner._session_secret_values
            assert "agent_capture_failed:storage:TimeoutError" in scanner._observability_notes
        finally:
            never_finish.set()

    asyncio.run(exercise())


def test_agent_browser_scanner_vision_fallback_bounds_hung_browser_kill(monkeypatch):
    """vision 非対応でのブラウザ作り直し時、旧 browser.kill が固まっても期限切れで続行し中継を閉じる。"""
    import sys
    import types
    import wscan.llm_agent_browser as agent_mod
    from tests.fixtures.agent_eval_fake import FakeController

    closed: list[str] = []
    browsers: list[object] = []
    never_finish = asyncio.Event()
    stop_swallow = False

    async def start_relay(proxy, *, ca_cert="", on_error=None):
        async def close():
            closed.append("closed")

        return SimpleNamespace(
            url="http://once-u:once-p@127.0.0.1:43335",
            username="once-u",
            password="once-p",
            close=close,
        )

    class BrowserSession:
        def __init__(self, *, browser_profile):
            self.browser_profile = browser_profile
            self.index = len(browsers)
            browsers.append(self)

        async def kill(self):
            if self.index == 0:
                while not stop_swallow:
                    try:
                        await never_finish.wait()
                    except asyncio.CancelledError:
                        await asyncio.sleep(0.01)

    class FakeHistory:
        def final_result(self):
            return "EXPLORATION COMPLETE"

        def extracted_content(self):
            return []

        def is_successful(self):
            return True

        def errors(self):
            return []

    class FakeAgent:
        calls = 0

        def __init__(self, **_kwargs):
            pass

        async def run(self, **_kwargs):
            FakeAgent.calls += 1
            if FakeAgent.calls == 1:
                raise agent_mod._VisionUnsupported()
            return FakeHistory()

    browser_use = types.ModuleType("browser_use")
    browser_use.__path__ = []
    browser_use.Agent = FakeAgent
    browser_use.BrowserSession = BrowserSession
    browser_use.Controller = FakeController
    bu_browser = types.ModuleType("browser_use.browser")
    bu_browser.__path__ = []
    bu_profile = types.ModuleType("browser_use.browser.profile")
    bu_profile.BrowserProfile = lambda **kwargs: SimpleNamespace(**kwargs)
    bu_profile.ProxySettings = lambda **kwargs: SimpleNamespace(**kwargs)
    for name, mod in (
        ("browser_use", browser_use),
        ("browser_use.browser", bu_browser),
        ("browser_use.browser.profile", bu_profile),
    ):
        monkeypatch.setitem(sys.modules, name, mod)

    monkeypatch.setattr(agent_mod, "start_proxy_relay", start_relay)
    monkeypatch.setattr(agent_mod, "_BROWSER_KILL_TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(
        agent_mod,
        "_build_llm",
        lambda *_a, **_kw: SimpleNamespace(model="fake-model"),
    )

    async def exercise():
        nonlocal stop_swallow
        scanner = agent_mod.AgentBrowserScanner(
            ORIGIN,
            llm_provider="openai_compatible",
            llm_model="fake-model",
            llm_base_url="http://127.0.0.1:8000/v1",
            checks=["xss"],
            max_steps=1,
            agent_vision="on",
            proxy=PROXY,
        )

        async def ok_guard(_session):
            return True

        scanner._enable_request_scoped_headers = ok_guard
        try:
            result = await asyncio.wait_for(scanner.run(), timeout=2.0)
            assert result.success
            assert len(browsers) == 2
            assert closed == ["closed"]
            assert scanner._proxy_relay is None
        finally:
            stop_swallow = True
            never_finish.set()
            await asyncio.sleep(0.02)

    asyncio.run(exercise())


def test_agent_proxy_auth_tracking_cleans_on_finish_failure_detach_and_bounds_cap():
    """_proxy_auth_answered が完了・失敗・session 終了で消え、上限でも増え続けない。"""
    import wscan.llm_agent_browser as agent_mod

    async def exercise():
        scanner = agent_mod.AgentBrowserScanner(ORIGIN, proxy=PROXY)
        scanner._proxy_relay = SimpleNamespace(
            url="http://once-u:once-p@127.0.0.1:43444",
            username="once-u",
            password="once-p",
        )

        auth_calls: list[tuple[dict, str | None]] = []
        fail_next_auth = False
        existing_detached_events: list[dict] = []
        existing_finished_events: list[tuple[dict, str | None]] = []
        existing_failed_events: list[tuple[dict, str | None]] = []
        handlers: dict[str, object] = {
            "Target.detachedFromTarget": lambda ev, _sid=None: existing_detached_events.append(ev),
            "Network.loadingFinished": lambda ev, sid=None: existing_finished_events.append((ev, sid)),
            "Network.loadingFailed": lambda ev, sid=None: existing_failed_events.append((ev, sid)),
        }

        class FakeRegistry:
            _handlers = handlers

            def unregister(self, method):
                handlers.pop(method, None)

        class FakeFetchCommands:
            async def enable(self, *, params, session_id=""):
                pass

            async def disable(self, *, session_id=""):
                pass

            async def continueRequest(self, *, params, session_id=""):
                pass

            async def failRequest(self, *, params, session_id=""):
                pass

            async def continueWithAuth(self, *, params, session_id=""):
                if fail_next_auth:
                    raise RuntimeError("synthetic continueWithAuth error")
                auth_calls.append((params, session_id))

        class FakeFetchReg:
            def requestPaused(self, cb):
                handlers["Fetch.requestPaused"] = cb

            def authRequired(self, cb):
                handlers["Fetch.authRequired"] = cb

        class FakeNetworkReg:
            def loadingFinished(self, cb):
                handlers["Network.loadingFinished"] = cb

            def loadingFailed(self, cb):
                handlers["Network.loadingFailed"] = cb

        class FakeTargetCommands:
            async def setAutoAttach(self, *, params, session_id=""):
                pass

        class FakeTargetReg:
            def attachedToTarget(self, cb):
                handlers["Target.attachedToTarget"] = cb

            def detachedFromTarget(self, cb):
                handlers["Target.detachedFromTarget"] = cb

        cdp_client = SimpleNamespace(
            _event_registry=FakeRegistry(),
            send=SimpleNamespace(Fetch=FakeFetchCommands(), Target=FakeTargetCommands()),
            register=SimpleNamespace(
                Fetch=FakeFetchReg(),
                Network=FakeNetworkReg(),
                Target=FakeTargetReg(),
            ),
        )
        session = SimpleNamespace(
            _cdp_client_root=cdp_client,
            agent_focus_target_id="target-1",
            start=lambda: asyncio.sleep(0),
            get_current_page=lambda: asyncio.sleep(0),
            get_or_create_cdp_session=lambda *_a, **_kw: asyncio.sleep(
                0, result=SimpleNamespace(cdp_client=cdp_client, session_id="sess-1")
            ),
        )
        assert await scanner._enable_request_scoped_headers(session)

        async def drain():
            while scanner._request_event_tasks:
                await asyncio.gather(*tuple(scanner._request_event_tasks))
                await asyncio.sleep(0)

        # 1. requestPaused(networkId) -> authRequired -> loadingFinished で綺麗に消える
        handlers["Fetch.requestPaused"](
            {"requestId": "fetch-1", "networkId": "net-1", "request": {"url": f"{ORIGIN}/a", "method": "GET"}},
            "sess-1",
        )
        await drain()
        handlers["Fetch.authRequired"](
            {"requestId": "fetch-1", "authChallenge": {"source": "Proxy"}}, "sess-1"
        )
        await drain()
        assert "fetch-1" in scanner._proxy_auth_answered["sess-1"]
        handlers["Network.loadingFinished"]({"requestId": "net-1"}, "sess-1")
        assert scanner._proxy_auth_answered == {}
        assert scanner._proxy_auth_network_to_fetch == {}
        assert existing_finished_events == [({"requestId": "net-1"}, "sess-1")]

        # 2. requestPaused(networkId) -> authRequired -> loadingFailed で綺麗に消え、元ハンドラも呼ばれる
        handlers["Fetch.requestPaused"](
            {"requestId": "fetch-2", "networkId": "net-2", "request": {"url": f"{ORIGIN}/b", "method": "GET"}},
            "sess-1",
        )
        await drain()
        handlers["Fetch.authRequired"](
            {"requestId": "fetch-2", "authChallenge": {"source": "Proxy"}}, "sess-1"
        )
        await drain()
        handlers["Network.loadingFailed"]({"requestId": "net-2"}, "sess-1")
        assert scanner._proxy_auth_answered == {}
        assert scanner._proxy_auth_network_to_fetch == {}
        assert existing_failed_events == [({"requestId": "net-2"}, "sess-1")]

        # 3. continueWithAuth の失敗でも記録を残さない
        fail_next_auth = True
        handlers["Fetch.authRequired"](
            {"requestId": "fetch-err", "authChallenge": {"source": "Proxy"}}, "sess-1"
        )
        await drain()
        fail_next_auth = False
        assert scanner._proxy_auth_answered == {}

        # 4. Target.detachedFromTarget で session ごと消え、既存ハンドラも呼ばれる
        handlers["Fetch.authRequired"](
            {"requestId": "fetch-detach", "authChallenge": {"source": "Proxy"}}, "sess-1"
        )
        await drain()
        assert "sess-1" in scanner._proxy_auth_answered
        handlers["Target.detachedFromTarget"]({"sessionId": "sess-1"}, None)
        assert scanner._proxy_auth_answered == {}
        assert existing_detached_events == [{"sessionId": "sess-1"}]

        # 5. 完了通知が無いまま 1000 回連続しても上限で頭打ちになり、繰り返し応答は打ち切る
        auth_calls.clear()
        for i in range(1000):
            handlers["Fetch.authRequired"](
                {"requestId": f"flood-{i}", "authChallenge": {"source": "Proxy"}}, "sess-flood"
            )
            await drain()
        retained = sum(len(v) for v in scanner._proxy_auth_answered.values())
        assert retained == agent_mod._MAX_PROXY_AUTH_TRACKED_PER_SESSION
        assert retained < 1000

        # 直近の要求への 2 回目の 407 は CancelAuth で打ち切り、Server 401 は Default のまま
        auth_calls.clear()
        handlers["Fetch.authRequired"](
            {"requestId": "flood-999", "authChallenge": {"source": "Proxy"}}, "sess-flood"
        )
        handlers["Fetch.authRequired"](
            {"requestId": "server-401", "authChallenge": {"source": "Server"}}, "sess-flood"
        )
        await drain()
        assert [p["authChallengeResponse"] for p, _ in auth_calls] == [
            {"response": "CancelAuth"},
            {"response": "Default"},
        ]

    asyncio.run(exercise())
