"""放置した遠隔ブラウザの自動停止と、遠隔操作の入力の扱い（時計は差し替え。実時間は待たない）。"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import wscan.manual_crawl as manual_mod
import wscan.monitor as monitor_mod
from wscan.manual_crawl import (
    ManualCrawlSession,
    RemoteBrowserWatchdog,
    coerce_input_event,
    evaluate_remote_auto_stop,
)
from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"


class _Clock:
    now = 1000.0

    def __call__(self) -> float:
        return self.now


class _Session:
    """``ManualCrawlSession`` のうち自動停止が触る部分だけ。"""

    def __init__(self, *, streaming: bool = True, fail: bool = False) -> None:
        self.running = True
        self.streaming = streaming
        self.fail = fail
        self.stops = 0
        self.events: list[dict] = []
        self.stop_reason = ""
        self.stop_reason_message = ""
        self.last_error = ""

    async def stop(self) -> dict:
        self.stops += 1
        self.running = False
        await asyncio.sleep(0)
        if self.fail:
            raise OSError("/dummy/secret/path")
        return {}

    async def input_event(self, event: dict) -> dict:
        self.events.append(event)
        return {"ok": True}


def _watchdog(**kwargs):
    clock = _Clock()
    notified: list[str] = []

    async def on_auto_stop(_session, reason, _message):
        notified.append(reason)

    return RemoteBrowserWatchdog(clock=clock, on_auto_stop=on_auto_stop, **kwargs), clock, notified


def test_evaluate_ignores_visible_and_stopped_sessions():
    far = {"now": 10_000.0, "last_activity_at": 0.0, "disconnected_at": 0.0}
    assert evaluate_remote_auto_stop(running=True, streaming=False, **far) == (None, None)
    assert evaluate_remote_auto_stop(running=False, streaming=True, **far) == (None, None)
    assert evaluate_remote_auto_stop(running=True, streaming=True, **far)[0] == "idle_timeout"


def test_disconnect_grace_is_cancelled_by_reconnect_and_stops_once():
    async def scenario():
        watchdog, clock, notified = _watchdog()
        session = _Session()
        watchdog.on_start(session, client_count=1)

        watchdog.on_clients_changed(0)
        clock.now += 29
        assert await watchdog.check_and_stop() is None
        watchdog.on_clients_changed(1)  # 再接続で猶予を取り消す
        clock.now += 100
        assert await watchdog.check_and_stop() is None

        watchdog.on_clients_changed(0)
        clock.now += 30
        assert await watchdog.check_and_stop() == "ws_disconnected"
        assert await watchdog.check_and_stop() is None
        assert await watchdog.stop_session(session) is False  # 二重停止は何もしない
        assert (session.stops, notified, session.stop_reason) == (1, ["ws_disconnected"], "ws_disconnected")
        assert "記録を保存しました" in session.stop_reason_message

    asyncio.run(scenario())


def test_idle_timeout_is_extended_by_input():
    async def scenario():
        watchdog, clock, notified = _watchdog()
        session = _Session()
        watchdog.on_start(session, client_count=1)

        clock.now += 899
        watchdog.on_activity(session)
        clock.now += 899
        assert await watchdog.check_and_stop() is None
        clock.now += 1
        assert await watchdog.check_and_stop() == "idle_timeout"
        assert notified == ["idle_timeout"]

    asyncio.run(scenario())


def test_visible_browser_crawl_is_never_stopped():
    async def scenario():
        watchdog, clock, _ = _watchdog()
        session = _Session(streaming=False)
        watchdog.on_start(session, client_count=0)
        watchdog.on_clients_changed(0)
        clock.now += 10_000
        assert await watchdog.check_and_stop() is None
        assert session.running

    asyncio.run(scenario())


def test_timer_fires_without_an_explicit_check():
    async def scenario():
        watchdog, _, notified = _watchdog(disconnect_grace=0)
        session = _Session()
        watchdog.on_start(session, client_count=1)
        watchdog.on_clients_changed(0)
        for _ in range(10):
            await asyncio.sleep(0)
        assert (session.stops, notified) == (1, ["ws_disconnected"])

    asyncio.run(scenario())


def test_save_failure_is_reported_and_not_called_saved():
    async def scenario():
        watchdog, clock, notified = _watchdog()
        session = _Session(fail=True)
        watchdog.on_start(session, client_count=0)
        clock.now += 30
        assert await watchdog.check_and_stop() == "ws_disconnected"
        assert notified == ["ws_disconnected"]
        assert "保存に失敗" in session.stop_reason_message
        assert "secret" not in session.last_error and session.last_error.endswith("OSError")

    asyncio.run(scenario())


def test_refresh_event_takes_no_other_fields():
    assert coerce_input_event({"type": "refresh", "url": "http://x.example"}) == {"type": "refresh"}


def test_websocket_connections_and_input_drive_the_watchdog_without_leaving_the_text(tmp_path, monkeypatch):
    """接続数と入力が監視へ伝わり、入力した文字はイベント履歴にも監査にも残らない。"""
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0)
    watchdog = server._manual_crawl_watchdog
    watchdog.clock = clock = _Clock()
    session = server.manual_crawl_session = _Session()
    watchdog.on_start(session, client_count=0)
    assert watchdog._disconnected_at == clock.now

    typed = "dummy-typed-value"
    client = TestClient(server.app, base_url=BASE)

    def send(ws, event):
        ws.send_text(json.dumps({"action": "manual_crawl_input", "event": event}))

    def wait_for(count):
        # 受信ループは別スレッドなので、要求を回して処理を待つ。
        for _ in range(1000):
            if len(session.events) >= count:
                return
            client.get("/api/auth-status")
        raise AssertionError(f"input {count} did not arrive: {session.events}")

    with client.websocket_connect(BASE.replace("http", "ws") + "/ws", headers={"Origin": BASE}) as ws:
        assert watchdog._disconnected_at is None
        started = watchdog._last_activity_at
        clock.now += 60
        send(ws, {"type": "refresh"})
        wait_for(1)
        assert watchdog._last_activity_at == started  # 画面の自動要求は操作ではない
        send(ws, {"type": "text", "text": typed})
        wait_for(2)
        assert watchdog._last_activity_at == clock.now
    for _ in range(1000):
        if watchdog._disconnected_at is not None:
            break
        client.get("/api/auth-status")
    assert watchdog._disconnected_at == clock.now

    assert session.events[-1] == {"type": "text", "text": typed}
    assert typed not in json.dumps(server.event_history, ensure_ascii=False, default=str)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert typed.encode() not in path.read_bytes(), path


def test_screen_frames_pass_the_client_version_check_and_stay_out_of_history():
    """版の無いイベントは画面側が「古い接続」と扱い、以後の全イベントを捨てる。"""
    server = MonitorServer(port=0)
    published: list[str] = []

    async def publish(payload: str):
        published.append(payload)

    server._publish_ws = publish
    asyncio.run(server._emit_manual_crawl_frame({"data": "aGVsbG8="}))
    assert json.loads(published[0])["backend_version"] == server._capability_schema_version()
    assert "aGVsbG8=" not in json.dumps(server.event_history, default=str)


class _RouteSession(_Session):
    """開始と停止のルートが使う形まで持つ偽セッション。"""

    last_mfa_selector = ""

    def __init__(self) -> None:
        super().__init__()
        self.running = False

    async def start(self, **_kwargs) -> dict:
        self.running = True
        return self.status()

    def status(self) -> dict:
        return {"running": self.running, "streaming": True, "stop_reason": self.stop_reason}

    async def fill_totp(self, _selector) -> dict:
        return {"ok": True}

    async def select_mfa_field(self, _nx, _ny) -> dict:
        return {"selector": "#otp"}


def test_routes_register_the_session_extend_the_timer_and_announce_every_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    monkeypatch.setattr(manual_mod, "ManualCrawlSession", _RouteSession)
    server = MonitorServer(port=0)
    watchdog = server._manual_crawl_watchdog
    watchdog.clock = clock = _Clock()

    def last_status() -> dict:
        return [e for e in server.event_history if e["type"] == "manual_crawl_status"][-1]["data"]

    client = TestClient(server.app, base_url=BASE, headers={"Origin": BASE})

    def post(name, body=None):
        return client.post(f"/api/v1/manual-crawl/{name}", json=body or {})

    def start() -> _RouteSession:
        response = post("start", {
            "url": "http://127.0.0.1:9/", "stream": True, "output_path": str(tmp_path / "seed.json"),
        })
        assert response.status_code == 200, response.text
        return server.manual_crawl_session

    start()
    for name, body in (("fill-totp", {"selector": "#otp"}), ("mfa-selector", {"nx": 0.5, "ny": 0.5})):
        clock.now += 5
        assert post(name, body).status_code == 200
        assert watchdog._last_activity_at == clock.now, name

    clock.now += 30  # 接続している画面が無いまま猶予が過ぎる
    assert asyncio.run(watchdog.check_and_stop()) == "ws_disconnected"
    assert (last_status()["running"], last_status()["stop_reason"]) == (False, "ws_disconnected")

    session = start()
    assert post("stop").status_code == 200
    assert (session.stop_reason, watchdog._session) == ("manual", None)

    session = start()
    session.fail = True
    assert post("stop").status_code == 500
    assert last_status()["running"] is False  # 保存に失敗しても、停止したことは伝える

    async def broken_start(_self, **_kwargs):
        raise RuntimeError("launch failed")

    monkeypatch.setattr(_RouteSession, "start", broken_start)
    announced = len(server.event_history)
    assert post("start", {
        "url": "http://127.0.0.1:9/", "stream": True, "output_path": str(tmp_path / "seed.json"),
    }).status_code == 500
    # 応答を待たずに離れた画面にも、始まらなかったことを伝える
    assert len(server.event_history) > announced and last_status()["running"] is False


class _FakePage:
    url = "http://127.0.0.1/"

    def on(self, *_args):
        pass

    async def expose_function(self, *_args):
        pass

    async def add_init_script(self, *_args):
        pass

    async def evaluate(self, *_args):
        pass

    async def goto(self, *_args, **_kwargs):
        pass

    async def eval_on_selector_all(self, *_args):
        return []


class _FakePlaywright:
    """``launch`` を止めておける偽の Playwright。``open`` は残っているブラウザ数。"""

    def __init__(self) -> None:
        self.launched = asyncio.Event()
        self.release = asyncio.Event()
        self.open = 0
        self.chromium = self

    async def start(self):
        return self

    async def launch(self, **_kwargs):
        self.launched.set()
        await self.release.wait()
        self.open += 1
        return self

    async def new_context(self, **_kwargs):
        return self

    async def new_page(self):
        return _FakePage()

    def on(self, *_args):
        pass

    async def cookies(self):
        return []

    async def close(self):
        self.open -= 1

    async def stop(self):
        self.open = 0


def test_stop_or_cancel_during_start_leaves_no_browser(tmp_path, monkeypatch):
    async def scenario():
        fake = _FakePlaywright()
        monkeypatch.setattr("playwright.async_api.async_playwright", lambda: fake)
        session = ManualCrawlSession()

        def start():
            return asyncio.create_task(session.start(
                start_url="http://127.0.0.1/", output_path=str(tmp_path / "seed.json"), headless=True,
            ))

        starting = start()
        await asyncio.wait_for(fake.launched.wait(), 5)
        stopping = asyncio.create_task(session.stop())
        await asyncio.sleep(0)
        fake.release.set()
        await asyncio.wait_for(asyncio.gather(starting, stopping), 5)
        assert (fake.open, session.running, session.saved) == (0, False, True)

        fake.launched.clear()
        fake.release.clear()
        starting = start()
        await asyncio.wait_for(fake.launched.wait(), 5)
        starting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await starting
        assert (fake.open, session.running, session.saved) == (0, False, False)
        assert session.status()["start_failed"] is True

        # もう一度始められ、重なった停止も戻ってくる。保存に失敗したら保存済みと言わない
        fake.release.set()
        await asyncio.wait_for(start(), 5)
        assert session.status()["start_failed"] is False

        def broken_save():
            raise OSError("disk full")

        session.save = broken_save
        results = await asyncio.wait_for(
            asyncio.gather(session.stop(), session.stop(), return_exceptions=True), 5,
        )
        assert isinstance(results[0], OSError) and results[1]["running"] is False
        assert (fake.open, results[1]["saved"], results[1]["save_failed"]) == (0, False, True)

    asyncio.run(scenario())


def test_overlapping_refreshes_are_dropped_without_delaying_input():
    async def scenario():
        typed: list[str] = []
        captures: list[int] = []
        gate = asyncio.Event()

        async def insert_text(text):
            typed.append(text)

        async def capture(_cdp):
            captures.append(1)
            await gate.wait()
            return ""

        session = ManualCrawlSession()
        session.running = session.streaming = True
        session._page = SimpleNamespace(keyboard=SimpleNamespace(insert_text=insert_text))
        session._cdp = object()
        session._capture_viewport = capture

        refreshes = [asyncio.create_task(session.input_event({"type": "refresh"})) for _ in range(50)]
        text = asyncio.create_task(session.input_event({"type": "text", "text": "a"}))
        await asyncio.sleep(0)
        gate.set()
        await asyncio.wait_for(asyncio.gather(*refreshes, text), 5)
        assert (len(captures), typed) == (1, ["a"])

        await session.input_event({"type": "refresh"})  # 処理が済めば次は受ける
        assert len(captures) == 2

    asyncio.run(scenario())
