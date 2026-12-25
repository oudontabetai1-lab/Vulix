"""放置した遠隔ブラウザの自動停止と、遠隔操作の入力の扱い（時計は差し替え。実時間は待たない）。"""
from __future__ import annotations

import asyncio
import json

from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan.manual_crawl import RemoteBrowserWatchdog, coerce_input_event, evaluate_remote_auto_stop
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
        while len(session.events) < count:
            client.get("/api/auth-status")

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
