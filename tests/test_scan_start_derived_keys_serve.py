"""送り返された表示用の派生キーが、スキャン設定に取り込まれないこと（serve 起動経路）。

``/api/config/defaults`` が足す ``llm_effective_roles`` などはクライアントが自由に書き換えられる。
WebSocket の ``start_scan`` と ``request_scan``（スケジュール実行）で除かれることを、engine への
引数・WebSocket 配信の全文・``scan_config.json`` で確かめる。
"""
import asyncio
import json
import sys

import pytest
import uvicorn

import main
import wscan.monitor as monitor_mod
from wscan.monitor import MonitorServer

MARKS = {
    "llm_effective_roles": [{"role": "planner", "connection_id": "dummy-derived-roles-7f3a"}],
    "llm_profile_warnings": ["dummy-derived-warning-9c1b"],
}


@pytest.mark.parametrize("path", ["websocket", "helper"])
def test_derived_keys_do_not_reach_engine_broadcast_or_snapshot(tmp_path, monkeypatch, path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    captured, broadcast, servers, started = {}, [], [], []
    done = asyncio.Event()

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            servers.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    class FakeClient:
        async def send_text(self, payload):
            broadcast.append(payload)

    async def awaiting(monitor):
        if started:
            return
        started.append(True)
        monitor.clients.add(FakeClient())
        config = {"url": "http://fixture.test/", "llm": "none", **MARKS}
        if path == "helper":
            assert monitor.request_scan(config)
        else:
            monitor._handle_client_message(json.dumps({"action": "start_scan", "config": config}))

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            servers[0].should_exit = True
            done.set()

        def _terminal_status(self):
            return "done"

    monkeypatch.setattr(main, "_CFG", {"llm_provider": "none"})
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19880"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=10))

    frames = "".join(broadcast)
    snapshot = (tmp_path / "scan_config.json").read_text()
    assert captured and "scan_started" in frames and "fixture.test" in snapshot
    for text in (repr(captured), frames, snapshot):
        assert "dummy-derived" not in text
        assert not any(key in text for key in MARKS)
