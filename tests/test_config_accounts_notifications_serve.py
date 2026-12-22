"""serve が config のアカウント一覧を使わず、秘密を出力しないことのテスト（serve 起動経路）。"""
import asyncio
import json
import sys

import uvicorn
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from tests.test_config_accounts_notifications import PASSWORD, USERNAME, WEBHOOK, YAML, _load
from wscan.monitor import MonitorServer
from wscan.notification import NotificationManager


def test_serve_ignores_account_list_and_hides_secrets(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    captured, sent, monitors, servers = {}, [], [], []
    done = asyncio.Event()

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            servers.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    async def awaiting(monitor):
        if not monitors:
            monitors.append(monitor)
            monitor.scan_request_data = {"url": "http://fixture.test/", "llm": "none", "accounts": []}
            monitor.scan_request_event.set()

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            pass

        def _terminal_status(self):
            return "done"

    async def fake_send(self, payload):
        sent.append(self.webhook_url)
        servers[0].should_exit = True
        done.set()

    cfg = _load(tmp_path, YAML)
    cfg["llm_provider"] = "none"
    monkeypatch.setattr(main, "_CFG", cfg)
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(NotificationManager, "_send", fake_send)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19879"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=10))

    # accounts.list は engine に渡らず、他の YAML の値は使われる
    assert captured["accounts"] == []
    assert PASSWORD not in repr(captured) and USERNAME not in repr(captured)
    assert captured["auto_register"] is True
    assert captured["auto_register_count"] == 3
    assert sent == [WEBHOOK]
    assert monitors[0].api_scan_status != "error"

    # どの出力にも平文で現れない
    monitor = monitors[0]
    client = TestClient(monitor.app)
    defaults = client.get("/api/config/defaults").json()
    assert defaults["toggles"]["auto_register"] is True
    assert defaults["auto_register_count"] == 3
    settings = client.get("/api/v1/settings").json()["notifications"]
    assert settings["webhook_set"] is True and settings["webhook_from_config"] is True
    assert settings["min_severity"] == "low"
    assert "-xyz" not in settings["webhook_hint"] and "http" not in settings["webhook_hint"]
    history = json.dumps(list(monitor.event_history), default=str)
    assert "scan_started" in history
    files = "".join(p.read_text(errors="ignore") for p in tmp_path.rglob("*")
                    if p.is_file() and p.name != "wscan.yaml")
    assert "wscan-scan-config-snapshot" in files
    output = capsys.readouterr()
    assert "Scan failed" not in output.out
    for text in (json.dumps(defaults), json.dumps(settings), history, files, output.out, output.err):
        for secret in ("dummy-webhook-xyz", PASSWORD, USERNAME):
            assert secret not in text
