"""serve が伏せた URL を実値へ戻し、出力の伏せ対象を設定することのテスト（uvicorn と engine は差し替え）。"""
import asyncio
import sys

import pytest
import uvicorn
from fastapi.testclient import TestClient

import main
from wscan.monitor import MonitorServer
from wscan.url_scope import redact_config_url


def test_serve_restores_urls_and_sets_the_output_masks(monkeypatch):
    real = "http://app.test/?sig=TgSigGGG7"
    monitors, captured = [], {}
    done = asyncio.Event()

    class Server:
        should_exit = False

        def __init__(self, _config):
            pass

        async def serve(self):
            await done.wait()

    class Engine:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            done.set()
            raise RuntimeError("stop after construction")

    async def awaiting(monitor):
        if not monitors:
            monitors.append(monitor)
            monitor.default_scan_cfg = {"target_urls": real}
            monitor.scan_request_data = {
                "url": "http://app.test/", "checks": ["xss"], "llm": "none",
                "target_urls": [redact_config_url(real)],
            }
            monitor.scan_request_event.set()

    monkeypatch.setattr(main, "_CFG", {"llm_provider": "none"})
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr("wscan.engine.ScanEngine", Engine)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19881"])

    async def run():
        task = asyncio.create_task(main.run_serve(main.parse_args()))
        await asyncio.wait_for(done.wait(), timeout=10)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    assert real in captured["target_urls"]
    assert monitors[0].shown_url(real) == redact_config_url(real)


def test_read_apis_never_return_the_server_side_llm_urls(monkeypatch):
    """LLM 接続の URL は画面の初期値に含めない。含めるなら伏せ字と復元が要る。"""
    def url(tag):
        return f"http://u{tag}:Pw{tag}99@llm.test/v1?key=Qk{tag}99"

    monitors, ready = [], asyncio.Event()

    class Server:
        should_exit = False

        def __init__(self, _config):
            pass

        async def serve(self):
            await asyncio.Event().wait()

    async def awaiting(monitor):
        monitors.append(monitor)
        ready.set()

    monkeypatch.setattr(main, "_CFG", {
        "llm_provider": "ollama", "ollama_url": url("Top"),
        "agent_ollama_url": url("Agent"), "hybrid_ollama_url": url("Hybrid"),
        "llm": {"ollama_url": url("Section")},
        "llm_connections": [{"id": "c1", "provider": "ollama", "base_url": url("Conn"), "model": "m"}],
        "role_connections": {"planner": "c1"},
    })
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19882"])

    async def run():
        task = asyncio.create_task(main.run_serve(main.parse_args()))
        await asyncio.wait_for(ready.wait(), timeout=10)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    client = TestClient(monitors[0].app, base_url="http://127.0.0.1:19882")
    origin = {"origin": "http://127.0.0.1:19882"}
    responses = [client.get(path) for path in (
        "/api/config/defaults", "/api/v1/settings", "/api/v1/settings/effective?mode=agent",
        "/api/v1/settings/effective?mode=hybrid", "/api/v1/workspace/descriptor",
        "/api/v1/context-chat/status", "/api/v1/monitor/events")]
    responses.append(client.post("/api/v1/workspace/migration-preview", headers=origin,
                                 json={"source_id": "current_config"}))
    for response in responses:
        assert response.status_code == 200, response.url
        for tag in ("Top", "Agent", "Hybrid", "Section", "Conn"):
            assert f"Pw{tag}99" not in response.text and f"Qk{tag}99" not in response.text, response.url


@pytest.mark.parametrize("limit", [0, 600], ids=["no-limit", "watchdog"])
def test_serve_masks_the_config_snapshot_when_it_is_written(monkeypatch, tmp_path, capsys, limit):
    """開始時の scan_config.json は、終了時の掃き出しを待たずに伏せてある（強制終了に備える）。"""
    target = "http://op:DumSnap-Pw1@app.test/?token=DumSnap-Tk2"
    monitors, done, seen = [], asyncio.Event(), []

    class Server:
        should_exit = False

        def __init__(self, _config):
            pass

        async def serve(self):
            await done.wait()

    class Engine:
        def __init__(self, **kwargs):
            self.output_dir, self.wave_errors = tmp_path, []

        async def run(self):
            seen.append((tmp_path / "scan_config.json").read_text(encoding="utf-8"))
            done.set()
            raise RuntimeError(f"stop before the end-of-scan sweep matters: {target}")

    async def awaiting(monitor):
        if not monitors:
            monitors.append(monitor)
            monitor.scan_max_seconds = limit  # 上限つきのスキャンは別の経路で開始する
            step = {"action": "goto", "url": "http://op:DumSnap-Pw3@app.test/?token=DumSnap-Tk4"}
            monitor.scan_request_data = {"url": target, "checks": ["xss"], "llm": "none",
                                         "flows": [{"name": "f", "steps": [step]}]}
            monitor.scan_request_event.set()

    monkeypatch.setattr(main, "_CFG", {"llm_provider": "none"})
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr("wscan.engine.ScanEngine", Engine)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19882"])

    async def run():
        task = asyncio.create_task(main.run_serve(main.parse_args()))
        await asyncio.wait_for(done.wait(), timeout=10)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    assert seen and "DumSnap-" not in seen[0]
    # 範囲を抜けた例外の表示も伏せる。
    shown = capsys.readouterr().out
    assert "stop before" in shown and "DumSnap-" not in shown


def test_serve_masks_an_error_that_escapes_the_scan(monkeypatch, capsys):
    """スキャンの外まで抜けた例外は、範囲を抜けてから表示される。"""
    target = "http://op:DumErr-Pw1@app.test/?token=DumErr-Tk2"
    monitors, done = [], asyncio.Event()

    class Server:
        should_exit = False

        def __init__(self, _config):
            pass

        async def serve(self):
            await done.wait()

    def failing(*_args):
        done.set()
        raise RuntimeError(f"cannot reach {target}")

    async def awaiting(monitor):
        if not monitors:
            monitors.append(monitor)
            monitor.scan_request_data = {"url": target, "checks": ["xss"], "llm": "none"}
            monitor.scan_request_event.set()

    monkeypatch.setattr(main, "_CFG", {"llm_provider": "none"})
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr(main, "_coerce_serve_ints", failing)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19883"])

    async def run():
        task = asyncio.create_task(main.run_serve(main.parse_args()))
        await asyncio.wait_for(done.wait(), timeout=10)
        await asyncio.sleep(0.2)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    asyncio.run(run())
    shown = capsys.readouterr().out
    assert "cannot reach" in shown and "DumErr-" not in shown, shown
