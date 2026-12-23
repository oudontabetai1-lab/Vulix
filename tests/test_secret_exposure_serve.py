"""serve が伏せた URL を実値へ戻し、出力の伏せ対象を設定することのテスト（uvicorn と engine は差し替え）。"""
import asyncio
import sys

import uvicorn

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
