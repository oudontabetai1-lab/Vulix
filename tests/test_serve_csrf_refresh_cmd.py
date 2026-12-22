"""serve が要求の header_refresh_cmd を engine に渡さないことの回帰（別オリジン拒否の通し確認を含む）。

uvicorn.Server を差し替えて run_serve() を回すため、サーバーは起動しない。
"""
from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import uvicorn

import main
from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"
TARGET = "https://app.example.test/"


def _run_serve_once(monkeypatch, submit):
    """serve を 1 回だけ回し、submit(monitor) の要求で engine に渡った kwargs を返す。"""
    import wscan.engine as engine_mod

    done = asyncio.Event()
    server_ref: list = []
    engine_kwargs: list[dict] = []
    calls = 0

    class _Engine:
        def __init__(self, *args, **kwargs):
            engine_kwargs.append(kwargs)
            # 実エンジン（HeaderManager）と同じく、渡されたコマンドはシェルで走る。
            if kwargs.get("header_refresh_cmd"):
                subprocess.run(kwargs["header_refresh_cmd"], shell=True, check=True)
            raise RuntimeError("stop after construction")

    class _Server:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await done.wait()

    async def _on_awaiting(monitor):
        nonlocal calls
        calls += 1
        if calls == 1:
            await submit(monitor)
            if monitor.scan_request_event.is_set():
                return
        server_ref[0].should_exit = True
        done.set()

    monkeypatch.setattr(uvicorn, "Server", _Server)
    monkeypatch.setattr(engine_mod, "ScanEngine", _Engine)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", _on_awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(MonitorServer, "send_scan_complete_notification", AsyncMock())
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    asyncio.run(main.run_serve(SimpleNamespace(
        port=0, host="127.0.0.1", auth_token="", insecure=False, no_open_browser=True,
        open_browser=False, allowed_hosts=[], denied_hosts=[], retention_days=0,
        retention_max_scans=0, scan_timeout_minutes=0, trust_proxy=False, allowed_ws_origins=[],
    )))
    return engine_kwargs


def _refresh_config(marker):
    cmd = f'"{sys.executable}" -c "open(r\'{marker}\', \'w\').close()"'
    return {"url": TARGET, "checks": ["xss"], "llm": "none", "header_refresh_cmd": cmd}


def _post(monitor, path, **kwargs):
    async def _go():
        transport = httpx.ASGITransport(app=monitor.app)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            return await client.post(path, **kwargs)
    return _go()


def test_cross_origin_text_plain_scan_is_rejected_and_runs_nothing(monkeypatch, tmp_path):
    marker = tmp_path / "ran"
    statuses: list[int] = []

    async def submit(monitor):
        res = await _post(
            monitor, "/api/v1/scan",
            content=json.dumps({"config": _refresh_config(marker)}),
            headers={"Origin": "http://attacker.example", "Content-Type": "text/plain"},
        )
        statuses.append(res.status_code)

    engines = _run_serve_once(monkeypatch, submit)
    assert statuses == [403]
    assert not engines
    assert not marker.exists()


@pytest.mark.parametrize("route", ["rest", "rest_no_origin", "websocket"])
def test_header_refresh_cmd_from_request_never_reaches_engine(monkeypatch, tmp_path, route):
    marker = tmp_path / "ran"

    async def submit(monitor):
        config = _refresh_config(marker)
        if route == "websocket":
            monitor._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
            return
        headers = {"Origin": BASE} if route == "rest" else {}
        res = await _post(monitor, "/api/v1/scan", json={"config": config}, headers=headers)
        assert res.status_code == 200

    engines = _run_serve_once(monkeypatch, submit)
    assert len(engines) == 1
    assert not engines[0].get("header_refresh_cmd")
    assert not marker.exists()
