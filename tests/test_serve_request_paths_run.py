"""serve が使う時点でもパスを検査し、engine へ解決済みのパスを渡すことの回帰。

uvicorn.Server を差し替えて run_serve() を回すため、サーバーは起動しない。
"""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import uvicorn

import main
from wscan import monitor as monitor_mod
from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"
TARGET = "https://app.example.test/"


@pytest.fixture(autouse=True)
def _workdir(monkeypatch, tmp_path):
    (tmp_path / "output").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path / "output")




def _run_serve_once(monkeypatch, submit):
    """serve を 1 回だけ回し、engine に渡った kwargs の一覧を返す。"""
    import wscan.engine as engine_mod

    done = asyncio.Event()
    server_ref: list = []
    engine_kwargs: list[dict] = []
    calls = 0
    errors: list = []

    class _Engine:
        def __init__(self, *args, **kwargs):
            engine_kwargs.append(kwargs)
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
            try:
                await submit(monitor)
            except Exception as exc:  # serve のループを止めてから失敗させる
                errors.append(exc)
            else:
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
    monkeypatch.setattr(main, "_CFG", {
        "report_lang": "ja", "llm_provider": "none", "tls_ca_cert": "/etc/corp/ca.pem",
    })
    asyncio.run(main.run_serve(SimpleNamespace(
        port=0, host="127.0.0.1", auth_token="", insecure=False, no_open_browser=True,
        open_browser=False, allowed_hosts=[], denied_hosts=[], retention_days=0,
        retention_max_scans=0, scan_timeout_minutes=0, trust_proxy=False, allowed_ws_origins=[],
    )))
    if errors:
        raise errors[0]
    return engine_kwargs


def _saved_config_submit(config):
    """受け口を通らずに届いた設定（保存済み・定期実行など）を模す。"""
    async def submit(monitor):
        assert monitor.bind_host == "127.0.0.1"
        monitor.scan_request_data = {"url": TARGET, "checks": ["xss"], "llm": "none", **config}
        monitor.scan_request_event.set()
    return submit


@pytest.mark.parametrize("config", [
    {"output_dir": "elsewhere"}, {"payloads_file": "../x.yaml"}, {"url": "file:///x"},
])
def test_paths_are_checked_again_when_used(monkeypatch, config):
    assert _run_serve_once(monkeypatch, _saved_config_submit(config)) == []


def test_scope_is_checked_after_masked_urls_are_restored(monkeypatch):
    submit = _saved_config_submit({"login_url": "__redacted__"})

    async def with_default(monitor):
        monitor.default_scan_cfg = {"login_url": "file:///tmp/a@b"}
        await submit(monitor)

    assert _run_serve_once(monkeypatch, with_default) == []


def test_engine_receives_resolved_and_operator_paths(monkeypatch):
    absolute = str(Path.cwd() / "output" / "uploads" / "p.yaml")
    engines = _run_serve_once(monkeypatch, _saved_config_submit({
        "payloads_file": absolute,
        "output_dir": "output/x/../run1",
        "tls_ca_cert": "/etc/corp/ca.pem",  # 既定値応答で画面に出た運用者の値
    }))
    assert engines[0]["payloads_file"] == "output/uploads/p.yaml"
    assert engines[0]["output_dir"] == "output/run1"
    assert engines[0]["tls_ca_cert"] == "/etc/corp/ca.pem"


def test_accepted_submission_still_starts(monkeypatch):
    async def submit(monitor):
        transport = httpx.ASGITransport(app=monitor.app)
        async with httpx.AsyncClient(transport=transport, base_url=BASE) as client:
            res = await client.post("/api/v1/scan", json={"url": TARGET, "checks": ["xss"]})
            assert res.status_code == 200

    assert len(_run_serve_once(monkeypatch, submit)) == 1
