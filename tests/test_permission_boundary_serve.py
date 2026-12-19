"""Serve-loop Hybrid mode permission boundary denial tests.

Separated from tests/test_permission_boundary.py because run_serve() patches
uvicorn.Server (flagged as server/app by scripts/ci_test_selection.py).
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import uvicorn

import main
from wscan.monitor import MonitorServer


@pytest.mark.parametrize("cfg_extra, expected_code", [
    ({"execution_profile": "exploration_only", "exploration_only_profile": False}, "feature_disabled"),
    ({"execution_profile": "exploration_only", "exploration_only_profile": True}, "active_scanner_forbidden"),
    ({"execution_profile": "advisor", "exploration_only_profile": True}, "network_forbidden"),
    ({"execution_profile": "invalid_prof"}, "invalid_profile"),
])
def test_serve_hybrid_mode_denied_profile_does_not_fall_through_to_phase2(
    monkeypatch, cfg_extra, expected_code
):
    import wscan.engine as engine_mod

    server_done = asyncio.Event()
    server_ref: list = []
    emitted: list[tuple[str, dict]] = []
    phase2_called = False

    class _FailScanEngine:
        def __init__(self, *args, **kwargs):
            nonlocal phase2_called
            phase2_called = True
            raise AssertionError("Phase 2 ScanEngine must not run when hybrid execution_profile is denied")

    class _FakeServer:
        should_exit = False

        def __init__(self, config):
            server_ref.append(self)

        async def serve(self):
            await server_done.wait()

    awaiting_calls = 0

    async def _submit_one(monitor):
        nonlocal awaiting_calls
        awaiting_calls += 1
        if awaiting_calls == 1:
            orig_emit = monitor.emit

            async def _capture_emit(event_type, data=None):
                emitted.append((event_type, dict(data or {})))
                return await orig_emit(event_type, data)

            monitor.emit = _capture_emit
            monitor.scan_request_data = {
                "url": "https://app.example.test/",
                "hybrid_mode": True,
                "checks": ["xss"],
                **cfg_extra,
            }
            monitor.scan_request_event.set()
        else:
            server_ref[0].should_exit = True
            server_done.set()

    monkeypatch.setattr(uvicorn, "Server", _FakeServer)
    monkeypatch.setattr(engine_mod, "ScanEngine", _FailScanEngine)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", _submit_one)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(MonitorServer, "send_scan_complete_notification", AsyncMock())
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none", "exploration_only_profile": False})

    args = SimpleNamespace(
        port=0,
        host="127.0.0.1",
        auth_token="",
        insecure=False,
        no_open_browser=True,
        open_browser=False,
        allowed_hosts=[],
        denied_hosts=[],
        retention_days=0,
        retention_max_scans=0,
        scan_timeout_minutes=0,
        trust_proxy=False,
        allowed_ws_origins=[],
    )
    asyncio.run(main.run_serve(args))

    assert not phase2_called
    event_types = [et for et, _ in emitted]
    assert "scan_started" not in event_types
    rejected = [data for et, data in emitted if et == "scan_rejected"]
    assert rejected and rejected[0]["reason_code"] == expected_code
