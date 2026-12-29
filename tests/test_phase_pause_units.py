"""通信しない scanner double で JSON/API の完了記録の安全境界を検証する。"""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from tests.test_phase_controls_api import _paused_run
from wscan import phase_gate
from wscan.checkpoint import CheckpointState
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint


@pytest.mark.parametrize("route", ["json", "api"])
@pytest.mark.parametrize("recovered", [False, True])
def test_serial_engine_records_only_recovered_units(monkeypatch, tmp_path, route, recovered):
    async def body(owner, unused_engine):
        url = "http://127.0.0.1/unit"
        engine = ScanEngine(url=url, output_dir=str(tmp_path), llm_provider="none", open_report=False)
        engine.phase_owner = owner
        engine.checkpoint = CheckpointState(target_url=url)
        engine.controller = SimpleNamespace(checkpoint=AsyncMock())
        engine._maybe_relogin_for_page = AsyncMock()
        engine._sync_cookies_from_browser = AsyncMock()
        engine._api_session_looks_expired = AsyncMock(return_value=False)
        engine._save_checkpoint = lambda: None
        calls = []

        async def operation():
            calls.append(1)
            if len(calls) == 1:
                if not recovered:
                    owner.unsafe_dispatches += 1
                owner.paused = True
                owner.deny()
            return []

        async def scan(*args):
            # JSON の成功済み baseline があっても、中断を完了にしてはいけない。
            engine._json_probe_sent = True
            return await phase_gate.redo(owner, operation, once=True, abandon=lambda: [])

        scanner = SimpleNamespace(SUPPORTS_JSON_BODY=True, HAS_PAGE_LEVEL=True,
                                  scan_injection_point=scan, scan_page=scan)
        if route == "json":
            engine.scanners = {"xss": scanner}
            point = InjectionPoint.for_json_body("POST", url, "/value", template_id="unit")
            engine.json_injection_points = [point]
            engine.injection_templates = {"unit": {}}
            await engine._run_json_injection_checks()
        else:
            engine.scanners = {"security_headers": scanner}
            engine.api_seed_requests = [SimpleNamespace(url=url, method="GET", json_body={})]
            await engine._run_api_template_checks()
        assert bool(engine.checkpoint.completed_units) is recovered
        assert any("phase_pause_unit_incomplete" in error for error in engine.wave_errors) is not recovered
        assert len(calls) == (2 if recovered else 1)

    _paused_run(monkeypatch, body)
