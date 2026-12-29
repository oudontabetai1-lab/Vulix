"""通信しない scanner double で JSON/API の完了記録の安全境界を検証する。"""
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from tests.test_phase_controls_api import _paused_run
from wscan import phase_gate
from wscan.checkpoint import CheckpointState
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.intervention import PhaseSendAbandoned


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


@pytest.mark.parametrize("evidence", ["none", "failures", "flags", "both"])
def test_failure_rollback_preserves_peer_evidence_and_incomplete_unit(monkeypatch, evidence):
    import asyncio
    from wscan.engine import _FIELD_PROBE_FAILURES
    from wscan.scanners.base import BaseScanner

    async def body(owner, engine):
        phase_gate.mark_unit(engine)
        names = ("_probe_inconclusive", "_json_probe_failed", "_api_auth_failed")
        for name in names:
            setattr(engine, name, False)
        scanner = SimpleNamespace(engine=engine)
        failures = set()
        token = _FIELD_PROBE_FAILURES.set(failures)
        ready, recorded = asyncio.Event(), asyncio.Event()
        calls = []

        async def retrying():
            async def operation():
                calls.append(1)
                if len(calls) == 1:
                    ready.set()
                    await recorded.wait()
                    owner.deny()
                return "ok"

            return await phase_gate.redo(
                owner, operation, lambda: BaseScanner._failure_snapshot(scanner), once=True)

        async def peer():
            await ready.wait()
            if evidence in ("failures", "both"):
                _FIELD_PROBE_FAILURES.get().add("peer_transport_failure")
            if evidence in ("flags", "both"):
                for name in names:
                    setattr(engine, name, True)
            recorded.set()

        try:
            await asyncio.gather(retrying(), peer())
            assert calls == [1, 1]
            assert failures == ({"peer_transport_failure"} if evidence in ("failures", "both") else set())
            assert all(getattr(engine, name) is (evidence in ("flags", "both")) for name in names)
            assert phase_gate.unit_interrupted(engine) is (evidence != "none")
        finally:
            _FIELD_PROBE_FAILURES.reset(token)

    _paused_run(monkeypatch, body)


@pytest.mark.parametrize("name", ["navigate", "auto_login"])
@pytest.mark.parametrize("dispatched", [False, True])
@pytest.mark.parametrize("failure", ["interrupted", "returned", "exception"])
def test_guarded_browser_operations_do_not_repeat_dispatched_changes(monkeypatch, name, dispatched, failure):
    async def body(owner, engine):
        phase_gate.mark_unit(engine)
        calls = []

        async def operation():
            calls.append(1)
            if len(calls) == 1:
                if dispatched:
                    owner.unsafe_dispatches += 1
                if failure == "interrupted":
                    owner.deny()
                phase_gate.note_pause(owner)
                if failure == "exception":
                    raise ValueError("response unavailable")
                return False
            return "ok"

        async def noop(*args, **kwargs):
            return {}

        cdp = SimpleNamespace(send=noop, on=lambda *args: None)

        async def session():
            return cdp

        # 実ラッパーを取り付けるが、ページ・ブラウザ process・通信は作らない。
        browser = SimpleNamespace(contexts=[], new_browser_cdp_session=session, new_context=noop)
        manager = SimpleNamespace(_browser=browser)
        setattr(manager, name, operation)
        await phase_gate.guard_browser(engine, manager)
        guarded = getattr(manager, name)
        if dispatched and failure != "returned":
            error = PhaseSendAbandoned if failure == "interrupted" else ValueError
            with pytest.raises(error):
                await guarded()
        else:
            assert await guarded() == (False if dispatched else "ok")
        assert len(calls) == (1 if dispatched else 2)
        assert phase_gate.unit_interrupted(engine) is dispatched

    _paused_run(monkeypatch, body)
