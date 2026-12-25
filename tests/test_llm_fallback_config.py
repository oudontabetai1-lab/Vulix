"""フォールバック設定の解釈・表示と、候補が尽きたときの操作（通信なし）。"""
import asyncio
import json
from collections import Counter
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

import main
from wscan import engine as engine_module
from wscan.checkpoint import load_checkpoint
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan, ScanController
from wscan.llm_client import is_content_refusal, is_refusal_choice
from wscan.llm_profiles import build_config_snapshot
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator

SECRET = "sk-dummy-config-secret-5d2e"
CONNECTIONS = [
    {"id": "main", "provider": "openai_compatible", "base_url": "http://127.0.0.1:1/v1", "model": "m-main"},
    {"id": "local", "provider": "ollama", "base_url": "http://127.0.0.1:2", "model": "m-local"},
    {"id": "outside", "provider": "openai_compatible", "base_url": "https://llm.example.com/v1",
     "model": "m-out", "api_key_env": "DUMMY_OUTSIDE_KEY"},
    {"id": "off", "provider": "ollama", "enabled": False},
]


def snapshot(**fallback):
    return build_config_snapshot(
        connections=CONNECTIONS, role_connections={"payload": "main"}, fallback=fallback,
    )


def test_candidates_drop_self_unknown_disabled_and_duplicates_with_id_only_warnings():
    snap = snapshot(fallback_connections=["local", "main", "nope", "off", "local", "outside"])

    assert snap.fallback_ids("payload") == ("local", "outside")  # main 自身を除く（循環しない）
    warnings = " ".join(w for w in snap.warnings if w.startswith("llm.fallback"))
    assert all(cid in warnings for cid in ("nope", "off", "local"))
    assert "http" not in warnings and "DUMMY_OUTSIDE_KEY" not in warnings


def test_empty_role_list_differs_from_missing_role():
    snap = snapshot(fallback_connections=["local"], role_fallbacks={"planner": [], "report": None,
                                                                   "triage": ["outside"]})
    assert snap.fallback_ids("planner") == ()
    assert snap.fallback_ids("report") == ("local",)
    assert snap.fallback_ids("adaptive") == ("local",)
    assert snap.fallback_ids("triage") == ("outside",)


def test_unknown_exhausted_action_falls_back_to_continue():
    assert snapshot(on_llm_exhausted="explode").on_llm_exhausted == "continue"
    assert snapshot().on_llm_exhausted == "continue"
    assert snapshot(on_llm_exhausted="stop").on_llm_exhausted == "stop"


def test_old_config_keeps_previous_behaviour(tmp_path):
    path = tmp_path / "wscan.yaml"
    path.write_text("llm:\n  provider: ollama\n")
    cfg = main._load_config(path)

    assert cfg["llm_fallback"] == {}
    pg = PayloadGenerator(provider="ollama", llm_fallback=cfg["llm_fallback"])
    assert pg.fallback_targets("payload") == []
    assert all("fallbacks" not in row for row in pg.config_snapshot.to_public_dict()["roles"])


def test_config_keys_are_loaded(tmp_path):
    path = tmp_path / "wscan.yaml"
    path.write_text(
        "llm:\n  fallback_connections: [a]\n  role_fallbacks: {planner: []}\n  on_llm_exhausted: pause\n"
    )
    assert main._load_config(path)["llm_fallback"] == {
        "fallback_connections": ["a"], "role_fallbacks": {"planner": []}, "on_llm_exhausted": "pause",
    }


def test_defaults_api_shows_order_and_policy_result_without_secrets(monkeypatch):
    monkeypatch.setenv("DUMMY_OUTSIDE_KEY", SECRET)
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"llm": "openai_compatible", "llm_send_policy": "local_only"}
    monitor.llm_cfg = {
        "connections": CONNECTIONS,
        "role_connections": {"payload": "main"},
        "llm_fallback": {"fallback_connections": ["outside", "local"]},
    }
    response = TestClient(monitor.app).get("/api/config/defaults")
    rows = {r["role"]: r for r in response.json()["llm_effective_roles"]}

    assert [(f["connection_id"], f["external"], f["allowed"]) for f in rows["payload"]["fallbacks"]] == [
        ("outside", True, False), ("local", False, True),
    ]
    for hidden in (SECRET, "DUMMY_OUTSIDE_KEY", "llm.example.com"):
        assert hidden not in response.text


@pytest.mark.parametrize("client_path", ["websocket", "helper"])
def test_derived_keys_are_dropped_from_scan_requests(client_path):
    config = {"url": "http://fixture.test/", "llm_effective_roles": ["x"], "llm_profile_warnings": ["y"]}

    async def submit():
        monitor = MonitorServer()
        if client_path == "helper":
            monitor.request_scan(config)
        else:
            monitor._handle_client_message(json.dumps({"action": "start_scan", "config": config}))
        return monitor.scan_request_data

    assert asyncio.run(submit()) == {"url": "http://fixture.test/"}


def _exhaust(action, monitor, *, active=True):
    controller = ScanController()
    controller._active = active
    engine = SimpleNamespace(monitor=monitor, controller=controller, wave_errors=[])
    asyncio.run(ScanEngine._on_llm_exhausted(engine, action, "payload", "transient"))
    return engine


class FakeMonitor:
    def __init__(self, operator=True):
        self.events = []
        self.operator = operator

    def has_operator(self):
        return self.operator

    def bind_scan_dir(self, name):
        pass

    async def emit_intervention_state(self, **state):
        self.events.append(("intervention", state))

    async def emit_status(self, message, level):
        self.events.append(("status", level))


def test_stop_uses_the_abort_path_and_records_the_reason():
    engine = _exhaust("stop", None)
    assert engine.controller._abort
    assert engine.wave_errors == ["llm_exhausted:stop:payload:transient"]


def test_pause_waits_for_the_operator():
    monitor = FakeMonitor()
    engine = _exhaust("pause", monitor)
    assert engine.controller._paused and not engine.controller._abort
    assert ("intervention", {"paused": True}) in monitor.events
    assert engine.wave_errors == ["llm_exhausted:pause:payload:transient"]


def test_pause_without_operator_stops_instead_of_hanging(capsys):
    engine = _exhaust("pause", None)
    assert engine.controller._abort and not engine.controller._paused
    assert engine.wave_errors == ["llm_exhausted:stop:payload:transient"]
    assert "stop" in capsys.readouterr().out


# ── 検査中の停止・一時停止 ────────────────────────────────────────

def _engine(tmp_path, monitor=None):
    engine = ScanEngine(
        "http://fixture.test/", checks=["xss"], llm_provider="none", output_dir=tmp_path,
        open_report=False, enable_waf_detection=False, enable_ai_analysis=False,
        enable_payload_learning=False, enable_adaptive_payloads=False, monitor=monitor,
    )
    engine.controller._active = True
    engine._llm_gate_open = True
    return engine


def _mark(engine, check):
    engine._checkpoint_mark_done("http://fixture.test/", "q", 0, check)


def _is_done(engine, check):
    return engine.checkpoint.is_done("http://fixture.test/", "q", 0, check)


def test_stop_during_attack_aborts_every_caller(tmp_path):
    engine = _engine(tmp_path)

    async def run():
        with pytest.raises(AbortScan):
            await engine._on_llm_exhausted("stop", "adaptive", "permanent")
        # 同時に走っていた別の呼び出しも、戻らずに中断する。
        with pytest.raises(AbortScan):
            await engine._on_llm_exhausted("stop", "adaptive", "permanent")

    asyncio.run(run())
    assert engine.scan_aborted
    assert engine.wave_errors == ["llm_exhausted:stop:adaptive:permanent"]


def test_continue_still_records_completion(tmp_path):
    engine = _engine(tmp_path)
    engine._init_checkpoint()
    _mark(engine, "(adaptive:xss)")
    assert _is_done(engine, "(adaptive:xss)")


@pytest.mark.parametrize("choice", ["resume", "abort"])
def test_pause_holds_the_caller_until_the_operator_decides(tmp_path, choice):
    engine = _engine(tmp_path, FakeMonitor())

    async def run():
        call = asyncio.create_task(engine._on_llm_exhausted("pause", "adaptive", "permanent"))
        await asyncio.sleep(0.05)
        assert not call.done()
        await engine.controller._handle_command(choice)
        if choice == "abort":
            with pytest.raises(AbortScan):
                await call
        else:
            await call

    asyncio.run(run())


def test_pause_becomes_stop_when_the_operator_stays_away(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_module, "OPERATOR_RECONNECT_GRACE_SECONDS", 0.2)
    monitor = FakeMonitor()
    engine = _engine(tmp_path, monitor)

    async def run():
        call = asyncio.create_task(engine._on_llm_exhausted("pause", "payload", "transient"))
        await asyncio.sleep(0.05)
        monitor.operator = False
        await asyncio.sleep(0.1)
        assert not call.done()  # 猶予の間は再接続を待つ
        with pytest.raises(AbortScan):
            await asyncio.wait_for(call, 3)

    asyncio.run(run())
    assert engine.wave_errors[-1] == "llm_exhausted:stop:payload:transient"


def test_user_pause_is_not_stopped_when_the_screen_disconnects(tmp_path):
    engine = _engine(tmp_path, FakeMonitor())

    async def run():
        await engine.controller._handle_command("pause")
        assert not engine.controller.system_paused()
        engine.controller.request_pause()  # 利用者の一時停止中に尽きても、利用者のもののまま
        assert not engine.controller.system_paused()
        await engine.controller._handle_command("resume")
        engine.controller.request_pause()
        assert engine.controller.system_paused()
        await engine.controller._handle_command("pause")  # 利用者が再開
        await engine.controller._handle_command("pause")  # 利用者が改めて一時停止
        assert not engine.controller.system_paused()

    asyncio.run(run())


@pytest.mark.parametrize("scheduled,connected,expected", [
    (False, True, True), (False, False, False), (True, True, False),
])
def test_operator_means_a_connected_screen_outside_scheduled_scans(scheduled, connected, expected):
    async def run():
        monitor = MonitorServer()
        url = "http://fixture.test/"
        if scheduled:
            monitor.list_schedules = lambda: [{"id": "s1", "url": url, "next_run": 0}]
            monitor._write_schedules = lambda schedules: None
            assert monitor.trigger_due_schedules() == "s1"
        else:
            assert monitor.request_scan({"url": url})
        await monitor.emit_scan_started({})  # 開始イベントで定期実行の印が消えないこと
        if connected:
            monitor.clients.add(object())
        return monitor.has_operator()

    assert asyncio.run(run()) is expected


def test_manual_scan_after_a_scheduled_one_has_an_operator():
    async def run():
        monitor = MonitorServer()
        url = "http://fixture.test/"
        monitor.list_schedules = lambda: [{"id": "s1", "url": url, "next_run": 0}]
        monitor._write_schedules = lambda schedules: None
        assert monitor.trigger_due_schedules() == "s1"
        monitor.scan_in_progress = False
        monitor.scan_request_event.clear()  # serve ループが定期実行を受け取り、終えた
        assert monitor.request_scan({"url": url})
        monitor.clients.add(object())
        return monitor.has_operator()

    assert asyncio.run(run()) is True


@pytest.mark.parametrize("phase", ["_phase_attack", "_phase_report_async"])
def test_stop_makes_the_final_status_aborted_even_without_a_later_checkpoint(tmp_path, phase):
    async def run_scan():
        monitor = MonitorServer(output_dir=tmp_path)
        engine = _engine(tmp_path, monitor)
        engine.controller = ScanController()
        engine.header_manager = SimpleNamespace(
            start_background_refresh=lambda: None, stop_background_refresh=AsyncMock(),
        )
        engine._browser = SimpleNamespace(
            init=AsyncMock(), close=AsyncMock(), network=SimpleNamespace(status_counts=Counter()),
            auth_user="", auth_pass="",
        )
        for name in ("_phase_crawl", "_phase_plan", "_phase_attack", "_run_api_template_checks",
                     "_run_json_injection_checks", "_phase_verify", "_phase_report_async"):
            setattr(engine, name, AsyncMock(return_value=[]))
        engine._merge_additional_report_findings = lambda: None

        async def exhaust(*args):
            await engine._on_llm_exhausted("stop", "report", "permanent")

        setattr(engine, phase, exhaust)
        await engine.run()
        return engine, monitor

    engine, monitor = asyncio.run(run_scan())

    assert engine._terminal_status() == "aborted"
    assert monitor.api_scan_status == "aborted"
    assert load_checkpoint(tmp_path) is not None
    # 停止の後は後続の検査フェーズを始めない
    if phase == "_phase_attack":
        engine._run_json_injection_checks.assert_not_awaited()


@pytest.mark.parametrize("body,refused", [
    ('{"error": {"code": "content_filter"}}', True),
    ('{"error": {"type": "content_filter", "message": "blocked"}}', True),
    ('{"error": {"code": "invalid_prompt", "message": "flagged"}}', True),
    ("Error code: 400 - {'error': {'code': 'content_policy_violation'}}", True),
    ("litellm.ContentPolicyViolationError: blocked", True),
    ("flagged as potentially violating our usage policy", True),
    ("the prompt triggered Azure OpenAI's content management policy", True),
    ('{"error": {"message": "unknown field content_filter in request"}}', False),
    ('{"error": {"message": "model not found"}}', False),
])
def test_refusal_is_told_apart_from_other_bad_requests(body, refused):
    assert is_content_refusal(400, body) is refused


def test_refusal_choice_covers_streaming_deltas():
    assert is_refusal_choice({"delta": {}, "finish_reason": "content_filter"})
    assert is_refusal_choice({"delta": {"refusal": "no"}})
    assert not is_refusal_choice({"delta": {"content": "x"}, "finish_reason": None})


def test_pause_stops_when_the_screen_has_no_operator():
    engine = _exhaust("pause", FakeMonitor(operator=False))
    assert engine.controller._abort and not engine.controller._paused
    assert engine.wave_errors == ["llm_exhausted:stop:payload:transient"]


def test_stop_during_report_analysis_updates_the_saved_evidence(tmp_path):
    engine = _engine(tmp_path)
    engine._render_report_templates = lambda: None
    path = tmp_path / "evidence.json"
    path.write_text(json.dumps({"aborted": False, "status": "done"}), encoding="utf-8")
    engine.output_dir = tmp_path
    engine.scan_aborted = True
    engine._refresh_evidence_observability()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert (data["aborted"], data["status"]) == (True, "aborted")
