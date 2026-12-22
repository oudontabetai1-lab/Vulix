"""フォールバック設定の解釈・表示と、候補が尽きたときの操作（通信なし）。"""
import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import main
from wscan.engine import ScanEngine
from wscan.intervention import ScanController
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
    def __init__(self):
        self.events = []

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
