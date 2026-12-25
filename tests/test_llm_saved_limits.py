"""保存 LLM 接続の上限・切り替え・開始時検査・壊れた設定の扱い。

送信は httpx の transport で受けて返すので、外へは何も送らない。
"""
from __future__ import annotations

import asyncio
import contextlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

import main
import wscan.llm_agent_browser as agent_browser
import wscan.monitor as monitor_mod
from tests.test_scan_engine_arguments import _isolate, _serve, _until
from wscan import llm_client, llm_settings
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.llm_profiles import EffectiveLLM, SavedLLM
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator
from wscan.triage import FieldRisk, TriageEngine

BASE = "http://127.0.0.1:18112/v1"
KEY = "sk-saved-limits-000222"


def _raw(cid: str = "c1", **over) -> dict:
    item = {"id": cid, "provider": "openai_compatible", "base_url": BASE, "model": "saved-model",
            "allow_private": True, "auth": {"type": "bearer"}, "api_key": KEY, **over}
    return {"connections": [llm_settings.build_saved_connection(item)], "revisions": {cid: 1}}


def _pg(**over) -> PayloadGenerator:
    return PayloadGenerator(provider="ollama", saved_llm=SavedLLM(_raw(**over), False, {}, False, "c1"))


@pytest.fixture
def wire(monkeypatch):
    """LLM 送信を受ける。``status``/``reply`` を差し替え、送信数・read timeout・同時数を記録する。"""
    state = {"status": 200, "reply": "ok", "timeouts": [], "active": 0, "peak": 0}

    async def handle(self, request):
        await request.aread()
        state["timeouts"].append(request.extensions.get("timeout", {}).get("read"))
        state["active"] += 1
        state["peak"] = max(state["peak"], state["active"])
        await asyncio.sleep(0.05)
        state["active"] -= 1
        body = {"choices": [{"message": {"content": state["reply"]}, "finish_reason": "stop"}]}
        return httpx.Response(state["status"], json=body, headers={"Retry-After": "0"})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    return state


@pytest.mark.parametrize("timeout,retries,used", [(100, 9, [3.0, 3.0]), (1, 0, [1.0])])
def test_explicit_timeout_and_retries_never_exceed_saved_limits(wire, timeout, retries, used):
    wire["status"] = 503
    pg = _pg(timeout=3, max_retries=1)
    _text, status = asyncio.run(llm_client.complete_text(
        pg, "x", timeout=timeout, retries=retries, return_status=True))
    assert (status, wire["timeouts"]) == ("transient", used)


def test_saved_concurrency_covers_planner_mutation_and_one_shot(wire):
    pg = _pg(concurrency=1)

    async def scenario():
        await asyncio.gather(
            llm_client.complete_text(pg, "x"),
            AttackPlanner(pg, ["xss"])._llm_plan("http://fixture.test/", "<html></html>", [], ["q"]),
            AdaptivePayloadEngine(pg).mutate_payload("xss", ["<b>"]),
        )
        await pg.aclose()

    asyncio.run(scenario())
    assert len(wire["timeouts"]) >= 3 and wire["peak"] == 1


def test_agent_leaves_the_saved_connection_when_it_switches(monkeypatch):
    primary = _pg().config_snapshot.get_connection("c1")
    seen = []

    async def problem(provider, base_url, ollama_url, key, *_a, saved_connection=None, **_kw):
        seen.append((key, saved_connection))
        return "unreachable" if saved_connection is not None else None

    monkeypatch.setattr(agent_browser, "_agent_llm_problem", problem)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-dummy")
    candidate = EffectiveLLM(provider="openai", base_url=BASE, model="cand", api_key_env="",
                             connection_id="alt", source="yaml")
    scanner = agent_browser.AgentBrowserScanner(
        target_url="http://fixture.test/", llm_provider="openai", llm_model="saved-model",
        saved_connection=primary, secret_store=object(), llm_fallbacks=[(candidate, "sk-cand")])
    asyncio.run(scanner._select_llm_connection())
    assert seen == [(None, primary), ("sk-cand", None)]
    assert (scanner.saved_connection, scanner.llm_model, scanner.llm_api_key) == (None, "cand", "sk-cand")


def test_ws_and_schedule_reject_unknown_connection(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0)
    server.server_configured = {}
    events = []

    async def emit(kind, data, **_kw):
        events.append((kind, data.get("reason_code")))

    monkeypatch.setattr(server, "emit", emit)

    async def scenario():
        server._handle_client_message(json.dumps({"action": "start_scan", "config": {
            "url": "http://fixture.test/", "llm_connection": "missing"}}))
        await asyncio.sleep(0.05)

    asyncio.run(scenario())
    assert not server.scan_request_event.is_set()
    assert [kind for kind, code in events if code] == ["scan_rejected"]
    # 定期実行は接続指定を登録させない（値は返さない）。
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        res = client.post("/api/v1/schedules", json={"url": "http://fixture.test/", "llm_connection": "sched-conn-x"})
    assert (res.status_code, res.json()["reason_code"]) == (400, "invalid_llm_connection")
    assert "sched-conn-x" not in res.text and server.list_schedules() == []


def test_serve_loop_survives_a_connection_that_vanished_before_start(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    servers, rejected = [], []
    real_init, real_emit = MonitorServer.__init__, MonitorServer.emit

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        servers.append(self)

    async def emit(self, kind, data, **kwargs):
        if kind == "scan_rejected":
            rejected.append(data.get("reason_code"))
        return await real_emit(self, kind, data, **kwargs)

    monkeypatch.setattr(MonitorServer, "__init__", init)
    monkeypatch.setattr(MonitorServer, "emit", emit)

    async def scenario():
        async with _serve(monkeypatch):
            # 受付後に接続が消えた形。受付時の検査を通らない経路で要求を積む。
            assert servers[0].request_scan({"url": "http://fixture.test/", "llm_connection": "gone"})
            await _until(lambda: rejected)
            await _until(lambda: not servers[0].scan_in_progress and not servers[0].scan_request_event.is_set())
            assert servers[0].request_scan({"url": "http://fixture.test/"})
            await _until(lambda: captured)

    asyncio.run(scenario())
    assert rejected == ["invalid_llm_connection"] and len(captured) == 1


@pytest.mark.parametrize("text", ["{broken", "[]"])
def test_unreadable_settings_file_counts_as_corrupt(tmp_path, monkeypatch, text):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    (tmp_path / "wscan_settings.json").write_text(text, encoding="utf-8")
    assert main._load_saved_llm_state() == (None, True)


@pytest.mark.parametrize("unusable_first", [False, True])
def test_unusable_role_neither_borrows_nor_poisons_the_cached_availability(wire, monkeypatch, unusable_first):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-dummy")
    # 接続が 1 つだけの形。可用性は全役割で 1 つのキャッシュを共有する。
    pg = PayloadGenerator(
        provider="openai_compatible", openai_base_url=BASE, role_connections={"planner": "gone"},
        saved_llm=SavedLLM(_raw("gone", enabled=False), False, {}))

    async def available(role):
        with pg.use_role(role):
            return await pg._check_llm_available()

    async def scenario():
        order = ("planner", "payload") if unusable_first else ("payload", "planner")
        results = {role: await available(role) for role in order}
        with pg.use_role("planner"):
            await llm_client.complete_text(pg, "x")
        await pg.aclose()
        return results

    assert asyncio.run(scenario()) == {"planner": False, "payload": True}
    assert not wire["timeouts"]


def _builtin_with_saved_default(tmp_path, monkeypatch) -> None:
    _isolate(monkeypatch, tmp_path)
    config = tmp_path / "wscan.yaml"
    config.write_text("llm: {}\n", encoding="utf-8")
    monkeypatch.setattr(main, "_CFG", main._load_config(config))
    (tmp_path / "wscan_settings.json").write_text(json.dumps({"llm": _raw("default")}), encoding="utf-8")


def test_triage_masks_a_saved_key_echoed_by_the_model(tmp_path, monkeypatch, wire):
    _builtin_with_saved_default(tmp_path, monkeypatch)
    wire["reply"] = f"the key is {KEY}"
    engine = TriageEngine(url="http://fixture.test/", llm_provider="ollama")
    engine.saved_llm = main._cli_saved_llm(main.parse_args(["triage", "http://fixture.test/"]))
    engine.report.field_risks.append(FieldRisk(
        url="http://fixture.test/", field_name="q", field_type="text", form_action="",
        likely_vulns=["xss"], risk_level="low", payloads={}))
    analysis = asyncio.run(engine._llm_analyse())
    assert analysis.startswith("the key is ") and KEY not in analysis


def test_setup_masks_a_saved_key_echoed_by_the_model(tmp_path, monkeypatch, wire, capsys):
    _builtin_with_saved_default(tmp_path, monkeypatch)
    wire["reply"] = json.dumps({"checks": ["xss"], "depth": 1, "reason": f"key {KEY}", "flags": []})
    with contextlib.suppress(SystemExit):
        asyncio.run(main.run_setup(main.parse_args(["setup", "login page"])))
    out = capsys.readouterr().out
    assert wire["timeouts"] and "key " in out and KEY not in out


@pytest.mark.parametrize("mode", ["agent_mode", "hybrid_mode"])
@pytest.mark.parametrize("cid,expected", [("y1", "sk-yaml-limits-000333"), ("y2", "no-api-key")])
def test_serve_gives_the_agent_only_the_selected_key(tmp_path, monkeypatch, mode, cid, expected):
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-dummy")
    monkeypatch.setenv("Y1_KEY", "sk-yaml-limits-000333")
    connections = [{"id": i, "provider": "openai_compatible", "base_url": BASE, "model": "m"} for i in ("y1", "y2")]
    connections[0]["api_key_env"] = "Y1_KEY"
    config = tmp_path / "wscan.yaml"
    config.write_text(json.dumps({"llm": {"connections": connections}}), encoding="utf-8")
    monkeypatch.setattr(main, "_CFG", main._load_config(config))
    keys: list = []

    async def run(self):  # AgentEngine を通して scanner に届いたキーを見る
        keys.append(self.llm_api_key)
        raise RuntimeError("stop")

    monkeypatch.setattr(agent_browser.AgentBrowserScanner, "run", run)

    async def scenario():
        async with _serve(monkeypatch) as client:
            async with asyncio.timeout(30):
                while not keys:
                    await client.post("/api/v1/scan", json={"config": {
                        "url": "http://fixture.test/", mode: True, "llm_connection": cid}})
                    await asyncio.sleep(0.3)
            if mode == "hybrid_mode":
                await _until(lambda: captured)

    asyncio.run(scenario())
    assert keys[0] == expected
    if mode == "hybrid_mode":
        assert captured[0]["saved_llm"].connection_id == cid
