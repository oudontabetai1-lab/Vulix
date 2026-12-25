"""使っていない保存接続は、どの入口の解決結果も送信先も変えないことの総当たりテスト。

送信は httpx の transport で記録して返すので、外へは何も送らない。
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from tests.test_scan_engine_arguments import _isolate, _serve, _until
from wscan import llm_client, llm_profiles, llm_settings
from wscan.agent_engine import AgentEngine, AgentHandoffData
from wscan.engine import ScanEngine
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator
from wscan.triage import TriageEngine

LOCAL = "http://127.0.0.1:18111"
_REPLY = {
    "choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}],
    "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "type": "message",
    "role": "assistant", "id": "m", "model": "m", "usage": {"input_tokens": 1, "output_tokens": 1},
    "response": "ok", "candidates": [{"content": {"parts": [{"text": "ok"}]}}], "models": [], "data": [],
}


def _saved(cid: str) -> dict:
    return llm_settings.build_saved_connection({
        "id": cid, "provider": "openai_compatible", "base_url": f"{LOCAL}/saved/v1", "model": "saved-model",
        "allow_private": True, "auth": {"type": "bearer"}, "api_key": "sk-saved-unused-000111", "timeout": 3,
        "max_retries": 0, "max_output": 7, "concurrency": 1,
    })


def _settings(*ids: str) -> dict:
    return {"llm": {"connections": [_saved(i) for i in ids], "revisions": {i: 1 for i in ids}}}


def _policy(yaml_llm: dict) -> dict:
    return {"send_policy": "external_explicit", "allow_external_llm": True, **yaml_llm}


# 指定の仕方。yaml は設定ファイルの llm 節、env は環境変数、request は画面/API の本文、cli は引数。
# unused は「使われないはずの保存接続」。運用者が default を指定した形では保存 default も使われない。
_MAIN = {"provider": "openai_compatible", "openai_base_url": f"{LOCAL}/yaml/v1", "openai_model": "yaml-model"}
_ROLES = {
    **_MAIN, "models": {"planner": "planner-model"},
    "connections": [{"id": "alt", "provider": "ollama", "base_url": f"{LOCAL}/alt", "model": "alt-model"}],
    "role_connections": {"report": "alt"}, "fallback_connections": ["alt"],
    "timeout_seconds": 11, "max_retries": 1,
}
CASES = {
    "builtin": dict(unused=("unused",)),
    "yaml": dict(yaml=_MAIN, unused=("unused", "default")),
    "yaml_roles": dict(yaml=_ROLES, unused=("unused", "default")),
    "env": dict(yaml={"provider": "openai_compatible"}, env={"OPENAI_BASE_URL": f"{LOCAL}/env/v1"},
                unused=("unused", "default")),
    "claude_env": dict(yaml={"provider": "claude"}, env={"ANTHROPIC_BASE_URL": f"{LOCAL}/claude"},
                       unused=("unused", "default")),
    "request": dict(request={"llm": "openai_compatible", "openai_base_url": f"{LOCAL}/req/v1",
                             "openai_model": "req-model", "role_models": {"planner": "req-planner"}},
                    unused=("unused", "default")),
    "request_over_yaml": dict(yaml=_ROLES, request={"llm": "claude", "claude_model": "req-claude"},
                              unused=("unused", "default")),
    "request_builtin_values": dict(request={"llm": "ollama"}, unused=("unused", "default")),
    "model_only": dict(yaml={"openai_model": "only-model"}, unused=("unused",)),
}
CLI_CASES = {
    **{k: v for k, v in CASES.items() if "request" not in v},
    "cli": dict(argv=["--llm", "openai_compatible", "--llm-base-url", f"{LOCAL}/cli/v1", "--openai-model", "cli-model",
                      "--planner-model", "cli-planner"], unused=("unused", "default")),
    "cli_over_yaml": dict(yaml=_ROLES, argv=["--llm", "claude", "--claude-model", "cli-claude"],
                          unused=("unused", "default")),
    "cli_builtin_value": dict(argv=["--llm", "ollama"], unused=("unused", "default")),
}


@pytest.fixture
def sent(monkeypatch):
    """全 LLM 送信を transport で記録して成功を返す。serve 本体への要求だけは通す。"""
    records: list = []

    def _libs():
        yield httpx
        with contextlib.suppress(ImportError):
            import httpx2
            yield httpx2

    def _record(lib, request):
        body = json.loads(request.content or b"{}")
        records.append((
            str(request.url),
            tuple((h, request.headers.get(h)) for h in ("authorization", "x-api-key", "x-goog-api-key")),
            body.get("model"), body.get("max_tokens"), request.extensions.get("timeout", {}).get("read"),
        ))
        return lib.Response(200, json=_REPLY)

    for lib in _libs():
        real_async, real_sync = lib.AsyncHTTPTransport.handle_async_request, lib.HTTPTransport.handle_request

        async def handle_async(self, request, _lib=lib, _real=real_async):
            if request.url.path.startswith(("/api/v1", "/app")):
                return await _real(self, request)
            await request.aread()
            return _record(_lib, request)

        def handle_sync(self, request, _lib=lib, _real=real_sync):
            if request.url.path.startswith(("/api/v1", "/app")):
                return _real(self, request)
            request.read()
            return _record(_lib, request)

        monkeypatch.setattr(lib.AsyncHTTPTransport, "handle_async_request", handle_async)
        monkeypatch.setattr(lib.HTTPTransport, "handle_request", handle_sync)
    return records


@pytest.fixture
def built(monkeypatch):
    """構築された ``PayloadGenerator`` を集める。"""
    made: list = []
    real = PayloadGenerator.__init__

    def init(self, *args, **kwargs):
        real(self, *args, **kwargs)
        made.append(self)

    monkeypatch.setattr(PayloadGenerator, "__init__", init)
    return made


def _setup(monkeypatch, tmp_path, case: dict) -> None:
    """同梱設定の代わりに ``case`` の llm 節だけを持つ設定ファイルを効かせる。"""
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr("wscan.engine.ScanEngine", ScanEngine)  # _isolate の差し替えを戻す
    for name in ("GEMINI_API_KEY", "ANTHROPIC_BASE_URL", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                 "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-dummy")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-env-dummy")
    for name, value in case.get("env", {}).items():
        monkeypatch.setenv(name, value)
    config = tmp_path / "wscan.yaml"
    config.write_text(json.dumps({"llm": _policy(case.get("yaml", {}))}), encoding="utf-8")
    monkeypatch.setattr(main, "_CFG", main._load_config(config))


def _write_saved(tmp_path, ids: tuple) -> None:
    path = tmp_path / "wscan_settings.json"
    if ids:
        path.write_text(json.dumps(_settings(*ids)), encoding="utf-8")
    else:
        path.unlink(missing_ok=True)


def _fingerprint(pg: PayloadGenerator, sent: list) -> dict:
    """全役割の解決結果と、実際の送信（URL・認証・model・上限・timeout）。"""
    async def run():
        out = {}
        for role in ("", *llm_profiles.STANDARD_ROLES):
            with pg.use_role(role) if role else contextlib.nullcontext():
                resolved = (
                    pg.provider, pg.openai_base_url, pg.ollama_url, pg.openai_model, pg.claude_model,
                    pg.ollama_model, pg.openai_api_key, pg.active_timeout(30.0), pg.active_max_retries(2),
                    pg.active_max_output(500), pg.llm_timeout_seconds, pg.llm_max_retries,
                    tuple((t[0].connection_id, t[0].provider, t[0].base_url, t[0].model, t[1])
                          for t in pg.fallback_targets(role or None)),
                )
                start = len(sent)
                await llm_client.complete_text(pg, "hello", caller="test")
            out[role] = (resolved, tuple(sent[start:]))
        await pg.aclose()
        return out

    return asyncio.run(run())


def _assert_unchanged(results: list) -> None:
    baseline, with_saved = results
    assert baseline == with_saved
    assert any(sends for _resolved, sends in baseline.values()), "何も送っていないと比較にならない"
    assert "saved" not in json.dumps(with_saved)


class _Stop(Exception):
    pass


def _cli_scan(monkeypatch, case) -> list:
    captured: list = []

    async def run(self):
        captured.append(self.payload_gen)
        raise _Stop

    monkeypatch.setattr(ScanEngine, "run", run)
    args = main.parse_args(["scan", "http://fixture.test/", "--no-monitor", *case.get("argv", [])])
    with pytest.raises(_Stop):
        asyncio.run(main.run_scan(args))
    return captured


@pytest.mark.parametrize("name", CLI_CASES)
def test_cli_scan(name, tmp_path, monkeypatch, sent, built):
    case = CLI_CASES[name]
    _setup(monkeypatch, tmp_path, case)
    results = []
    for ids in ((), case["unused"]):
        _write_saved(tmp_path, ids)
        results.append(_fingerprint(_cli_scan(monkeypatch, case)[0], sent))
    _assert_unchanged(results)


_YAML_DEFAULT = {"connections": [
    {"id": "default", "provider": "openai_compatible", "base_url": f"{LOCAL}/yaml-default/v1", "model": "d"},
]}


@pytest.mark.parametrize("yaml_llm", [{}, _YAML_DEFAULT], ids=["builtin", "yaml_default"])
def test_llm_none_keeps_adaptive_off_with_unused_saved_connections(yaml_llm, tmp_path, monkeypatch):
    case = dict(yaml=yaml_llm, argv=["--llm", "none"])
    _setup(monkeypatch, tmp_path, case)
    enabled: list = []

    async def run(self):
        enabled.append(self.adaptive_enabled)
        raise _Stop

    for ids in ((), ("unused", "default") if yaml_llm else ("unused",)):
        _write_saved(tmp_path, ids)
        monkeypatch.setattr(ScanEngine, "run", run)
        with pytest.raises(_Stop):
            asyncio.run(main.run_scan(main.parse_args(
                ["scan", "http://fixture.test/", "--no-monitor", *case["argv"]])))
    assert enabled == [False, False]


@pytest.mark.parametrize("name", CLI_CASES)
def test_triage(name, tmp_path, monkeypatch, sent, built):
    case = CLI_CASES[name]
    _setup(monkeypatch, tmp_path, case)
    results = []
    for ids in ((), case["unused"]):
        _write_saved(tmp_path, ids)
        captured: list = []

        async def run(self):
            captured.append(self)
            raise _Stop

        monkeypatch.setattr(TriageEngine, "run", run)
        args = main.parse_args(["triage", "http://fixture.test/", *case.get("argv", [])])
        with pytest.raises(_Stop):
            asyncio.run(main.run_triage(args))
        built.clear()
        with contextlib.suppress(Exception):
            asyncio.run(captured[0]._llm_analyse())  # 報告は空でも、generator は構築される
        results.append(_fingerprint(built[0], sent))
    _assert_unchanged(results)


def _dashboard(tmp_path, monkeypatch, case) -> MonitorServer:
    """serve 起動時と同じ手順で設定し、要求があれば直近の検査の選択として反映する。"""
    server = MonitorServer(port=0)
    server.server_configured = {}
    main._configure_serve_llm(server, main._CFG)
    server.default_scan_cfg = {**main._llm_policy_kwargs({})}
    server.risk_baseline.update(main._llm_policy_kwargs({}))
    server.risk_baseline.update(openai_base_url=main._CFG["openai_base_url"], ollama_url=main._CFG["ollama_url"])
    if request := case.get("request"):
        # run_one_scan が llm_cfg を更新する形。
        server.llm_provider_explicit = True
        server.llm_cfg.update({"provider": request["llm"], **{k: v for k, v in request.items() if k != "llm"}})
    return server


@pytest.mark.parametrize("name", CASES)
def test_chat_advisor_and_auto_config(name, tmp_path, monkeypatch, sent, built):
    case = CASES[name]
    _setup(monkeypatch, tmp_path, case)

    async def describe(gen, description):
        return {"checks": ["xss"]}

    monkeypatch.setattr("wscan.auto_config.generate_from_description", describe)
    results: dict = {"chat": [], "advisor": [], "auto_config": []}
    for index, ids in enumerate(((), case["unused"])):
        _write_saved(tmp_path, ids)
        server = _dashboard(tmp_path, monkeypatch, case)

        chat = server._build_context_chat_pg()
        results["chat"].append(chat and _fingerprint(chat, sent))

        built.clear()
        with TestClient(server.app, base_url="http://127.0.0.1") as client:
            status = client.post("/api/auto-config", json={"description": "check the login form"}).status_code
        results["auto_config"].append((status, built and _fingerprint(built[0], sent)))

        results["advisor"].append(_advisor(tmp_path / f"adv{index}", monkeypatch, case, sent, built))
    assert results["chat"][0] == results["chat"][1]
    assert results["auto_config"][0] == results["auto_config"][1]
    assert results["advisor"][0] == results["advisor"][1]
    assert "saved" not in json.dumps(results)


def _advisor(directory, monkeypatch, case, sent, built):
    from tests.test_advisor_cards import observation

    directory.mkdir()
    server = _dashboard(directory, monkeypatch, case)
    server.auth_token = None
    monkeypatch.setattr(server, "_resolve_observation_data", lambda *a, **k: (observation(), 200))
    monkeypatch.setattr(server, "_scan_dir", lambda *a: directory)
    built.clear()
    with TestClient(server.app, base_url="http://127.0.0.1") as client:
        path = "/api/v1/scans/fixture/advisor-cards"
        card = next(c for c in client.get(path).json()["cards"] if c["kind"] == "finding_review")
        assert client.post(f"{path}/{card['id']}/review", json={
            "action": "reanalyze", "version": card["version"], "actor": "reviewer", "reason": "test",
        }).status_code == 200
    return built and _fingerprint(built[0], sent)


@pytest.mark.parametrize("name", CASES)
def test_llm_probes(name, tmp_path, monkeypatch, sent):
    case = CASES[name]
    _setup(monkeypatch, tmp_path, case)
    request = case.get("request", {})
    body = {k: v for k, v in (("provider", request.get("llm")), ("openai_base_url", request.get("openai_base_url"))) if v}
    results = []
    for ids in ((), case["unused"]):
        _write_saved(tmp_path, ids)
        server = _dashboard(tmp_path, monkeypatch, case)
        out = []
        with TestClient(server.app, base_url="http://127.0.0.1") as client:
            for path in ("test", "models"):
                start = len(sent)
                response = client.post(f"/api/v1/settings/llm/{path}", json=body)
                reply = response.json()
                reply.pop("latency_ms", None)
                out.append((response.status_code, reply, sent[start:]))
        results.append(out)
    # 保存した default は「本文が宛先を指定しないとき」に使う接続なので、その形では比較しない。
    if "default" in case["unused"] and not body and "yaml" not in case:
        pytest.skip("保存した default が選ばれる形")
    assert results[0] == results[1]


SERVE_REQUESTS = [
    {},
    {"llm": "openai_compatible", "openai_base_url": f"{LOCAL}/req/v1", "openai_model": "req-model",
     "role_models": {"planner": "req-planner"}},
    {"llm": "claude", "claude_model": "req-claude", "llm_timeout_seconds": 9},
    {"hybrid_mode": True, "llm": "openai_compatible", "openai_base_url": f"{LOCAL}/req/v1",
     "hybrid_llm": "openai_compatible", "hybrid_model": "recon-model"},
    {"agent_mode": True, "llm": "openai_compatible", "openai_base_url": f"{LOCAL}/req/v1", "agent_model": "agent-m"},
]


@pytest.mark.parametrize("name", ["builtin", "yaml_roles", "env"])
def test_serve_scan_hybrid_and_agent(name, tmp_path, monkeypatch, sent, built):
    case = CASES[name]
    _setup(monkeypatch, tmp_path, case)
    main._CFG["llm_fallback"] = main._CFG.get("llm_fallback") or {}
    captured: list = []

    async def run_scan_engine(self):
        captured.append(("scan", self.payload_gen))
        raise _Stop

    def agent_args(self):
        return (self.llm_provider, self.llm_model, self.ollama_url, self.llm_base_url, self.llm_timeout_seconds,
                self.llm_max_retries, self.saved_connection, self.secret_store is None,
                [(e.connection_id, e.provider, e.base_url, e.model, k) for e, k in self.llm_fallbacks])

    async def run_agent(self):
        captured.append(("agent", agent_args(self)))
        raise _Stop

    async def run_recon(self):
        captured.append(("recon", agent_args(self)))
        return AgentHandoffData()

    monkeypatch.setattr(ScanEngine, "run", run_scan_engine)
    monkeypatch.setattr(AgentEngine, "run", run_agent)
    monkeypatch.setattr(AgentEngine, "run_recon", run_recon)

    async def scenario():
        results = []
        async with _serve(monkeypatch) as client:
            for request in SERVE_REQUESTS:
                pair = []
                for ids in ((), case["unused"]):
                    _write_saved(tmp_path, ids)
                    captured.clear()
                    want = 2 if request.get("hybrid_mode") else 1
                    async with asyncio.timeout(60):
                        while not captured:
                            await client.post("/api/v1/scan", json={"config": {
                                "url": "http://fixture.test/", **request}})
                            await asyncio.sleep(0.3)
                    await _until(lambda: len(captured) >= want)
                    pair.append(list(captured))
                results.append(pair)
        return results

    for request, pair in zip(SERVE_REQUESTS, asyncio.run(scenario())):
        baseline, with_saved = [
            [(kind, _fingerprint(value, sent) if kind == "scan" else value) for kind, value in run] for run in pair
        ]
        if not request and name == "builtin" and "default" in case["unused"]:
            continue
        assert baseline == with_saved, request
        assert "saved" not in json.dumps(with_saved, default=str), request
