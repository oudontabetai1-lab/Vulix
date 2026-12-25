"""役割の層の優先順位・400 の扱い・秘密・キャッシュ・能力入力・再開の回帰。

transport を差し替えた模擬宛先と TestClient だけを使う（ソケット・openai なし）。
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import quote

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from tests.test_llm_fallback_resume import done, ip_of, make_engine, scan
from tests.test_llm_roles_and_models import LOCAL_OAI, LOCAL_OLL, _patch_transport, _saved_conn, _serve_server
from tests.test_scan_engine_arguments import TARGET, _isolate, _serve
from wscan import llm_cache, llm_client, llm_profiles, llm_runtime
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.agent_engine import AgentEngine
from wscan.llm_agent_browser import AgentBrowserScanner
from wscan.attack_planner import AttackPlanner
from wscan.payload_gen import PayloadGenerator, agent_fallback_targets

pytestmark = pytest.mark.usefixtures("loopback_only")

API = "/api/v1/settings/llm/connections"
LOW = "http://127.0.0.1:18082"


@pytest.fixture(autouse=True)
def _isolated_output(monkeypatch, tmp_path):
    """能力キャッシュを実行のたびに空にする（リポジトリの output/ へ書かない）。"""
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)


def _reply(req: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json={"response": "ok", "choices": [{"message": {"content": "ok"}}]})


def _pg(**kw) -> PayloadGenerator:
    pg = PayloadGenerator(**{"provider": "openai_compatible", "openai_base_url": LOCAL_OAI, "llm_max_retries": 0, **kw})
    pg.openai_api_key, pg.wave_errors = "sk-dummy", []
    return pg


# ── 役割の解決: 層の順は同じ項目どうしで比べる（届いた宛先で確かめる） ──

_ROLE_LOW = lambda role: {"connections": [_saved_conn("low", "ollama", LOW, "low-m", api_key="", auth={"type": "none", "header": ""},
                                                      allow=["POST /api/generate"])],
                          "revisions": {"low": 1}, "role_connections": {role: "low"}, "models": {role: "low-m"},
                          "params": {role: {"temperature": 0.2}}, "roles_revision": 1}
_OLLAMA = {"provider": "ollama", "ollama_url": LOCAL_OLL}
_UPPER = {  # 上の層 → (yaml, env, request, request_source, 届くべきポート)
    "request": ({}, {}, _OLLAMA, "request", ["18081"]),
    "cli": ({}, {}, _OLLAMA, "cli", ["18081"]),
    "none": ({}, {}, {"provider": "none"}, "cli", []),
    # env / YAML の全体の既定は役割の指定と別の項目なので、保存した役割が勝つ。
    "env": ({"provider": "openai_compatible"}, {"WSCAN_LLM_BASE_URL": LOCAL_OAI}, None, "request", ["18082"]),
    "yaml": ({"connections": [{"id": "default", "provider": "ollama", "base_url": LOCAL_OLL, "model": "y"}]},
             {}, None, "request", ["18082"]),
    "saved": ({}, {}, None, "request", ["18082"]),
}


@pytest.mark.parametrize("role", llm_profiles.ALL_ROLES)
@pytest.mark.parametrize("layer", _UPPER)
def test_saved_role_settings_against_each_upper_layer(monkeypatch, role, layer):
    yaml_cfg, env, request, source, expected = _UPPER[layer]
    for name in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")
    ports: list[str] = []
    _patch_transport(monkeypatch, lambda req: (ports.append(str(req.url.port)), _reply(req))[1])
    snap = llm_profiles.resolve_llm_config(yaml_cfg, env, _ROLE_LOW(role), request=request, request_source=source)
    conn = snap.get_connection("default")
    pg = PayloadGenerator(provider=conn.raw_provider if layer != "none" else "none", ollama_url=LOCAL_OLL,
                          openai_base_url=LOCAL_OAI, config_snapshot=snap)
    with pg.use_role(role):
        asyncio.run(llm_client.complete_text(pg, "x"))
    assert ports == expected
    assert (snap.params_for_role(role).temperature is None) == (layer in ("request", "cli", "none"))


def _shipped(**extra) -> dict:
    """同梱の設定ファイルの llm（全体の既定 provider を持つ）。"""
    return {**yaml.safe_load(Path(main._CONFIG_PATH).read_text(encoding="utf-8"))["llm"], **extra}


def _big(*roles) -> dict:
    """同梱の設定に YAML の役割の割り当てを足したもの。"""
    return _shipped(connections=[{"id": "big", "provider": "openai_compatible", "base_url": LOCAL_OAI, "model": "big-m"}],
                    role_connections={role: "big" for role in roles})


def _attach(yaml_cfg, saved, explicit, provider="ollama"):
    """engine が使う経路（保存接続を土台へ足す）。"""
    return llm_profiles.attach_saved_connections(
        llm_profiles.SavedLLM(saved, False, yaml_cfg, explicit), provider=provider,
        ollama_url="http://localhost:11434", connections=yaml_cfg["connections"],
        role_connections=yaml_cfg["role_connections"], role_models={})


_LOW_ONLY = {"connections": _ROLE_LOW("planner")["connections"], "revisions": {"low": 1}}


@pytest.mark.parametrize("yaml_cfg, saved, request_, expected", [
    pytest.param(_shipped(), _ROLE_LOW("planner"), None, ("low", "low-m", LOW), id="shipped-yaml-and-saved-role"),
    # 以下の 2 つは main と同じ結果: 要求の llm は YAML の役割の割り当てを消さない。
    pytest.param(_big("planner"), None, {"provider": "ollama"}, ("big", "big-m", LOCAL_OAI), id="yaml-role-as-main"),
    pytest.param(_big("planner"), _LOW_ONLY, {"provider": "ollama"}, ("big", "big-m", LOCAL_OAI),
                 id="yaml-role-with-saved-connection-as-main"),
])
def test_role_settings_survive_global_defaults_in_both_resolvers(yaml_cfg, saved, request_, expected):
    for snap in (llm_profiles.resolve_llm_config(yaml_cfg, {}, saved, request=request_),
                 _attach(yaml_cfg, saved, request_ is not None)):
        eff = snap.resolve_role("planner")
        assert (eff.connection_id, eff.model, eff.base_url) == expected


def test_requested_none_sends_nothing_for_any_role(monkeypatch):
    ports: list[str] = []
    _patch_transport(monkeypatch, lambda req: (ports.append(str(req.url.port)), _reply(req))[1])
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")  # 役割が残れば送れる状態にしておく
    yaml_cfg = _big(*llm_profiles.ALL_ROLES)
    saved = _ROLE_LOW("planner")
    for snap in (llm_profiles.resolve_llm_config(yaml_cfg, {}, saved, request={"provider": "none"}),
                 _attach(yaml_cfg, saved, True, provider="none"),
                 _attach(yaml_cfg, None, True, provider="none")):
        pg = PayloadGenerator(provider="none", config_snapshot=snap)
        for role in llm_profiles.ALL_ROLES:
            with pg.use_role(role):
                asyncio.run(llm_client.complete_text(pg, "x"))
    assert ports == []
    # 保存が無くても、CLI・serve の none は接続の解決を通す。
    monkeypatch.setattr(main, "_CFG", {**main._CFG, "llm_raw": {"role_connections": {"planner": "big"}}})
    monkeypatch.setattr(main, "_load_saved_llm_state", lambda *_a: (None, False))
    assert main._cli_saved_llm(main.parse_args(["scan", TARGET, "--llm", "none"])).explicit_default
    assert main._serve_saved_llm({"llm": "none"}, None).explicit_default
    # 設定ファイルの none と URL だけの指定は、利用者の none 指定ではない。
    monkeypatch.setattr(main, "_CFG", {**main._CFG, "llm_provider": "none"})
    assert main._cli_saved_llm(main.parse_args(["scan", TARGET, "--llm-base-url", LOCAL_OAI])) is None


@pytest.mark.parametrize("yaml_cfg, saved, request_, expected", [
    # 要求の専用キーは、YAML の役割の割り当てに勝つ。
    ({"role_connections": {"recon": "big"}}, None, {"hybrid_llm": "ollama", "hybrid_model": "req-m"}, "req-m"),
    # YAML の専用キーは、保存の役割の割り当てに勝つ。
    ({"hybrid_llm": "ollama", "hybrid_model": "yaml-m"}, _ROLE_LOW("recon"), None, "yaml-m"),
    # 同じ層の中では役割の割り当てが勝つ。
    ({"role_connections": {"recon": "big"}, "hybrid_llm": "ollama", "hybrid_model": "yaml-m"}, None, None, "big-m"),
])
def test_recon_keys_are_compared_by_layer(yaml_cfg, saved, request_, expected):
    yaml_cfg = {**_big(), **yaml_cfg}
    snap = llm_profiles.resolve_llm_config(yaml_cfg, {}, saved, request=request_)
    assert snap.resolve_role("recon").model == expected


def test_agent_fallbacks_survive_a_none_default_in_the_config_file():
    targets, _, _ = agent_fallback_targets(
        {"llm_provider": "none", "llm_fallback": {"fallback_connections": ["s"]}},
        provider="claude", model="m", ollama_url=LOCAL_OLL, base_url="", with_saved=True,
        saved_llm=llm_profiles.SavedLLM({"connections": [_saved_conn("s")], "revisions": {"s": 1}}, False, {}, True))
    assert [eff.connection_id for eff, _ in targets] == ["s"]


def test_selected_connection_is_not_overridden_by_saved_roles():
    res = llm_profiles.resolve_request_connection(
        {"llm_connection": "low"}, mode="agent", environ={},
        saved_raw={**_ROLE_LOW("agent"), "connections": [*_ROLE_LOW("agent")["connections"],
                   _saved_conn("other", model="other-m")], "role_connections": {"agent": "other"},
                   "revisions": {"low": 1, "other": 1}})
    assert res.snapshot.resolve_role("agent").connection_id == "low" and res.role_params.temperature is None


@pytest.mark.parametrize("flags", [["--llm", "claude"], ["--claude-model", "cli-m"]])
def test_cli_llm_flags_keep_yaml_roles_in_engine_arguments(monkeypatch, tmp_path, flags):
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "_CFG", {**main._CFG, "role_connections": {"planner": "big"},
                                       "role_models": {"payload": "yaml-m"}})
    monkeypatch.setattr(sys, "argv", ["main.py", "scan", TARGET, "--no-monitor", *flags])
    asyncio.run(main.run_scan(main.parse_args()))
    assert captured[0]["role_connections"] == {"planner": "big"}
    assert captured[0]["role_models"]["payload"] == "yaml-m"


def test_serve_request_llm_keeps_yaml_roles_in_engine_arguments(monkeypatch, tmp_path):
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "_CFG", {**main._CFG, "role_connections": {"planner": "big"}})

    async def scenario():
        async with _serve(monkeypatch) as client:
            async with asyncio.timeout(20):
                while not captured:
                    await client.post("/api/v1/scan", json={"config": {"url": TARGET, "llm": "claude"}})
                    await asyncio.sleep(0.3)

    asyncio.run(scenario())
    assert captured[0]["role_connections"] == {"planner": "big"}


# ── 400: 付け替え 1 回 + 外す 1 回まで。出力上限は外さず、拒否は送り直さない ──

_NOPE = lambda name, hint="": {"error": {"message": f"Unsupported parameter: '{name}' is not supported. {hint}", "param": name}}


def test_param_detection_and_payload_rules():
    detect = llm_client.detect_unsupported_param_400
    assert detect(400, "`temperature` is deprecated for this model.", {"temperature"}) == ("drop", "temperature")
    assert detect(400, "Invalid parameter: max_tokens is too large", {"max_tokens"}) is None
    assert detect(400, "max_tokens is not supported", {"max_tokens"})[0] == "swap_max_completion_tokens"
    refusal = {"error": {"code": "content_filter", "message": "temperature not supported by content_filter"}}
    assert llm_client.is_content_refusal(400, json.dumps(refusal))
    assert detect(400, json.dumps(refusal), {"temperature"}) is None
    for official, key in ((False, "max_tokens"), (True, "max_completion_tokens")):
        body, _ = llm_client.build_provider_payload(
            "openai", "gpt-5-mini", "x", max_output=5, temperature=None, is_official_openai=official)
        assert body[key] == 5


@pytest.mark.parametrize("path", ["complete", "stream"])
@pytest.mark.parametrize("case,sends", [("second_400", 2), ("swap_then_drop", 3), ("content_filter", 1), ("both_names", 2)])
def test_400_resend_limit(monkeypatch, path, case, sends):
    bodies: list[dict] = []

    def handle(req):
        bodies.append(json.loads(req.content))
        if case == "both_names":  # どちらの上限名も拒む。6 回目に 200 を返し、直しが外れても固まらず落ちる
            names = ["max_tokens", "max_completion_tokens"]
            sent = names[0] if names[0] in bodies[-1] else names[1]
            return _reply(req) if len(bodies) > 5 else httpx.Response(
                400, json=_NOPE(sent, f"Use '{names[1 - names.index(sent)]}' instead."))
        if case == "content_filter":
            err = {"error": {"code": "content_filter", "message": "temperature is not supported"}}
        elif case == "swap_then_drop" and "max_tokens" in bodies[-1]:
            err = _NOPE("max_tokens", "Use 'max_completion_tokens' instead.")
        else:  # 1 つ外した後も、別の送信済みパラメータで 400（2 回目の外しはしない）
            err = _NOPE(next((k for k in ("temperature", "reasoning_effort") if k in bodies[-1]), "model"))
        return httpx.Response(400, json=err)

    _patch_transport(monkeypatch, handle)
    pg = _pg(config_snapshot=llm_profiles.resolve_llm_config(
        {}, environ={}, request={"provider": "openai_compatible", "openai_base_url": LOCAL_OAI,
                                 "params": {"adaptive": {"reasoning_effort": "low"}}}))
    if path == "complete":
        with pg.use_role("adaptive"):
            asyncio.run(llm_client.complete_text(pg, "hi"))
    else:
        asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<s>"], field_name="q", url="http://127.0.0.1/"))
    assert len(bodies) == sends
    assert all(b.get("max_tokens") or b.get("max_completion_tokens") for b in bodies)  # 上限は残る


@pytest.mark.parametrize("failure", [401, 403, 404, "timeout"])
def test_manual_model_still_runs_after_discovery_failure(monkeypatch, tmp_path, failure):
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")
    models: list[str] = []

    def handle(req):
        if req.method == "GET":
            if failure == "timeout":
                raise httpx.ReadTimeout("t", request=req)
            return httpx.Response(failure, text="no")
        models.append(json.loads(req.content)["model"])
        return _reply(req)

    _patch_transport(monkeypatch, handle)
    cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI}
    res = TestClient(_serve_server(tmp_path, yaml_cfg=cfg).app).post(f"{API}/default/models", json={})
    assert res.json()["ok"] is False and res.json()["manual_input_allowed"]
    assert asyncio.run(llm_client.complete_text(_pg(openai_model="typed-by-hand"), "hi")) == "ok"
    assert models == ["typed-by-hand"]


# ── 秘密: 保存以外の接続でも、反射されたキー・userinfo・Basic を残さない ──

def test_reflected_secrets_of_unsaved_connection_are_masked_everywhere(monkeypatch, tmp_path):
    key, password = 'sk-dummy/ref+l"ect==', "pw-dummy-reflect"
    monkeypatch.setenv("REFLECT_KEY", key)
    basic = base64.b64encode(f"gate:{password}".encode()).decode()
    leaks = [key, quote(key, safe=""), json.dumps(key)[1:-1], password, basic]
    _patch_transport(monkeypatch, lambda req: httpx.Response(200, json={
        "data": [{"id": v} for v in [*leaks, f"Basic {basic}", req.headers.get("authorization", "")]],
        "choices": [{"message": {"content": "ok"}}]}))
    conn = {"id": "y", "provider": "openai_compatible", "model": "m", "api_key_env": "REFLECT_KEY",
            "base_url": f"http://gate:{password}@127.0.0.1:18080/v1"}
    client = TestClient(_serve_server(tmp_path, yaml_cfg={"connections": [conn]}).app)
    seen = [client.post(f"{API}/y/{op}", json={}).text for op in ("models", "infer", "test")]
    seen += [client.get("/api/v1/settings/llm").text, (tmp_path / llm_cache.CACHE_FILENAME).read_text()]
    assert json.loads(seen[0])["ok"]
    for text in seen:
        decoded = text + json.dumps(json.loads(text), ensure_ascii=False)
        assert not [v for v in [*leaks, key] if v in decoded]


# ── /test と /infer: 通信しないものを成功にせず、原因が分かる 400 だけを非対応にする ──

def test_probe_without_request_is_not_success_and_claude_infer_uses_runtime_default(monkeypatch, tmp_path):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-dummy")
    monkeypatch.delenv("ANTHROPIC_BASE_URL", raising=False)
    urls: list[str] = []
    _patch_transport(monkeypatch, lambda req: (urls.append(str(req.url)), _reply(req))[1])
    srv = _serve_server(tmp_path, yaml_cfg={"provider": "claude"},
                        scan_cfg={"llm_send_policy": "external_explicit", "allow_external_llm": True})
    client = TestClient(srv.app)
    tested = client.post(f"{API}/default/test", json={}).json()
    assert (tested["ok"], tested["status"], tested["reason"], urls) == (False, "unknown", "probe_not_supported", [])
    assert client.post(f"{API}/default/infer", json={}).json()["ok"]
    assert urls == ["https://api.anthropic.com/v1/messages"]


@pytest.mark.parametrize("reply,state", [
    (200, "supported"), (429, "unknown"), (500, "unknown"), (401, "unknown"), ("timeout", "unknown"),
    ((400, _NOPE("reasoning_effort")), "unsupported"), ((400, {"error": {"message": "bad request"}}), "unknown"),
])
def test_infer_records_capability_only_on_clear_answer(monkeypatch, tmp_path, reply, state):
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")

    def handle(req):
        if "reasoning_effort" not in json.loads(req.content):
            return _reply(req)
        if reply == "timeout":
            raise httpx.ReadTimeout("t", request=req)
        status, body = reply if isinstance(reply, tuple) else (reply, {})
        return httpx.Response(status, json=body)

    _patch_transport(monkeypatch, handle)
    cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI}
    res = TestClient(_serve_server(tmp_path, yaml_cfg=cfg).app).post(
        f"{API}/default/infer", json={"capabilities": ["reasoning_effort"]})
    assert res.json()["capabilities"]["reasoning_effort"]["state"] == state


def test_user_capability_input(monkeypatch, tmp_path):
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")
    _patch_transport(monkeypatch, _reply)
    cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI}
    client = TestClient(_serve_server(tmp_path, yaml_cfg=cfg).app)
    post = lambda caps, rev=0, **kw: client.post(
        f"{API}/default/capabilities", json={"revision": rev, "models": {"m": caps}}, **kw)
    ok = {"reasoning_effort": {"state": "unsupported"}, "context_window": {"state": "supported", "value": 8000}}
    saved = post(ok).json()["capabilities"]["m"]
    assert saved["context_window"] == {**saved["context_window"], "value": 8000, "source": "user"}
    assert post(ok, rev=1).status_code == 409
    assert post(ok, headers={"Origin": "http://evil.invalid"}).status_code == 403
    for bad in ({"context_window": {"state": "supported", "value": 0}}, {"context_window": {"state": "unsupported"}},
                {"vision": {"state": "maybe"}}, {"nope": {"state": "unknown"}}, {"vision": {"state": "unknown", "x": 1}}):
        assert post(bad).status_code == 400
    # 推論テストの結果で利用者の入力を上書きしない
    res = client.post(f"{API}/default/infer", json={"model": "m", "capabilities": ["reasoning_effort"]}).json()
    assert res["capabilities"]["reasoning_effort"] == {**saved["reasoning_effort"]}


# ── キャッシュ ──

def test_cache_tolerates_bad_content_and_keeps_newer_revision(monkeypatch, tmp_path):
    path = tmp_path / llm_cache.CACHE_FILENAME
    path.write_text('{"version":1,"connections":{"c":{"revision":1,"latency_ms":1e999}}}')
    assert llm_cache.get_connection_state("c", 1, path=path)["latency_ms"] is None
    llm_cache.update_connection_status("c", 2, status="ok", models=["a\x1b[2Jb\x00c"], fingerprint="f2", path=path)
    llm_cache.update_connection_status("c", 1, status="ok", models=["old"], fingerprint="f1", path=path)
    llm_cache.update_model_capabilities("c", 1, "old", {"vision": {"state": "supported"}}, path=path)
    entry = llm_cache.get_connection_state("c", 2, fingerprint="f2", path=path)
    assert (entry["models"], entry["capabilities"]) == (["abc"], {})
    assert llm_cache.get_connection_state("c", 2, fingerprint="other", path=path)["stale"]
    # 保存以外の接続（revision 0）は、同じ id の古い保存記録に塞がれない
    llm_cache.update_connection_status("c", 0, status="ok", models=["yaml-m"], fingerprint="f0", path=path)
    assert llm_cache.get_connection_state("c", 0, fingerprint="f0", path=path)["models"] == ["yaml-m"]

    def denied(*_a, **_k):
        raise PermissionError("read-only")

    monkeypatch.setattr(llm_cache.os, "replace", denied)
    assert llm_cache.save_cache({"version": 1, "connections": {}}, path) is False
    llm_cache.update_connection_status("c", 3, status="ok", path=path)  # 例外にしない


def test_missing_model_warning_uses_the_untruncated_list(monkeypatch, tmp_path):
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "sk-dummy")
    _patch_transport(monkeypatch, lambda req: httpx.Response(200, json={"data": [{"id": f"m{i}"} for i in range(600)]}))
    cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI, "openai_model": "m599"}
    res = TestClient(_serve_server(tmp_path, yaml_cfg=cfg).app).post(f"{API}/default/models", json={}).json()
    assert res["model_count"] == 600 and len(res["models"]) == 500 and "warnings" not in res


# ── 理由と再開 ──

@pytest.mark.parametrize("case,completed", [("role_error", False), ("disabled", True), ("context", True)])
def test_baseline_block_reason_and_resume(tmp_path, monkeypatch, case, completed):
    saved = {"connections": [_saved_conn("off", enabled=False)], "revisions": {"off": 1}, "roles_revision": 1,
             **({"role_connections": {"payload": "off"}} if case == "role_error" else
                {"disabled_roles": ["payload"]} if case == "disabled" else {})}
    engine = make_engine(tmp_path)
    pg = engine.payload_gen
    del pg.generate  # 本物の生成経路を通す
    pg.openai_base_url = LOCAL_OAI
    pg.provider, pg.wave_errors, pg.prompt_templates = "openai", engine.wave_errors, {"xss": "p"}
    pg.default_payloads = {"xss": ["d1"]}
    pg.config_snapshot = llm_profiles.resolve_llm_config({}, environ={}, saved=saved)
    if case == "context":
        async def usable():
            return True
        monkeypatch.setattr(pg, "_check_llm_available", usable)
        monkeypatch.setattr(llm_client, "check_context_window", lambda *_a: "context_window_exceeded")
    asyncio.run(scan(engine))
    reason = {"role_error": "llm_connection_unusable:off:disabled", "disabled": "llm_role_disabled:payload",
              "context": "llm_denied:context_window_exceeded:payload"}[case]
    assert engine.scanners["xss"].sent == ["d1"] and reason in engine.wave_errors
    engine._save_checkpoint()
    resumed = make_engine(tmp_path, resume=True)
    assert done(resumed) is completed
    asyncio.run(scan(resumed))
    assert bool(resumed.scanners["xss"].sent) is not completed


def test_context_exceeded_is_complete_everywhere(monkeypatch):
    reported: list[str] = []
    pg = _pg()

    async def report(reason):  # 通知は coroutine function だけが呼ばれる
        reported.append(reason)

    pg.report_llm_exhausted = report
    monkeypatch.setattr(llm_client, "check_context_window", lambda *_a: "context_window_exceeded")
    out = asyncio.run(AdaptivePayloadEngine(pg).generate(
        "xss", "q", "http://127.0.0.1/", ["<a>"], "<html>", return_status=True))
    assert out == ([], "context_exceeded") and reported == []
    assert llm_runtime.classify_completion_status("context_exceeded", attempt=0, max_retries=2).action == "omit_single"


async def _record(seen, value):
    seen.append(value)


@pytest.mark.parametrize("disabled", [True, False])
def test_planner_notes_why_it_did_not_run(monkeypatch, disabled):
    saved = {"connections": [_saved_conn("off", enabled=False)], "revisions": {"off": 1}, "roles_revision": 1,
             **({"disabled_roles": ["planner"]} if disabled else {"role_connections": {"planner": "off"}})}
    pg = _pg(config_snapshot=llm_profiles.resolve_llm_config({}, environ={}, saved=saved))
    plan = asyncio.run(AttackPlanner(pg, ["xss"]).analyze_page("http://127.0.0.1/", "<t>", [], ["q"]))
    assert plan.planned_by != "llm"
    assert ("llm_role_disabled:planner" if disabled else "llm_connection_unusable:off:disabled") in pg.wave_errors


# ── CLI の agent も serve と同じ解決を使う ──

@pytest.mark.parametrize("role_conn", ["y", "gone"])
def test_cli_agent_uses_role_settings(monkeypatch, tmp_path, role_conn):
    raw = {"connections": [{"id": "y", "provider": "ollama", "base_url": LOCAL_OLL, "model": "role-m"}],
           "role_connections": {"agent": role_conn}, "params": {"agent": {"temperature": 0.2}}}
    monkeypatch.setattr(main, "_CFG", {**main._CFG, "llm_raw": raw})
    if role_conn == "gone":
        monkeypatch.setattr(main, "_load_saved_llm_state", lambda *_a: (
            {"connections": [], "revisions": {"gone": 1}, "role_connections": {"agent": "gone"}, "roles_revision": 1}, False))
    started: list[tuple] = []

    async def run(self):
        started.append((self.llm_model, self.ollama_url, self.config_snapshot.params_for_role("agent").temperature))
        raise asyncio.CancelledError

    monkeypatch.setattr(AgentEngine, "run", run)
    args = main.parse_args(["agent", "http://fixture.test/", "--no-monitor", "--output", str(tmp_path / "o")])
    try:
        result = asyncio.run(main.run_agent(args))
    except asyncio.CancelledError:
        result = SimpleNamespace(error="")
    if role_conn == "y":
        assert started == [("role-m", LOCAL_OLL, 0.2)]
    else:
        assert started == [] and result.error.startswith("llm_connection_unusable:gone")


def test_context_exceeded_on_resume_closes_the_unrecovered_mark(tmp_path, monkeypatch):
    def run(status, resume):
        engine = make_engine(tmp_path, resume=resume)
        pg = engine.payload_gen
        del pg.generate  # 本物の生成経路が再開の印を決める
        pg.wave_errors, pg.prompt_templates, pg.default_payloads = engine.wave_errors, {"xss": "p"}, {"xss": ["d1"]}
        pg.provider = "openai"
        monkeypatch.setattr(pg, "_check_llm_available", AsyncMock(return_value=True))
        monkeypatch.setattr(pg, "_call_llm", AsyncMock(return_value=(None, status)))
        asyncio.run(scan(engine))
        engine._save_checkpoint()
        return done(engine), engine.checkpoint.is_baseline_unrecovered_ip(ip_of(engine), "xss")

    assert run("transient", False) == (False, True)
    assert run("context_exceeded", True) == (True, False)  # 完了にし、未回収の印も外す


# ── 予備の接続: 同梱の既定値は「指定なし」、明示した宛先は保存の予備へ変えない ──

_Y = {"id": "y", "provider": "ollama", "base_url": "http://127.0.0.1:18083", "model": "y-m"}
_SAVED_FB = {**_LOW_ONLY, "fallback_connections": ["low"], "on_llm_exhausted": "stop", "roles_revision": 1}


def _save_settings(tmp_path, llm=_SAVED_FB) -> None:
    (tmp_path / "wscan_settings.json").write_text(json.dumps({"llm": llm}), encoding="utf-8")


@pytest.mark.parametrize("override, fallbacks, action", [
    pytest.param({}, ["low"], "stop", id="shipped-defaults"),
    pytest.param({"fallback_connections": ["y"], "on_llm_exhausted": "pause"}, ["y"], "pause", id="yaml-differs"),
])
def test_shipped_fallback_defaults_keep_saved_values(tmp_path, override, fallbacks, action):
    yaml_cfg = _shipped(connections=[_Y], **override)
    attached = llm_profiles.attach_saved_connections(
        llm_profiles.SavedLLM(_SAVED_FB, False, yaml_cfg), provider="ollama", ollama_url=LOCAL_OLL,
        connections=[_Y], fallback={k: yaml_cfg[k] for k in
                                    ("fallback_connections", "role_fallbacks", "on_llm_exhausted") if k in yaml_cfg})
    for snap in (llm_profiles.resolve_llm_config(yaml_cfg, {}, _SAVED_FB), attached):
        assert ([e.connection_id for e in snap.fallback_targets("planner")], snap.on_llm_exhausted) == (fallbacks, action)
    # 画面の API が返す実効値も同じ
    _save_settings(tmp_path)
    roles = TestClient(_serve_server(tmp_path, yaml_cfg=yaml_cfg).app).get("/api/v1/settings/llm").json()["roles"]
    planner = next(r for r in roles if r["role"] == "planner")
    assert [f["connection_id"] for f in planner["fallbacks"]] == fallbacks


@pytest.mark.parametrize("yaml_fb", [False, True], ids=["saved-only", "yaml-fallback"])
@pytest.mark.parametrize("explicit", [False, True], ids=["unspecified", "explicit"])
@pytest.mark.parametrize("path", ["cli", "serve", "agent", "agent-url", "recon"])
def test_explicit_destination_is_not_replaced_by_saved_fallback(monkeypatch, tmp_path, path, explicit, yaml_fb):
    _isolate(monkeypatch, tmp_path)
    _save_settings(tmp_path)
    fallback = {"fallback_connections": ["y"]} if yaml_fb else {}
    for key, value in (("llm_raw", {"connections": [_Y], **fallback}), ("llm_connections", [_Y]),
                       ("llm_fallback", fallback)):
        monkeypatch.setitem(main._CFG, key, value)
    expected = ["y"] if yaml_fb else [] if explicit else ["low"]
    if path in ("agent", "agent-url", "recon"):
        # 偵察の指定は hybrid_llm。llm と URL は Phase 2 のもので、偵察の指定には数えない。
        cfg = {"agent": {"llm": "ollama"} if explicit else {},
               "agent-url": {"openai_base_url": LOCAL_OAI} if explicit else {},
               "recon": {"hybrid_llm": "ollama"} if explicit else
                        {"llm": "openai_compatible", "openai_base_url": LOCAL_OAI}}[path]
        role = path.partition("-")[0]
        args = main._agent_llm_fallback_args(
            "ollama", "m", LOCAL_OLL, "", main._agent_saved_fallback_state(None, cfg, role), None, role=role)
        assert [eff.connection_id for eff, _ in args["llm_fallbacks"]] == expected
        return
    saved_llm = (main._serve_saved_llm({"llm": "ollama"} if explicit else {}, None) if path == "serve" else
                 main._cli_saved_llm(SimpleNamespace(llm="ollama", llm_explicit=explicit, role_models={})))
    ports: list[int] = []
    # 主接続だけを落とす。
    _patch_transport(monkeypatch, lambda req: (
        ports.append(req.url.port), httpx.Response(503) if req.url.port == 18081 else _reply(req))[1])
    pg = PayloadGenerator(provider="ollama", ollama_url=LOCAL_OLL, llm_max_retries=0, llm_connections=[_Y],
                          llm_fallback=fallback, saved_llm=saved_llm)
    asyncio.run(llm_client.complete_text(pg, "x"))
    assert ports == [18081, *({"y": 18083, "low": 18082}[cid] for cid in expected)]
    assert pg.config_snapshot.on_llm_exhausted == "stop"  # 宛先ではないので保存の値を使う


@pytest.mark.parametrize("models, fallbacks, padding", [
    ({"recon": "r-m"}, [], ""), ({}, ["low"], ""), ({"recon": "r-m"}, [], " \n"),
], ids=["url-used", "url-unused", "url-padded"])
def test_recon_url_drops_saved_fallback_only_when_used(monkeypatch, tmp_path, models, fallbacks, padding):
    """``openai_base_url`` だけの Hybrid 要求。``models.recon`` があると、その URL が偵察の宛先になる。"""
    _isolate(monkeypatch, tmp_path)
    _save_settings(tmp_path)
    yaml_cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI, "models": models}
    monkeypatch.setitem(main._CFG, "llm_raw", yaml_cfg)
    monkeypatch.setitem(main._CFG, "llm_fallback", {})
    started: list[dict] = []

    class FakeAgent:
        def __init__(self, **kwargs):
            started.append(kwargs)

        async def run_recon(self):
            raise RuntimeError("stop")

    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgent)
    url = "http://127.0.0.1:18099/v1"

    async def post():
        async with _serve(monkeypatch) as client:
            await client.post("/api/v1/scan", json={"config": {
                "url": TARGET, "hybrid_mode": True, "openai_base_url": padding + url + padding}})
            async with asyncio.timeout(20):
                while not started:
                    await asyncio.sleep(0.05)

    asyncio.run(post())
    assert (started[0]["llm_base_url"] == url) is bool(models)
    assert [eff.connection_id for eff, _ in started[0]["llm_fallbacks"]] == fallbacks


def test_explicit_llm_connection_drops_saved_fallback():
    snap = llm_profiles.resolve_llm_config({}, {}, _SAVED_FB, request={"llm_connection": "low"})
    assert snap.fallback_targets("planner") == () and snap.on_llm_exhausted == "stop"


# ── 能力の入力の上限と、Agent が読む能力 ──

def test_capability_input_limit_and_single_write(monkeypatch, tmp_path):
    cfg = {"provider": "openai_compatible", "openai_base_url": LOCAL_OAI}
    client = TestClient(_serve_server(tmp_path, yaml_cfg=cfg).app)
    writes: list[int] = []
    real = llm_cache.save_cache
    monkeypatch.setattr(llm_cache, "save_cache", lambda *a, **k: (writes.append(1), real(*a, **k))[1])
    post = lambda n: client.post(f"{API}/default/capabilities", json={
        "revision": 0, "models": {f"m{i}": {"vision": {"state": "supported"}} for i in range(n)}})
    assert post(501).status_code == 400 and not writes
    assert len(post(500).json()["capabilities"]) == 500 and len(writes) == 1


def test_agent_reads_capabilities_of_the_connection_it_uses(monkeypatch):
    llm_cache.update_model_capabilities(
        "y", 0, "y-m", {"tool_calling": {"state": "unsupported", "source": "user"}},
        fingerprint=llm_cache.connection_fingerprint("ollama", _Y["base_url"]))
    snap = llm_profiles.resolve_llm_config({"connections": [_Y], "role_connections": {"agent": "y"}}, {})
    agent = lambda url: AgentBrowserScanner(
        "http://127.0.0.1/", llm_provider="ollama", llm_model="y-m", ollama_url=url, config_snapshot=snap)
    assert "capability_unsupported:tool_calling" in asyncio.run(agent(_Y["base_url"]).run()).error
    # 同じ id でも宛先が違えば、記録した能力を流用しない
    assert agent(LOCAL_OLL)._model_capabilities("agent")["tool_calling"]["state"] == "unknown"
    # 起動前に予備へ切り替えた後は、切り替え先の接続で読む
    async def problem(_provider, _base, ollama_url, *_args, **_kwargs):
        return None if ollama_url == _Y["base_url"] else "unreachable"

    monkeypatch.setattr("wscan.llm_agent_browser._agent_llm_problem", problem)
    switched = agent(LOCAL_OLL)
    switched.llm_fallbacks = [(snap.resolve_role("agent"), None)]
    asyncio.run(switched._select_llm_connection())
    switched.config_snapshot = None  # 役割の割り当てからは id を得られない形にする
    assert switched._model_capabilities("agent")["tool_calling"]["state"] == "unsupported"


@pytest.mark.parametrize("request_, recon", [({"llm": "none"}, 0), ({"llm": "none", "hybrid_llm": "ollama"}, 1)])
def test_requested_none_also_skips_hybrid_recon(monkeypatch, tmp_path, request_, recon):
    captured = _isolate(monkeypatch, tmp_path)
    started: list[dict] = []

    class FakeAgent:
        def __init__(self, **kwargs):
            started.append(kwargs)

        async def run_recon(self):
            raise RuntimeError("stop")

    monkeypatch.setattr("wscan.agent_engine.AgentEngine", FakeAgent)

    async def post():
        async with _serve(monkeypatch) as client:
            await client.post("/api/v1/scan", json={"config": {"url": TARGET, "hybrid_mode": True, **request_}})
            async with asyncio.timeout(20):
                while not (captured or (recon and started)):
                    await asyncio.sleep(0.05)

    asyncio.run(post())
    assert len(started) == recon and (recon or captured)
