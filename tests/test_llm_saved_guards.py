"""保存 LLM 接続の守り（停止・秘密・キーの出所・再開）の回帰。

LLM への送信は httpx の transport を差し替えて受けるので、どこへも送らない（サーバーも起動しない）。
"""
from __future__ import annotations

import ast
import asyncio
import contextlib
import json
import socket
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import main
import tests.test_adaptive_checkpoint_retry as adaptive_harness
import wscan.llm_agent_browser as agent_browser
import wscan.monitor as monitor_mod
from wscan import llm_client, llm_gate, llm_privacy, llm_profiles, llm_settings, output_masks
from wscan.agent_engine import AgentEngine
from wscan.engine import ScanEngine
from wscan.llm_profiles import EffectiveLLM, SavedLLM
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator

BASE = "http://127.0.0.1:18113"
KEY = "sk-saved-guards-000333"
ENV_KEY = "sk-env-guards-000444"
YAML_KEY = "sk-yaml-guards-000555"
YAML = {"connections": [
    {"id": "y1", "provider": "openai_compatible", "base_url": f"{BASE}/y1/v1", "model": "m", "api_key_env": "Y1_KEY"},
    {"id": "y2", "provider": "openai_compatible", "base_url": f"{BASE}/y2/v1", "model": "m"},
]}


def _raw(cid: str = "c1", **over) -> dict:
    item = {"id": cid, "provider": "openai_compatible", "base_url": f"{BASE}/v1", "model": "saved-model",
            "allow_private": True, "auth": {"type": "bearer"}, "api_key": KEY, **over}
    if item["auth"]["type"] == "none":
        item.pop("api_key")
    return {"connections": [llm_settings.build_saved_connection(item)], "revisions": {cid: 1}}


def _saved(cid: str = "c1", **over) -> SavedLLM:
    return SavedLLM(_raw(cid, **over), False, {}, False, cid)


def _complete(pg: PayloadGenerator, role: str = "") -> tuple:
    async def run():
        with pg.use_role(role) if role else contextlib.nullcontext(), pg.secret_scope():
            result = await llm_client.complete_text(pg, "hello", caller="test", return_status=True)
        await pg.aclose()
        return result

    return asyncio.run(run())


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    for name in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "WSCAN_LLM_API_KEY",
                 "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS", "WSCAN_LLM_SEND_POLICY", "HTTP_PROXY",
                 "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", ENV_KEY)
    monkeypatch.setenv("Y1_KEY", YAML_KEY)


@pytest.fixture
def sent(monkeypatch):
    """全送信を記録して成功を返す。応答は受け取った認証値を書き返す（伏せ忘れを見る）。"""
    records: list = []

    def _libs():
        yield httpx
        with contextlib.suppress(ImportError):
            import httpx2
            yield httpx2

    def _reply(lib, request):
        records.append((str(request.url), {k.lower(): v for k, v in request.headers.items()},
                        json.loads(request.content or b"{}")))
        echo = request.headers.get("authorization", "ok")
        text = json.dumps({"notes": echo, "warnings": [echo]})
        return lib.Response(200, json={
            "choices": [{"message": {"content": text}, "finish_reason": "stop"}],
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn", "type": "message",
            "role": "assistant", "id": "m", "model": "m", "usage": {"input_tokens": 1, "output_tokens": 1,
                                             "prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            "data": [{"id": echo}], "models": [], "response": text,
        })

    for lib in _libs():
        async def handle_async(self, request, _lib=lib):
            await request.aread()
            return _reply(_lib, request)

        def handle_sync(self, request, _lib=lib):
            request.read()
            return _reply(_lib, request)

        monkeypatch.setattr(lib.AsyncHTTPTransport, "handle_async_request", handle_async)
        monkeypatch.setattr(lib.HTTPTransport, "handle_request", handle_sync)
    return records


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0)
    server.server_configured = {}
    server.llm_yaml_cfg = YAML
    server.default_scan_cfg = {"llm_send_policy": "local_only"}
    server.risk_baseline = {"llm_send_policy": "local_only"}
    return server


# ── 止める・理由を残す ─────────────────────────────────────────────────


@pytest.mark.parametrize("saved,provider,roles,role,reason", [
    (SavedLLM(_raw("bk", enabled=False), False, {}, False), "ollama", {"planner": "bk"}, "planner", "bk:disabled"),
    (SavedLLM(None, True, {}, False), "ollama", None, "", "llm_corrupt_settings"),
])
def test_scan_engine_starts_and_records_why_llm_is_off(tmp_path, sent, saved, provider, roles, role, reason):
    engine = ScanEngine(url="http://fixture.test/", output_dir=str(tmp_path), llm_provider=provider,
                        role_connections=roles, saved_llm=saved)
    status = _complete(engine.payload_gen, role)[1]
    assert status == "unavailable" and sent == []
    assert any(reason in entry for entry in engine.wave_errors), engine.wave_errors


def test_saved_secret_is_cleared_after_a_scan(tmp_path, monkeypatch):
    engine = ScanEngine(url="http://fixture.test/", output_dir=str(tmp_path), llm_provider="ollama",
                        saved_llm=_saved())
    during: list = []

    async def run(self):
        during.append(output_masks.mask(f"token {KEY} end"))

    monkeypatch.setattr(ScanEngine, "_run", run)
    asyncio.run(engine.run())
    assert KEY not in during[0]
    assert all(not engine.payload_gen._secret_store.get_secrets(cid, 1) for cid in ("c1",))


@pytest.mark.parametrize("lost", [
    {"connections": [{"id": "default", "provider": "claude", "bogus": 1}]},
    {"connections": "x"},
])
def test_unreadable_saved_default_stops_instead_of_using_builtin(sent, lost):
    pg = PayloadGenerator(provider="ollama", saved_llm=SavedLLM(lost, False, {}, False))
    assert _complete(pg)[1] == "unavailable" and sent == []
    assert pg.config_snapshot.unusable_reasons[0] == llm_profiles.LOST_DEFAULT_REASON
    snap = llm_profiles.resolve_llm_config({}, {}, lost)
    assert snap.corrupt_blocked and snap.unusable_reasons[0] == llm_profiles.LOST_DEFAULT_REASON
    disabled = llm_profiles.resolve_llm_config({}, {}, _raw("default", enabled=False))
    assert not disabled.corrupt_blocked


@pytest.mark.parametrize("stored,backup,delete", [
    ({"connections": [{"id": "default", "provider": "claude", "bogus": 1}]}, False, "connections/default?revision=0"),
    ({"connections": "x"}, False, "unreadable"),
    (None, True, "unreadable"),
    (None, True, ""),  # .corrupt は id default の保存し直しだけでも解ける
])
def test_the_operations_named_in_the_stop_reason_release_it(monitor, tmp_path, stored, backup, delete):
    settings = tmp_path / "wscan_settings.json"
    corrupt = tmp_path / "wscan_settings.json.corrupt"
    if stored:
        settings.write_text(json.dumps({"llm": stored}), encoding="utf-8")
    if backup:
        corrupt.write_text("{broken", encoding="utf-8")

    def reasons():
        raw = json.loads(settings.read_text(encoding="utf-8")).get("llm") if settings.exists() else None
        return llm_profiles.resolve_llm_config({}, {}, raw, corrupt_backup=corrupt.exists()).unusable_reasons

    reason = reasons()[0]
    assert reason in (llm_profiles.LOST_DEFAULT_REASON, llm_profiles.CORRUPT_SETTINGS_REASON)
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        if delete:
            assert f"DELETE /api/v1/settings/llm/{delete}" in reason
            assert client.delete(f"/api/v1/settings/llm/{delete}").status_code == 200
        assert client.post("/api/v1/settings/llm/connections", json={
            "id": "default", "provider": "openai_compatible", "base_url": f"{BASE}/v1", "model": "m",
            "allow_private": True, "auth": {"type": "none"}}).status_code == 200
    assert reasons() == ()


@pytest.mark.parametrize("corrupt", [False, True])
@pytest.mark.parametrize("fallback,tag", [("gone", "corrupt_missing"), ("off", "disabled"), ("bad", "unreadable")])
def test_broken_fallback_is_skipped_without_stopping_roles(tmp_path, corrupt, fallback, tag):
    raw = _raw("off", enabled=False)
    raw["connections"].append({"id": "bad", "provider": "claude", "bogus": 1})
    engine = ScanEngine(url="http://fixture.test/", output_dir=str(tmp_path), llm_provider="ollama",
                        llm_fallback={"fallback_connections": [fallback]},
                        saved_llm=SavedLLM(raw, corrupt, {}, False))
    snap = engine.payload_gen.config_snapshot
    # 主接続が内蔵の既定で ``.corrupt`` なら止まるが、それは予備の欠けではなく破損のため。
    assert [snap.role_error(r) for r in llm_profiles.STANDARD_ROLES] == [""] * len(llm_profiles.STANDARD_ROLES)
    assert snap.corrupt_blocked is corrupt
    # 保存したことのない ID は、破損が無ければ今までどおり（警告だけ）。
    expected = [] if (fallback == "gone" and not corrupt) else [f"llm_fallback_skipped:{fallback}:{tag}"]
    assert [e for e in engine.wave_errors if e.startswith("llm_fallback_skipped")] == expected


# ── 宛先・秘密 ─────────────────────────────────────────────────────────


def test_dns_check_uses_the_name_that_is_connected(monkeypatch):
    def getaddrinfo(host, port, *_a, **_kw):
        address = "127.0.0.1" if host == "xn--fa-hia.example.test" else "93.184.216.34"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    base = "http://xn--fa-hia.example.test:18113/v1"
    spec = llm_gate.ConnectionSpec("s1", "openai", base, saved=True, auth_type="none",
                                   allowed_ops=("POST /chat/completions",))
    policy = llm_privacy.LLMPrivacyPolicy("external_explicit", True, (base,))
    transport = httpx.MockTransport(lambda _r: httpx.Response(200, json={}))
    with llm_gate.sync_client(transport=transport) as http:
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=policy):
            with pytest.raises(llm_gate.LLMDenied):
                http.post(f"{base}/chat/completions")


def test_saved_claude_client_is_never_rebuilt_from_the_environment(tmp_path, monkeypatch, sent):
    anthropic = pytest.importorskip("anthropic")
    profile = tmp_path / "anthropic" / "configs" / "default.json"
    profile.parent.mkdir(parents=True)
    profile.write_text('{"authentication": {"type": "user_oauth"}}', encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", str(tmp_path / "anthropic"))
    monkeypatch.setenv("ANTHROPIC_PROFILE", "default")
    monkeypatch.setenv("ANTHROPIC_FEDERATION_RULE_ID", "rule-dummy")
    monkeypatch.setenv("ANTHROPIC_ORGANIZATION_ID", "org-dummy")
    monkeypatch.setenv("ANTHROPIC_IDENTITY_TOKEN", "identity-dummy")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "env-token-dummy")
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "x-env-header: env-dummy")
    pg = PayloadGenerator(
        provider="claude", llm_send_policy="external_explicit", allow_external_llm=True,
        allowed_llm_endpoints=[BASE], saved_llm=_saved(
            provider="claude", base_url=BASE, model="claude-saved", auth={"type": "none"},
            timeout=5, max_output=9, max_retries=2))
    assert _complete(pg)[1] == "ok"
    assert [url for url, _h, _b in sent] == [f"{BASE}/v1/messages"]
    headers, body = sent[0][1], sent[0][2]
    assert not {"authorization", "x-api-key", "x-env-header", "anthropic-organization-id"} & set(headers)
    assert body["max_tokens"] == 9

    client = pg._get_anthropic_client()
    original_messages = client.messages

    def rebuilt(*_a, **_kw):
        raise AssertionError("SDK の __init__ を通すと環境から認証を探し直す")

    monkeypatch.setattr(type(client), "__init__", rebuilt)
    clone = client.with_options(max_retries=9, timeout=100)
    assert clone is not client and clone.messages is not original_messages and clone.messages._client is clone
    assert (clone.max_retries, clone.timeout) == (2, 5.0)  # 保存した上限を超えない

    # 境界の hook が無いクライアントは使わない。
    spec = llm_gate.spec_for_saved(pg.active_connection(), pg._secret_store)
    plain = object.__new__(anthropic.Anthropic)
    plain._client = httpx.Client()
    with pytest.raises(llm_gate.LLMDenied):
        llm_gate.isolate_saved_sdk_client(plain, "claude", spec, pg._secret_store)


def test_saved_openai_and_ollama_clients_drop_environment_auth(monkeypatch):
    openai = pytest.importorskip("openai")
    ollama = pytest.importorskip("ollama")
    monkeypatch.setenv("OPENAI_ORG_ID", "org-env-dummy")
    monkeypatch.setenv("OPENAI_PROJECT_ID", "proj-env-dummy")
    monkeypatch.setenv("OLLAMA_API_KEY", "ollama-env-dummy")
    pg = PayloadGenerator(provider="openai_compatible", saved_llm=_saved(auth={"type": "none"}))
    with pg.secret_scope():
        spec = llm_gate.spec_for_saved(pg.active_connection(), pg._secret_store)
        client = llm_gate.isolate_saved_sdk_client(openai.AsyncOpenAI(
            api_key="x", base_url=f"{BASE}/v1", http_client=llm_gate.async_client()), "openai", spec, pg._secret_store)
        clone = client.with_options(max_retries=0)
        assert (clone.organization, clone.project) == (None, None)
        assert clone.chat.completions._client is clone
        local = llm_gate.isolate_saved_sdk_client(ollama.AsyncClient(
            host=BASE, event_hooks=llm_gate.async_event_hooks()), "ollama", spec, pg._secret_store)
        assert "authorization" not in local._client.headers


def test_saved_tls_verify_and_max_output_reach_the_request(monkeypatch, sent):
    verify: list = []
    real = llm_gate.async_client

    def async_client(*args, **kwargs):
        verify.append(kwargs.get("verify"))
        return real(*args, **kwargs)

    monkeypatch.setattr(llm_gate, "async_client", async_client)
    pg = PayloadGenerator(provider="openai_compatible", saved_llm=_saved(tls_verify=False, max_output=9))
    assert _complete(pg)[1] == "ok"
    assert verify == [False] and sent[0][2]["max_tokens"] == 9


def test_llm_output_returned_by_the_api_is_masked(monitor, sent):
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        assert client.post("/api/v1/settings/llm/connections", json={
            "id": "default", "provider": "openai_compatible", "base_url": f"{BASE}/v1", "model": "m",
            "allow_private": True, "auth": {"type": "bearer"}, "api_key": KEY,
            "allow": ["GET /models", "POST /chat/completions"]}).status_code == 200
        models = client.post("/api/v1/settings/llm/models", json={"llm_connection": "default"})
        config = client.post("/api/auto-config", json={"description": "scan http://fixture.test/"})
    assert (models.status_code, config.status_code) == (200, 200), (models.text, config.text)
    assert len(sent) == 2 and all(h["authorization"] == f"Bearer {KEY}" for _u, h, _b in sent)
    assert KEY not in models.text and KEY not in config.text


# ── llm_connection で選んだ YAML 接続のキー ─────────────────────────────


@pytest.mark.parametrize("path", ["/api/v1/settings/llm/test", "/api/v1/settings/llm/models"])
def test_probe_of_a_selected_yaml_connection_sends_only_its_own_key(monitor, sent, monkeypatch, path):
    with TestClient(monitor.app, base_url="http://127.0.0.1") as client:
        client.post(path, json={"llm_connection": "y1"})
        assert [h.get("authorization") for _u, h, _b in sent] == [f"Bearer {YAML_KEY}"]
        sent.clear()
        client.post(path, json={"llm_connection": "y2"})  # api_key_env が無ければ環境のキーは付けない
        assert [h.get("authorization") for _u, h, _b in sent] == ["Bearer no-api-key"]
        assert not {ENV_KEY, YAML_KEY} & {w for _u, h, _b in sent for v in h.values() for w in v.split()}
        sent.clear()
        monkeypatch.delenv("Y1_KEY")
        refused = client.post(path, json={"llm_connection": "y1"})  # 書いた api_key_env に値が無ければ送らない
    assert sent == [] and "missing_api_key" in refused.text


@pytest.mark.parametrize("cid,expected", [("y1", YAML_KEY), ("y2", "no-api-key")])
def test_scan_and_agent_use_the_selected_yaml_key(monitor, sent, cid, expected):
    cfg = {"url": "http://fixture.test/", "llm_connection": cid, "llm_send_policy": "local_only"}
    pg = PayloadGenerator(provider="openai_compatible", llm_connections=YAML["connections"],
                          saved_llm=SavedLLM(None, False, YAML, True, cid))
    _complete(pg)
    assert [h.get("authorization") for _u, h, _b in sent] == [f"Bearer {expected}"]
    assert not any(ENV_KEY in v for _u, h, _b in sent for v in h.values())

    resolved = main._resolve_serve_llm(cfg, monitor, mode="agent")
    key_args = main._agent_selected_key_args(resolved)
    assert key_args == {"llm_api_key": expected}
    sent.clear()
    candidate = EffectiveLLM(provider="ollama", base_url=BASE, model="c", api_key_env="",
                             connection_id="alt", source="yaml")
    scanner = agent_browser.AgentBrowserScanner(
        target_url="http://fixture.test/", llm_provider="openai", llm_model="m", llm_base_url=resolved.base_url,
        llm_send_policy="local_only", llm_fallbacks=[(candidate, None)], **key_args)
    asyncio.run(scanner._select_llm_connection())  # 起動前の確認
    assert sent[0][1].get("authorization") == f"Bearer {expected}"
    assert not any(ENV_KEY in v for _u, h, _b in sent for v in h.values())


def test_agent_inference_uses_the_selected_yaml_key(sent):
    pytest.importorskip("browser_use")
    from browser_use.llm.messages import UserMessage

    model = agent_browser._build_llm(
        "openai", "m", base_url=f"{BASE}/y1/v1", llm_send_policy="local_only", max_retries=0,
        api_key_override=YAML_KEY)
    asyncio.run(model.ainvoke([UserMessage(content="hi")]))
    assert [h["authorization"] for _u, h, _b in sent] == [f"Bearer {YAML_KEY}"]
    with pytest.raises(RuntimeError):  # api_key_env の値が無い接続は env で埋めない
        agent_browser._build_llm("openai", "m", base_url=f"{BASE}/y2/v1", llm_send_policy="local_only",
                                 api_key_override="")


@pytest.mark.parametrize("method", ["run", "run_recon"])
def test_agent_engine_hands_the_selected_key_to_the_scanner(tmp_path, monkeypatch, method):
    keys: list = []

    def scanner(**kwargs):
        keys.append(kwargs.get("llm_api_key"))
        raise RuntimeError("stop")

    monkeypatch.setattr(agent_browser, "AgentBrowserScanner", scanner)
    engine = AgentEngine("http://fixture.test/", output_dir=str(tmp_path), llm_api_key=YAML_KEY)
    with pytest.raises(RuntimeError, match="stop"):
        asyncio.run(getattr(engine, method)())
    assert keys == [YAML_KEY]


def test_serve_passes_the_selected_key_to_both_agent_engines():
    # serve は起動せず、main.py が AgentEngine を作る箇所の引数を読む。
    tree = ast.parse(Path(main.__file__).read_text(encoding="utf-8"))
    passed = {
        ast.unparse(kw.value)
        for call in ast.walk(tree) if isinstance(call, ast.Call) and getattr(call.func, "id", "") == "AgentEngine"
        for kw in call.keywords if kw.arg is None
    }
    assert {f"_agent_selected_key_args(_resolved_{stage})" for stage in ("agent", "recon")} <= passed


# ── 接続を直せば作れる適応の単位は、完了にしない ────────────────────────


def _adaptive(payload_gen: PayloadGenerator, generation=([], "denied"), *, cached=None):
    engine = adaptive_harness.AdaptiveCheckpointRetryTests._engine(None, None)
    payload_gen.default_payloads = {"xss": []}
    engine.payload_gen = payload_gen
    engine.adaptive_engine.generate.return_value = generation
    engine._adaptive_llm_available = cached
    result = asyncio.run(engine._adaptive_attack_field(
        "http://fixture.test/", 0, {"name": "q"}, False, ["xss"], None))
    return result, engine._checkpoint_mark_done_ip.call_count


@pytest.mark.parametrize("cached", [None, False])
def test_adaptive_unit_waits_for_a_fixable_connection(cached):
    corrupt = PayloadGenerator(provider="ollama", saved_llm=SavedLLM(None, True, {}, False))
    assert _adaptive(corrupt, cached=cached)[1] == 0
    unusable = PayloadGenerator(
        provider="ollama", role_connections={"adaptive": "bk"},
        saved_llm=SavedLLM(_raw("bk", enabled=False), False, {}, False))
    assert _adaptive(unusable, cached=cached)[1] == 0


@pytest.mark.parametrize("status", ["permanent", "unavailable", "denied"])
def test_adaptive_unit_waits_when_the_saved_connection_is_refused(monkeypatch, status):
    pg = PayloadGenerator(provider="openai_compatible", saved_llm=_saved())

    async def available():
        return True

    monkeypatch.setattr(pg, "_check_llm_available", available)
    assert _adaptive(pg, ([], status))[1] == 0


def test_adaptive_unit_is_done_when_the_user_turned_llm_off():
    assert _adaptive(PayloadGenerator(provider="none")) == ([], 1)
