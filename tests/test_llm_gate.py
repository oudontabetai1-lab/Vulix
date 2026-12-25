"""LLM の送信境界（wscan/llm_gate.py）の固定テスト。

transport を差し替えるのでソケットは開かず、外部と実 Ollama へは送らない。
"""
import ast
import asyncio
import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from wscan import llm_client, llm_gate, llm_privacy, llm_web_tools
from wscan.payload_gen import PayloadGenerator, baseline_status_requires_resume

pytestmark = pytest.mark.usefixtures("loopback_only")

EXPLICIT = llm_privacy.build_policy("external_explicit", True, None)
LOCAL = llm_privacy.build_policy("local_only", False, None)


def _recorder():
    path = Path(__file__).parents[1] / "scripts" / "record_llm_golden.py"
    spec = importlib.util.spec_from_file_location("record_llm_golden", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── 純粋な判定 ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("address,category", [
    ("8.8.8.8", "public"), ("2606:4700::1111", "public"),
    ("127.0.0.1", "loopback"), ("::1", "loopback"),
    ("10.1.2.3", "private"), ("172.31.0.1", "private"), ("192.168.0.1", "private"),
    ("100.64.0.1", "cgnat"), ("0.0.0.0", "unspecified"), ("0.1.2.3", "unspecified"),
    ("::", "unspecified"), ("169.254.1.1", "link_local"), ("fe80::1%en0", "link_local"),
    ("169.254.169.254", "metadata"), ("fd00:ec2::254", "metadata"), ("fd12::1", "ula"),
    ("224.0.0.1", "multicast"), ("ff02::1", "multicast"),
    ("255.255.255.255", "broadcast"), ("240.0.0.1", "reserved"), ("192.0.2.1", "reserved"),
    ("198.18.0.1", "reserved"),
    ("::ffff:10.0.0.1", "private"),           # IPv4 射影
    ("::127.0.0.1", "loopback"),              # IPv4 互換
    ("64:ff9b::a9fe:a9fe", "metadata"),       # NAT64
    ("2002:7f00:1::", "loopback"),            # 6to4
    ("2001:0:0a00:1::f7f7:f7f7", "private"),  # Teredo のサーバー側
    ("[::ffff:8.8.8.8]", "public"),
    ("example.com", "invalid"), ("", "invalid"),
])
def test_classify_ip(address, category):
    assert llm_gate.classify_ip(address) == category


def _spec(provider, base, secrets=(), **kwargs):
    return llm_gate.ConnectionSpec("c", provider, base, secrets, **kwargs)


ALLOWED = [
    ("openai", "http://h.test/v1", "GET", "http://h.test/v1/models"),
    ("openai", "http://H.test:80/v1/", "POST", "http://h.test/v1//chat/completions"),
    ("openai", "http://h.test/v1/chat/completions", "GET", "http://h.test/v1/models"),
    ("ollama", "http://h.test:11434", "GET", "http://h.test:11434/api/tags"),
    ("ollama", "http://h.test:11434", "POST", "http://h.test:11434/api/generate"),
    ("ollama", "http://h.test/ollama", "POST", "http://h.test/ollama/api/chat"),
    ("ollama", "http://h.test", "POST", "http://h.test/api/show"),
    ("claude", "https://api.anthropic.com", "POST", "https://api.anthropic.com/v1/messages"),
    ("claude", "https://api.anthropic.com", "GET", "https://api.anthropic.com/v1/models"),
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/gemini-2.0-flash:generateContent?key=k"),
]
REFUSED = [
    ("openai", "http://h.test/v1", "POST", "http://h.test/v1/responses", "operation_not_allowed"),
    ("openai", "http://h.test/v1", "POST", "http://h.test/v1/embeddings", "operation_not_allowed"),
    ("openai", "http://h.test/v1", "POST", "http://h.test/v1/chat/completions/x", "operation_not_allowed"),
    ("openai", "http://h.test/v1", "GET", "http://h.test/v1/chat/completions", "operation_not_allowed"),
    ("openai", "http://h.test/v1", "GET", "http://other.test/v1/models", "url_outside_connection"),
    ("openai", "http://h.test/v1", "GET", "https://h.test/v1/models", "url_outside_connection"),
    ("openai", "http://h.test/v1", "GET", "http://h.test:8080/v1/models", "url_outside_connection"),
    ("ollama", "http://h.test", "POST", "http://h.test/api/pull", "operation_not_allowed"),
    ("claude", "https://api.anthropic.com", "POST",
     "https://api.anthropic.com/v1/messages/batches", "operation_not_allowed"),
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/m:streamGenerateContent", "operation_not_allowed"),
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/a/b:generateContent", "operation_not_allowed"),
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/{'m' * 129}:generateContent", "operation_not_allowed"),
]


@pytest.mark.parametrize("provider,base,method,url", ALLOWED)
def test_implemented_operations_match(provider, base, method, url):
    operation, reason = llm_gate.match_operation(_spec(provider, base), method, url)
    assert reason == "" and operation in llm_gate.OPERATIONS[provider]


@pytest.mark.parametrize("provider,base,method,url,reason", REFUSED)
def test_other_requests_do_not_match(provider, base, method, url, reason):
    assert llm_gate.match_operation(_spec(provider, base), method, url) == ("", reason)


def test_connection_can_narrow_its_operations():
    spec = _spec("ollama", "http://h.test", allowed_ops=("GET /api/tags",))
    assert llm_gate.match_operation(spec, "POST", "http://h.test/api/generate")[1] == "operation_not_allowed"


@pytest.mark.parametrize("url", [
    "http://u:p@h.test/v1", "http://h.test/a/../v1", "http://h.test/%2e%2e/v1",
    "http://h.test/a%2Fb", "http://h.test\\v1",
])
def test_url_forms_are_refused_only_for_saved_connections(url):
    assert llm_gate.unsafe_url(url)
    bound = llm_gate.Bind(_spec("openai", url, saved=True), "", "", "POST /chat/completions", EXPLICIT)
    assert llm_gate.check_request(bound, "POST", url, httpx.Headers()) == "unsafe_url"


def _check(spec, *, operation="POST /chat/completions", policy=EXPLICIT,
           url="http://h.test/v1/chat/completions", headers=None, **kwargs):
    bound = llm_gate.Bind(spec, "", "test", operation, policy)
    return llm_gate.check_request(bound, "POST", url, httpx.Headers(headers or {}), **kwargs)


def test_check_request_reasons():
    spec = _spec("openai", "http://h.test/v1", ("sk-a",))
    assert _check(spec, headers={"authorization": "Bearer sk-a"}) == ""
    assert _check(spec, headers={"authorization": "Bearer sk-b"}) == "auth_header_mismatch"
    assert _check(spec, headers={"x-api-key": "sk-b"}) == "auth_header_mismatch"
    assert _check(spec, verify=False) == "tls_mismatch"
    assert _check(_spec("openai", "http://h.test/v1", timeout=5.0),
                  timeout={"connect": 9.0}) == "timeout_mismatch"
    assert _check(spec, operation="GET /models") == "operation_not_bound"
    assert _check(spec, policy=LOCAL) == "external_blocked_local_only"
    assert _check(spec, policy=llm_privacy.build_policy("disabled", False, None)) == "policy_disabled"
    assert llm_gate.check_request(None, "POST", "http://h.test", httpx.Headers()) == "unbound"
    gemini = _spec("gemini", llm_gate.GEMINI_BASE, ("g",))
    url = f"{llm_gate.GEMINI_BASE}/v1beta/models/m:generateContent?key=other"
    assert _check(gemini, operation=llm_gate.GEMINI_GENERATE, url=url) == "auth_header_mismatch"


def test_secrets_are_not_shown():
    spec = _spec("openai", "http://u:pw@h.test/v1", ("sk-secret",))
    assert "sk-secret" not in repr(spec) and "pw" not in repr(spec)


# ── hook と登録表 ─────────────────────────────────────────────────────────


def _client(sent, response=None):
    def handler(request):
        sent.append(str(request.url))
        return response or httpx.Response(200)

    return llm_gate.async_client(transport=httpx.MockTransport(handler))


def _post(client, url, **kwargs):
    async def run():
        async with client:
            return await client.post(url, **kwargs)

    return asyncio.run(run())


def test_send_without_bind_does_not_leave():
    sent = []
    with pytest.raises(llm_gate.LLMDenied):
        _post(_client(sent), "http://h.test/v1/chat/completions")
    assert sent == []


def test_old_key_and_old_base_do_not_leave_after_a_switch():
    sent = []
    new = _spec("openai", "http://new.test/v1", ("sk-new",))
    for url, key, reason in (("http://old.test/v1", "sk-new", "url_outside_connection"),
                             ("http://new.test/v1", "sk-old", "auth_header_mismatch")):
        with llm_gate.bind_spec(new, purpose="t", operation="POST /chat/completions",
                                policy=EXPLICIT) as bound:
            with pytest.raises(llm_gate.LLMDenied):
                _post(_client(sent), f"{url}/chat/completions",
                      headers={"Authorization": f"Bearer {key}"})
            assert bound.denied == reason
    assert sent == []


def test_redirect_is_not_followed():
    sent = []
    moved = httpx.Response(307, headers={"location": "http://other.test/x"})
    with llm_gate.bind_spec(_spec("openai", "http://h.test/v1"), purpose="t",
                            operation="POST /chat/completions", policy=EXPLICIT) as bound:
        with pytest.raises(llm_gate.LLMRedirect):
            _post(_client(sent, moved), "http://h.test/v1/chat/completions", follow_redirects=True)
    assert bound.redirect_status == 307 and len(sent) == 1


def test_registry_replaces_clients_when_the_revision_changes():
    old_spec = _spec("claude", "https://api.anthropic.com", ("k1",))
    first = llm_gate.register(old_spec)
    assert llm_gate.register(old_spec) == first
    second = llm_gate.register(_spec("claude", "https://api.anthropic.com", ("k2",)))
    assert second != first
    closed = []

    def make(name):
        return lambda: SimpleNamespace(close=lambda: closed.append(name))

    registry = llm_gate.ClientRegistry()
    a = registry.get("c", first, "claude", "sync", make("a"))
    assert registry.get("c", first, "claude", "sync", make("unused")) is a
    registry.get("c", second, "claude", "sync", make("b"))
    asyncio.run(registry.aclose())
    assert closed == ["a", "b"]


# ── 状態語彙と切り替え ────────────────────────────────────────────────────


# 接続しない固定の宛先（transport を差し替えて記録する）。
LOCAL_URL = "http://127.0.0.1:1"


def _ask(pg):
    async def run():
        with pg.use_role("payload"):
            return await llm_client.complete_text(pg, "hello", return_status=True)

    return asyncio.run(run())


def _gateway_claude(monkeypatch, **kwargs):
    """SDK だけが読む環境変数で宛先が許可の外になる構成。事前判定は通り、hook が止める。"""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", LOCAL_URL + "/gateway")
    pg = PayloadGenerator(
        provider="claude", llm_send_policy="external_explicit", allow_external_llm=True,
        allowed_llm_endpoints=["https://api.anthropic.com", LOCAL_URL + "/v1"], **kwargs)
    pg.wave_errors = []
    return pg


def test_denial_becomes_a_status_and_sends_nothing(monkeypatch):
    with _recorder().recording() as sent:
        pg = _gateway_claude(monkeypatch)
        assert _ask(pg) == (None, "denied")
    assert sent == []
    assert pg.wave_errors == ["llm_denied:endpoint_not_allowed:payload"]
    assert not pg._provider_llm_unavailable and not pg._llm_unavailable_keys


def test_denied_connection_switches_to_the_fallback(monkeypatch):
    with _recorder().recording() as sent:
        monkeypatch.setenv("LOCAL_KEY_ENV", "sk-local")
        pg = _gateway_claude(
            monkeypatch,
            llm_connections=[
                {"id": "default", "provider": "claude", "model": "m"},
                {"id": "local", "provider": "openai_compatible", "base_url": LOCAL_URL + "/v1",
                 "model": "m", "api_key_env": "LOCAL_KEY_ENV"},
            ],
            llm_fallback={"fallback_connections": ["local"]})
        assert _ask(pg) == ('["x"]', "ok")
    assert [r["url"] for r in sent] == [LOCAL_URL + "/v1/chat/completions"]


@pytest.mark.parametrize("status", ["denied", "budget", "transient", "empty"])
def test_held_statuses_are_retried_on_resume(status):
    assert baseline_status_requires_resume(status)


def test_refused_connection_gate_is_reported_as_budget():
    with _recorder().recording() as sent:
        pg = PayloadGenerator(provider="openai_compatible", openai_base_url=LOCAL_URL + "/v1")
        pg.wave_errors = []
        pg.openai_api_key = "sk-dummy"
        with llm_client.connection_gate(lambda _pg: False):
            assert _ask(pg) == (None, "budget")
    assert sent == [] and pg.wave_errors == ["llm_budget:connection:payload"]


def test_llm_requests_go_through_the_environment_proxy(monkeypatch):
    for name in ("HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", LOCAL_URL)
    pools = []

    async def handle(transport, request):
        pools.append((type(transport._pool).__name__, str(request.url)))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", handle)
    pg = PayloadGenerator(
        provider="openai_compatible", openai_base_url="http://llm.test:9/v1",
        llm_send_policy="external_explicit", allow_external_llm=True)
    pg.openai_api_key = "sk-dummy"

    assert _ask(pg) == ("ok", "ok")
    assert pools == [("AsyncHTTPProxy", "http://llm.test:9/v1/chat/completions")]


# ── 検索・取得 ────────────────────────────────────────────────────────────


def _web_pg(policy="external_explicit", allow=True, enabled=True):
    return SimpleNamespace(enable_web_browsing=enabled, llm_send_policy=policy,
                           allow_external_llm=allow, wave_errors=[])


@pytest.mark.parametrize("pg,reason", [
    (_web_pg("local_only", False), "external_blocked_local_only"),
    (_web_pg("disabled", False), "policy_disabled"),
    (_web_pg("external_explicit", False), "external_llm_not_enabled"),
    (_web_pg(enabled=False), "web_browsing_disabled"),
])
def test_web_tools_send_nothing_without_permission(pg, reason):
    with _recorder().recording() as sent:
        assert asyncio.run(llm_web_tools.research_vulnerability("xss", "", pg=pg)) == ""
        assert asyncio.run(llm_web_tools.fetch_url("https://8.8.8.8/", pg=pg)) == ""
    assert sent == []
    assert pg.wave_errors == [f"llm_web_tools_blocked:{reason}"]


def test_web_search_goes_only_to_the_fixed_endpoint():
    pg = _web_pg()
    with _recorder().recording() as sent:
        assert asyncio.run(llm_web_tools.search_web("generic xss", pg=pg))
    assert [(r["method"], r["url"]) for r in sent] == [("POST", llm_gate.WEB_SEARCH_URL)]


@pytest.mark.parametrize("url,reason", [
    ("http://8.8.8.8/", "operation_not_allowed"),
    ("https://127.0.0.1/", "ssrf_loopback"),
    ("https://169.254.169.254/latest/", "ssrf_metadata"),
    ("https://internal.test/", "ssrf_private"),
])
def test_web_fetch_refuses_non_public_targets(monkeypatch, url, reason):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))])
    pg = _web_pg()
    with _recorder().recording() as sent:
        assert asyncio.run(llm_web_tools.fetch_url(url, pg=pg)) == ""
    assert sent == []
    assert pg.wave_errors == [f"llm_web_tools_blocked:{reason}"]


# ── 静的な固定（依存ライブラリ不要） ──────────────────────────────────────

ROOT = Path(__file__).parents[1]
SOURCES = [ROOT / "main.py", ROOT / "launcher.py", *sorted((ROOT / "wscan").rglob("*.py"))]
LLM_MODULES = (
    "main.py", "wscan/llm_client.py", "wscan/attack_planner.py", "wscan/adaptive_payload.py",
    "wscan/auto_config.py", "wscan/payload_gen.py", "wscan/llm_agent_browser.py",
    "wscan/llm_web_tools.py", "wscan/monitor.py",
)


def _tree(path):
    return ast.parse(path.read_text(encoding="utf-8-sig"))


def _name(node):
    """呼び出し先の表記（``a.b.c``）。"""
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def test_self_sends_are_disabled_before_anything_else_is_imported():
    first = next(n for n in _tree(ROOT / "wscan" / "__init__.py").body
                 if isinstance(n, (ast.Import, ast.ImportFrom)))
    assert [a.name for a in first.names] == ["llm_env_guard"]
    # 利用者が有効にしていても上書きする。
    enabled = {"ANONYMIZED_TELEMETRY": "true", "BROWSER_USE_CLOUD_SYNC": "true",
               "BROWSER_USE_VERSION_CHECK": "true", "BROWSER_USE_DISABLE_EXTENSIONS": "0",
               "BROWSER_USE_CALCULATE_COST": "true"}
    code = "import json, os, wscan; print(json.dumps({k: os.environ[k] for k in %r}))" % list(enabled)
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env={**os.environ, **enabled},
                         capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == {
        "ANONYMIZED_TELEMETRY": "false", "BROWSER_USE_CLOUD_SYNC": "false",
        "BROWSER_USE_VERSION_CHECK": "false", "BROWSER_USE_DISABLE_EXTENSIONS": "1",
        "BROWSER_USE_CALCULATE_COST": "false"}


def test_default_extensions_and_cost_lookup_stay_off():
    extensions = []
    for path in SOURCES:
        for node in ast.walk(_tree(path)):
            if isinstance(node, ast.keyword) and node.arg == "calculate_cost":
                assert getattr(node.value, "value", None) is False, path
            if isinstance(node, ast.keyword) and node.arg == "enable_default_extensions":
                extensions.append(node.value)
            if isinstance(node, ast.Dict):
                extensions += [v for k, v in zip(node.keys, node.values)
                               if getattr(k, "value", None) == "enable_default_extensions"]
    assert extensions and all(getattr(v, "value", None) is False for v in extensions)


@pytest.mark.parametrize("module", LLM_MODULES)
def test_llm_modules_build_clients_through_the_gate(module):
    tree = _tree(ROOT / module)
    guarded = {id(arg) for node in ast.walk(tree)
               if isinstance(node, ast.Call) and _name(node.func) == "_guard" for arg in node.args}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        assert name.split(".")[-1] not in ("Client", "AsyncClient") or not name.startswith(
            ("httpx.", "_httpx.")), f"{module}:{node.lineno}"
        if name in ("anthropic.Anthropic", "anthropic.AsyncAnthropic"):
            http_client = next(k.value for k in node.keywords if k.arg == "http_client")
            assert _name(http_client.func).startswith("llm_gate."), f"{module}:{node.lineno}"
        if name in ("ChatAnthropic", "ChatOpenAI", "ChatOllama"):
            assert id(node) in guarded, f"{module}:{node.lineno}"
