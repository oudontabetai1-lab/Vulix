"""LLM の送信境界（wscan/llm_gate.py）の固定テスト。

transport を差し替えるのでソケットは開かず、外部と実 Ollama へは送らない。
"""
import ast
import asyncio
import gc
import importlib.util
import json
import os
import socket
import subprocess
import sys
import weakref
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from wscan import llm_client, llm_endpoint, llm_gate, llm_privacy, llm_web_tools
from wscan.payload_gen import PayloadGenerator, baseline_status_requires_resume

pytestmark = pytest.mark.usefixtures("loopback_only")

EXPLICIT = llm_privacy.build_policy("external_explicit", True, None)
LOCAL = llm_privacy.build_policy("local_only", False, None)
# 接続しない固定の宛先（transport を差し替えて記録する）。
LOCAL_URL = "http://127.0.0.1:1"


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
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/.:generateContent", "operation_not_allowed"),
    ("gemini", llm_gate.GEMINI_BASE, "POST",
     f"{llm_gate.GEMINI_BASE}/v1beta/models/..:generateContent", "operation_not_allowed"),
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


def test_saved_connection_checks_the_url_as_written():
    sent = []
    spec = _spec("openai", "http://h.test/v1", saved=True)
    for url in ("http://h.test/v1/chat/../chat/completions",
                "http://u:p@h.test/v1/chat/completions"):
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions",
                                policy=EXPLICIT) as bound:
            with pytest.raises(llm_gate.LLMDenied):
                _post(_client(sent), url)
        assert bound.denied == "unsafe_url"
    assert sent == []


@pytest.mark.parametrize("timeout,reason", [
    (httpx.Timeout(30.0, connect=5.0), ""),
    (httpx.Timeout(31.0), "timeout_mismatch"),
    (httpx.Timeout(None), "timeout_mismatch"),
])
def test_connection_timeout_is_an_upper_bound(timeout, reason):
    spec = _spec("openai", "http://h.test/v1", timeout=30.0)
    assert _check(spec, url="http://h.test/v1/chat/completions", timeout=timeout.as_dict()) == reason


def test_clients_close_only_at_aclose_and_one_failure_does_not_stop_the_rest():
    closed = []

    async def aclose():
        closed.append("aclose")

    def broken():
        raise RuntimeError("bound to another event loop")

    registry = llm_gate.ClientRegistry()
    old, new = (_spec("claude", "https://api.anthropic.com", (key,)) for key in ("k1", "k2"))
    first = registry.get(old, "sync", lambda: SimpleNamespace(close=broken))
    assert registry.get(old, "sync", lambda: None) is first
    registry.get(new, "async", lambda: SimpleNamespace(aclose=aclose))
    registry.get(new, "sync", lambda: SimpleNamespace(close=lambda: closed.append("close")))
    assert closed == []  # 鍵が変わっても使用中の古い分は閉じない
    asyncio.run(registry.aclose())
    assert closed == ["aclose", "close"]


def test_connection_secrets_are_released_after_the_send_and_aclose():
    spec = _spec("openai", "http://h.test/v1", ("sk-scan-only",))
    released = weakref.ref(spec)
    registry = llm_gate.ClientRegistry()
    registry.get(spec, "sync", lambda: SimpleNamespace(close=lambda: None))
    with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions", policy=EXPLICIT):
        _post(_client([]), "http://h.test/v1/chat/completions",
              headers={"Authorization": "Bearer sk-scan-only"})
    asyncio.run(registry.aclose())
    del spec
    gc.collect()
    assert released() is None


# ── SDK が指定するクライアント型（anthropic 1.x は httpx2） ───────────────


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("name", ["httpx", "httpx2"])
def test_sdk_client_types_run_the_same_checks(name, asynchronous):
    lib = pytest.importorskip(name)
    written = []
    url = "http://93.184.216.34/v1/chat/completions"

    def handler(request):
        written.append(request.extensions["wscan_url"])
        return lib.Response(307, headers={"location": "http://other.test/x"})

    def post(target, **kwargs):
        options = {"transport": lib.MockTransport(handler), "follow_redirects": True}
        if not asynchronous:
            with llm_gate.sync_client(lib.Client, **options) as client:
                return client.post(target, **kwargs)

        async def run():
            async with llm_gate.async_client(lib.AsyncClient, **options) as client:
                return await client.post(target, **kwargs)

        return asyncio.run(run())

    spec = _spec("openai", "http://93.184.216.34/v1", ("sk-new",), saved=True, timeout=30.0)
    with pytest.raises(llm_gate.LLMDenied, match="unbound"):
        post(url)
    for target, options, reason in (
            ("http://old.test/v1/chat/completions", {}, "url_outside_connection"),
            ("http://93.184.216.34/v1/chat/../chat/completions", {}, "unsafe_url"),
            (url, {"headers": {"Authorization": "Bearer sk-old"}}, "auth_header_mismatch"),
            (url, {"timeout": lib.Timeout(31.0)}, "timeout_mismatch")):
        with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions",
                                policy=EXPLICIT) as bound:
            with pytest.raises(llm_gate.LLMDenied):
                post(target, **options)
        assert bound.denied == reason
    assert written == []
    with llm_gate.bind_spec(spec, purpose="t", operation="POST /chat/completions",
                            policy=EXPLICIT) as bound:
        with pytest.raises(llm_gate.LLMRedirect):
            post(url)
        with pytest.raises(llm_gate.LLMDenied, match="redirect_refused"):
            post(url)
    assert bound.redirect_status == 307 and written == [url]


@pytest.mark.parametrize("make, other_side", [
    (llm_gate.sync_client, httpx.AsyncClient), (llm_gate.async_client, httpx.Client)])
def test_uninspectable_sdk_client_is_not_constructed(make, other_side):
    built = []

    class Other:  # 引数を受けず、作るだけで資源を開くクライアント
        def __init__(self):
            built.append(self)

    for cls in (Other, other_side):  # other_side は同期・非同期の取り違え
        with llm_gate.bind_spec(_spec("claude", llm_gate.GEMINI_BASE), purpose="t",
                                operation="POST /v1/messages", policy=EXPLICIT) as bound:
            with pytest.raises(llm_gate.LLMDenied):
                make(cls, follow_redirects=False)
        assert bound.denied == "unsupported_client"
    assert built == []


@pytest.mark.parametrize("in_loop", [False, True])
@pytest.mark.parametrize("make, wrong", [
    (llm_gate.sync_client, httpx.AsyncClient), (llm_gate.async_client, httpx.Client)])
def test_factory_made_uninspectable_client_is_closed_then_refused(make, wrong, in_loop):
    built = []

    def factory(**kwargs):  # 型ではないので、作るまで分からない
        built.append(wrong(**kwargs))
        return built[0]

    def refused():
        with pytest.raises(llm_gate.LLMDenied, match="unsupported_client"):
            make(factory)

    async def inside():
        refused()
        await asyncio.sleep(0)  # 走っているループに任せた close を進める

    asyncio.run(inside()) if in_loop else refused()
    assert built[0].is_closed


# ── browser-use のモデルの再試行 ─────────────────────────────────────────


class _ProviderError(Exception):
    """browser-use の ``ModelProviderError`` 相当（状態が分からなければ 502）。"""

    def __init__(self, status_code=502):
        super().__init__(status_code)
        self.status_code = status_code


def _agent_model(replies, sent, *, max_retries=2, base="http://h.test/v1", parse_fails=False,
                 retry_limits=None):
    """``replies`` を順に返す（例外は通信の失敗として送出する）モデルを境界で包む。"""
    def reply(request):
        sent.append(str(request.url))
        item = replies.pop(0)
        if isinstance(item, BaseException):
            raise item
        return httpx.Response(item.status_code, headers=item.headers, content=item.content)

    def check(response):
        if response.status_code != 200 or parse_fails:
            raise _ProviderError(502 if parse_fails else response.status_code)
        return "ok"

    url = "http://h.test/v1/chat/completions"

    class Model:
        async def ainvoke(self):
            return await self._call()

        async def astream(self):
            yield await self._call()

        async def _call(self):
            client = llm_gate.async_client(transport=httpx.MockTransport(reply))
            async with client:
                try:
                    return check(await client.post(url))
                except httpx.TransportError as exc:
                    raise _ProviderError() from exc

        def invoke(self):
            with llm_gate.sync_client(transport=httpx.MockTransport(reply)) as client:
                return check(client.post(url))

        def stream(self):
            with llm_gate.sync_client(transport=httpx.MockTransport(reply)) as client:
                yield check(client.post(url))
                yield check(client.post(url))

    return llm_gate.guard_model(Model(), _spec("openai", base), role="agent",
                                policy=EXPLICIT, max_retries=max_retries, retry_limits=retry_limits)


@pytest.fixture
def waits(monkeypatch):
    delays = []

    async def sleep(seconds):
        delays.append(seconds)

    monkeypatch.setattr(llm_gate.asyncio, "sleep", sleep)
    monkeypatch.setattr(llm_gate.time, "sleep", delays.append)
    return delays


def _status(code, **headers):
    return httpx.Response(code, headers=headers)


@pytest.mark.parametrize("call", ["ainvoke", "invoke"])
def test_agent_model_retries_transient_failures(waits, call):
    sent = []
    model = _agent_model(
        [_status(429, **{"Retry-After": "3"}), httpx.ConnectError("x"), _status(200)], sent)
    result = model.invoke() if call == "invoke" else asyncio.run(model.ainvoke())
    assert result == "ok" and len(sent) == 3
    assert waits == [3.0, llm_client.backoff_seconds(1)]


def test_agent_model_gives_up_after_the_configured_retries(waits):
    sent = []
    with pytest.raises(_ProviderError):
        asyncio.run(_agent_model([_status(529)] * 5, sent, max_retries=1).ainvoke())
    assert len(sent) == 2


@pytest.mark.parametrize("call", ["ainvoke", "invoke"])
@pytest.mark.parametrize("failure,kind", [
    (_status(429), "rate_limit"), (_status(501), "server_error"),
    (_status(529), "server_error"), (httpx.ReadTimeout("timeout"), "connection_error"),
])
@pytest.mark.parametrize("limit", [0, 2])
def test_agent_category_retry_limits(waits, call, failure, kind, limit):
    sent = []
    model = _agent_model([failure] * 4, sent, max_retries=0, retry_limits={kind: limit})
    with pytest.raises((_ProviderError, httpx.TransportError)):
        model.invoke() if call == "invoke" else asyncio.run(model.ainvoke())
    assert len(sent) == limit + 1
    assert len(waits) == limit


@pytest.mark.parametrize("call", ["ainvoke", "invoke"])
def test_agent_mixed_retries_share_unconfigured_bucket_and_reset_per_call(waits, call):
    sent = []
    replies = [_status(code) for code in [429, 503, 429, 408, 503, 200]]
    model = _agent_model(replies, sent, max_retries=2, retry_limits={"rate_limit": 2})
    with pytest.raises(_ProviderError):
        model.invoke() if call == "invoke" else asyncio.run(model.ainvoke())
    # 指定種別の2回と、空欄種別で共有する2回が全体の上限。
    assert len(sent) == 5 and len(waits) == 4
    replies[:] = [_status(429), _status(200)]
    assert (model.invoke() if call == "invoke" else asyncio.run(model.ainvoke())) == "ok"
    assert len(sent) == 7


def test_agent_categories_do_not_retry_success_body_or_presend_denial(waits):
    sent = []
    limits = {"rate_limit": 2, "server_error": 2, "connection_error": 2}
    with pytest.raises(_ProviderError):
        asyncio.run(_agent_model([_status(200)], sent, parse_fails=True, retry_limits=limits).ainvoke())
    assert len(sent) == 1 and waits == []
    sent.clear()
    with pytest.raises(llm_gate.LLMDenied):
        asyncio.run(_agent_model([], sent, base="http://other.test/v1", retry_limits=limits).ainvoke())
    assert sent == [] and waits == []


@pytest.mark.parametrize("reply,parse_fails,error", [
    (_status(400), False, _ProviderError),
    (_status(401), False, _ProviderError),
    (_status(404), False, _ProviderError),
    (_status(200), True, _ProviderError),  # 読み取りの失敗は一時的な障害ではない
    (_status(307, location="http://h.test/x"), False, llm_gate.LLMRedirect),
    (asyncio.CancelledError(), False, asyncio.CancelledError),
])
def test_agent_model_does_not_retry_other_failures(waits, reply, parse_fails, error):
    sent = []
    model = _agent_model([reply, _status(200)], sent, parse_fails=parse_fails)
    with pytest.raises(error):
        asyncio.run(model.ainvoke())
    assert len(sent) == 1 and waits == []


def test_agent_model_does_not_retry_a_denial_or_a_stream(waits):
    sent = []
    with pytest.raises(llm_gate.LLMDenied):
        asyncio.run(_agent_model([], sent, base="http://other.test/v1").ainvoke())
    assert sent == []

    async def consume(model):
        return [chunk async for chunk in model.astream()]

    with pytest.raises(_ProviderError):
        asyncio.run(consume(_agent_model([_status(503), _status(200)], sent)))
    assert len(sent) == 1 and waits == []


def test_sync_stream_stays_bound_while_iterating():
    sent = []
    assert list(_agent_model([_status(200), _status(200)], sent).stream()) == ["ok", "ok"]
    assert len(sent) == 2


# ── 検査する値と送る値 ───────────────────────────────────────────────────


def test_openai_connection_without_a_base_follows_the_sender(monkeypatch):
    monkeypatch.setenv("WSCAN_LLM_BASE_URL", " " + LOCAL_URL + "/env/v1 ")
    spec = llm_gate.spec_for("openai", openai_base_url="", api_key="k")
    url = llm_endpoint.chat_completions_url("")
    assert url == LOCAL_URL + "/env/v1/chat/completions"
    assert llm_gate.match_operation(spec, "POST", url) == ("POST /chat/completions", "")


@pytest.mark.parametrize("gateway", [LOCAL_URL + "/gateway", f"  {LOCAL_URL}/gateway/  "])
def test_claude_gateway_is_what_gets_judged_and_sent(monkeypatch, gateway):
    pytest.importorskip("anthropic")
    with _recorder().recording() as sent:
        # recording() は ANTHROPIC_BASE_URL を消すので、中で入れる。
        monkeypatch.setenv("ANTHROPIC_BASE_URL", gateway)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-dummy")
        pg = PayloadGenerator(
            provider="claude", llm_send_policy="external_explicit", allow_external_llm=True,
            allowed_llm_endpoints=[LOCAL_URL + "/gateway"])
        assert _ask(pg) == ('["x"]', "ok")
        from wscan.llm_agent_browser import _agent_llm_problem
        policy = llm_privacy.policy_from_pg(pg)
        assert asyncio.run(_agent_llm_problem("claude", "", "", "sk-dummy", policy, 5)) is None
    assert [r["url"] for r in sent] == [
        LOCAL_URL + "/gateway/v1/messages", LOCAL_URL + "/gateway/v1/models"]


@pytest.mark.parametrize("send_policy,allow,allowed,reason", [
    ("local_only", False, "/gateway", "external_blocked_local_only"),
    ("external_explicit", False, "/gateway", "external_llm_not_enabled"),
    ("external_explicit", True, "/other", "endpoint_not_allowed"),
])
def test_claude_through_a_loopback_gateway_is_still_external(
        monkeypatch, send_policy, allow, allowed, reason):
    from wscan.llm_agent_browser import _agent_llm_problem, _build_llm

    gateway = LOCAL_URL + "/gateway"
    kwargs = {"llm_send_policy": send_policy, "allow_external_llm": allow,
              "allowed_llm_endpoints": [LOCAL_URL + allowed]}
    with _recorder().recording() as sent:
        monkeypatch.setenv("ANTHROPIC_BASE_URL", gateway)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-dummy")
        pg = PayloadGenerator(provider="claude", **kwargs)
        pg.wave_errors = []
        assert _ask(pg)[0] is None
        with pytest.raises(RuntimeError, match=reason):
            _build_llm("claude", "m", **kwargs)
        policy = llm_privacy.policy_from_pg(pg)
        assert asyncio.run(_agent_llm_problem("claude", "", "", "sk-dummy", policy, 5)) == reason
        # 事前判定を通らない呼び出しがあっても、送る直前に同じ理由で止まる。
        with llm_gate.bind_pg(pg, purpose="t") as bound:
            with pytest.raises(llm_gate.LLMDenied):
                _post(llm_gate.async_client(), gateway + "/v1/messages",
                      headers={"x-api-key": "sk-dummy"})
        assert bound.denied == reason
    assert sent == []
    assert pg.wave_errors == [f"llm_policy_blocked:{reason}"]


def test_claude_fallback_through_a_loopback_gateway_is_shown_as_external(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", LOCAL_URL + "/gateway")
    pg = PayloadGenerator(
        provider="openai_compatible", openai_base_url=LOCAL_URL + "/v1",
        llm_connections=[{"id": "default", "provider": "openai_compatible", "model": "m",
                          "base_url": LOCAL_URL + "/v1"},
                         {"id": "gw", "provider": "claude", "model": "m"}],
        llm_fallback={"fallback_connections": ["gw"]})
    shown = [f for row in pg.config_snapshot.to_public_dict()["roles"] for f in row["fallbacks"]]
    assert shown and {(f["external"], f["allowed"], f["reason"]) for f in shown} == {
        (True, False, "external_blocked_local_only")}


def test_redirecting_endpoint_is_not_reported_as_usable(monkeypatch):
    from wscan.llm_agent_browser import _agent_llm_problem

    recorder = _recorder()
    monkeypatch.setattr(recorder, "_reply", lambda _r: _status(307, location=LOCAL_URL + "/x"))
    with recorder.recording() as sent:
        reason = asyncio.run(_agent_llm_problem("openai", LOCAL_URL + "/v1", "", "k", LOCAL, 5))
    assert reason == "permanent" and len(sent) == 1


@pytest.mark.parametrize("allowed,available", [
    (LOCAL_URL + "/api/generate", True),  # 一覧だけが許可外なら確認を省く
    (LOCAL_URL + "/api/tags", False),     # 推論が許可外なら止める
])
def test_ollama_allowlist_of_the_inference_path_only(allowed, available):
    with _recorder().recording() as sent:
        pg = PayloadGenerator(provider="ollama", ollama_url=LOCAL_URL,
                              allowed_llm_endpoints=[allowed])
        assert asyncio.run(pg._check_llm_available()) is available
        status = "ok" if available else "unavailable"
        assert _ask(pg)[1] == status
    assert [r["url"] for r in sent] == ([LOCAL_URL + "/api/generate"] if available else [])


def test_auto_config_claude_keeps_sdk_retries_and_sends_nothing_when_refused(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    from wscan import auto_config

    checks = []

    def refuse(*_args, **_kwargs):
        checks.append(1)
        return "test_refused"

    monkeypatch.setattr(llm_gate, "check_request", refuse)
    monkeypatch.setattr(anthropic._base_client.BaseClient, "_calculate_retry_timeout",
                        lambda *a, **k: 0)
    with _recorder().recording() as sent:
        pg = PayloadGenerator(provider="claude", llm_send_policy="external_explicit",
                              allow_external_llm=True)
        assert asyncio.run(auto_config._call_llm(pg, "system", "prompt")) is None
    assert sent == [] and len(checks) == 1 + anthropic.DEFAULT_MAX_RETRIES


def test_uninspectable_claude_client_stops_every_path_without_sending(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    from wscan import auto_config
    from wscan.adaptive_payload import AdaptivePayloadEngine
    from wscan.attack_planner import AttackPlanner

    class Other:
        def __init__(self, **kwargs):
            pass

    monkeypatch.setattr(anthropic, "DefaultHttpxClient", Other)
    monkeypatch.setattr(anthropic, "DefaultAsyncHttpxClient", Other)
    with _recorder().recording() as sent:
        pg = PayloadGenerator(provider="claude", llm_send_policy="external_explicit",
                              allow_external_llm=True)
        pg.wave_errors = []
        assert asyncio.run(AttackPlanner(pg, ["xss"])._llm_plan(
            "http://target.test/", "<title>x</title>",
            [{"inputs": [{"name": "q", "type": "text"}]}], ["q"])) is None
        assert asyncio.run(AdaptivePayloadEngine(pg).mutate_payload(
            "xss", ["<svg>"], field_name="q", url="http://target.test/")) == []
        assert asyncio.run(auto_config._call_llm(pg, "prompt")) is None
        assert _ask(pg)[0] is None
    assert sent == []
    assert "llm_denied:unsupported_client" in pg.wave_errors


def test_auto_config_claude_does_not_resend_after_a_redirect(monkeypatch):
    anthropic = pytest.importorskip("anthropic")
    from wscan import auto_config

    monkeypatch.setattr(anthropic._base_client.BaseClient, "_calculate_retry_timeout",
                        lambda *a, **k: 0)
    recorder = _recorder()
    monkeypatch.setattr(recorder, "_reply", lambda _r: _status(307, location=LOCAL_URL + "/x"))
    with recorder.recording() as sent:
        pg = PayloadGenerator(provider="claude", llm_send_policy="external_explicit",
                              allow_external_llm=True)
        assert asyncio.run(auto_config._call_llm(pg, "system", "prompt")) is None
    assert len(sent) == 1


@pytest.mark.parametrize("failure,status,sends,delays", [
    (429, "ok", 2, [0.5]),
    (529, "ok", 2, [0.5]),
    (307, "permanent", 1, []),
    ("ConnectError", "transient", 3, [0.5, 1.0]),
    ("ReadTimeout", "transient", 3, [0.5, 1.0]),
])
def test_claude_sdk_failures_are_classified(monkeypatch, waits, failure, status, sends, delays):
    pytest.importorskip("anthropic")
    recorder = _recorder()
    success = recorder._reply
    replies = []

    def reply(request):
        replies.append(request)
        if isinstance(failure, str):  # SDK が使うライブラリの例外を投げる
            lib = sys.modules[type(request).__module__.partition(".")[0]]
            raise getattr(lib, failure)("x", request=request)
        if len(replies) > 1:
            return success(request)
        return _status(failure, **({"location": LOCAL_URL + "/x"} if failure == 307 else {}))

    monkeypatch.setattr(recorder, "_reply", reply)
    with recorder.recording() as sent:
        pg = PayloadGenerator(provider="claude", llm_send_policy="external_explicit",
                              allow_external_llm=True)
        pg.wave_errors = []
        assert _ask(pg)[1] == status
    assert len(sent) == sends and waits == delays
    assert any(e.startswith("llm_timeout:") for e in pg.wave_errors) == (failure == "ReadTimeout")
    assert "sk-dummy" not in str(pg.wave_errors)


# ── 状態語彙と切り替え ────────────────────────────────────────────────────


def _ask(pg):
    async def run():
        with pg.use_role("payload"):
            return await llm_client.complete_text(pg, "hello", return_status=True)

    return asyncio.run(run())


def _refused_claude(monkeypatch, **kwargs):
    """事前判定は通り、送る直前の検査（予約の位置）で Claude だけが止まる構成。"""
    monkeypatch.setattr(
        llm_gate, "_reserve",
        lambda bound: "test_refused" if bound.spec.provider == "claude" else "")
    pg = PayloadGenerator(
        provider="claude", llm_send_policy="external_explicit", allow_external_llm=True, **kwargs)
    pg.wave_errors = []
    return pg


def test_denial_becomes_a_status_and_sends_nothing(monkeypatch):
    pytest.importorskip("anthropic")
    with _recorder().recording() as sent:
        pg = _refused_claude(monkeypatch)
        assert _ask(pg) == (None, "denied")
    assert sent == []
    assert pg.wave_errors == ["llm_denied:test_refused:payload"]
    assert not pg._provider_llm_unavailable and not pg._llm_unavailable_keys


def test_denied_connection_switches_to_the_fallback(monkeypatch):
    pytest.importorskip("anthropic")
    with _recorder().recording() as sent:
        monkeypatch.setenv("LOCAL_KEY_ENV", "sk-local")
        pg = _refused_claude(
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
# llm_gate.py はクライアントを作る側なので対象外。
LLM_MODULES = sorted({
    "main.py", "launcher.py",
    *(f"wscan/{p.name}" for pattern in ("llm*.py", "agent*.py")
      for p in (ROOT / "wscan").glob(pattern)),
    *(f"wscan/{name}.py" for name in (
        "adaptive_payload", "advisor_api", "attack_planner", "auto_config", "context_chat",
        "monitor", "page_analysis", "payload_gen", "preflight", "remediation", "triage")),
} - {"wscan/llm_gate.py"})
# LLM へ送らない通信（理由つきの例外）。
NOT_LLM = {
    ("wscan/preflight.py", "httpx.Client"): "検査対象への疎通確認",
}
_HTTP_VERBS = ("get", "post", "put", "patch", "delete", "head", "options", "request")
_SENDERS = {
    "httpx": ("Client", "AsyncClient", "stream", *_HTTP_VERBS),
    "requests": ("Session", "session", *_HTTP_VERBS),
    "urllib.request": ("urlopen", "urlretrieve", "build_opener"),
    "aiohttp": ("ClientSession", "request"),
    "http.client": ("HTTPConnection", "HTTPSConnection"),
    "ollama": ("Client", "AsyncClient", "chat", "generate", "embed", "embeddings", "list",
               "show", "pull"),
    "openai": ("OpenAI", "AsyncOpenAI", "AzureOpenAI", "AsyncAzureOpenAI",
               "DefaultHttpxClient", "DefaultAsyncHttpxClient"),
    "anthropic": ("Anthropic", "AsyncAnthropic", "AnthropicBedrock", "AsyncAnthropicBedrock",
                  "AnthropicVertex", "AsyncAnthropicVertex",
                  "DefaultHttpxClient", "DefaultAsyncHttpxClient"),
}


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


def _violations(source):
    """送信境界を通らずに送れる呼び出し ``(行, 元の名前)``（別名 import を解決する）。"""
    tree = ast.parse(source)
    origins = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                origins[alias.asname or top] = alias.name if alias.asname else top
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                origins[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    guarded = {id(arg) for node in calls if _name(node.func) == "_guard" for arg in node.args}
    found = []
    for node in calls:
        head, _, rest = _name(node.func).partition(".")
        if head not in origins:
            continue
        origin = f"{origins[head]}.{rest}" if rest else origins[head]
        module, _, attr = origin.rpartition(".")
        if origin.startswith("browser_use.") and attr.startswith("Chat"):
            allowed = id(node) in guarded
        elif attr in _SENDERS.get(module, ()):
            # SDK は境界の HTTP クライアントを渡せばよい。
            allowed = module in ("openai", "anthropic") and any(
                k.arg == "http_client" and isinstance(k.value, ast.Call)
                and _name(k.value.func).startswith("llm_gate.") for k in node.keywords)
        else:
            continue
        if not allowed:
            found.append((node.lineno, origin))
    return found


@pytest.mark.parametrize("module", LLM_MODULES)
def test_llm_modules_send_only_through_the_gate(module):
    source = (ROOT / module).read_text(encoding="utf-8-sig")
    assert [v for v in _violations(source) if (module, v[1]) not in NOT_LLM] == []


@pytest.mark.parametrize("source", [
    "from httpx import AsyncClient as C\nC()",
    "import httpx as h\nh.post('u')",
    "def f():\n    import httpx\n    httpx.stream('GET', 'u')",
    "import requests\nrequests.get('u')",
    "from urllib.request import urlopen\nurlopen('u')",
    "import urllib.request\nurllib.request.urlopen('u')",
    "import aiohttp\naiohttp.ClientSession()",
    "import http.client\nhttp.client.HTTPSConnection('h')",
    "from openai import AsyncOpenAI\nAsyncOpenAI()",
    "import anthropic\nanthropic.Anthropic(http_client=other())",
    "import ollama\nollama.chat()",
    "from browser_use.llm import ChatBrowserUse\nChatBrowserUse()",
    "from browser_use import llm\nllm.ChatOpenAI()",
])
def test_the_static_check_catches_direct_senders(source):
    assert _violations(source)


@pytest.mark.parametrize("source", [
    "from browser_use.llm import ChatOllama\n_guard(ChatOllama())",
    "import anthropic\nanthropic.Anthropic(http_client=llm_gate.sync_client())",
    "from urllib.parse import urljoin\nurljoin('a', 'b')",
])
def test_the_static_check_accepts_guarded_clients(source):
    assert _violations(source) == []


@pytest.mark.parametrize("entry", ["main.py", "launcher.py"])
def test_entry_points_do_not_import_browser_use_themselves(entry):
    # 自己送信を止める env は wscan の読み込みで入る。入口が先に browser_use を読むと効かない。
    for node in ast.walk(_tree(ROOT / entry)):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else (
            [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
        assert not any(n.split(".")[0] == "browser_use" for n in names), node.lineno


def test_every_agent_construction_passes_the_retry_setting():
    """設定 ``llm.max_retries`` が Agent のモデル（探索の直接呼び出しを含む）まで届くこと。"""
    wanted = {"_build_llm": "max_retries", "AgentEngine": "llm_max_retries",
              "AgentBrowserScanner": "llm_max_retries"}
    seen = []
    for name in ("main.py", "wscan/agent_engine.py", "wscan/llm_agent_browser.py",
                 "wscan/workspace_exploration.py"):
        tree = _tree(ROOT / name)
        # ``**name`` で渡す形は、同じファイルの ``name = dict(...)`` の引数名を見る。
        packed = {t.id: [k.arg for k in a.value.keywords] for a in ast.walk(tree)
                  if isinstance(a, ast.Assign) and isinstance(a.value, ast.Call) and _name(a.value.func) == "dict"
                  for t in a.targets if isinstance(t, ast.Name)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _name(node.func) in wanted:
                seen.append(_name(node.func))
                keywords = [k.arg for k in node.keywords] + [
                    a for k in node.keywords if k.arg is None and isinstance(k.value, ast.Name)
                    for a in packed.get(k.value.id, ())]
                assert wanted[_name(node.func)] in keywords, f"{name}:{node.lineno}"
    assert set(seen) == set(wanted)


def test_agent_does_not_retry_suppressed_unrelated_context(waits):
    try:
        raise httpx.ReadTimeout("earlier operation")
    except httpx.ReadTimeout:
        try:
            raise ValueError("adapter rejected this call") from None
        except ValueError as exc:
            failure = exc
    sent = []
    model = _agent_model([failure, _status(200)], sent, max_retries=0,
                         retry_limits={"connection_error": 1})
    with pytest.raises(ValueError):
        asyncio.run(model.ainvoke())
    assert len(sent) == 1 and waits == []
