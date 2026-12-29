"""接続上限と固定公開問い合わせ。偽 transport / TestClient のみで外部通信なし。"""
import asyncio
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from wscan import component_intel, llm_cache, llm_client, llm_gate, llm_privacy, llm_profiles, llm_settings
from wscan.audit_detail import sanitize_audit_detail
from wscan.monitor import MonitorServer
from wscan.payload_gen import PayloadGenerator, resolve_active_call_params


def connection(**over):
    return llm_settings.build_saved_connection({
        "id": "demo", "provider": "openai_compatible", "base_url": "http://127.0.0.1:18112/v1",
        "model": "demo", "allow_private": True, "auth": {"type": "none"}, **over})


def generator(**over):
    from wscan.llm_profiles import SavedLLM
    return PayloadGenerator(saved_llm=SavedLLM({"connections": [connection(**over)]}, False, {}, False, "demo"))


@pytest.mark.parametrize("over", [
    {"input_limit": 0}, {"input_limit": True}, {"input_limit": 1.5},
    {"retry_limits": []}, {"retry_limits": {"unknown": 1}},
    {"retry_limits": {"rate_limit": -1}}, {"retry_limits": {"server_error": 11}},
    {"retry_limits": {"connection_error": True}},
])
def test_connection_rejects_invalid_controls(over):
    with pytest.raises(llm_settings.ValidationError):
        connection(**over)


def test_legacy_revision_roundtrip_duplicate_and_precedence(tmp_path, monkeypatch):
    import wscan.monitor as monitor_mod
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    old = connection()
    updated = llm_settings.build_saved_connection({"input_limit": 12, "retry_limits": {"rate_limit": 0}}, existing=old)
    assert updated["revision"] == old["revision"] + 1
    assert llm_settings.build_saved_connection({}, existing=updated) == updated
    assert "input_limit" not in old and "retry_limits" not in old
    srv._update_settings(lambda data: data.update(llm={"connections": [updated]}))
    api = "/api/v1/settings/llm"
    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        listed = client.get(api).json()["connections"]
        assert listed[0]["input_limit"] == 12 and listed[0]["retry_limits"] == {"rate_limit": 0}
        copied = client.post(api + "/connections/demo/duplicate", json={"id": "copy"}).json()["connection"]
        assert copied["input_limit"] == 12 and copied["retry_limits"] == {"rate_limit": 0}
    saved = {"connections": [updated]}
    snap = llm_profiles.resolve_llm_config({}, environ={}, saved=saved)
    assert snap.get_connection("demo").input_limit == 12
    yaml = {"connections": [{"id": "demo", "provider": "ollama", "input_limit": 30,
                              "retry_limits": {"server_error": 2}}]}
    snap = llm_profiles.resolve_llm_config(yaml, environ={}, saved=saved)
    assert snap.get_connection("demo").input_limit == 30
    assert snap.get_connection("demo").retry_limits == {"server_error": 2}
    pg = generator(input_limit=8, retry_limits={"rate_limit": 0})
    call = resolve_active_call_params(pg, max_tokens=1)
    assert call.input_limit == 8 and call.retry_limits == {"rate_limit": 0}


@pytest.mark.parametrize("input_limit,cw,prompt,blocked", [
    (2, 100, "123456789", True), (100, 3, "123456789", True),
    (2, 100, "12345678", False), (None, 100, "123456789", False),
    (2, None, "123456789", True),
])
def test_input_and_confirmed_context_both_apply(input_limit, cw, prompt, blocked):
    call = SimpleNamespace(input_limit=input_limit, max_output=1,
                           capabilities={"context_window": {"state": "supported", "value": cw}})
    assert bool(llm_client.check_context_window(call, prompt)) == blocked


@pytest.mark.parametrize("kind,failure", [
    ("rate_limit", 429), ("server_error", 503), ("server_error", 501), ("server_error", 529),
    ("connection_error", httpx.ReadTimeout("timeout")), ("connection_error", httpx.ConnectError("offline")),
])
def test_complete_text_uses_category_retries(monkeypatch, kind, failure):
    sent, waits = [], []
    async def reply(self, request):
        sent.append(request)
        assert len(sent) <= 12, "retry did not terminate"
        if isinstance(failure, Exception):
            raise failure
        return httpx.Response(failure, json={}, headers={"Retry-After": "0"})
    async def sleep(delay):
        waits.append(delay)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", reply)
    monkeypatch.setattr(llm_client.asyncio, "sleep", sleep)
    pg = generator(max_retries=0, retry_limits={kind: 2})
    assert asyncio.run(llm_client.complete_text(pg, "public text", return_status=True))[1] == "transient"
    assert len(sent) == 3 and len(waits) == 2
    if isinstance(failure, int):
        assert waits == [0, 0]


def test_zero_retry_permanent_refusal_and_context_never_resend(monkeypatch):
    sent = []
    async def reply(self, request):
        sent.append(request)
        return httpx.Response(429, json={})
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", reply)
    pg = generator(max_retries=5, retry_limits={"rate_limit": 0}, input_limit=2)
    assert asyncio.run(llm_client.complete_text(pg, "123456789", return_status=True))[1] == "context_exceeded"
    assert sent == []
    asyncio.run(llm_client.complete_text(pg, "x", return_status=True))
    assert len(sent) == 1


@pytest.mark.parametrize("failure", [429, 503, 529, None])
def test_stream_category_retries_and_no_retry_after_partial(monkeypatch, failure):
    kind = llm_client.retry_kind(failure if failure is not None else httpx.ConnectError("offline"))
    pg = generator(max_retries=0, retry_limits={kind: 2})
    owner = SimpleNamespace()
    attempts = []
    async def invoke(*_args):
        attempts.append(1)
        assert len(attempts) <= 12, "retry did not terminate"
        owner._last_call_bad_status = failure
        owner._last_call_error = failure is None
        owner._last_call_exception = httpx.ConnectError("offline") if failure is None else None
        owner._last_call_received_body = False
        owner._last_call_retry_after = 0
    asyncio.run(llm_client.run_stream_attempts(pg, owner, "x", invoke=invoke, purpose="test", role="payload", max_tokens=1))
    assert len(attempts) == 3
    async def partial(*_args):
        await invoke()
        owner._last_call_received_body = True
    asyncio.run(llm_client.run_stream_attempts(pg, owner, "x", invoke=partial, purpose="test", role="payload", max_tokens=1))
    assert len(attempts) == 4
    owner._last_call_refused = True
    asyncio.run(llm_client.run_stream_attempts(pg, owner, "x", invoke=invoke, purpose="test", role="payload", max_tokens=1))
    assert len(attempts) == 5


@pytest.mark.parametrize("method", ["ainvoke", "invoke", "astream", "stream"])
def test_agent_guard_never_resends_denied_input(method):
    sent = []
    class Model:
        async def ainvoke(self, *args, **kwargs):
            sent.append(args)
            return "ok"
        def invoke(self, *args, **kwargs):
            sent.append(args)
            return "ok"
        async def astream(self, *args, **kwargs):
            sent.append(args)
            yield "ok"
        def stream(self, *args, **kwargs):
            sent.append(args)
            yield "ok"
    owner = SimpleNamespace(wave_errors=[])
    model = llm_gate.guard_model(Model(), llm_gate.spec_for("ollama", ollama_url="http://127.0.0.1:11434"),
                                role="agent", policy=llm_privacy.build_policy("local_only", False, ()), max_retries=5,
                                context_call=SimpleNamespace(input_limit=1, capabilities={}, max_output=0), context_owner=owner)
    for _ in range(3):
        with pytest.raises(llm_gate.LLMDenied, match="context_window_exceeded"):
            if method == "ainvoke":
                asyncio.run(model.ainvoke([{"role": "user", "content": "long public text"}]))
            elif method == "invoke":
                model.invoke([{"role": "user", "content": "long public text"}])
            elif method == "stream":
                list(model.stream([{"role": "user", "content": "long public text"}]))
            else:
                async def collect():
                    return [part async for part in model.astream([{"role": "user", "content": "long public text"}])]
                asyncio.run(collect())
    assert sent == [] and owner.wave_errors == ["llm_denied:context_window_exceeded:agent"]


def test_agent_unmeasurable_input_and_legacy_passthrough():
    with pytest.raises(TypeError):
        __import__("wscan.agent_llm_budget", fromlist=["input_parts"]).input_parts([object()], {}, strict=True)


@pytest.mark.parametrize("service", ["eol", "osv", "nvd"])
@pytest.mark.parametrize("status,expected", [(200, "success"), (401, "auth_failed"), (403, "auth_failed"),
                                             (429, "rate_limited"), (503, "unreachable"), (302, "unreachable")])
def test_intel_fixed_queries_classification_and_key(service, status, expected):
    sent = []
    def reply(request):
        sent.append(request)
        data = [{"cycle": "3", "eol": False}] if service == "eol" else {} if service == "osv" else {"totalResults": 0, "vulnerabilities": []}
        return httpx.Response(status, json=data, headers={"Location": "http://127.0.0.1:9/other"})
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(reply)) as client:
            return await component_intel.test_connection(service, base_url="http://127.0.0.1:18112", api_key="test-only-key", timeout=100, client=client)
    assert asyncio.run(run()) == expected
    assert len(sent) == 1
    req = sent[0]
    assert req.extensions["timeout"]["read"] == 3.0
    assert (req.headers.get("apiKey") == "test-only-key") == (service == "nvd")
    if service == "eol":
        assert req.url.path == "/api/python.json"
    elif service == "osv":
        import json
        assert json.loads(req.content) == {"version": "3.7.1", "package": {"name": "jquery", "ecosystem": "npm"}}
    else:
        assert req.url.params["resultsPerPage"] == "1" and "nginx:1.18.0" in req.url.params["cpeName"]


def test_intel_timeout_bad_json_and_disconnect():
    async def run():
        for handler in (lambda r: httpx.Response(200, text="invalid"), lambda r: httpx.Response(200, json={"error": 1})):
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                assert await component_intel.test_connection("eol", base_url="http://127.0.0.1", client=client) == "unreachable"
        async def slow(request):
            await asyncio.sleep(1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(slow)) as client:
            assert await component_intel.test_connection("eol", base_url="http://127.0.0.1", timeout=0.01, client=client) == "unreachable"
    asyncio.run(run())


def test_intel_api_serve_key_binding_and_audit(tmp_path, monkeypatch):
    import wscan.monitor as monitor_mod
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    calls, audit = [], []
    srv._audit = lambda *args: audit.append(args)
    async def probe(service, **kwargs):
        calls.append((service, kwargs))
        return "success"
    monkeypatch.setattr(component_intel, "test_connection", probe)
    api = "/api/v1/settings/server/test/"
    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        assert client.post(api + "nvd").status_code == 409
        assert calls == []
        srv.server_configured = {}
        srv._update_settings(lambda d: d.update(server={"nvd_api_key": "secret-probe-only", "nvd_api_key_destination": "https://services.nvd.nist.gov"}))
        assert client.post(api + "nvd", json={"base_url": "https://ignored.invalid", "component": "private"}).json() == {"result": "success", "key_withheld": False}
        assert calls[-1][1]["api_key"] == "secret-probe-only" and calls[-1][1]["timeout"] == 3
        srv._update_settings(lambda d: d["server"].update({"component_intel.nvd_base_url": "http://127.0.0.1:9"}))
        assert client.post(api + "nvd").json()["key_withheld"]
        assert calls[-1][1]["api_key"] == ""
        assert client.post(api + "other").status_code == 400
        assert "secret-probe-only" not in str(audit)
    # 監査画面でも固定の service / result は読める。
    assert audit and all(sanitize_audit_detail(action, detail) == (detail, False) for action, _ip, detail in audit)


def test_intel_api_single_flight_and_security(tmp_path, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    import wscan.monitor as monitor_mod
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    srv = MonitorServer(port=0)
    srv.server_configured = {}
    entered = threading.Event()
    calls = []
    async def probe(service, **kwargs):
        calls.append(service)
        entered.set()
        await asyncio.sleep(0.2)
        return "success"
    monkeypatch.setattr(component_intel, "test_connection", probe)
    api = "/api/v1/settings/server/test/"
    with TestClient(srv.app, base_url="http://127.0.0.1") as client:
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(client.post, api + "eol")
            assert entered.wait(2)
            assert client.post(api + "nvd").status_code == 409
            assert first.result(timeout=2).json()["result"] == "success"
        assert calls == ["eol"]
        assert client.post(api + "osv", headers={"Origin": "https://untrusted.invalid"}).status_code == 403
        assert client.post(api + "osv", headers={"Host": "untrusted.invalid"}).status_code == 403
        srv.auth_token = "test-only-auth"
        assert client.post(api + "osv").status_code == 401
        assert calls == ["eol"]


def test_unspecified_retry_bucket_excludes_configured_failures():
    call = SimpleNamespace(max_retries=2, retry_limits={"rate_limit": 5})
    assert llm_client.retry_allowed(call, 503, 2, {"rate_limit": 2})
    assert not llm_client.retry_allowed(call, 503, 4, {"rate_limit": 2, "": 2})
    assert llm_client.retryable_for(call, 501) is False
    call.retry_limits["server_error"] = 1
    assert llm_client.retryable_for(call, 501)


def test_agent_image_estimate_and_nonsticky_rejection():
    pytest.importorskip("browser_use")
    from browser_use.llm.messages import UserMessage, ContentPartTextParam, ContentPartImageParam, ImageURL
    from wscan.agent_llm_budget import input_parts, IMAGE_INPUT_TOKENS
    from pydantic import BaseModel
    class Output(BaseModel):
        text: str
    sent = []
    class Model:
        async def ainvoke(self, *args, **kwargs):
            sent.append(args)
            return "ok"
    spec = llm_gate.spec_for("ollama", ollama_url="http://127.0.0.1:11434")
    call = SimpleNamespace(input_limit=1000, max_output=0, capabilities={})
    model = llm_gate.guard_model(Model(), spec, role="agent", policy=llm_privacy.build_policy("local_only", False, ()), context_call=call)
    small = [UserMessage(content="hello")]
    image = [UserMessage(content=[ContentPartTextParam(text="page"), ContentPartImageParam(image_url=ImageURL(url="data:image/png;base64,AAAA"))])]
    async def run():
        await model.ainvoke(small, output_format=Output, session_id="demo")
        with pytest.raises(llm_gate.LLMDenied):
            await model.ainvoke([UserMessage(content="x" * 10000)])
        await model.ainvoke(small)
        call.input_limit = 100000
        await model.ainvoke(image)
        text, count = input_parts((image,), {}, strict=True)
        assert count == 1
        call.input_limit = (len(text) + 3) // 4 + IMAGE_INPUT_TOKENS - 1
        with pytest.raises(llm_gate.LLMDenied):
            await model.ainvoke(image)
        call.input_limit = 100000
        call.capabilities = {"context_window": {"state": "supported", "value": 100}}
        with pytest.raises(llm_gate.LLMDenied):
            await model.ainvoke(image)
        assert len(sent) == 3
    async def bounded():
        await asyncio.wait_for(run(), 5)
    asyncio.run(bounded())


@pytest.mark.parametrize('service,data', [('eol', []), ('eol', [1, 2]), ('eol', [{'cycle': '3'}]), ('osv', {'message': 'error'}), ('osv', {'vulns': {}})])
def test_intel_rejects_wrong_success_shapes(service, data):
    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json=data))) as client:
            assert await component_intel.test_connection(service, base_url='http://127.0.0.1', client=client) == 'unreachable'
    asyncio.run(run())



def test_stream_unspecified_bucket_can_retry_after_rate_limits():
    pg = generator(max_retries=2, retry_limits={"rate_limit": 5})
    owner = SimpleNamespace()
    events = iter([429, 429, 503, 200])
    seen = []
    async def invoke(*args):
        code = next(events)
        seen.append(code)
        owner._last_call_bad_status = code if code != 200 else None
        owner._last_call_retry_after = 0
        return "ok" if code == 200 else None
    result = asyncio.run(llm_client.run_stream_attempts(pg, owner, "x", invoke=invoke, purpose="test", role="payload", max_tokens=1))
    assert result[0] == "ok" and seen == [429, 429, 503, 200]


def test_stream_overall_timeout_counts_as_connection_error():
    pg = generator(max_retries=0, retry_limits={"connection_error": 2})
    owner = SimpleNamespace()
    attempts = []
    async def invoke(*_args):
        attempts.append(1)
        owner._last_call_timeout = True
        owner._last_call_exception = asyncio.TimeoutError()
        owner._last_call_retry_after = 0
    asyncio.run(llm_client.run_stream_attempts(pg, owner, "x", invoke=invoke, purpose="test", role="payload", max_tokens=1))
    assert len(attempts) == 3


class _CutStream(httpx.AsyncByteStream):
    async def __aiter__(self):
        raise httpx.RemoteProtocolError("cut")
        yield b""


@pytest.mark.parametrize("body,max_retries,connection_error,sends", [
    # 200 の応答形式の異常は合計回数で数え、接続失敗の回数には入れない。
    ("malformed", 3, 0, 4), ("malformed", 0, 3, 1),
    # 200 の後の接続切断は接続失敗として数える。
    ("cut", 0, 3, 4), ("cut", 3, 0, 1),
])
def test_stream_failure_after_200_uses_the_matching_count(monkeypatch, body, max_retries, connection_error, sends):
    from wscan.adaptive_payload import AdaptivePayloadEngine
    sent = []
    async def reply(self, request):
        sent.append(request)
        assert len(sent) <= 12, "retry did not terminate"
        if body == "cut":
            return httpx.Response(200, stream=_CutStream())
        return httpx.Response(200, content=b"data: []\n\n")
    async def sleep(_delay):
        pass
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", reply)
    monkeypatch.setattr(llm_client.asyncio, "sleep", sleep)
    pg = generator(max_retries=max_retries, retry_limits={"connection_error": connection_error})
    engine = AdaptivePayloadEngine(pg)
    asyncio.run(llm_client.run_stream_attempts(
        pg, engine, "public text", purpose="mutate_payload", role="adaptive", max_tokens=1,
        invoke=lambda _dropped, _mct: engine._stream_openai("public text")))
    assert len(sent) == sends
