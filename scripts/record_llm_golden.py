"""LLM への送信内容を採取して ``tests/golden/llm/<provider>/<operation>.json`` と比べる。

httpx の transport を差し替え、組み上がった要求（宛先・ヘッダ・本文）を記録して固定の応答を返す。
ソケットは開かないので、固定 URL の provider（claude / gemini）も外部へ送らずに採取できる。
event hook は transport より手前で動くため、送信境界の検査は本番と同じに通る。

使い方::

    python scripts/record_llm_golden.py            # 比較
    python scripts/record_llm_golden.py --write    # 記録し直す
    python scripts/record_llm_golden.py --root DIR --write   # 別の checkout の実装から記録する

``agent_model`` / ``agent_capability`` は browser-use と openai が必要で、無ければ飛ばす。
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qsl, urlencode

import httpx

try:  # anthropic 1.x の送信
    import httpx2
except ImportError:
    httpx2 = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN = os.path.join(ROOT, "tests", "golden", "llm")
# 固定値（transport を差し替えるので接続しない）。
OPENAI_BASE = "http://127.0.0.1:1/v1"
OLLAMA_URL = "http://127.0.0.1:1"
_ENV = {
    "OPENAI_API_KEY": "sk-dummy-openai",
    "ANTHROPIC_API_KEY": "sk-dummy-claude",
    "GEMINI_API_KEY": "dummy-gemini",
}
_UNSET = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
    "WSCAN_LLM_API_KEY", "WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN", "OLLAMA_API_KEY", "OPENAI_ORG_ID", "OPENAI_PROJECT_ID",
)
_POLICY = {"llm_send_policy": "external_explicit", "allow_external_llm": True}


# ── 模擬の応答と記録 ──────────────────────────────────────────────────────


def _reply(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    try:
        body = json.loads(request.content or b"{}")
    except ValueError:
        body = {}
    text = '["x"]'
    if path.endswith("/chat/completions"):
        if body.get("stream"):
            event = {"choices": [{"index": 0, "delta": {"content": text}}]}
            return httpx.Response(200, text=f"data: {json.dumps(event)}\n\ndata: [DONE]\n\n",
                                  headers={"content-type": "text/event-stream"})
        return httpx.Response(200, json={
            "id": "c", "object": "chat.completion", "created": 0, "model": "m",
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})
    if path.endswith("/api/generate"):
        return httpx.Response(200, json={"response": text, "done": True})
    if path.endswith("/api/chat"):
        return httpx.Response(200, json={
            "model": "m", "created_at": "2000-01-01T00:00:00Z", "done": True,
            "message": {"role": "assistant", "content": text}})
    if path.endswith("/api/tags"):
        return httpx.Response(200, json={"models": [{"name": "llama3:latest"}]})
    if path.endswith("/api/show"):
        return httpx.Response(200, json={"capabilities": ["completion"]})
    if path.endswith(":generateContent"):
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": text}]}}]})
    if path.endswith("/v1/messages"):
        return httpx.Response(200, json={
            "id": "msg_1", "type": "message", "role": "assistant", "model": "m",
            "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
            "usage": {"input_tokens": 1, "output_tokens": 1}})
    return httpx.Response(200, json={"data": [{"id": "m"}]})


def _normalize(request: httpx.Request) -> dict:
    url = str(request.url)
    if request.url.query:
        query = [(k, "<redacted>" if k == "key" else v)
                 for k, v in parse_qsl(request.url.query.decode())]
        url = url.split("?")[0] + "?" + urlencode(query, safe="<>")
    headers = {}
    for name, value in sorted((k.lower(), v) for k, v in request.headers.items()):
        if name in ("content-length", "accept-encoding"):  # 本文と導入ライブラリで決まる
            continue
        if name == "user-agent":
            value = value.split("/")[0]
        if name.startswith("x-stainless-") and name not in (
                "x-stainless-retry-count", "x-stainless-timeout", "x-stainless-read-timeout"):
            value = "<sdk>"
        headers[name] = value
    body = request.content.decode("utf-8", "replace")
    with contextlib.suppress(ValueError):
        body = json.dumps(json.loads(body), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return {"method": request.method, "url": url, "headers": headers, "body": body}


@contextlib.contextmanager
def recording():
    """外へ出る httpx の送信をすべて記録に置き換える（TestClient の transport は対象外）。"""
    requests: list[dict] = []

    async def handle_async(_self, request):
        await request.aread()
        requests.append(_normalize(request))
        return _reply(request)

    def handle(_self, request):
        request.read()
        requests.append(_normalize(request))
        return _reply(request)

    def httpx2_response(response):  # _reply は httpx の応答を返すので詰め替える
        return httpx2.Response(response.status_code, headers=list(response.headers.multi_items()),
                               content=response.content)

    async def handle_async2(_self, request):
        return httpx2_response(await handle_async(_self, request))

    def handle2(_self, request):
        return httpx2_response(handle(_self, request))

    patches = [(httpx.AsyncHTTPTransport, "handle_async_request", handle_async),
               (httpx.HTTPTransport, "handle_request", handle)]
    if httpx2:
        patches += [(httpx2.AsyncHTTPTransport, "handle_async_request", handle_async2),
                    (httpx2.HTTPTransport, "handle_request", handle2)]
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as state, \
            mock.patch.dict(os.environ, {**_ENV, "WSCAN_STATE_DIR": state}):
        for transport, name, replacement in patches:
            stack.enter_context(mock.patch.object(transport, name, replacement))
        for name in _UNSET:
            os.environ.pop(name, None)
        yield requests


# ── 経路ごとの呼び出し ────────────────────────────────────────────────────


def _pg(provider: str):
    from wscan.payload_gen import PayloadGenerator

    pg = PayloadGenerator(
        provider=provider, openai_base_url=OPENAI_BASE, ollama_url=OLLAMA_URL,
        claude_model="claude-test", **_POLICY)
    pg.wave_errors = []
    return pg


async def _complete(provider):
    from wscan import llm_client

    return await llm_client.complete_text(_pg(provider), "hello", caller="golden")


async def _planner(provider):
    from wscan.attack_planner import AttackPlanner

    plan = await AttackPlanner(_pg(provider), ["xss"])._llm_plan(
        "http://target.test/s", "<html><title>Shop</title></html>",
        [{"inputs": [{"name": "q", "type": "text"}]}], ["q"])
    return type(plan).__name__


async def _mutate(provider):
    from wscan.adaptive_payload import AdaptivePayloadEngine

    return await AdaptivePayloadEngine(_pg(provider)).mutate_payload(
        "xss", ["<script>alert(1)</script>"], field_name="q", url="http://target.test/")


async def _auto_config(provider):
    from wscan import auto_config

    return await auto_config._call_llm(_pg(provider), "login page at /login")


async def _availability(provider):
    return await _pg(provider)._check_llm_available()


async def _cli_models(provider):
    import main

    args = SimpleNamespace(
        llm="ollama", ollama_url=OLLAMA_URL, ollama_model=None, model=None,
        llm_send_policy="local_only", allow_external_llm=False, allowed_llm_endpoints=None)
    await main._resolve_ollama_model(args, SimpleNamespace(print=lambda *a, **k: None))
    return args.ollama_model


def _settings_probe(route):
    async def run(provider):
        from fastapi.testclient import TestClient
        from wscan.monitor import MonitorServer

        server = MonitorServer(port=0, auth_token="")
        server.default_scan_cfg = {**_POLICY, "openai_base_url": OPENAI_BASE}
        body = {"provider": provider, "ollama_url": OLLAMA_URL, "openai_base_url": OPENAI_BASE}
        with mock.patch("wscan.url_scope.LOCAL_HOST_NAMES", frozenset({"testserver"})):
            response = await asyncio.to_thread(
                TestClient(server.app).post, f"/api/v1/settings/llm/{route}", json=body)
        return response.json()

    return run


async def _agent_preflight(provider):
    from wscan import llm_privacy
    from wscan.llm_agent_browser import _agent_llm_problem

    return await _agent_llm_problem(
        provider, OPENAI_BASE, OLLAMA_URL, _ENV.get(f"{'ANTHROPIC' if provider == 'claude' else 'OPENAI'}_API_KEY"),
        llm_privacy.build_policy("external_explicit", True, None), 5.0)


async def _agent_model(provider):
    from browser_use.llm.messages import UserMessage
    from wscan.llm_agent_browser import _build_llm

    llm = _build_llm(provider, "m", OLLAMA_URL, base_url=OPENAI_BASE, timeout=5.0, **_POLICY)
    result = await llm.ainvoke([UserMessage(content="hello")])
    return str(result.completion)


class _Captured(Exception):
    """能力確認の直後で Agent の実行を打ち切る。"""


async def _agent_capability(provider):
    from wscan import llm_agent_browser

    scanner = llm_agent_browser.AgentBrowserScanner(
        target_url="http://target.test/", llm_provider="ollama", llm_model="llama3",
        ollama_url=OLLAMA_URL)

    def stop(*_args, **_kwargs):
        raise _Captured

    async def ready(self, *args, **kwargs):
        return None

    with mock.patch.object(llm_agent_browser, "decide_agent_vision", stop), \
            mock.patch.object(llm_agent_browser.AgentBrowserScanner, "_select_llm_connection", ready), \
            mock.patch.object(llm_agent_browser.AgentBrowserScanner, "_select_skills", ready), \
            mock.patch.object(llm_agent_browser.AgentBrowserScanner, "_open_experience_memory",
                              lambda self: None):
        with contextlib.suppress(_Captured):
            await scanner.run()
    return "captured"


_ALL = ("openai", "ollama", "claude", "gemini")
# (操作名, 呼び出し, 対象 provider, 追加で要るモジュール)
_OPERATIONS = (
    ("complete", _complete, _ALL, ()),
    ("planner", _planner, _ALL, ()),
    ("mutate", _mutate, _ALL, ()),
    ("auto_config", _auto_config, _ALL, ()),
    ("availability", _availability, ("ollama",), ()),
    ("cli_models", _cli_models, ("ollama",), ()),
    ("settings_test", _settings_probe("test"), ("openai", "ollama"), ()),
    ("settings_models", _settings_probe("models"), ("openai", "ollama"), ()),
    ("agent_preflight", _agent_preflight, ("openai", "ollama", "claude"), ()),
    ("agent_model", _agent_model, ("openai", "ollama", "claude"), ("browser_use", "openai")),
    ("agent_capability", _agent_capability, ("ollama",), ("browser_use",)),
)
CASES = {
    f"{provider}/{name}": (run, provider, needs)
    for name, run, providers, needs in _OPERATIONS for provider in providers
}


def missing_modules(case: str) -> list[str]:
    return [m for m in CASES[case][2] if importlib.util.find_spec(m) is None]


def capture(case: str) -> list[dict]:
    """1 経路を実行し、送った要求の一覧を返す。"""
    run, provider, _needs = CASES[case]

    async def once():
        await run(provider)

    with recording() as requests, contextlib.redirect_stdout(io.StringIO()):
        asyncio.run(once())
    return requests


def golden_path(case: str) -> str:
    return os.path.join(GOLDEN, f"{case}.json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="golden を書き直す")
    parser.add_argument("--root", default=ROOT, help="採取する実装の checkout")
    args = parser.parse_args(argv)
    sys.path.insert(0, os.path.abspath(args.root))
    import wscan

    print(f"採取元: {os.path.dirname(wscan.__file__)}")
    failed = 0
    for case in CASES:
        if missing_modules(case):
            print(f"skip {case}: {', '.join(missing_modules(case))} が無い")
            continue
        requests = capture(case)
        path = golden_path(case)
        if args.write:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as out:
                json.dump(requests, out, ensure_ascii=False, indent=1)
                out.write("\n")
            print(f"wrote {case}: {len(requests)} 件")
            continue
        with open(path, encoding="utf-8") as expected:
            same = json.load(expected) == requests
        failed += not same
        print(f"{'ok  ' if same else 'DIFF'} {case}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
