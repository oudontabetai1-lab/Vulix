"""4 provider のパラメータ写像・400 外し 1 回・Retry-After・逐次 429/529 再試行を 127.0.0.1:0 実模擬サーバーで検証。

ThreadingHTTPServer を立てるため必須 CI 選択から除外し、ローカル・夜間実行で回す。
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import wscan.monitor as monitor_mod
from tests.test_llm_roles_and_models import _saved_conn
from wscan import llm_cache, llm_client, llm_profiles
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.payload_gen import PayloadGenerator

pytestmark = pytest.mark.usefixtures("loopback_only")


@contextlib.contextmanager
def _loopback_server(responder):
    received: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except ValueError:
                body = raw.decode("utf-8", "replace")
            rec = {"method": self.command, "path": self.path, "headers": dict(self.headers.items()), "body": body}
            received.append(rec)
            status, hdrs, out = responder(rec, len(received))
            data = out if isinstance(out, bytes) else (json.dumps(out).encode("utf-8") if isinstance(out, dict) else str(out).encode("utf-8"))
            self.send_response(status)
            self.send_header("Content-Type", hdrs.get("Content-Type", "application/json"))
            for k, v in hdrs.items():
                if k.lower() != "content-type":
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_POST = _handle
        do_GET = _handle

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", received
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _saved(cid: str, provider: str, base_url: str, model: str, *, allow: list[str], max_output: int | None = None):
    auths = {"ollama": {"type": "none", "header": ""}, "claude": {"type": "header", "header": "x-api-key"},
             "gemini": {"type": "header", "header": "x-goog-api-key"}}
    return _saved_conn(cid, provider, base_url, model, allow=allow, max_output=max_output,
                       auth=auths.get(provider, {"type": "bearer", "header": ""}),
                       api_key="" if provider == "ollama" else "sk-dummy-loopback-key-1234")


@pytest.mark.parametrize("provider,path_suffix,allow,reply_fn", [
    ("openai_compatible", "/v1", ["POST /chat/completions"],
     lambda: {"choices": [{"message": {"content": "ok-oai"}}]}),
    ("claude", "", ["POST /v1/messages"],
     lambda: {"id": "m1", "type": "message", "role": "assistant", "model": "claude-m",
              "content": [{"type": "text", "text": "ok-claude"}], "stop_reason": "end_turn"}),
    ("gemini", "", ["POST /v1beta/models/{model}:generateContent"],
     lambda: {"candidates": [{"content": {"parts": [{"text": "ok-gem"}]}}]}),
    ("ollama", "", ["POST /api/generate"],
     lambda: {"response": "ok-oll", "done": True}),
])
def test_all_4_providers_parameter_mapping_and_no_unsupported_reasoning_effort(
    monkeypatch, tmp_path: Path, provider, path_suffix, allow, reply_fn,
):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    llm_cache.update_model_capabilities("p1", 1, "m-test", {
        "max_output_tokens": {"state": "supported", "source": "user", "value": 250},
    }, path=tmp_path / llm_cache.CACHE_FILENAME)

    with _loopback_server(lambda _rec, _n: (200, {}, reply_fn())) as (base, received):
        saved = {
            "connections": [_saved("p1", provider, base + path_suffix, "m-test", allow=allow, max_output=300)],
            "revisions": {"p1": 1},
            "role_connections": {"payload": "p1"},
            "params": {"payload": {"temperature": 0.15, "max_output": 280, "reasoning_effort": "high"}},
            "roles_revision": 1,
        }
        pg = PayloadGenerator(
            provider="none",
            saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False),
            llm_send_policy="external_explicit",
            allow_external_llm=True,
        )
        with pg.use_role("payload"):
            # 明示 400 / role 280 / conn 300 / cap 250 → min = 250
            out = asyncio.run(llm_client.complete_text(pg, "hello", max_tokens=400))
        assert out and out.startswith("ok-")
        assert len(received) == 1
        body = received[0]["body"]
        if provider == "openai_compatible":
            assert body["temperature"] == 0.15
            assert body["max_completion_tokens"] == 250 and "max_tokens" not in body
            assert body["reasoning_effort"] == "high"
        elif provider == "claude":
            assert body["temperature"] == 0.15
            assert body["max_tokens"] == 250
            assert "reasoning_effort" not in body
        elif provider == "gemini":
            assert body["generationConfig"] == {"maxOutputTokens": 250, "temperature": 0.15}
            assert "reasoning_effort" not in json.dumps(body)
        else:
            assert body["options"] == {"temperature": 0.15, "num_predict": 250}
            assert "reasoning_effort" not in json.dumps(body)


def test_loopback_400_drop_once_claude_retry_after_and_streaming_429(monkeypatch, tmp_path: Path):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    sleeps: list[float] = []

    async def fast_sleep(sec):
        sleeps.append(float(sec))

    monkeypatch.setattr(llm_client.asyncio, "sleep", fast_sleep)

    # 1. OpenAI 400 temperature 非対応 → 外して 1 回だけ送り直す
    def resp_temp(rec, _n):
        if "temperature" in rec["body"]:
            return 400, {}, {"error": {"message": "Unsupported parameter: 'temperature' is not supported", "param": "temperature"}}
        return 200, {}, {"choices": [{"message": {"content": "ok-after-drop"}}]}

    with _loopback_server(resp_temp) as (base, received):
        saved = {"connections": [_saved("o1", "openai_compatible", base + "/v1", "o3-mini", allow=["POST /chat/completions"])],
                 "revisions": {"o1": 1}, "role_connections": {"payload": "o1"}, "roles_revision": 1}
        pg = PayloadGenerator(provider="none", saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False), llm_send_policy="local_only")
        with pg.use_role("payload"):
            assert asyncio.run(llm_client.complete_text(pg, "hi")) == "ok-after-drop"
        assert len(received) == 2
        assert "temperature" in received[0]["body"] and "temperature" not in received[1]["body"]
        assert "max_completion_tokens" in received[0]["body"]

    # 2. Claude 429 Retry-After（実ループバック）
    def resp_claude(_rec, n):
        if n == 1:
            return 429, {"Retry-After": "1"}, {"type": "error", "error": {"type": "rate_limit_error", "message": "slow"}}
        return 200, {}, {"id": "m2", "type": "message", "role": "assistant", "model": "claude-m",
                         "content": [{"type": "text", "text": "ok-claude-ra"}], "stop_reason": "end_turn"}

    with _loopback_server(resp_claude) as (base, received):
        sleeps.clear()
        saved = {"connections": [_saved("c1", "claude", base, "claude-m", allow=["POST /v1/messages"])],
                 "revisions": {"c1": 1}, "role_connections": {"report": "c1"}, "roles_revision": 1}
        pg = PayloadGenerator(
            provider="none",
            saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False),
            llm_send_policy="external_explicit",
            allow_external_llm=True,
        )
        with pg.use_role("report"):
            assert asyncio.run(llm_client.complete_text(pg, "hi")) == "ok-claude-ra"
        assert len(received) == 2 and sleeps == [1.0]

    # 3. planner / mutate の逐次表示 429 再試行（実ループバック）
    def resp_stream(_rec, n):
        if n == 1:
            return 429, {"Retry-After": "1"}, {"error": {"message": "rate limit"}}
        ev = {"choices": [{"delta": {"content": '{"page_purpose":"search","fields":[{"name":"q","priority_checks":["xss"]}]}'}}]}
        return 200, {"Content-Type": "text/event-stream"}, f"data: {json.dumps(ev)}\n\ndata: [DONE]\n\n"

    with _loopback_server(resp_stream) as (base, received):
        sleeps.clear()
        pg = PayloadGenerator(provider="openai_compatible", openai_base_url=base + "/v1", llm_max_retries=2)
        pg.openai_api_key = "sk-dummy"
        plan = asyncio.run(AttackPlanner(pg, ["xss"]).analyze_page("http://127.0.0.1/", "<title>t</title>", [], ["q"]))
        assert plan.planned_by == "llm" and len(received) == 2 and sleeps == [1.0]

    def resp_mut(_rec, n):
        if n == 1:
            return 529, {"Retry-After": "1"}, {"error": {"message": "overloaded"}}
        ev = {"choices": [{"delta": {"content": "<payloads>\n<svg/onload=alert(1)>\n</payloads>"}}]}
        return 200, {"Content-Type": "text/event-stream"}, f"data: {json.dumps(ev)}\n\ndata: [DONE]\n\n"

    with _loopback_server(resp_mut) as (base, received):
        sleeps.clear()
        pg = PayloadGenerator(provider="openai_compatible", openai_base_url=base + "/v1", llm_max_retries=2)
        pg.openai_api_key = "sk-dummy"
        muts = asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<seed>"], field_name="q", url="http://127.0.0.1/"))
        assert muts == ["<svg/onload=alert(1)>"] and len(received) == 2 and sleeps == [1.0]
