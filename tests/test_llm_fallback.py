"""LLM 接続のフォールバック。127.0.0.1 の模擬サーバーだけを使い、外部へは何も送らない。

「外部」の宛先は ``llm.external.test`` を名前解決の差し替えで 127.0.0.1 へ向ける。送信判定は
ホスト名で外部と扱うので、もし送れば模擬サーバーに届き、件数で検出できる。
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from wscan import llm_client, llm_privacy, llm_runtime
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.context_chat import compute_advisor_status
from wscan.engine import ScanEngine, _adaptive_checkpoint_check
from wscan.intervention import AbortScan
from wscan.payload_gen import PayloadGenerator, agent_fallback_targets
from wscan.request_logger import RequestLogger

EXTERNAL_HOST = "llm.external.test"
PRIMARY_KEY = "sk-dummy-primary-key-1111"
FALLBACK_KEY = "sk-dummy-fallback-key-2222"


class MockLLM:
    """OpenAI 互換の模擬サーバー。``mode`` で応答を変え、受けた要求を記録する。"""

    def __init__(self, mode="ok", text='["from-mock"]'):
        self.mode, self.text, self.requests = mode, text, []
        self.completion = None
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _record(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode() if length else ""
                server.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                return body

            def _send(self, status, payload, content_type="application/json", headers=()):
                raw = payload.encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                for key, value in headers:
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                self._record()
                self._send(200 if server.mode == "ok" else int(server.mode), '{"data": []}')

            def do_POST(self):
                body = self._record()
                stream = '"stream":true' in body.replace(" ", "")
                if server.mode == "ok" and stream:
                    chunk = server.completion or {"choices": [{"delta": {"content": server.text}}]}
                    self._send(200, f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n", "text/event-stream")
                elif server.mode == "ok":
                    answer = {"choices": [{"message": {"content": server.text}}]}
                    self._send(200, json.dumps(server.completion or answer))
                elif server.mode in ("partial", "stall"):
                    # 途中まで送ってから、chunked の終端を送らずに切る（stall は応答を止めてから）。
                    self.protocol_version = "HTTP/1.1"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    data = b'data: {"choices":[{"delta":{"content":"PARTIAL"}}]}\n\n'
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                    self.wfile.flush()
                    if server.mode == "stall":
                        time.sleep(1.0)
                    self.close_connection = True
                elif server.mode == "content_filter":
                    self._send(400, '{"error": {"code": "content_filter", "message": "refused"}}')
                elif server.mode == "bad_request":
                    self._send(400, json.dumps(server.completion))
                elif server.mode == "redirect":
                    self._send(307, "", headers=[("Location", server.location)])
                else:
                    self._send(int(server.mode), '{"error": "mock"}')

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    @property
    def url(self):
        return f"http://127.0.0.1:{self.port}/v1"

    @property
    def external_url(self):
        return f"http://{EXTERNAL_HOST}:{self.port}/v1"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def mock(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
                 "WSCAN_LLM_API_KEY", "OPENAI_API_KEY", "WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL",
                 "ANTHROPIC_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PRIMARY_KEY_ENV", PRIMARY_KEY)
    monkeypatch.setenv("FALLBACK_KEY_ENV", FALLBACK_KEY)
    real = socket.getaddrinfo

    def resolve(host, *args, **kwargs):
        name = host.decode() if isinstance(host, bytes) else host
        return real("127.0.0.1" if name == EXTERNAL_HOST else host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(llm_client, "backoff_seconds", lambda *a, **k: 0.0)
    servers = []

    def make(mode="ok", text='["from-mock"]'):
        servers.append(MockLLM(mode, text))
        return servers[-1]

    yield make
    for server in servers:
        server.close()


def conn(cid, url, *, key_env="FALLBACK_KEY_ENV", model=None):
    data = {"id": cid, "provider": "openai_compatible", "base_url": url, "model": model or f"model-{cid}"}
    if key_env:
        data["api_key_env"] = key_env
    return data


def make_pg(primary_url, *fallbacks, role_fallbacks=None, action="continue", tmp_path=None, **kwargs):
    fallback = {"fallback_connections": [c["id"] for c in fallbacks], "on_llm_exhausted": action}
    if role_fallbacks is not None:
        fallback["role_fallbacks"] = role_fallbacks
    options = dict(
        provider="openai_compatible",
        llm_connections=[conn("default", primary_url, key_env="PRIMARY_KEY_ENV"), *fallbacks],
        llm_fallback=fallback,
        llm_max_retries=1,
        llm_timeout_seconds=5,
        llm_stream_timeout_seconds=5,
    )
    options.update(kwargs)
    pg = PayloadGenerator(**options)
    pg.wave_errors = []
    if tmp_path is not None:
        pg.request_logger = RequestLogger(tmp_path)
    return pg


def ask(pg, prompt="hello", role="payload"):
    async def run():
        with pg.use_role(role):
            return await llm_client.complete_text(pg, prompt, return_status=True)

    return asyncio.run(run())


def closed_port_url():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}/v1"


def fallback_notes(pg):
    return [e for e in pg.wave_errors if e.startswith("llm_fallback:")]


# ── 切り替える条件 ────────────────────────────────────────────────

@pytest.mark.parametrize("mode,reason", [("500", "transient"), ("401", "permanent"), ("refused", "transient")])
def test_failed_primary_switches_to_listed_connection(mock, tmp_path, mode, reason):
    backup = mock()
    primary = None if mode == "refused" else mock(mode)
    pg = make_pg(primary.url if primary else closed_port_url(), conn("backup", backup.url), tmp_path=tmp_path)

    assert ask(pg) == ('["from-mock"]', "ok")
    assert ask(pg)[1] == "ok"
    assert json.loads(backup.requests[0]["body"])["model"] == "model-backup"
    # 組ごとに 1 度だけ。恒久失敗の主接続を飛ばすだけの 2 回目も増えない。
    assert fallback_notes(pg) == [f"llm_fallback:default->backup:{reason}"]
    if primary:
        # 500 は接続ごとに再試行、401 は鍵が恒久不達になり 2 回目は送らない
        assert len(primary.requests) == (4 if mode == "500" else 1)

    log = (tmp_path / "llm_calls.jsonl").read_text()
    rows = [json.loads(line) for line in log.splitlines()]
    switched = [r for r in rows if r["connection_id"] == "backup"]
    assert switched and switched[0]["fallback_from"] == "default"
    assert switched[0]["fallback_reason"] == reason
    assert rows[0]["connection_id"] == "default" and "fallback_from" not in rows[0]
    assert PRIMARY_KEY not in log and FALLBACK_KEY not in log and "hello" not in log


def test_each_candidate_is_tried_once_and_transient_wins(mock):
    primary, first, second = mock("500"), mock("401"), mock("404")
    pg = make_pg(primary.url, conn("first", first.url), conn("second", second.url), llm_max_retries=0)

    assert ask(pg) == (None, "transient")
    assert [len(s.requests) for s in (primary, first, second)] == [1, 1, 1]
    assert fallback_notes(pg) == [
        "llm_fallback:default->first:transient", "llm_fallback:first->second:permanent",
    ]


def test_all_permanent_stays_permanent(mock):
    pg = make_pg(mock("404").url, conn("backup", mock("403").url))
    assert ask(pg) == (None, "permanent")


@pytest.mark.parametrize("mode,prompt", [("content_filter", "hello"), ("500", "bin\x00ary")])
def test_refused_or_unclassifiable_content_is_not_forwarded(mock, mode, prompt):
    primary, backup = mock(mode), mock()
    pg = make_pg(primary.url, conn("backup", backup.url))

    assert ask(pg, prompt) == (None, "blocked")
    assert backup.requests == [] and fallback_notes(pg) == []


def test_empty_answer_does_not_switch(mock):
    primary, backup = mock(text=""), mock()
    pg = make_pg(primary.url, conn("backup", backup.url))
    assert ask(pg) == (None, "empty")
    assert backup.requests == []


# ── 送信先の安全 ──────────────────────────────────────────────────

def test_local_only_sends_nothing_to_external_candidate(mock):
    primary, outside = mock("500"), mock()
    pg = make_pg(primary.url, conn("outside", outside.external_url))

    assert ask(pg)[1] == "transient"
    assert outside.requests == []


def test_allow_list_applies_to_each_candidate(mock):
    primary, other = mock("500"), mock()
    pg = make_pg(primary.url, conn("other", other.url), allowed_llm_endpoints=[primary.url])

    assert ask(pg)[1] == "transient"
    assert other.requests == []


def test_external_candidate_is_used_only_with_explicit_permission(mock):
    primary, outside = mock("500"), mock()
    pg = make_pg(primary.url, conn("outside", outside.external_url),
                 llm_send_policy="external_explicit", allow_external_llm=True)

    assert ask(pg)[1] == "ok"
    assert len(outside.requests) == 1


def test_policy_refused_primary_uses_local_candidate(mock):
    outside, local = mock(), mock()
    pg = make_pg(outside.external_url, conn("local", local.url))

    assert ask(pg)[1] == "ok"
    assert outside.requests == [] and len(local.requests) == 1
    assert "llm_fallback:default->local:external_blocked_local_only" in pg.wave_errors


def test_no_implicit_switch_from_environment_keys(mock, monkeypatch):
    primary = mock("500")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-dummy-other-provider")
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-other-provider")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-dummy-openai")
    pg = make_pg(primary.url)

    assert pg.fallback_targets("payload") == []
    assert ask(pg) == (None, "transient")
    assert len(primary.requests) == 2 and fallback_notes(pg) == []


def test_primary_key_never_reaches_candidate(mock):
    primary, backup = mock("500"), mock()
    pg = make_pg(primary.url, conn("backup", backup.url))

    assert ask(pg)[1] == "ok"
    assert primary.requests[0]["headers"]["Authorization"] == f"Bearer {PRIMARY_KEY}"
    assert backup.requests[0]["headers"]["Authorization"] == f"Bearer {FALLBACK_KEY}"
    assert PRIMARY_KEY not in json.dumps(backup.requests)


def test_default_env_key_shared_with_primary_is_not_sent_to_another_origin(mock, monkeypatch):
    primary, backup = mock("500"), mock()
    monkeypatch.setenv("WSCAN_LLM_API_KEY", PRIMARY_KEY)
    pg = make_pg(
        primary.url, conn("backup", backup.url, key_env=None),
        llm_connections=[conn("default", primary.url, key_env=None), conn("backup", backup.url, key_env=None)],
    )

    assert ask(pg)[1] == "transient"
    assert backup.requests == []


@pytest.mark.parametrize("default_provider", ["ollama", "openai_compatible"])
def test_implicit_env_key_stays_with_the_default_connection(mock, monkeypatch, default_provider):
    """役割の主接続が何でも、環境変数の既定キーは default 接続以外の宛先へ送らない。"""
    default_server, primary, backup = mock(), mock("500"), mock()
    monkeypatch.setenv("WSCAN_LLM_API_KEY", PRIMARY_KEY)
    default = (
        {"id": "default", "provider": "ollama", "base_url": default_server.url[:-3]}
        if default_provider == "ollama" else conn("default", default_server.url, key_env=None)
    )
    pg = make_pg(
        primary.url, conn("backup", backup.url, key_env=None), provider=default_provider,
        llm_connections=[default, conn("role-primary", primary.url), conn("backup", backup.url, key_env=None)],
        role_connections={"payload": "role-primary"},
    )

    assert ask(pg)[1] == "transient"
    assert backup.requests == []


def test_candidate_on_the_default_origin_reuses_the_default_key(mock, monkeypatch):
    server, primary = mock(), mock("500")
    monkeypatch.setenv("WSCAN_LLM_API_KEY", PRIMARY_KEY)
    pg = make_pg(
        primary.url, conn("sibling", server.url, key_env=None),
        llm_connections=[
            conn("default", server.url, key_env=None), conn("role-primary", primary.url),
            conn("sibling", server.url, key_env=None),
        ],
        role_connections={"payload": "role-primary"},
    )

    assert ask(pg)[1] == "ok"
    assert server.requests[0]["headers"]["Authorization"] == f"Bearer {PRIMARY_KEY}"


@pytest.mark.parametrize("choice", [
    {"message": {"content": None}, "finish_reason": "content_filter"},
    {"message": {"content": None, "refusal": "no"}, "finish_reason": "stop"},
])
def test_refusal_without_text_is_not_forwarded(mock, choice):
    primary, backup = mock(), mock()
    primary.completion = {"choices": [choice]}
    pg = make_pg(primary.url, conn("backup", backup.url))

    assert ask(pg) == (None, "blocked")
    assert len(primary.requests) == 1 and backup.requests == []


def test_same_server_and_model_with_another_key_is_tried_after_401(mock):
    """恒久失敗の鍵は API キーの違う接続を巻き込まない。"""
    server = mock("401")
    pg = make_pg(server.url, conn("other-key", server.url, model="model-default"))

    ask(pg)
    assert [r["headers"]["Authorization"] for r in server.requests] == [
        f"Bearer {PRIMARY_KEY}", f"Bearer {FALLBACK_KEY}",
    ]


def test_redirect_is_not_followed(mock):
    primary, outside = mock("redirect"), mock()
    primary.location = outside.external_url + "/chat/completions"
    pg = make_pg(primary.url)

    assert ask(pg)[1] != "ok"
    assert outside.requests == []


def test_anthropic_clients_do_not_follow_redirects(mock, monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-dummy")
    pg = PayloadGenerator(provider="claude")

    assert pg._get_anthropic_client()._client.follow_redirects is False
    assert pg._get_async_anthropic_client()._client.follow_redirects is False
    # SDK の既定（keepalive・接続数上限）を持つクライアントを使う。
    import anthropic

    assert isinstance(pg._get_anthropic_client()._client, anthropic.DefaultHttpxClient)
    assert isinstance(pg._get_async_anthropic_client()._client, anthropic.DefaultAsyncHttpxClient)


def test_minimization_restarts_from_original_prompt_for_every_candidate(mock, monkeypatch):
    primary, backup = mock("500"), mock()
    pg = make_pg(primary.url, conn("backup", backup.url))
    prompt = "Authorization: Bearer dummy-secret-token-abcdef123456"
    seen = []
    real = llm_privacy.prepare_llm_egress

    def spy(target, text, **kwargs):
        seen.append((target.active_connection_id(), text))
        return real(target, text, **kwargs)

    monkeypatch.setattr(llm_privacy, "prepare_llm_egress", spy)
    assert ask(pg, prompt)[1] == "ok"
    assert seen == [("default", prompt), ("backup", prompt)]
    assert "dummy-secret-token" not in json.dumps([primary.requests, backup.requests])


# ── 役割 ─────────────────────────────────────────────────────────

def test_empty_role_list_disables_switching_and_missing_key_inherits(mock):
    primary, backup = mock("500"), mock()
    pg = make_pg(primary.url, conn("backup", backup.url), role_fallbacks={"planner": []})

    assert ask(pg, role="planner") == (None, "transient")
    assert backup.requests == []
    assert ask(pg, role="report")[1] == "ok"


def test_concurrent_roles_do_not_share_the_switched_connection(mock):
    failing, healthy, backup = mock("500"), mock(), mock()
    pg = make_pg(
        failing.url, conn("healthy", healthy.url), conn("backup", backup.url),
        role_fallbacks={"planner": ["backup"]},
        role_connections={"payload": "healthy"},
    )

    async def one(role):
        with pg.use_role(role):
            return await llm_client.complete_text(pg, "hello", return_status=True)

    async def both():
        return await asyncio.gather(*(one(r) for r in ["planner", "payload"] * 3))

    assert {status for _, status in asyncio.run(both())} == {"ok"}
    assert {json.loads(r["body"])["model"] for r in healthy.requests} == {"model-healthy"}
    assert {json.loads(r["body"])["model"] for r in backup.requests} == {"model-backup"}
    assert len(healthy.requests) == 3 and len(backup.requests) == 3
    assert pg.active_connection_id() == "default"


# ── streaming 経路 ───────────────────────────────────────────────

def _plan(pg):
    planner = AttackPlanner(payload_gen=pg, enabled_checks=["xss"])
    forms = [{"inputs": [{"name": "q", "type": "text"}]}]
    return asyncio.run(planner._llm_plan("http://127.0.0.1/", "<html></html>", forms, [], None, None))


def _mutate(pg):
    return asyncio.run(AdaptivePayloadEngine(pg).mutate_payload(
        "xss", ["<seed>"], field_name="q", url="http://127.0.0.1/",
    ))


PLAN = '{"page_purpose": "search", "fields": [{"name": "q", "priority_checks": ["xss"]}]}'
STREAMS = {"planner": (_plan, PLAN), "mutate": (_mutate, "<svg onload=alert(1)>")}


@pytest.mark.parametrize("path", STREAMS)
@pytest.mark.parametrize("mode", ["500", "partial"])
def test_streaming_path_switches_and_discards_partial_output(mock, tmp_path, path, mode):
    run, text = STREAMS[path]
    primary, backup = mock(mode), mock(text=text)
    pg = make_pg(primary.url, conn("backup", backup.url), tmp_path=tmp_path)

    result = run(pg)

    assert result and "PARTIAL" not in str(result)
    assert len(primary.requests) == 1 and len(backup.requests) == 1
    assert backup.requests[0]["headers"]["Authorization"] == f"Bearer {FALLBACK_KEY}"
    assert fallback_notes(pg) == ["llm_fallback:default->backup:transient"]
    rows = [json.loads(x) for x in (tmp_path / "llm_calls.jsonl").read_text().splitlines()]
    assert rows[-1]["connection_id"] == "backup" and rows[-1]["fallback_from"] == "default"


@pytest.mark.parametrize("path", STREAMS)
def test_streaming_path_sends_nothing_to_blocked_candidate(mock, path):
    run, text = STREAMS[path]
    primary, outside = mock("500"), mock(text=text)
    pg = make_pg(primary.url, conn("outside", outside.external_url))

    run(pg)
    assert len(primary.requests) == 1 and outside.requests == []


@pytest.mark.parametrize("path", STREAMS)
def test_streaming_path_does_not_forward_refused_content(mock, path):
    run, text = STREAMS[path]
    primary, backup = mock("content_filter"), mock(text=text)
    pg = make_pg(primary.url, conn("backup", backup.url))

    run(pg)
    assert len(primary.requests) == 1 and backup.requests == []


# ── 事前判定を持つ呼び出し側 ─────────────────────────────────────

def test_availability_gate_considers_candidates(mock):
    backup = mock()
    pg = make_pg(closed_port_url(), conn("backup", backup.url), provider="ollama",
                 llm_connections=[
                     {"id": "default", "provider": "ollama", "base_url": closed_port_url()[:-3]},
                     conn("backup", backup.url),
                 ])

    async def check():
        with pg.use_role("payload"):
            return await pg._check_llm_available()

    assert asyncio.run(check()) is True
    assert ask(pg)[1] == "ok"
    assert len(backup.requests) == 1


def test_runtime_and_advisor_use_local_candidate(mock):
    outside, local = mock(), mock(text='{"answer": "fine"}')
    pg = make_pg(outside.external_url, conn("local", local.url))

    assert compute_advisor_status(pg)["state"] == "ready"

    async def run_job():
        runtime = llm_runtime.LLMAnalysisRuntime(pg=pg)
        submitted = runtime.submit_manual_question(question="what is this?", subject_id="s1")
        return await runtime.wait_for_job(submitted.job_id, timeout=10)

    record = asyncio.run(run_job())
    assert record.status == "succeeded", record.reason
    assert outside.requests == [] and len(local.requests) == 1


def test_switched_model_rate_limit_counts_reservations_made_later(mock):
    primary, backup = mock("500"), mock(text='{"summary": "x"}')
    record, first = primary.httpd.RequestHandlerClass.do_POST, []

    def slow_first(handler):
        if not first:
            first.append(True)
            time.sleep(1.0)  # 先に始まったジョブほど後で切り替える
        record(handler)

    primary.httpd.RequestHandlerClass.do_POST = slow_first
    pg = make_pg(primary.url, conn("backup", backup.url), llm_max_retries=0)
    config = llm_runtime.runtime_config_from_mapping({"runtime": {
        "max_requests_per_minute": 100, "max_concurrency": 4, "max_retries": 0,
        "model_budgets": {"model-backup": {"max_requests_per_minute": 1}},
    }})

    async def run_jobs():
        runtime = llm_runtime.LLMAnalysisRuntime(pg, config=config)
        await runtime.start()
        for index in range(2):
            runtime.submit(llm_runtime.AnalysisJobSpec(
                kind="manual_question", subject_id=f"s{index}", subject_version="1",
                prompt=f"q{index}", background=False,
            ))
            await asyncio.sleep(0.2)
        await runtime.drain(timeout=15)

    asyncio.run(run_jobs())
    assert len(backup.requests) == 1


# ── Agent（起動前の候補選択だけ） ────────────────────────────────

def _agent(tmp_path, primary_url, *fallbacks):
    from wscan.llm_agent_browser import AgentBrowserScanner

    cfg = {
        "llm_connections": list(fallbacks),
        "llm_fallback": {"fallback_connections": [c["id"] for c in fallbacks]},
    }
    return AgentBrowserScanner(
        target_url="http://127.0.0.1:1/",
        llm_provider="ollama", llm_model="primary-model", ollama_url=primary_url,
        llm_fallbacks=agent_fallback_targets(
            cfg, provider="ollama", model="primary-model", ollama_url=primary_url, base_url="",
        ),
    )


def test_agent_skips_blocked_candidate_and_selects_reachable_one(mock, tmp_path, monkeypatch):
    monkeypatch.setenv("WSCAN_LLM_API_KEY", PRIMARY_KEY)
    outside, local = mock(), mock()
    scanner = _agent(tmp_path, closed_port_url()[:-3],
                     conn("outside", outside.external_url), conn("local", local.url))

    asyncio.run(scanner._select_llm_connection())

    assert outside.requests == []
    assert (scanner.llm_provider, scanner.llm_model, scanner.llm_base_url) == ("openai", "model-local", local.url)
    assert scanner.llm_api_key == FALLBACK_KEY
    assert local.requests[0]["path"] == "/v1/models" and local.requests[0]["body"] == ""
    assert scanner.llm_connection_trace == {
        "connection_id": "local", "fallback_from": "agent-primary", "fallback_reason": "transient",
    }


def test_agent_keeps_primary_when_no_candidate_works(mock, tmp_path):
    primary_url = closed_port_url()[:-3]
    scanner = _agent(tmp_path, primary_url, conn("bad", mock("401").url))

    asyncio.run(scanner._select_llm_connection())
    assert (scanner.llm_provider, scanner.llm_model, scanner.ollama_url) == ("ollama", "primary-model", primary_url)


def test_agent_without_fallback_config_probes_nothing():
    assert agent_fallback_targets(
        {"llm_fallback": {}}, provider="ollama", model="m", ollama_url="http://127.0.0.1:1", base_url="",
    ) == []


# ── 候補が尽きたとき ─────────────────────────────────────────────

# pause / stop の 1 回だけの判断は engine 側。通知は毎回届き、呼び出しを止められる。
@pytest.mark.parametrize("action,calls", [("continue", 0), ("pause", 2), ("stop", 2)])
def test_exhaustion_is_reported_to_the_hook(mock, action, calls):
    pg = make_pg(mock("500").url, conn("backup", mock("500").url), action=action, llm_max_retries=0)
    seen = []

    async def hook(*args):
        seen.append(args)

    pg.on_llm_exhausted_hook = hook
    ask(pg)
    ask(pg)
    assert seen == [(action, "payload", "transient")] * calls


def test_agent_llm_clients_do_not_follow_redirects():
    pytest.importorskip("browser_use")
    from wscan.llm_agent_browser import _build_llm

    ollama = _build_llm("ollama", "m", "http://127.0.0.1:11434")
    assert ollama.get_client()._client.follow_redirects is False
    openai = _build_llm("openai", "m", "", base_url="http://127.0.0.1:1/v1", api_key_override="k")
    assert openai.http_client.follow_redirects is False


@pytest.mark.parametrize("path", STREAMS)
def test_streaming_path_discards_partial_output_when_every_candidate_fails(mock, path):
    run, _ = STREAMS[path]
    backup = mock("404")
    pg = make_pg(mock("stall").url, conn("backup", backup.url), llm_stream_timeout_seconds=0.3)

    run(pg)
    # 2 回目は恒久失敗の候補を飛ばすので、主接続の部分出力が最後の値になる。
    assert "PARTIAL" not in str(run(pg))
    assert len(backup.requests) == 1


# ── 内容拒否は別の宛先へ回さない ──────────────────────────────────

INVALID_PROMPT = {"error": {"code": "invalid_prompt", "message": "flagged as potentially violating our usage policy"}}


def test_invalid_prompt_is_not_forwarded_and_is_recorded_by_kind(mock):
    primary, backup = mock("bad_request"), mock()
    primary.completion = INVALID_PROMPT
    pg = make_pg(primary.url, conn("backup", backup.url))

    assert ask(pg) == (None, "blocked")
    assert ask(pg) == (None, "blocked")
    assert backup.requests == []
    assert pg.wave_errors == ["llm_content_refusal:payload"]


@pytest.mark.parametrize("path", STREAMS)
@pytest.mark.parametrize("choice", [
    {"delta": {}, "finish_reason": "content_filter"}, {"delta": {"refusal": "no"}},
])
def test_streaming_refusal_in_a_200_response_is_not_forwarded(mock, path, choice):
    run, text = STREAMS[path]
    primary, backup = mock(), mock(text=text)
    primary.completion = {"choices": [choice]}
    pg = make_pg(primary.url, conn("backup", backup.url))

    run(pg)
    assert len(primary.requests) == 1 and backup.requests == []
    assert [e for e in pg.wave_errors if e.startswith("llm_content_refusal:")]


class _RefusingClaude:
    def __init__(self):
        self.messages = self

    def create(self, **kwargs):
        response = SimpleNamespace(content=[], stop_reason="refusal")
        if not self.is_async:
            return response

        async def later():
            return response

        return later()


@pytest.mark.parametrize("path", ["complete", *STREAMS])
def test_claude_refusal_stop_reason_is_not_forwarded(mock, monkeypatch, path):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-dummy")
    backup = mock()
    pg = make_pg("http://unused.invalid", conn("backup", backup.url), provider="claude",
                 llm_connections=[{"id": "default", "provider": "claude"}, conn("backup", backup.url)],
                 llm_send_policy="external_explicit", allow_external_llm=True)
    client = _RefusingClaude()
    client.is_async = path != "complete"
    monkeypatch.setattr(pg, "_get_anthropic_client", lambda: client)
    monkeypatch.setattr(pg, "_get_async_anthropic_client", lambda: client)

    if path == "complete":
        assert ask(pg) == (None, "blocked")
    else:
        STREAMS[path][0](pg)
    assert backup.requests == []
    assert [e for e in pg.wave_errors if e.startswith("llm_content_refusal:")]


# ── 全滅・一部失敗の状態 ──────────────────────────────────────────

@pytest.mark.parametrize("mode", ["content_filter", "empty"])
def test_transient_primary_stays_transient_when_the_candidate_gives_nothing(mock, mode):
    primary, backup = mock("500"), mock("ok" if mode == "empty" else mode, text="")
    pg = make_pg(primary.url, conn("backup", backup.url))

    assert ask(pg) == (None, "transient")


def test_transient_wins_when_it_comes_after_a_permanent_failure(mock):
    pg = make_pg(mock("401").url, conn("backup", mock("500").url))

    assert ask(pg) == (None, "transient")


def test_connection_known_to_be_unusable_is_not_tried_again(mock):
    primary, broken, healthy = mock("500"), mock("404"), mock()
    pg = make_pg(primary.url, conn("broken", broken.url), conn("healthy", healthy.url))

    ask(pg)
    ask(pg)
    assert len(broken.requests) == 1 and len(healthy.requests) == 2


def test_concurrent_streaming_calls_keep_their_own_failure_kind():
    async def run():
        engine = AdaptivePayloadEngine(None)
        first_wrote = asyncio.Event()

        async def first():
            llm_client.new_call_state()

            async def child():  # wait_for の子 task からの書き込みも親で読める
                engine._last_call_bad_status = 404

            await asyncio.create_task(child())
            first_wrote.set()
            await asyncio.sleep(0.02)
            return engine._last_call_bad_status

        async def second():
            await first_wrote.wait()
            llm_client.new_call_state()
            engine._last_call_bad_status = 500

        return (await asyncio.gather(first(), second()))[0]

    assert asyncio.run(run()) == 404


def test_prompt_chars_is_the_length_that_was_sent(mock, tmp_path, monkeypatch):
    real = llm_privacy.prepare_llm_egress
    monkeypatch.setattr(llm_privacy, "prepare_llm_egress", lambda *a, **k: dataclasses.replace(
        real(*a, **k), sanitized_prompt="short"))
    for run, text in STREAMS.values():
        pg = make_pg(mock(text=text).url, tmp_path=tmp_path)
        run(pg)
    rows = [json.loads(x) for x in (tmp_path / "llm_calls.jsonl").read_text().splitlines()]
    assert [r["prompt_chars"] for r in rows] == [5, 5]


# ── stop した欄の適応検査は resume で実行される ────────────────────

def test_stopped_adaptive_unit_is_not_recorded_as_done(mock, tmp_path):
    pg = make_pg(mock("401").url, conn("backup", mock("401").url), action="stop")
    engine = ScanEngine(
        "http://127.0.0.1/", checks=["xss"], llm_provider="none", output_dir=tmp_path,
        open_report=False, enable_waf_detection=False, enable_ai_analysis=False,
        enable_payload_learning=False,
    )
    engine._init_checkpoint()
    engine.payload_gen = pg
    engine.adaptive_engine = AdaptivePayloadEngine(pg)
    engine.adaptive_enabled = True
    pg.on_llm_exhausted_hook = engine._on_llm_exhausted
    engine.wave_errors = pg.wave_errors
    engine._llm_gate_open = True
    engine.controller._active = True

    async def source():
        return "<html></html>"

    engine.browser.get_page_source = source

    with pytest.raises(AbortScan):
        asyncio.run(engine._adaptive_attack_field(
            "http://127.0.0.1/", 0, {"name": "q"}, False, ["xss"], None,
        ))

    ip = engine._injection_point_for("http://127.0.0.1/", "q", 0, False, -1, {"name": "q"})
    assert not engine._checkpoint_is_done_ip(ip, _adaptive_checkpoint_check("xss"))


# ── 予算は試す接続ごとに確保する ──────────────────────────────────

@pytest.mark.parametrize("backup_budget,expected", [(1, 0), (1_000_000, 1)])
def test_runtime_budget_applies_to_the_candidate_model(mock, backup_budget, expected):
    primary, backup = mock("500"), mock(text='{"answer": "fine"}')
    pg = make_pg(primary.url, conn("backup", backup.url))
    config = llm_runtime.runtime_config_from_mapping(
        {"runtime": {"max_retries": 0, "model_budgets": {"model-backup": {"max_total_tokens": backup_budget}}}}
    )

    async def run_job():
        runtime = llm_runtime.LLMAnalysisRuntime(pg=pg, config=config)
        submitted = runtime.submit_manual_question(question="what is this?", subject_id="s1")
        record = await runtime.wait_for_job(submitted.job_id, timeout=10)
        return record, dict(runtime._active_reservations), runtime._model_usage

    record, active, usage = asyncio.run(run_job())
    assert not active and set(usage) == ({"model-backup"} if expected else set())
    assert len(backup.requests) == expected
    assert (record.status == "succeeded") is bool(expected)


def test_connection_that_failed_the_precheck_is_not_tried(mock):
    primary, unusable, healthy = mock("500"), mock(), mock()
    pg = make_pg(primary.url, conn("unusable", unusable.url), conn("healthy", healthy.url))
    with pg.use_role("payload"), pg.use_connection(pg.fallback_targets()[0]):
        pg._connection_available[pg._connection_cache_key()] = False

    assert ask(pg)[1] == "ok"
    assert unusable.requests == [] and len(healthy.requests) == 1
