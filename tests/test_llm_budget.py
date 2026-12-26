"""LLM の予算・レート・使用量（実時間も外部通信も使わない）。

宛先は transport を差し替えた模擬で、時計は進めた分だけ進む。
"""
import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest

from tests.test_llm_fallback_resume import FIELD, URL, Scanner
from tests.test_llm_roles_and_models import _patch_transport, _saved_conn
from wscan import llm_budget, llm_client, llm_gate, llm_profiles, llm_settings
from wscan.adaptive_payload import AdaptivePayloadEngine
from wscan.attack_planner import AttackPlanner
from wscan.checkpoint import CheckpointState, load_checkpoint
from wscan.engine import ScanEngine
from wscan.llm_budget import ScanBudget, ScanBudgetState
from wscan.payload_gen import PayloadGenerator

BASE = "http://127.0.0.1:18099"
DEFAULT = llm_budget.DEFAULT_MAX_OUTPUT_TOKENS
PROVIDERS = ["openai", "ollama", "claude", "gemini"]
_OPS = {"openai": ["POST /chat/completions"], "ollama": ["POST /api/generate"],
        "claude": ["POST /v1/messages"], "gemini": ["POST /v1beta/models/{model}:generateContent"]}


@pytest.fixture(autouse=True)
def clock(monkeypatch, tmp_path):
    """使用量はプロセスで共有するので毎回空にし、待ちは時計を進めるだけにする。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for name in ("WSCAN_LLM_BUDGET_TOKENS", "WSCAN_LLM_BUDGET_COST_USD"):
        monkeypatch.delenv(name, raising=False)
    llm_budget._CONNECTIONS.clear()
    now = SimpleNamespace(value=1000.0, slept=0.0)

    async def sleep(seconds):
        now.value += seconds
        now.slept += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(llm_budget, "_clock", lambda: now.value)
    monkeypatch.setattr(llm_budget, "_sleep", sleep)
    yield now
    llm_budget._CONNECTIONS.clear()


def reply(provider, text="ok", usage=(10, 5), *, stream=False):
    """provider ごとの応答。``usage=None`` は usage を返さないサーバー。"""
    sent, received = usage or (None, None)
    if provider == "openai":
        counts = {"usage": {"prompt_tokens": sent, "completion_tokens": received}} if usage else {}
        if stream:
            chunks = [{"choices": [{"delta": {"content": text}}], "usage": None}]
            chunks += [{"choices": [], **counts}] if usage else []
            body = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            return httpx.Response(200, content=body.encode())
        return httpx.Response(200, json={"choices": [{"message": {"content": text}}], **counts})
    if provider == "ollama":
        data = {"response": text, "done": True}
        if usage:
            data.update(prompt_eval_count=sent, eval_count=received)
        return httpx.Response(200, content=(json.dumps(data) + "\n").encode())
    if provider == "claude":
        data = {"id": "m1", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn",
                "content": [{"type": "text", "text": text}],
                "usage": {"input_tokens": sent or 0, "output_tokens": received or 0}}
        return httpx.Response(200, json=data)
    data = {"candidates": [{"content": {"parts": [{"text": text}]}}]}
    if usage:
        data["usageMetadata"] = {"promptTokenCount": sent, "candidatesTokenCount": received - 2,
                                 "thoughtsTokenCount": 2}
    return httpx.Response(200, json=data)


@pytest.fixture
def server(monkeypatch):
    """``server.handler`` を差し替えて応答を決め、``server.sent`` に届いた要求が残る。"""
    state = SimpleNamespace(sent=[], handler=None)

    def handle(request):
        body = json.loads(request.content or b"{}")
        state.sent.append(SimpleNamespace(url=str(request.url), body=body))
        return state.handler(request)

    _patch_transport(monkeypatch, handle)
    return state


def saved_pg(provider="openai", limits=None, *, extra=(), retries=0, **top):
    """上限つきの保存接続を使う PayloadGenerator。"""
    def conn(cid, prov, lim):
        auth = {"ollama": {"type": "none", "header": ""}, "claude": {"type": "header", "header": "x-api-key"},
                "gemini": {"type": "header", "header": "x-goog-api-key"}}
        base = BASE + "/v1" if prov == "openai" else BASE
        data = _saved_conn(cid, "openai_compatible" if prov == "openai" else prov, base, "m", allow=_OPS[prov],
                           auth=auth.get(prov, {"type": "bearer", "header": ""}),
                           api_key="" if prov == "ollama" else "sk-dummy-budget-key-1234")
        return {**data, "max_retries": retries, **(lim or {})}

    conns = [conn("main", provider, limits), *[conn(*item) for item in extra]]
    roles = ("planner", "payload", "adaptive", "report")
    saved = {"connections": conns, "revisions": {c["id"]: 1 for c in conns},
             "role_connections": {role: "main" for role in roles},
             "fallback_connections": [c["id"] for c in conns[1:]], "roles_revision": 1, **top}
    pg = PayloadGenerator(
        provider="none", saved_llm=llm_profiles.SavedLLM(saved, False, {}, explicit_default=False),
        llm_send_policy="external_explicit", allow_external_llm=True, llm_max_retries=retries,
    )
    pg.wave_errors = []
    return pg


async def ask(pg, role="payload", **kwargs):
    with pg.use_role(role):
        return await llm_client.complete_text(pg, "hello", return_status=True, **kwargs)


def ledger(cid="main"):
    return llm_budget.connection_ledger(cid)


def totals(cid="main"):
    usage = ledger(cid).usage
    return usage.requests, usage.input_tokens, usage.output_tokens


# ── 何も設定していない利用者 ────────────────────────────────────────────


def test_unlimited_requests_are_sent_as_before(server):
    server.handler = lambda _r: reply("openai", stream=True)
    pg = saved_pg()
    seeds = ["<a>"]
    asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", seeds, field_name="q", url=URL))
    assert server.sent and "stream_options" not in server.sent[0].body
    assert not llm_budget._CONNECTIONS
    assert "llm_usage" not in CheckpointState().to_dict()


# ── usage と精算（4 provider × 一括 / 逐次） ───────────────────────────


@pytest.mark.parametrize("stream", [False, True], ids=["once", "stream"])
@pytest.mark.parametrize("provider", PROVIDERS)
def test_every_provider_settles_measured_usage(server, provider, stream):
    server.handler = lambda _r: reply(provider, "<svg>", stream=stream)
    pg = saved_pg(provider, {"budget": {"tokens": 10**6}})
    pg.scan_budget_state = ScanBudgetState(ScanBudget(tokens=10**6))
    if stream:
        asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<a>"], field_name="q", url=URL))
        if provider == "openai":
            assert server.sent[0].body["stream_options"] == {"include_usage": True}
    else:
        assert asyncio.run(ask(pg))[1] == "ok"
    assert len(server.sent) == 1
    assert totals() == (1, 10, 5) and not ledger().active
    assert pg.scan_budget_state.ledger.usage.total_tokens == 15 and not pg.scan_budget_state.ledger.active


@pytest.mark.parametrize("provider", PROVIDERS)
def test_missing_usage_is_settled_with_the_estimate(server, provider):
    server.handler = lambda _r: reply(provider, usage=None)
    pg = saved_pg(provider, {"budget": {"tokens": 10**6}})
    assert asyncio.run(ask(pg, max_tokens=100))[1] == "ok"
    requests, sent, received = totals()
    assert requests == 1
    if provider == "claude":  # SDK は usage が必須。実測の 0 は見積りで置き換えない。
        assert (sent, received) == (0, 0)
    else:
        assert sent >= len("hello") and received == 100


@pytest.mark.parametrize("case, retries, sends, counted", [
    ("server_error_then_ok", 1, 2, 2),
    ("truncated", 0, 1, 1),        # 送った後に切れた: 見積りで確定
    ("connect_error", 0, 1, 0),    # 送れていない: 解放
    ("stream_options_refused", 0, 2, 2),
    ("stream_429", 1, 2, 2),
])
def test_one_reservation_per_send(server, case, retries, sends, counted):
    calls = []

    def handler(request):
        calls.append(request)
        first = len(calls) == 1
        if case == "truncated":
            raise httpx.ReadError("cut", request=request)
        if case == "connect_error":
            raise httpx.ConnectError("refused", request=request)
        if case == "server_error_then_ok" and first:
            return httpx.Response(500, json={"error": "x"})
        if case == "stream_options_refused" and first:
            return httpx.Response(400, json={"error": {"message": "Unknown parameter: stream_options"}})
        if case == "stream_429" and first:
            return httpx.Response(429, headers={"Retry-After": "0"}, json={"error": "slow"})
        return reply("openai", "<svg>", stream=case.startswith("stream"))

    server.handler = handler
    pg = saved_pg("openai", {"budget": {"tokens": 10**6}}, retries=retries)
    if case.startswith("stream"):
        asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<a>"], field_name="q", url=URL))
    else:
        asyncio.run(ask(pg))
    assert len(calls) == sends
    assert ledger().usage.requests == counted and not ledger().active
    if case == "stream_options_refused":
        assert "stream_options" not in server.sent[1].body


@pytest.mark.parametrize("stream", [False, True], ids=["once", "stream"])
def test_connect_failure_releases_the_reservation_in_streaming_paths(server, stream):
    def handler(request):
        raise httpx.ConnectTimeout("no route", request=request)

    server.handler = handler
    pg = saved_pg("ollama", {"budget": {"tokens": 10**6}})
    if stream:
        asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<a>"], field_name="q", url=URL))
    else:
        asyncio.run(ask(pg))
    assert totals() == (0, 0, 0) and not ledger().active


def test_cancel_after_sending_settles_the_estimate(monkeypatch):
    async def scenario():
        started = asyncio.Event()

        async def hang(_self, request):
            started.set()
            await asyncio.Event().wait()

        monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", hang)
        pg = saved_pg("openai", {"budget": {"tokens": 10**6}})
        task = asyncio.create_task(ask(pg, max_tokens=50))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    assert ledger().usage.requests == 1 and ledger().usage.output_tokens == 50 and not ledger().active


def test_planner_stream_is_reserved_once(server):
    server.handler = lambda _r: reply("ollama", "[]", stream=True)
    pg = saved_pg("ollama", {"rpm": 10})
    asyncio.run(AttackPlanner(pg, ["xss"])._llm_plan(URL, "<form></form>", [{"inputs": [dict(FIELD)]}], []))
    assert len(server.sent) == 1 and totals() == (1, 10, 5) and not ledger().active


@pytest.mark.parametrize("path", ["planner", "mutate"])
@pytest.mark.parametrize("status, body", [(429, ""), (400, "Unrecognized request argument: stream_options")])
def test_a_resend_stopped_by_the_budget_keeps_the_audit_of_the_first_send(server, path, status, body):
    def handler(_request):
        ledger().usage = ledger().usage.with_delta(input_tokens=10**9)  # 送り直す分は残っていない
        return httpx.Response(status, text=body, headers={"Retry-After": "0"})

    server.handler = handler
    pg = saved_pg("openai", {"budget": {"tokens": 10**6}}, retries=2)
    calls = []
    pg.request_logger = SimpleNamespace(log_llm_call=lambda **kwargs: calls.append(kwargs))
    if path == "planner":
        asyncio.run(AttackPlanner(pg, ["xss"])._llm_plan(URL, "<form></form>", [{"inputs": [dict(FIELD)]}], []))
    else:
        asyncio.run(AdaptivePayloadEngine(pg).mutate_payload("xss", ["<a>"], field_name="q", url=URL))
    assert len(server.sent) == 1 and [call["status"] for call in calls] == ["budget"]
    assert ledger().usage.requests == 1 and not ledger().active
    role = "planner" if path == "planner" else "adaptive"
    assert f"llm_budget:connection:{role}" in pg.wave_errors
    assert not any(str(line).startswith("llm_unavailable") for line in pg.wave_errors)


def test_send_without_a_reservation_is_refused(server):
    """上限があるのに予約の無い送信は、送信境界で止まる。"""
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 10})

    async def raw_send():
        with pg.use_role("payload"), llm_gate.bind_pg(pg, purpose="test", provider="openai") as bound:
            async with llm_gate.async_client() as client:
                with pytest.raises(llm_gate.LLMDenied):
                    await client.post(f"{BASE}/v1/chat/completions", json={})
        return bound.denied

    assert asyncio.run(raw_send()) == "budget"
    assert not server.sent


def test_one_ticket_allows_one_send(server):
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 10})

    async def twice():
        with pg.use_role("payload"), llm_gate.bind_pg(pg, purpose="test", provider="openai"):
            call = SimpleNamespace(max_output=10)
            async with llm_budget.reserve_for(pg, call, "x"), llm_gate.async_client() as client:
                await client.post(f"{BASE}/v1/chat/completions", json={})
                with pytest.raises(llm_gate.LLMDenied):
                    await client.post(f"{BASE}/v1/chat/completions", json={})

    asyncio.run(twice())
    assert len(server.sent) == 1 and ledger().usage.requests == 1


# ── 上限（並行でも超えない） ───────────────────────────────────────────


@pytest.mark.parametrize("limit", ["tokens", "cost", "concurrency"])
def test_parallel_calls_stay_within_the_limit(monkeypatch, limit):
    peak = SimpleNamespace(now=0, most=0, sent=0)

    async def slow(_self, request):
        peak.now += 1
        peak.sent += 1
        peak.most = max(peak.most, peak.now)
        await asyncio.sleep(0.01)
        peak.now -= 1
        return reply("openai", usage=None)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", slow)
    one = len("hello") + 100  # 予約 1 件分の見積り
    limits = {"tokens": {"budget": {"tokens": 3 * one}},
              "cost": {"budget": {"cost_usd": 3 * one / 1000}, "price": {"input": 1, "output": 1}},
              "concurrency": {"rpm": 100, "concurrency": 2}}[limit]
    pg = saved_pg("openai", limits)

    async def run():
        return [status for _text, status in await asyncio.gather(*(ask(pg, max_tokens=100) for _ in range(10)))]

    statuses = asyncio.run(run())
    if limit == "concurrency":
        assert peak.most == 2 and statuses.count("ok") == 10
    else:
        assert peak.sent == 3 and statuses.count("ok") == 3 and statuses.count("budget") == 7
        assert ledger().usage.total_tokens == 3 * one
    assert not ledger().active


# ── レート待ち ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("provider", ["openai", "claude"])
def test_small_rpm_without_fallback_waits_and_sends_everything(server, clock, provider):
    times = []

    def handler(_request):
        times.append(clock.value)
        return reply(provider)

    server.handler = handler
    pg = saved_pg(provider, {"rpm": 1})
    waits = []
    pg.on_rate_wait = waits.append

    async def run():
        return [(await ask(pg))[1] for _ in range(4)]

    assert asyncio.run(run()) == ["ok"] * 4
    assert len(times) == 4 and all(b - a >= 60 for a, b in zip(times, times[1:]))
    assert waits and pg._llm_available is not False


def test_parallel_callers_share_the_rate_window(server, clock):
    times = []
    server.handler = lambda _r: (times.append(clock.value), reply("openai"))[1]
    pg = saved_pg("openai", {"rpm": 2})

    async def run():
        return await asyncio.gather(*(ask(pg) for _ in range(6)))

    assert [status for _t, status in asyncio.run(run())] == ["ok"] * 6
    for start in times:
        assert len([t for t in times if start <= t < start + 60]) <= 2


def test_rate_limited_connection_switches_to_the_fallback_without_waiting(server, clock):
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 1}, extra=[("spare", "openai", None)])

    async def run():
        return [(await ask(pg))[1] for _ in range(3)]

    assert asyncio.run(run()) == ["ok"] * 3
    assert clock.slept == 0 and ledger().usage.requests == 1


def test_when_every_candidate_is_rate_limited_the_earliest_one_is_awaited(server, clock):
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 1}, extra=[("spare", "openai", {"rpm": 1})], on_llm_exhausted="stop")
    pg.on_llm_exhausted_hook = AsyncMock()

    async def run():
        first = (await ask(pg))[1]
        clock.value += 30          # main が先に空く
        second = (await ask(pg))[1]  # spare
        third = (await ask(pg))[1]
        return first, second, third

    assert asyncio.run(run()) == ("ok",) * 3
    assert (ledger("main").usage.requests, ledger("spare").usage.requests) == (2, 1)
    assert clock.slept == pytest.approx(30, abs=1)
    pg.on_llm_exhausted_hook.assert_not_called()


def test_request_larger_than_tpm_is_budget_without_waiting(server, clock):
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"tpm": 50}, on_llm_exhausted="stop")
    pg.on_llm_exhausted_hook = AsyncMock()
    assert asyncio.run(ask(pg, max_tokens=100))[1] == "budget"
    assert clock.slept == 0 and not server.sent
    pg.on_llm_exhausted_hook.assert_not_called()


def test_abort_while_waiting_leaks_nothing(server, clock):
    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 1, "concurrency": 1})

    class Stop(BaseException):
        pass

    def check():
        if clock.slept >= 5:
            raise Stop()

    async def run():
        await ask(pg)
        pg.check_llm_abort = check
        with pytest.raises(Stop):
            await ask(pg)
        pg.check_llm_abort = None
        return (await ask(pg))[1]  # 枠も同時実行の席も残っていない

    assert asyncio.run(run()) == "ok"
    assert len(server.sent) == 2 and not ledger().active


def test_usage_survives_a_connection_edit(server):
    server.handler = lambda _r: reply("openai", usage=(900, 100))
    pg = saved_pg("openai", {"budget": {"tokens": 1000}})
    assert asyncio.run(ask(pg, max_tokens=10))[1] == "ok"
    edited = saved_pg("openai", {"budget": {"tokens": 1000}, "revision": 2})
    assert asyncio.run(ask(edited, max_tokens=10))[1] == "budget"
    assert len(server.sent) == 1


def test_dialogue_and_scan_share_the_connection_rate(server, clock):
    times = []
    server.handler = lambda _r: (times.append(clock.value), reply("openai"))[1]
    scan, chat = saved_pg("openai", {"rpm": 1}), saved_pg("openai", {"rpm": 1})

    async def run():
        await ask(scan)
        await ask(chat, role="report")

    asyncio.run(run())
    assert times[1] - times[0] >= 60


# ── 検査の予算 ─────────────────────────────────────────────────────────


def test_scan_budget_stops_llm_use_without_marking_it_unavailable(server):
    server.handler = lambda _r: reply("openai", usage=(10_000, 1))
    pg = saved_pg("openai", None, extra=[("spare", "openai", None)], on_llm_exhausted="pause")
    pg.scan_budget_state = ScanBudgetState(ScanBudget(tokens=10_000))
    pg.on_llm_exhausted_hook = AsyncMock()

    async def run():
        return [(await ask(pg, max_tokens=10))[1] for _ in range(2)]

    assert asyncio.run(run()) == ["ok", "budget"]
    assert len(server.sent) == 1  # 切り替え先にも送らない
    assert "llm_budget:scan:payload" in pg.wave_errors
    pg.on_llm_exhausted_hook.assert_awaited_once_with("pause", "payload", "scan_budget")
    assert pg._llm_available is not False and not pg._llm_unavailable_keys


def test_budget_layers_and_validation():
    assert llm_budget.resolve_scan_budget(
        {"tokens": None, "cost_usd": None}, {"tokens": "7"}, {"tokens": 9, "cost_usd": 2}, {"cost_usd": 3},
    ) == ScanBudget(7, 2.0)
    assert not llm_budget.resolve_scan_budget(None, {}, None)
    for bad in ({"tokens": 0}, {"cost_usd": -1}, {"tokens": "x"}, {"token": 1}, "100"):
        with pytest.raises(llm_budget.BudgetConfigError):
            llm_budget.resolve_scan_budget(bad)


def test_unfinished_reservation_is_saved_and_confirmed_on_resume():
    state = ScanBudgetState(ScanBudget(tokens=10**6))
    seen = []
    state.on_change = lambda: seen.append(state.snapshot())

    async def crash_after_send():
        async with llm_budget.reserve(None, state, provider="ollama", base_url=BASE, model="m",
                                      input_tokens=40, output_tokens=60) as ticket:
            assert ticket.consume("default")

    asyncio.run(crash_after_send())
    just_after_send = seen[0]  # 予約した直後に落ちた場合に残る内容
    assert just_after_send["pending"]["input_tokens"] == 40
    restored = ScanBudgetState(ScanBudget(tokens=10**6))
    saved = CheckpointState(llm_usage=just_after_send).to_dict()
    restored.restore(CheckpointState.from_dict(saved).llm_usage)
    assert restored.ledger.usage.total_tokens == 100 and restored.ledger.usage.requests == 1


# ── engine: 開始の拒否、未完の単位と --resume ──────────────────────────


def engine_for(out, **kwargs):
    return ScanEngine(
        URL, checks=["xss"], llm_provider="ollama", ollama_url=BASE, output_dir=out, open_report=False,
        enable_waf_detection=False, enable_ai_analysis=False, enable_payload_learning=False,
        enable_adaptive_payloads=False, llm_max_retries=0, **kwargs)


def ollama_conn(cid, base=BASE, **extra):
    return {"id": cid, "provider": "ollama", "base_url": base, "model": "m", **extra}


@pytest.mark.parametrize("connections, fallback, refused", [
    ([ollama_conn("default")], None, None),                                   # loopback の Ollama は 0
    ([ollama_conn("default", "http://10.0.0.9:11434")], None, "default"),     # 単価が分からない
    ([ollama_conn("default", "http://10.0.0.9:11434", price={"input": 0, "output": 0})], None, None),
    ([ollama_conn("default"), ollama_conn("far", "http://10.0.0.9:11434")],
     {"fallback_connections": ["far"]}, "far"),                               # 切り替え先も見る
])
def test_cost_budget_needs_every_price(tmp_path, connections, fallback, refused):
    kwargs = dict(llm_budget_cost_usd=1.0, llm_connections=connections, llm_fallback=fallback)
    if refused:
        with pytest.raises(llm_budget.BudgetConfigError, match=refused):
            engine_for(tmp_path, **kwargs)
    else:
        assert engine_for(tmp_path, **kwargs).payload_gen.scan_budget_state is not None


@pytest.mark.parametrize("extra", [["--no-monitor"], []], ids=["no-monitor", "monitor"])
def test_cli_explains_a_missing_price_without_a_traceback(tmp_path, extra):
    import os
    import socket
    import subprocess
    import sys

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = {**os.environ, "WSCAN_NO_AUTO_OPEN": "1", "WSCAN_STATE_DIR": str(tmp_path / "state"),
           "WSCAN_LLM_API_KEY": "dummy", "COLUMNS": "400"}
    root = Path(__file__).resolve().parents[1]
    done = subprocess.run(
        [sys.executable, str(root / "main.py"), "scan", "http://127.0.0.1:9/", "--checks", "xss",
         "--llm", "openai_compatible", "--llm-base-url", "http://127.0.0.1:9/v1",
         "--llm-budget-cost-usd", "1", "--output", str(tmp_path / "out"), "--port", str(port), *extra],
        cwd=root, env=env, capture_output=True, text=True, timeout=90)
    text = done.stdout + done.stderr
    assert done.returncode == 1, text
    assert text.count("単価（price）が設定されていない") == 1
    assert "Traceback" not in text and str(root / "wscan") not in text


def test_token_budget_alone_needs_no_price(tmp_path):
    engine = engine_for(tmp_path, llm_budget_tokens=10,
                        llm_connections=[ollama_conn("default", "http://10.0.0.9:11434")])
    assert engine.payload_gen.scan_budget_state.budget == ScanBudget(tokens=10)


def test_budget_stop_is_recovered_by_resume_with_a_higher_budget(server, tmp_path):
    server.handler = lambda _r: reply("ollama", '["<llm>"]', usage=(1_000_000, 1))

    def run(budget, resume):
        engine = engine_for(tmp_path, llm_budget_tokens=budget, resume_dir=str(tmp_path) if resume else "")
        engine._browser = SimpleNamespace(
            dialog_total=0, get_page_source=AsyncMock(return_value="<html></html>"),
            network=SimpleNamespace(status_counts={}))
        engine.scanners = {"xss": Scanner(engine)}
        engine._init_checkpoint()
        engine.controller._active = True

        async def both():
            for name in ("q", "r"):
                await engine._scan_field(URL, 0, {**FIELD, "name": name})

        def generations():
            return sum(request.url.endswith("/api/generate") for request in server.sent)

        before = generations()
        asyncio.run(both())
        return engine, generations() - before

    first, sends = run(1_000_000, resume=False)
    assert sends == 1
    saved = load_checkpoint(tmp_path)
    assert len(saved.completed_units) == 1 and saved.llm_usage["input_tokens"] == 1_000_000
    assert first.observability_summary()["budget_skipped"] == ["scan:payload"]
    # 同じ上限では何も送れず、持ち越した使用量が効いている
    assert run(1_000_000, resume=True)[1] == 0

    second, sends = run(10_000_000, resume=True)
    assert sends == 1 and len(load_checkpoint(tmp_path).completed_units) == 2
    assert load_checkpoint(tmp_path).llm_usage["input_tokens"] == 2_000_000
    assert "budget_skipped" not in second.observability_summary()


@pytest.mark.parametrize("fails", ["before_send", "after_send"])
def test_a_failed_save_never_spends_the_scan_budget_twice(server, tmp_path, monkeypatch, fails):
    from wscan import checkpoint

    server.handler = lambda _r: reply("ollama", usage=None)
    write = checkpoint.save_checkpoint

    def engine(**kwargs):
        built = engine_for(tmp_path, llm_budget_tokens=110, **kwargs)  # 1 回分（入力 5 + 出力 100）
        built._init_checkpoint()
        return built

    def broken(*args):
        if fails == "before_send" or server.sent:
            raise OSError("disk full")
        return write(*args)

    first = engine()
    monkeypatch.setattr(checkpoint, "save_checkpoint", broken)
    status = asyncio.run(ask(first.payload_gen, max_tokens=100))[1]
    monkeypatch.setattr(checkpoint, "save_checkpoint", write)
    saved = load_checkpoint(tmp_path).llm_usage
    if fails == "before_send":
        assert status == "budget" and not server.sent and not first.payload_gen.scan_budget_state.ledger.active
        assert "llm_budget:checkpoint_save:payload" in first.wave_errors
        assert saved["input_tokens"] == saved["pending"]["input_tokens"] == 0
        return
    assert status == "ok" and saved["pending"]["output_tokens"] == 100  # 見積りがディスクに残る
    resumed = engine(resume_dir=str(tmp_path))
    assert asyncio.run(ask(resumed.payload_gen, max_tokens=100))[1] == "budget" and len(server.sent) == 1


@pytest.mark.parametrize("persisted", [False, None])
def test_a_budget_without_a_checkpoint_still_sends(server, tmp_path, persisted):
    server.handler = lambda _r: reply("ollama")
    kwargs = {} if persisted is None else {"enable_checkpoint": persisted}  # None は初期化前
    engine = engine_for(tmp_path, llm_budget_tokens=100_000, **kwargs)
    assert asyncio.run(ask(engine.payload_gen))[1] == "ok" and len(server.sent) == 1


def test_a_request_over_tpm_is_explained_and_recovered_after_raising_tpm(server, tmp_path, capsys):
    from wscan.report import ReportGenerator

    server.handler = lambda _r: reply("ollama", '["<llm>"]')

    def run(tpm, resume):
        engine = engine_for(tmp_path, llm_connections=[ollama_conn("default", tpm=tpm)],
                            resume_dir=str(tmp_path) if resume else "")
        engine.monitor = SimpleNamespace(emit_status=AsyncMock(), emit_payload_test=AsyncMock())
        engine._browser = SimpleNamespace(
            dialog_total=0, get_page_source=AsyncMock(return_value="<html></html>"),
            network=SimpleNamespace(status_counts={}))
        engine.scanners = {"xss": Scanner(engine)}
        engine._init_checkpoint()
        engine.controller._active = True

        async def both():
            for name in ("q", "r"):
                await engine._scan_field(URL, 0, {**FIELD, "name": name})

        asyncio.run(both())
        return engine

    def generations():
        return sum(request.url.endswith("/api/generate") for request in server.sent)

    for resume in (False, True):  # 同じ tpm では再開しても進まず、毎回理由が出る
        engine = run(1, resume)
        assert not generations() and not load_checkpoint(tmp_path).completed_units
        assert bool(engine.scanners["xss"].sent) == (not resume)  # 既定は初回に送り、再開で送り直さない
        assert "llm_budget:connection_tpm:payload" in engine.wave_errors
        assert "tpm" in capsys.readouterr().out
        messages = [call.args[0] for call in engine.monitor.emit_status.call_args_list]
        assert sum("tpm を上げてください" in message for message in messages) == 1
        html = ReportGenerator(tmp_path)._build_observability_html(engine.observability_summary())
        assert "tpm を上げてから" in html
    run(10**6, True)
    assert generations() == 2 and len(load_checkpoint(tmp_path).completed_units) == 2


def test_rate_wait_is_not_charged_to_the_field_budget(tmp_path):
    from wscan import engine as engine_module

    engine = engine_for(tmp_path)
    token = engine_module._FIELD_ATTACK_DEADLINE.set(100.0)
    try:
        engine.payload_gen.on_rate_wait(45)
        assert engine_module._FIELD_ATTACK_DEADLINE.get() == 145.0
    finally:
        engine_module._FIELD_ATTACK_DEADLINE.reset(token)


def test_gemini_streaming_gets_a_cap_only_when_budgeted(server):
    from wscan.payload_gen import resolve_active_call_params

    plain, limited = saved_pg("gemini"), saved_pg("gemini", {"budget": {"tokens": 10**6}})
    with plain.use_role("planner"):
        assert not resolve_active_call_params(plain, stream=True, max_tokens=2000).role_max_output_set
    server.handler = lambda _r: reply("gemini", "[]")
    asyncio.run(AttackPlanner(limited, ["xss"])._llm_plan(URL, "<form></form>", [{"inputs": [dict(FIELD)]}], []))
    assert server.sent[-1].body["generationConfig"]["maxOutputTokens"] == llm_budget.DEFAULT_MAX_OUTPUT_TOKENS


def test_yaml_connection_with_an_invalid_limit_sends_nothing(server):
    server.handler = lambda _r: reply("ollama")
    pg = PayloadGenerator(provider="ollama", ollama_url=BASE, llm_max_retries=0,
                          llm_connections=[ollama_conn("default", rpm="lots")])
    pg.wave_errors = []
    assert asyncio.run(ask(pg))[1] == "budget" and not server.sent


def test_unconfigured_engine_keeps_its_artifacts(tmp_path):
    engine = engine_for(tmp_path)
    engine._init_checkpoint()
    assert engine.payload_gen.scan_budget_state is None
    assert "llm_usage" not in json.loads((tmp_path / "checkpoint.json").read_text(encoding="utf-8"))
    assert "budget_skipped" not in engine.observability_summary()


@pytest.mark.parametrize("spans, total", [
    ([(100, 101), (102, 103), (100.5, 102.5)], 3),  # 離れた 2 区間を後からまたぐ
    ([(102, 103), (100, 101), (99, 104)], 5),       # 後から全体を含む
    ([(100, 104), (101, 102), (104, 105)], 5),      # 含まれる・隣り合う
])
def test_overlapping_waits_are_counted_once(spans, total):
    from wscan import engine as engine_module

    waited = engine_module._WaitedTime()
    for span in spans:
        waited.add(*span)
    assert waited.total == total


def test_waits_in_child_tasks_move_the_field_gate_of_that_field_only(server, clock, tmp_path):
    from wscan import engine as engine_module

    server.handler = lambda _r: reply("openai")
    pg = saved_pg("openai", {"rpm": 1})
    engine = engine_for(tmp_path)
    pg.on_rate_wait = engine._on_llm_rate_wait
    base = time.monotonic()

    async def field(*children):
        engine_module._FIELD_ATTACK_DEADLINE.set(base)
        engine_module._FIELD_WAITED.set(engine_module._WaitedTime())
        await asyncio.gather(*children)
        return engine_module.field_deadline() - base

    async def in_thread():
        await asyncio.to_thread(engine.payload_gen.on_rate_wait, 45)

    async def scenario():
        await ask(pg)  # 枠を使い切る
        return await asyncio.gather(
            field(ask(pg)),                       # 子タスクで実際に 60 秒待つ
            field(),                              # 隣の欄には混ざらない
            field(in_thread(), in_thread()),      # 同時の待ちは 1 回だけ数える
        )

    waited, other, threaded = asyncio.run(scenario())
    assert 59 < waited < 62 and other == 0 and 45 <= threaded < 46


def test_scan_field_shares_its_time_budget_with_child_tasks(tmp_path):
    from wscan import engine as engine_module

    seen = []

    class Waits(Scanner):
        async def scan_injection_point(self, ip, field):
            engine_module._FIELD_ATTACK_DEADLINE.set(time.monotonic() - 1)  # 使い切った直後

            async def child():
                self.engine._on_llm_rate_wait(45)

            await asyncio.gather(child())
            seen.append(self._field_budget_gate())
            return []

    engine = engine_for(tmp_path)
    engine._browser = SimpleNamespace(
        dialog_total=0, get_page_source=AsyncMock(return_value="<html></html>"),
        network=SimpleNamespace(status_counts={}))
    engine.scanners = {"xss": Waits(engine)}
    engine._init_checkpoint()
    engine.controller._active = True
    asyncio.run(engine._scan_field(URL, 0, dict(FIELD)))
    assert seen == [False]


def test_a_pause_in_a_child_task_moves_the_field_gate(tmp_path):
    from wscan import engine as engine_module

    engine = engine_for(tmp_path)
    engine._llm_exhausted_seen = engine._llm_gate_open = True
    engine.controller = SimpleNamespace(
        paused=lambda: True, wait_if_paused_or_abort=lambda: asyncio.sleep(0.05))

    async def field():
        engine_module._FIELD_ATTACK_DEADLINE.set(100.0)
        engine_module._FIELD_WAITED.set(engine_module._WaitedTime())
        await asyncio.create_task(engine._on_llm_exhausted("pause", "payload", "rate"))
        return engine_module.field_deadline()

    assert asyncio.run(field()) >= 100.04


def triage_engine(connections, role_connections=None):
    from wscan.triage import TriageEngine, TriageReport

    engine = TriageEngine.__new__(TriageEngine)
    engine.llm_provider = "ollama"
    engine.ollama_model = engine.openai_model = engine.gemini_model = engine.claude_model = ""
    engine.ollama_url, engine.openai_base_url, engine.role_models = BASE, "", {}
    engine.llm_connections, engine.role_connections = connections, role_connections
    engine.target_url = URL
    engine.report = TriageReport(target_url=URL)
    return engine


FAR = "http://10.0.0.9:11434"


@pytest.mark.parametrize("connections, roles, sends, reason", [
    ([ollama_conn("default", price={"input": 1, "output": 1}, budget={"cost_usd": 100})], None, 1, ""),
    ([ollama_conn("default", FAR, budget={"cost_usd": 100})], None, 0, "単価"),
    ([ollama_conn("default", budget={"tokens": 5})], None, 0, "llm_budget:connection:triage"),
    ([ollama_conn("default"), ollama_conn("far", FAR, budget={"cost_usd": 1})], {"payload": "far"}, 1, ""),
], ids=["priced", "unpriced", "over-budget", "unpriced-but-unused"])
def test_triage_says_why_it_sent_nothing(server, connections, roles, sends, reason):
    server.handler = lambda _r: reply("ollama", "STRATEGY")
    engine = triage_engine(connections, roles)
    text = asyncio.run(engine._llm_analyse())
    sent = [request for request in server.sent if request.url.endswith("/api/generate")]
    assert len(sent) == sends and (text == "STRATEGY") == bool(sends)
    assert (engine.report.llm_bytes_sent > 0) == bool(sends)
    assert reason in engine.report.llm_error and bool(engine.report.llm_error) == bool(reason)
    assert ("llm_error" in engine.report.to_dict()) == bool(reason)


def test_report_lists_what_the_budget_skipped(tmp_path):
    from wscan.report import ReportGenerator

    html = ReportGenerator(tmp_path)._build_observability_html(
        {"total": 1, "by_category": {"llm_budget": 1}, "budget_skipped": ["scan:payload"]})
    assert "scan:payload" in html and "予算で未実施" in html


# ── 画面の API・対話の runtime・ほかの送信経路 ────────────────────────


def test_runtime_job_does_not_time_out_while_waiting_for_the_rate(monkeypatch, server):
    from wscan.llm_jobs import JobKind
    from wscan.llm_runtime import AnalysisJobSpec, LLMAnalysisRuntime

    monkeypatch.setattr(llm_budget, "_clock", __import__("time").monotonic)
    monkeypatch.setattr(llm_budget, "_sleep", asyncio.sleep)
    monkeypatch.setattr(llm_budget, "WINDOW_SECONDS", 0.4)
    server.handler = lambda _r: reply("ollama", '{"summary": "ok", "hypotheses": []}')
    pg = PayloadGenerator(provider="ollama", ollama_url=BASE, llm_max_retries=0,
                          llm_connections=[ollama_conn("default", rpm=1)])
    pg.wave_errors = []
    runtime = LLMAnalysisRuntime(pg)

    async def run():
        ids = [runtime.submit(AnalysisJobSpec(
            kind=JobKind.PAGE_SUMMARY, subject_id=f"page-{i}", subject_version="v1", prompt=f"page {i}",
            timeout_seconds=0.2, max_retries=0, deterministic_summary={"purpose": "x"})).job_id for i in range(2)]
        await runtime.drain()
        return [runtime.get_job_result(job_id).status for job_id in ids]

    assert asyncio.run(run()) == ["succeeded", "succeeded"]


def serve(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from wscan.monitor import MonitorServer

    srv = MonitorServer(port=0)
    srv.server_configured = {}
    srv.risk_baseline = {}
    return srv, TestClient(srv.app, base_url="http://127.0.0.1")


API = "/api/v1/settings/llm"
CONN = {"id": "c1", "provider": "openai_compatible", "base_url": BASE + "/v1", "model": "m",
        "allow_private": True, "api_key": "sk-dummy-budget-key-1234"}


def test_limits_api_saves_warns_and_checks_the_revision(monkeypatch, tmp_path):
    _srv, client = serve(monkeypatch, tmp_path)
    with client:
        saved = client.post(f"{API}/limits", json={"budget": {"tokens": 100}, "revision": 0}).json()
        assert saved == {"status": "ok", "budget": {"tokens": 100}, "revision": 1}
        assert client.get(API).json()["limits"] == {"budget": {"tokens": 100}, "revision": 1}
        stale = client.post(f"{API}/limits", json={"budget": None, "revision": 0})
        assert stale.status_code == 409
        for bad in ({}, {"budget": {"tokens": 0}}, {"budget": {"rpm": 1}}, {"budget": None, "extra": 1}):
            assert client.post(f"{API}/limits", json=bad).status_code == 400, bad
        # 引き上げ・解除は警告を返すだけで保存する。check は保存しない。
        check = client.post(f"{API}/limits", json={"budget": {"tokens": 200}, "check": True}).json()
        assert [w["key"] for w in check["warnings"]] == ["llm_budget"]
        lowered = client.post(f"{API}/limits", json={"budget": {"tokens": 50}}).json()
        assert "warnings" not in lowered and lowered["revision"] == 2
        removed = client.post(f"{API}/limits", json={"budget": None}).json()
        assert removed["budget"] == {} and [w["key"] for w in removed["warnings"]] == ["llm_budget"]


def test_connection_limits_are_saved_and_loosening_warns(monkeypatch, tmp_path):
    _srv, client = serve(monkeypatch, tmp_path)
    limits = {"rpm": 5, "tpm": 1000, "price": {"input": 0, "output": 0.5}, "budget": {"tokens": 10}}
    with client:
        created = client.post(f"{API}/connections", json={**CONN, **limits}).json()["connection"]
        assert {k: created[k] for k in limits} == {**limits, "price": {"input": 0.0, "output": 0.5}}
        # 指定しない更新は値を保つ。null は解除。
        kept = client.put(f"{API}/connections/c1", json={"revision": 1, "name": "n"}).json()["connection"]
        assert kept["budget"] == {"tokens": 10} and kept["rpm"] == 5
        loosened = client.put(f"{API}/connections/c1", json={"revision": 2, "rpm": None}).json()
        assert "rpm" not in loosened["connection"]
        assert [w["key"] for w in loosened["warnings"]] == ["llm_budget"]


def test_scan_request_raising_the_budget_warns(monkeypatch, tmp_path):
    srv, _client = serve(monkeypatch, tmp_path)
    srv._save_settings({"llm": {"budget": {"tokens": 100}}})
    keys = lambda config: [w["key"] for w in srv.scan_warnings(config, ())]
    assert keys({"llm_budget_tokens": 101}) == ["llm_budget"]
    assert keys({"llm_budget_tokens": 100}) == []
    assert keys({"llm_budget_cost_usd": 1}) == []  # 上限を足すだけ
    assert keys({}) == []


def test_saved_budget_reaches_the_engine_and_the_request_wins(tmp_path):
    saved = llm_profiles.SavedLLM({"budget": {"tokens": 100}}, False, {}, explicit_default=False)
    assert engine_for(tmp_path, saved_llm=saved).payload_gen.scan_budget_state.budget.tokens == 100
    for kwargs, expected in (({"llm_budget_yaml": {"tokens": 7}}, 7),
                             ({"llm_budget_yaml": {"tokens": 7}, "llm_budget_tokens": 9}, 9)):
        engine = engine_for(tmp_path, saved_llm=saved, **kwargs)
        assert engine.payload_gen.scan_budget_state.budget.tokens == expected


def test_infer_test_is_reserved_and_refused_over_the_budget(monkeypatch, tmp_path, server):
    server.handler = lambda _r: reply("openai", usage=(3, 1))
    _srv, client = serve(monkeypatch, tmp_path)
    with client:
        client.post(f"{API}/connections", json={**CONN, "budget": {"tokens": 30}})
        assert client.post(f"{API}/connections/c1/infer").json()["ok"] is True
        assert ledger("c1").usage.total_tokens == 4
        client.put(f"{API}/connections/c1", json={"revision": 1, "budget": {"tokens": 5}})
        refused = client.post(f"{API}/connections/c1/infer")
    assert (refused.status_code, refused.json()["reason"]) == (429, "budget")
    assert len(server.sent) == 1


def test_infer_tests_share_the_connection_slot(monkeypatch, tmp_path, server):
    peak = SimpleNamespace(now=0, value=0, calls=0)

    async def slow(_transport, request):
        await request.aread()
        peak.calls += 1
        peak.now += 1
        peak.value = max(peak.value, peak.now)
        try:
            if peak.calls % 3 == 0:  # 送信中の中止で枠が漏れない
                asyncio.current_task().cancel()
            await asyncio.sleep(0.005)
            return reply("openai")
        finally:
            peak.now -= 1

    async def take():
        slots = llm_gate.connection_semaphore("c1", 1, 1)  # 検査・対話が使う枠
        await slots.acquire()
        return slots

    _srv, client = serve(monkeypatch, tmp_path)
    with client, ThreadPoolExecutor(20) as pool:
        client.post(f"{API}/connections", json={**CONN, "concurrency": 1})
        monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", slow)

        def infer():
            try:
                return client.post(f"{API}/connections/c1/infer", json={"capabilities": ["streaming"]}).json()["ok"]
            except BaseException:
                return False

        slots = client.portal.call(take)
        futures = [pool.submit(infer) for _ in range(20)]
        time.sleep(0.2)
        assert peak.calls == 0
        client.portal.call(slots.release)
        done = [future.result(timeout=10) for future in futures]
        locked = slots.locked()
    assert peak.value == 1 and not locked and any(done) and not all(done)


@pytest.mark.parametrize("provider", PROVIDERS)
def test_auto_config_call_is_reserved(server, provider):
    from wscan.auto_config import _call_llm

    server.handler = lambda _r: reply(provider)
    pg = saved_pg(provider, {"budget": {"tokens": 10**6}})
    with pg.use_role("planner"):
        asyncio.run(_call_llm(pg, "describe"))
    assert len(server.sent) == 1 and totals() == (1, 10, 5) and not ledger().active
    if provider == "gemini":
        assert server.sent[0].body["generationConfig"]["maxOutputTokens"] == llm_budget.DEFAULT_MAX_OUTPUT_TOKENS


@pytest.mark.parametrize("settings, warned", [
    ({}, False),
    ({"budget": {"tokens": 1}}, True),
    ({"connections": [llm_settings.build_saved_connection({**CONN, "rpm": 1})]}, True),
])
def test_agent_start_warns_that_limits_do_not_apply(monkeypatch, tmp_path, capsys, settings, warned):
    import main

    monkeypatch.setitem(main._CFG, "llm_raw", {})
    monitor = SimpleNamespace(llm_yaml_cfg={}, emit_status=AsyncMock(),
                              _settings_path=lambda: tmp_path / "wscan_settings.json",
                              _load_settings=lambda: {"llm": settings})
    (tmp_path / "wscan_settings.json").write_text("{}", encoding="utf-8")
    asyncio.run(main._warn_agent_llm_limits(monitor, {}))
    assert monitor.emit_status.await_count == int(warned)
