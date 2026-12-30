"""実 browser-use と loopback provider による Agent 予算の回帰。"""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

pytest.importorskip("browser_use")
from browser_use.llm.messages import UserMessage
from wscan import llm_budget, llm_gate
from wscan.agent_llm_budget import (
    AgentBudget, AgentBudgetExhausted, IMAGE_INPUT_TOKENS, active_timeout,
    budget_agent_class, estimate_input,
)
from wscan.llm_agent_browser import AgentBrowserScanner, AgentScanResult, _build_llm
from wscan.llm_budget import ScanBudget, ScanBudgetState
from wscan.llm_profiles import LLMConnection

pytestmark = pytest.mark.usefixtures("loopback_only")


@pytest.fixture
def server(monkeypatch):
    state = SimpleNamespace(sent=[], fail=0, statuses=[], usage=True, delay=0, content="ok", provider="openai")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            import time
            state.sent.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            time.sleep(state.delay)
            status = state.statuses.pop(0) if state.statuses else (429 if state.fail else 200)
            state.fail = max(0, state.fail - 1)
            if status == 0:
                self.close_connection = True
                return
            if status >= 400:
                data = {"error": {"type": "rate_limit_error", "message": "busy"}}
            elif self.path.endswith("messages"):
                data = {"id": "m", "type": "message", "role": "assistant", "model": "m",
                        "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                        "usage": {"input_tokens": 10, "output_tokens": 5}}
            elif self.path.endswith("chat"):
                data = {"model": "m", "message": {"role": "assistant", "content": "ok"}, "done": True,
                        "prompt_eval_count": 10, "eval_count": 5}
            else:
                data = {"id": "m", "object": "chat.completion", "created": 1, "model": "m",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                                     "finish_reason": "stop"}]}
                data["choices"][0]["message"]["content"] = state.content
                if state.usage:
                    data["usage"] = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Retry-After", "0")
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def do_GET(self):
            body = b"<html><body><h1>Local test</h1></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    state.base = f"http://127.0.0.1:{httpd.server_port}"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", state.base)
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    llm_budget._CONNECTIONS.clear()
    yield state
    httpd.shutdown()
    httpd.server_close()
    thread.join()
    llm_budget._CONNECTIONS.clear()


def make(server, tokens=1000000, provider="openai", conn=None):
    scan = ScanBudgetState(ScanBudget(tokens=tokens)) if tokens is not None else None
    scanner = AgentBrowserScanner("http://127.0.0.1:9", llm_provider=provider, llm_model="m",
                                  ollama_url=server.base, llm_base_url=server.base,
                                  scan_budget_state=scan)
    owner = scanner._llm_budget
    if conn is not None:
        owner.connection = lambda: conn
    model = _build_llm(provider, "m", server.base, base_url=server.base,
                       llm_send_policy="external_explicit", allow_external_llm=True,
                       api_key_override="test-key", budget_owner=owner, max_retries=1)
    return scanner, owner, model


MESSAGES = [UserMessage(content="hello")]


@pytest.mark.asyncio
async def test_input_ceiling_covers_agent_helpers_and_library_retries(server, tmp_path, monkeypatch):
    from browser_use import Agent
    from wscan.llm_profiles import LLMConnection
    monkeypatch.setenv("ANONYMIZED_TELEMETRY", "false")
    conn = LLMConnection(id="limited", provider="openai", raw_provider="openai", base_url=server.base,
                         model="m", api_key_env="", input_limit=4)
    scanner, owner, model = make(server, tokens=None, conn=conn)
    agent = Agent(task="Public test", llm=model, use_vision=False, enable_signal_handler=False,
                  file_system_path=str(tmp_path / "files"), calculate_cost=False)
    compact = agent.settings.message_compaction.compaction_llm or agent.settings.page_extraction_llm or agent.llm
    for helper in (agent.llm, agent.settings.page_extraction_llm, agent.judge_llm, compact):
        assert helper is model
        for _ in range(2):
            with pytest.raises(llm_gate.LLMDenied, match="context_window_exceeded"):
                await helper.ainvoke([UserMessage(content="public text over the small limit")])
    assert server.sent == []
    assert scanner.llm_input_block_gaps == ["llm_denied:context_window_exceeded"]


@pytest.mark.asyncio
async def test_input_ceiling_unset_keeps_sdk_and_agent_total_retries(server):
    conn = LLMConnection(id="legacy", provider="openai", raw_provider="openai", base_url=server.base,
                         model="m", api_key_env="")
    _scanner, _owner, model = make(server, tokens=None, conn=conn)
    server.fail = 1
    await model.ainvoke(MESSAGES)
    assert len(server.sent) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["openai", "claude", "ollama"])
@pytest.mark.parametrize("kind,status", [("rate_limit", 429), ("server_error", 501)])
@pytest.mark.parametrize("limit", [0, 2])
async def test_agent_category_retries_settle_each_sdk_send(server, provider, kind, status, limit):
    conn = LLMConnection(id="limited", provider=provider, raw_provider=provider, base_url=server.base,
                         model="m", api_key_env="", retry_limits={kind: limit})
    scanner, owner, model = make(server, provider=provider, conn=conn)
    server.statuses = [status] * (limit + 1)
    snapshots = []
    scanner.scan_budget_state.on_change = lambda: snapshots.append(scanner.scan_budget_state.snapshot())
    with pytest.raises(Exception):
        await model.ainvoke(MESSAGES)
    assert len(server.sent) == limit + 1
    usage = scanner.scan_budget_state.snapshot()
    assert usage["requests"] == limit + 1 and usage["pending"]["requests"] == 0
    assert [row["pending"]["requests"] for row in snapshots] == [1, 0] * (limit + 1)
    assert not scanner.scan_budget_state.ledger.active


@pytest.mark.asyncio
async def test_saved_agent_category_retries_without_budget_owner(server):
    conn = LLMConnection(id="saved", provider="openai", raw_provider="openai_compatible", base_url=server.base,
                         model="m", api_key_env="", auth_type="none", allow_private=True,
                         allowed_ops=("POST /chat/completions",),
                         max_retries=0, retry_limits={"rate_limit": 1})
    model = _build_llm("openai_compatible", "m", server.base, saved_connection=conn,
                       secret_store=llm_gate.RuntimeSecretStore(), max_retries=0)
    server.fail = 1
    await model.ainvoke(MESSAGES)
    assert len(server.sent) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [0, 2])
async def test_agent_connection_retry_uses_actual_sdk_cause(server, limit):
    conn = LLMConnection(id="limited", provider="openai", raw_provider="openai", base_url=server.base,
                         model="m", api_key_env="", retry_limits={"connection_error": limit, "server_error": 0})
    scanner, owner, model = make(server, conn=conn)
    server.statuses = [0] * (limit + 1)
    with pytest.raises(Exception):
        await model.ainvoke(MESSAGES)
    assert len(server.sent) == limit + 1
    usage = scanner.scan_budget_state.snapshot()
    assert usage["requests"] == limit + 1 and usage["pending"]["requests"] == 0
    assert not scanner.scan_budget_state.ledger.active


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["openai", "claude", "ollama"])
async def test_retry_reserves_each_send_and_settles(server, provider):
    scanner, owner, model = make(server, provider=provider)
    server.fail = 1
    snapshots = []
    scanner.scan_budget_state.on_change = lambda: snapshots.append(scanner.scan_budget_state.snapshot())
    result = await model.ainvoke(MESSAGES)
    assert result.completion == "ok" and len(server.sent) == 2
    # 429 の見積りと成功の実測（Ollama は browser-use が usage を落とすので見積り）。
    usage = scanner.scan_budget_state.snapshot()
    assert usage["requests"] == 2 and usage["pending"]["requests"] == 0
    assert [row["pending"]["requests"] for row in snapshots] == [1, 0, 1, 0]
    expected_input = estimate_input((MESSAGES,), {})
    assert usage["input_tokens"] == expected_input + 10


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [0, -1])
async def test_exact_limit_and_one_token_over(server, extra):
    needed = estimate_input((MESSAGES,), {}) + 8192
    scanner, owner, model = make(server, tokens=needed + extra)
    if extra:
        with pytest.raises(AgentBudgetExhausted):
            await model.ainvoke(MESSAGES)
        assert not server.sent
    else:
        await model.ainvoke(MESSAGES)
        assert len(server.sent) == 1


@pytest.mark.asyncio
async def test_concurrency_and_no_sends_after_exhaustion(server):
    needed = estimate_input((MESSAGES,), {}) + 8192
    scanner, owner, model = make(server, tokens=needed)
    server.delay = .03

    async def invoke():
        try:
            await model.ainvoke(MESSAGES)
            return "ok"
        except AgentBudgetExhausted:
            return "budget"

    assert sorted(await asyncio.gather(invoke(), invoke())) == ["budget", "ok"]
    for _ in range(3):
        assert await invoke() == "budget"
    assert len(server.sent) == 1 and not scanner.scan_budget_state.ledger.active


@pytest.mark.asyncio
async def test_missing_usage_and_cancel_settle_without_leaks(server):
    scanner, owner, model = make(server)
    server.usage = False
    await model.ainvoke(MESSAGES)
    assert scanner.scan_budget_state.snapshot()["output_tokens"] == 8192
    server.delay = .1
    task = asyncio.create_task(model.ainvoke(MESSAGES))
    while len(server.sent) < 2:
        await asyncio.sleep(.001)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not scanner.scan_budget_state.ledger.active
    assert scanner.scan_budget_state.snapshot()["requests"] == 2


@pytest.mark.asyncio
async def test_checkpoint_failure_sends_nothing_and_resume_counts_pending(server, tmp_path):
    from wscan.agent_harness import AgentHarness, AgentRunSpec
    spec = AgentRunSpec("agent", "http://127.0.0.1:9", (), (), (), (), (), "openai", "m", 5)
    scanner, owner, model = make(server)
    scanner._harness = AgentHarness(tmp_path, spec)
    owner.attach_checkpoint()
    await model.ainvoke(MESSAGES)
    saved = json.loads(scanner._harness.state_path.read_text())
    assert saved["llm_usage"]["input_tokens"] == 10
    restored, restored_owner, _model = make(server)
    restored._harness = AgentHarness(tmp_path, spec, resume=True)
    restored.resume = True
    restored_owner.attach_checkpoint()
    assert restored.scan_budget_state.snapshot()["input_tokens"] == 10
    scanner._harness.checkpoint = lambda: False
    with pytest.raises(AgentBudgetExhausted, match="checkpoint_save"):
        await model.ainvoke(MESSAGES)
    assert len(server.sent) == 1 and not scanner.scan_budget_state.ledger.active
    state = ScanBudgetState(ScanBudget(tokens=100))
    state.restore({"input_tokens": 10, "pending": {"input_tokens": 20}})
    assert state.snapshot()["input_tokens"] == 30


def test_images_and_schema_are_counted_without_base64():
    class Output(BaseModel):
        text: str
    small = ([{"content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,x"}}]}],)
    big = ([{"content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + "x" * 100000}}]}],)
    assert estimate_input(small, {}) == estimate_input(big, {})
    assert estimate_input(small, {}) >= IMAGE_INPUT_TOKENS
    assert estimate_input(small, {"output_format": Output}) > estimate_input(small, {})


@pytest.mark.asyncio
async def test_image_message_uses_fixed_reservation_and_actual_usage(server):
    from browser_use.llm.messages import ContentPartImageParam, ImageURL
    scanner, owner, model = make(server)
    messages = [UserMessage(content=[ContentPartImageParam(
        image_url=ImageURL(url="data:image/png;base64," + "x" * 100000))])]
    snapshots = []
    scanner.scan_budget_state.on_change = lambda: snapshots.append(scanner.scan_budget_state.snapshot())
    await model.ainvoke(messages)
    assert IMAGE_INPUT_TOKENS <= snapshots[0]["pending"]["input_tokens"] < IMAGE_INPUT_TOKENS + 1000
    assert snapshots[-1]["input_tokens"] == 10


@pytest.mark.asyncio
async def test_rate_wait_excluded_from_browser_timeouts_and_abort(server, monkeypatch):
    from browser_use import Agent
    import browser_use.agent.service as service
    import browser_use.tools.service as tools
    cls = budget_agent_class(Agent)
    conn = LLMConnection(id="rate", provider="openai", raw_provider="openai", api_key_env="", base_url=server.base, model="m", rpm=1)
    scanner, owner, model = make(server, conn=conn)
    await model.ainvoke(MESSAGES)
    # browser-use 本体と抽出用 wait_for を実際に通す。60 秒窓は短縮する。
    monkeypatch.setattr(llm_budget, "WINDOW_SECONDS", .8)
    from wscan.agent_llm_budget import _budget_run
    token = _budget_run.set(True)
    try:
        async with active_timeout(.4):
            result = await service.asyncio.wait_for(
                tools.asyncio.wait_for(model.ainvoke(MESSAGES), timeout=.4), timeout=.4)
        assert result.completion == "ok" and len(server.sent) == 2
        task = asyncio.create_task(model.ainvoke(MESSAGES))
        await asyncio.sleep(.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert len(server.sent) == 2 and not scanner.scan_budget_state.ledger.active
    finally:
        _budget_run.reset(token)


@pytest.mark.asyncio
async def test_shared_scan_budget_and_findings_exit_code(server):
    import main
    scanner, owner, model = make(server)
    await model.ainvoke(MESSAGES)
    state = scanner.scan_budget_state
    # 決定論側も同じ ScanBudgetState で予約し、偵察の15 token を持ち越す。
    state.budget = ScanBudget(tokens=16)
    with pytest.raises(llm_budget.BudgetBlocked, match="scan_budget"):
        async with llm_budget.reserve(None, state, provider="openai", base_url=server.base,
                                      model="m", input_tokens=2, output_tokens=0):
            pytest.fail("over limit")
    owner.reason = "llm_budget_exhausted:scan_budget"
    result = AgentScanResult(target_url=scanner.target_url)
    result.findings = [SimpleNamespace(check_type="xss")]
    await owner.finish(result)
    assert not result.success and result.findings and main._agent_exit_code(result) != 0
    assert owner.reason in scanner._observability_notes


def test_unknown_price_including_fallback(server):
    scanner, owner, _model = make(server)
    scanner.scan_budget_state.budget = ScanBudget(cost_usd=1)
    with pytest.raises(llm_budget.BudgetConfigError):
        owner.preflight()
    priced = LLMConnection(id="priced", provider="openai", raw_provider="openai", api_key_env="", model="m", base_url=server.base,
                           price_input=1, price_output=1)
    owner.connection = lambda: priced
    scanner.llm_fallbacks = [(SimpleNamespace(connection_id="other", provider="openai", base_url=server.base), "")]
    with pytest.raises(llm_budget.BudgetConfigError):
        owner.preflight()


@pytest.mark.asyncio
async def test_one_ticket_cannot_send_twice_and_stream_is_closed(server):
    scanner, owner, model = make(server)
    spec = llm_gate.spec_for("openai", openai_base_url=server.base, api_key="test-key")
    policy = __import__("wscan.llm_privacy", fromlist=["build_policy"]).build_policy("external_explicit", True, ())
    async with owner.attempt((MESSAGES,), {}, 8192):
        with llm_gate.bind_spec(spec, purpose="agent", operation="POST /chat/completions", policy=policy, scan_limited=True):
            async with llm_gate.async_client() as client:
                await client.post(server.base + "/chat/completions", json={})
                with pytest.raises(llm_gate.LLMDenied, match="budget"):
                    await client.post(server.base + "/chat/completions", json={})
    assert len(server.sent) == 1
    with llm_gate.bind_spec(spec, purpose="agent", operation="POST /chat/completions", policy=policy, scan_limited=True):
        async with llm_gate.async_client() as client:
            with pytest.raises(llm_gate.LLMDenied, match="budget"):
                await client.post(server.base + "/chat/completions", json={})
    assert len(server.sent) == 1
    class Other:
        async def astream(self):
            yield "bad"
    other = llm_gate.guard_model(Other(), spec, role="agent", policy=policy, budget_owner=owner)
    with pytest.raises(llm_gate.LLMDenied):
        async for _chunk in other.astream():
            pytest.fail("unreserved stream")


@pytest.mark.asyncio
async def test_long_structured_agent_response_has_sufficient_output_cap(server):
    class Output(BaseModel):
        thinking: str
        action: list[dict]
    scanner, owner, model = make(server)
    server.content = json.dumps({"thinking": "observed " * 6000, "action": [{"done": {"success": True}}]})
    result = await model.ainvoke(MESSAGES, output_format=Output)
    assert result.completion.action == [{"done": {"success": True}}]
    assert server.sent[0]["max_completion_tokens"] == 8192
    assert "response_format" in server.sent[0]


@pytest.mark.asyncio
async def test_real_agent_stops_immediately_and_preserves_checkpoint_findings(server, tmp_path, monkeypatch):
    from dataclasses import asdict
    from wscan.llm_agent_browser import AgentFinding
    scanner = AgentBrowserScanner(server.base, llm_provider="openai", llm_model="m",
                                  llm_base_url=server.base, llm_api_key="test-key", max_steps=3,
                                  harness_output_dir=tmp_path, agent_vision="off",
                                  llm_send_policy="external_explicit", allow_external_llm=True,
                                  scan_budget_state=ScanBudgetState(ScanBudget(tokens=1)))
    original = scanner._enable_request_scoped_headers
    async def prepare(browser):
        finding = AgentFinding(check_type="xss", severity="high", url=server.base,
                               field_name="q", payload="test", evidence="observed")
        scanner._harness.state.hypotheses.append(asdict(finding))
        scanner._harness.checkpoint()
        return await original(browser)
    monkeypatch.setattr(scanner, "_enable_request_scoped_headers", prepare)
    result = await scanner.run()
    assert result.error == "llm_budget_exhausted:scan_budget" and not result.success
    assert len(result.findings) == 1 and result.findings[0].evidence == "observed"
    assert result.error in result.coverage_gaps and server.sent == []


@pytest.mark.asyncio
async def test_pause_waits_once_and_resume_does_not_retry(server):
    scanner, owner, model = make(server, tokens=1)
    monitor = SimpleNamespace(has_operator=lambda: True, emit_status=AsyncMock(),
                              emit_intervention_state=AsyncMock(), scan_abort_event=asyncio.Event())
    scanner.monitor = monitor
    scanner.config_snapshot = SimpleNamespace(on_llm_exhausted="pause")
    owner.reason = "llm_budget_exhausted:scan_budget"
    result = AgentScanResult(target_url=scanner.target_url)
    task = asyncio.create_task(owner.finish(result))
    await asyncio.sleep(0)
    assert not task.done()
    monitor.agent_budget_resume.set()
    await task
    assert not result.success and not server.sent and monitor.agent_budget_resume is None


@pytest.mark.asyncio
async def test_retry_is_blocked_before_second_send(server):
    needed = estimate_input((MESSAGES,), {}) + 8192
    scanner, owner, model = make(server, tokens=needed)
    server.fail = 1
    with pytest.raises(AgentBudgetExhausted, match="scan_budget"):
        await model.ainvoke(MESSAGES)
    assert len(server.sent) == 1 and scanner.scan_budget_state.snapshot()["requests"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("action,stopped", [("continue", False), ("stop", True), ("pause", True)])
async def test_recon_preserves_findings_and_stop_decision(server, tmp_path, monkeypatch, action, stopped):
    from wscan.agent_engine import AgentEngine
    from wscan.llm_agent_browser import AgentFinding
    result = AgentScanResult(target_url=server.base, success=False, error="llm_budget_exhausted:scan_budget")
    result.findings = [AgentFinding("xss", "high", server.base, "q", "test", "observed")]
    result.coverage_gaps = [result.error]
    monkeypatch.setattr(AgentBrowserScanner, "run", AsyncMock(return_value=result))
    engine = AgentEngine(server.base, output_dir=str(tmp_path), open_report=False,
                         config_snapshot=SimpleNamespace(on_llm_exhausted=action))
    handoff = await engine.run_recon()
    assert handoff.llm_stop == stopped and len(handoff.findings) == 1
    assert handoff.findings[0].confidence == "tentative"
    assert handoff.incomplete_reason == result.error


def test_legacy_checkpoint_omits_usage(server, tmp_path):
    from wscan.agent_harness import AgentHarness, AgentRunSpec
    spec = AgentRunSpec("agent", server.base, (), (), (), (), (), "openai", "m", 5)
    harness = AgentHarness(tmp_path, spec)
    assert "llm_usage" not in harness.state.to_dict()
    assert AgentHarness(tmp_path, spec, resume=True).state.llm_usage == {}


@pytest.mark.asyncio
async def test_real_agent_loop_exhausts_failures_without_sending(server, tmp_path, monkeypatch):
    from browser_use import Agent
    from browser_use.browser.session import BrowserSession
    conn = LLMConnection(id="limited", provider="openai", raw_provider="openai", base_url=server.base,
                         model="m", api_key_env="", input_limit=1)
    scanner, owner, model = make(server, tokens=None, conn=conn)
    agent = Agent(task="Public test", llm=model, use_vision=False, enable_signal_handler=False,
                  file_system_path=str(tmp_path), max_failures=3, final_response_after_failure=False)
    monkeypatch.setattr(BrowserSession, 'start', AsyncMock())
    monkeypatch.setattr(agent, '_execute_initial_actions', AsyncMock())
    monkeypatch.setattr(agent, '_register_skills_as_actions', AsyncMock())
    monkeypatch.setattr(agent, 'close', AsyncMock())
    attempts = []
    async def step(*args, **kwargs):
        attempts.append(1)
        assert len(attempts) <= 4
        try:
            await model.ainvoke(MESSAGES)
        except llm_gate.LLMDenied as exc:
            await agent._handle_step_error(exc)
        return False
    monkeypatch.setattr(agent, '_execute_step', step)
    await asyncio.wait_for(agent.run(max_steps=20), 10)
    assert len(attempts) == agent.state.consecutive_failures == 3
    assert server.sent == [] and scanner.llm_input_block_gaps


@pytest.mark.asyncio
async def test_agent_timeout_retries_explicit_sdk_cause(server):
    conn = LLMConnection(id="limited", provider="openai", raw_provider="openai", base_url=server.base,
                         model="m", api_key_env="", retry_limits={"connection_error": 1, "server_error": 0})
    scanner, owner, model = make(server, conn=conn)
    server.delay = .05
    model = _build_llm("openai", "m", server.base, base_url=server.base, timeout=.005,
                       llm_send_policy="external_explicit", allow_external_llm=True,
                       api_key_override="test-key", budget_owner=owner, max_retries=0)
    with pytest.raises(Exception):
        await model.ainvoke(MESSAGES)
    assert len(server.sent) == 2
    assert scanner.scan_budget_state.snapshot()["pending"]["requests"] == 0
