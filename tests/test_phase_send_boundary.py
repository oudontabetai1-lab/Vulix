"""送信直前の判定・会計・引き継ぎ（通信もブラウザも使わない。tmp_path のみ）。"""
import ast
import asyncio
from pathlib import Path
import tempfile
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from wscan import browser as browser_module, checkpoint as cp, llm_gate, phase_contract as pc, phase_gate
from wscan.browser import BrowserManager
from wscan.runtime_scope_guard import ScopePolicy
from wscan.intervention import AbortScan, ScanController
from wscan.phase_runtime import SEND_FACTS, PhaseFenceBlocked, PhaseRunOwner

URL = "http://127.0.0.1:9000/app"
ROOT = Path(__file__).resolve().parents[1]


def _spec():
    return pc.ExecutionSpec(
        schema_version=1, depth=pc.Depth.FULL, start_phase=pc.Phase.PREPARE, end_phase=pc.Phase.FINALIZE,
        boundaries=tuple(pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO)
                         for p in pc.SUPPORTED_BOUNDARY_PHASES))


def _intent(kind=pc.StartIntentKind.START, source=None):
    return pc.StartIntent(command_id=f"cmd-{kind.value}", kind=kind, execution=_spec(),
                          source=source, rerun_phase=None, config={})


def _allow(*_):
    return dict.fromkeys(SEND_FACTS, True)


def _owner(tmp_path, **kwargs):
    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", target_url=URL, checks=["xss"],
        intent=_intent(), **kwargs)
    assert owner is not None, receipt
    owner.fact_provider = _allow
    owner.attach_controller(ScanController())
    owner.advance_phase(pc.Phase.DISCOVER)
    return owner


def _cancel(owner, kind=pc.ControlCommandKind.CANCEL):
    receipt, _ = owner.apply_command(pc.ControlCommand(
        command_id=kind.value, identity=owner.identity, expected_revision=owner.revision, kind=kind))
    assert not isinstance(receipt, pc.Rejection), receipt


def _counts(owner):
    budget = owner.execution_state.budget_ref
    return budget.used["target_requests"], budget.reserved["target_requests"], budget.used["concurrency"]


def _engine(owner):
    return SimpleNamespace(phase_owner=owner)


def _client(owner, handler, **kwargs):
    return httpx.Client(**phase_gate.client_kwargs(
        _engine(owner), {"transport": httpx.MockTransport(handler), **kwargs}))


def test_redirect_hops_and_retries_are_counted_one_by_one(tmp_path):
    owner = _owner(tmp_path)

    def handler(request):
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        return httpx.Response(200)

    with _client(owner, handler, follow_redirects=True) as client:
        client.get(URL + "/../a")
        client.get(URL)
        client.get(URL)
    assert _counts(owner) == (4, 0, 0)
    saved = cp.load_checkpoint(tmp_path / "scan").execution["budget_ref"]
    assert saved["used"]["target_requests"] == 4


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_stop_while_waiting_in_the_transport_sends_nothing(tmp_path, mode):
    """予約の後、書き出す直前（trace）までの間に止まれば送らない。"""
    owner, wrote = _owner(tmp_path), []
    info = {"request": SimpleNamespace(method=b"GET")}

    class Sync(httpx.HTTPTransport):
        def handle_request(self, request):
            _cancel(owner)
            request.extensions["trace"]("http11.send_request_headers.started", info)
            wrote.append(1)
            return httpx.Response(200)

    class Async(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, request):
            _cancel(owner)
            await request.extensions["trace"]("http11.send_request_headers.started", info)
            wrote.append(1)
            return httpx.Response(200)

    async def run_async():
        kwargs = phase_gate.client_kwargs(_engine(owner), {"transport": Async()})
        async with httpx.AsyncClient(**kwargs) as client:
            await client.get(URL)

    with pytest.raises(AbortScan):
        if mode == "async":
            asyncio.run(run_async())
        else:
            with httpx.Client(**phase_gate.client_kwargs(_engine(owner), {"transport": Sync()})) as client:
                client.get(URL)
    assert wrote == []
    assert _counts(owner) == (0, 0, 0)


@pytest.mark.parametrize("cause", ["cancel", "pause", "stop", "budget", "active_seconds",
                                   "budget_unknown", "save", "head"])
def test_nothing_reaches_the_transport_once_closed(tmp_path, cause, monkeypatch):
    fail = []

    def fault(stage):
        if fail and stage == "before_snapshot":
            raise OSError("fixture")

    limits = ({"target_requests": 1} if cause == "budget"
              else {"active_seconds": 5.0} if cause == "active_seconds"
              else {"target_requests": 10} if cause == "budget_unknown" else None)
    now = [100.0]
    if cause == "active_seconds":
        monkeypatch.setattr("wscan.phase_runtime.time.monotonic", lambda: now[0])
    owner = _owner(tmp_path, fault_hook=fault, budget_limits=limits)
    sent = []
    with _client(owner, lambda request: sent.append(1) or httpx.Response(200)) as client:
        client.get(URL)
        if cause == "cancel":
            _cancel(owner, pc.ControlCommandKind.CANCEL)
        elif cause == "pause":
            _cancel(owner, pc.ControlCommandKind.PAUSE)
        elif cause == "stop":
            _cancel(owner, pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY)
        elif cause == "active_seconds":
            now[0] += 6.0
        elif cause == "budget_unknown":
            from dataclasses import replace
            budget = owner.execution_state.budget_ref
            owner.execution_state = replace(
                owner.execution_state,
                budget_ref=replace(budget, used={**budget.used, "target_requests": None}))
        elif cause == "save":
            fail.append(True)
        elif cause == "head":
            next((tmp_path / ".phase_lineages").glob("*head*")).write_text("{}", encoding="utf-8")
        for _ in range(2):
            with pytest.raises(AbortScan):
                client.get(URL)
    assert sent == [1]
    assert owner.fence_active()


@pytest.mark.parametrize("kind", [
    pc.ControlCommandKind.PAUSE,
    pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
    pc.ControlCommandKind.CANCEL,
])
def test_barrier_race_between_stop_and_dispatch_sends_nothing_after_ack(tmp_path, kind):
    """予約後に別スレッドが停止を確定し ACK を返したら、待機中スレッドは書き出せない。"""
    owner, wrote, errors = _owner(tmp_path), [], []
    reached_wait = threading.Barrier(2)
    ack_committed = threading.Barrier(2)
    info = {"request": SimpleNamespace(method=b"GET")}

    class WaitingTransport(httpx.HTTPTransport):
        def handle_request(self, request):
            reached_wait.wait(timeout=5)
            ack_committed.wait(timeout=5)
            request.extensions["trace"]("http11.send_request_headers.started", info)
            wrote.append(1)
            return httpx.Response(200)

    def sender():
        try:
            with httpx.Client(**phase_gate.client_kwargs(
                    _engine(owner), {"transport": WaitingTransport()})) as client:
                client.get(URL)
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=sender)
    thread.start()
    try:
        reached_wait.wait(timeout=5)
        assert owner.in_flight_count == 0
        assert _counts(owner) == (0, 1, 0)
        _cancel(owner, kind)
        ack_committed.wait(timeout=5)
    finally:
        thread.join(timeout=5)
    assert len(errors) == 1 and isinstance(errors[0], AbortScan)
    assert wrote == []
    assert _counts(owner) == (0, 0, 0)


def test_paused_time_is_not_counted_as_active_seconds(tmp_path, monkeypatch):
    now = [100.0]
    monkeypatch.setattr("wscan.phase_runtime.time.monotonic", lambda: now[0])
    owner = _owner(tmp_path)
    now[0] += 3.0
    _cancel(owner, pc.ControlCommandKind.PAUSE)
    used_at_pause = owner.execution_state.budget_ref.used["active_seconds"]
    assert used_at_pause == pytest.approx(3.0)
    now[0] += 50.0  # 一時停止中の時間は加算しない
    _cancel(owner, pc.ControlCommandKind.RESUME)
    assert owner.execution_state.budget_ref.used["active_seconds"] == pytest.approx(3.0)
    now[0] += 2.0
    assert owner.sync_checkpoint_fields(owner.checkpoint_state)
    assert owner.execution_state.budget_ref.used["active_seconds"] == pytest.approx(5.0)


def test_missing_or_false_facts_do_not_send(tmp_path):
    # action_in_scope=False のみは単一送信の拒否（run 全体の admission は閉じない）。
    owner_scope = _owner(tmp_path / "scope")
    owner_scope.fact_provider = lambda *a: {**_allow(), "action_in_scope": False}
    with pytest.raises(PhaseFenceBlocked, match="action_out_of_scope"):
        owner_scope.reserve_send(URL)
    assert not owner_scope.fence_active()
    assert _counts(owner_scope) == (0, 0, 0)
    owner_scope.close()

    # それ以外の事実が欠落・偽なら run 全体の admission を閉じて送らない。
    for idx, provider in enumerate((
        None,
        lambda *a: {},
        lambda *a: {**_allow(), "scope_valid": False},
        lambda *a: {**_allow(), "grants_valid": False},
        lambda *a: {**_allow(), "session_valid": False},
        lambda *a: {**_allow(), "artifacts_valid": False},
    )):
        owner = _owner(tmp_path / f"bad-{idx}")
        owner.fact_provider = provider
        with pytest.raises(PhaseFenceBlocked):
            owner.reserve_send(URL)
        assert owner.fence_active()
        assert _counts(owner) == (0, 0, 0)
        owner.close()


def test_step_limit_closes_admission(tmp_path):
    owner = _owner(tmp_path, budget_limits={"work_steps": 2})
    owner.begin_step()
    owner.begin_step()
    with pytest.raises(PhaseFenceBlocked, match="budget_exhausted"):
        owner.begin_step()
    with pytest.raises(PhaseFenceBlocked):
        owner.reserve_send(URL)


def test_llm_usage_is_projected_not_added_and_unknown_is_not_zero(tmp_path):
    owner = _owner(tmp_path)
    assert owner.execution_state.budget_ref.used["llm_tokens"] is None
    # 単価不明などで cost_usd が None のままでも 0 に丸めない。
    owner.checkpoint_state.llm_usage = {"input_tokens": 3, "output_tokens": 4, "cost_usd": None}
    assert owner.sync_checkpoint_fields(owner.checkpoint_state)
    used = owner.execution_state.budget_ref.used
    assert (used["llm_tokens"], used["llm_cost_usd"]) == (7, None)
    owner.checkpoint_state.llm_usage = {"input_tokens": 3, "output_tokens": 4, "cost_usd": 0.5}
    for _ in range(2):
        assert owner.sync_checkpoint_fields(owner.checkpoint_state)
    used = owner.execution_state.budget_ref.used
    assert (used["llm_tokens"], used["llm_cost_usd"]) == (7, 0.5)


def test_continuation_llm_budget_is_restored_once_by_engine_init_checkpoint(tmp_path):
    from wscan import llm_budget
    from wscan.engine import ScanEngine

    owner = _owner(tmp_path)
    owner.checkpoint_state.llm_usage = {
        "requests": 2, "input_tokens": 10, "output_tokens": 5, "cost_usd": 0.25,
        "pending": {"requests": 1, "input_tokens": 4, "output_tokens": 2, "cost_usd": 0.1},
    }
    assert owner.sync_checkpoint_fields(owner.checkpoint_state)
    state = llm_budget.ScanBudgetState(llm_budget.ScanBudget(tokens=100, cost_usd=10.0))
    engine = ScanEngine.__new__(ScanEngine)
    engine.enable_checkpoint = True
    engine.phase_owner = owner
    engine.output_dir = tmp_path / "scan"
    engine.payload_gen = SimpleNamespace(scan_budget_state=state)
    engine.all_findings = []
    engine.wave_errors = []
    engine._init_checkpoint()
    engine._init_checkpoint()  # 2 回目で二重加算しない
    assert state.ledger.usage.total_tokens == 21
    assert state.ledger.usage.cost_usd == pytest.approx(0.35)
    assert owner.execution_state.budget_ref.used["llm_tokens"] == 21
    assert owner.execution_state.budget_ref.used["llm_cost_usd"] == pytest.approx(0.35)


def test_continuation_keeps_used_and_unknown_sends(tmp_path):
    owner = _owner(tmp_path, budget_limits={"target_requests": 4})
    done = owner.reserve_send(URL)
    owner.dispatch_send(done)
    owner.settle_send(done)
    owner.dispatch_send(owner.reserve_send(URL))  # 送ったまま決着しない
    owner.reserve_send(URL)  # 予約のまま決着しない（送ったか不明）
    _cancel(owner)
    owner.finish_execution("aborted")
    assert owner.execution_state.status == pc.Status.CANCELED
    source = pc.SourceRef(owner.identity.scan_id, owner.identity.run_id, owner.revision,
                          owner.execution_state.phase_visit_id)
    owner.close()

    resumed, receipt = PhaseRunOwner.open_continuation(
        output_base=tmp_path, source_dir=tmp_path / "scan", new_scan_dir=tmp_path / "next",
        target_url=URL, checks=["xss"], intent=_intent(pc.StartIntentKind.CHECKPOINT_RESUME, source))
    assert resumed is not None, receipt
    budget = resumed.execution_state.budget_ref
    assert (budget.used["target_requests"], budget.reserved["target_requests"]) == (2, 1)
    assert budget.used["concurrency"] == 0
    assert budget.used["active_seconds"] > 0
    resumed.fact_provider = _allow
    resumed.advance_phase(pc.Phase.DISCOVER)
    resumed.reserve_send(URL)  # 残りは 1 件だけ
    with pytest.raises(PhaseFenceBlocked, match="budget_exhausted"):
        resumed.reserve_send(URL)


def test_without_authority_nothing_changes(tmp_path):
    recording, _ = PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", target_url=URL, checks=["xss"],
        intent=_intent(), recording_only=True)
    kwargs = {"verify": False, "proxy": "http://127.0.0.1:9"}
    for owner in (None, recording):
        assert phase_gate.client_kwargs(_engine(owner), kwargs) is kwargs
        with phase_gate.send_guard(owner, URL):
            pass
        calls, error = [], RuntimeError("fixture: original navigation error")

        async def native_goto(*args, **kwargs):
            calls.append((args, kwargs))
            raise error

        page = SimpleNamespace(goto=native_goto)
        browser = SimpleNamespace(contexts=[SimpleNamespace(pages=[page])])

        async def unchanged():
            await phase_gate.guard_browser(_engine(owner), SimpleNamespace(_browser=browser))
            assert page.goto is native_goto
            with pytest.raises(RuntimeError) as caught:
                await page.goto(URL, timeout=123)
            assert caught.value is error

        asyncio.run(unchanged())
        assert calls == [((URL,), {"timeout": 123})]
    assert recording.execution_state.budget_ref.used.get("target_requests", 0) == 0


def test_environment_proxies_stay_on_their_guarded_route(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
                 "http_proxy", "https_proxy", "all_proxy", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("ALL_PROXY", "127.0.0.1:10")
    monkeypatch.setenv("NO_PROXY", "internal.test,localhost,10.0.0.0/8,::1")
    kwargs = phase_gate.client_kwargs(_engine(owner), {"verify": False})
    mounts = kwargs["mounts"]
    assert mounts["http://"]._options["proxy"] == "http://127.0.0.1:9"
    assert mounts["all://"]._options["proxy"] == "http://127.0.0.1:10"
    assert mounts["all://*internal.test"] is None
    assert mounts["all://localhost"] is None
    assert mounts["all://10.0.0.0/8"] is None
    assert mounts["all://[::1]"] is None
    assert isinstance(kwargs["transport"], phase_gate.GuardedTransport) and "verify" not in kwargs
    assert "mounts" not in phase_gate.client_kwargs(_engine(owner), {"trust_env": False})
    monkeypatch.setenv("NO_PROXY", "*")
    assert "mounts" not in phase_gate.client_kwargs(_engine(owner), {})


def test_durable_save_syncs_file_and_directory_or_fails(tmp_path, monkeypatch):
    state = cp.CheckpointState(target_url=URL, checks=["xss"])
    synced = []
    monkeypatch.setattr(cp.os, "fsync", lambda fd: synced.append(fd))
    cp.save_checkpoint(tmp_path, state)
    assert synced == []
    cp.save_checkpoint(tmp_path, state, durable=True)
    assert len(synced) == 2

    def fail(fd):
        raise OSError("fixture")

    monkeypatch.setattr(cp.os, "fsync", fail)
    with pytest.raises(OSError):
        cp.save_checkpoint(tmp_path, state, durable=True)


def test_llm_requests_are_refused_after_the_phase_closes():
    token = llm_gate.phase_fence.set(lambda: True)
    try:
        with pytest.raises(llm_gate.LLMDenied, match="phase_fenced"):
            llm_gate._enforce(httpx.Request("POST", "http://127.0.0.1:9/v1"), True)
    finally:
        llm_gate.phase_fence.reset(token)


@pytest.mark.parametrize("kind,method,fence,expected", [
    ("document", "GET", False, False), ("xhr", "POST", False, False),
    ("image", "GET", False, True), ("ping", "POST", False, True),
    ("fetch", "HEAD", False, True), ("document", "GET", True, True),
])
def test_body_reads_that_would_send_are_skipped(kind, method, fence, expected):
    owner = SimpleNamespace(recording_only=False, sends_halted=lambda: fence)
    manager = SimpleNamespace(_browser=SimpleNamespace(_vulix_phase_owner=owner))
    response = SimpleNamespace(status=200, request=SimpleNamespace(resource_type=kind, method=method))
    assert phase_gate.body_read_would_send(manager, response) is expected
    assert phase_gate.body_read_would_send(SimpleNamespace(_browser=None), response) is False


def test_send_facts_follow_scope_abort_and_approval(tmp_path):
    owner = _owner(tmp_path)
    controller = ScanController()
    engine = SimpleNamespace(target_url=URL, target_urls=[URL], access_urls=[], exclude_urls=[],
                             login_url="", controller=controller, scan_aborted=False, _browser=None)
    facts = lambda url="", method="GET", rt="": phase_gate.send_facts(engine, owner, url, method, rt)
    assert all(facts().values())
    assert not facts("http://outside.example/")["action_in_scope"]
    assert facts("http://cdn.example/a.js", "GET", "script")["action_in_scope"]
    assert not facts("http://cdn.example/a.js", "POST", "script")["action_in_scope"]
    assert not facts("http://cdn.example/x", "GET", "fetch")["action_in_scope"]
    engine.scan_aborted = True
    assert not facts()["policy_valid"]


def test_every_target_http_client_goes_through_the_gate():
    """新しい httpx クライアントが判定を通らずに足されたら落ちる。"""
    missing = []
    for path in [ROOT / "wscan" / "engine.py", *sorted((ROOT / "wscan" / "scanners").glob("*.py"))]:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("Client", "AsyncClient")
                    and getattr(node.func.value, "id", "") == "httpx"):
                continue
            function = max((f for f in functions if f.lineno <= node.lineno <= f.end_lineno),
                           key=lambda f: f.lineno)
            body = "\n".join(source.splitlines()[function.lineno - 1:node.end_lineno])
            if not any(name in body for name in ("client_kwargs", "_client_transport_kwargs")):
                missing.append(f"{path.name}:{node.lineno}")
    assert missing == []


def test_owner_does_not_send_when_the_intent_cannot_be_synced(tmp_path, monkeypatch):
    """checkpoint の保存が durable で、その失敗は送信しない理由になる。"""
    owner = _owner(tmp_path)

    def save(output_dir, state, *, durable=False):
        if durable:
            raise OSError("fixture: fsync failed")

    monkeypatch.setattr(cp, "save_checkpoint", save)
    with pytest.raises(PhaseFenceBlocked, match="persistence_failed"):
        owner.reserve_send(URL)
    assert owner.fence_active()


@pytest.mark.parametrize("path,closed", [("complete", False), ("cancel", True), ("skipped_validate", True),
                                         ("budget", True)])
def test_report_analysis_is_only_refused_after_an_early_end(tmp_path, path, closed):
    owner = _owner(tmp_path, budget_limits={"work_steps": 0} if path == "budget" else None)
    owner.advance_phase(pc.Phase.EXPLORE)
    assert not owner.report_sends_closed()
    if path == "cancel":
        _cancel(owner)
    elif path == "budget":
        with pytest.raises(PhaseFenceBlocked):
            owner.begin_step()
    if path != "skipped_validate":
        owner.advance_phase(pc.Phase.VALIDATE)
    owner.advance_phase(pc.Phase.FINALIZE)
    assert owner.report_sends_closed() is closed


@pytest.mark.parametrize("change,reason", [
    ({}, None),
    ({"enable_checkpoint": False}, "checkpoint_disabled"),
    ({"tls_scan_enabled": True}, "tls_connections_uncontrolled"),
    ({"checks": ["websocket"]}, "websocket_frames_uncontrolled"),
    ({"sasori_crawl": True}, "external_crawler_uncontrolled"),
    ({"header_manager": SimpleNamespace(refresh_cmd="x")}, "external_command_uncontrolled"),
    ({"_mfa_solver": object()}, "mfa_helper_uncontrolled"),
    ({"oob_sink": object()}, "mail_protocol_uncontrolled"),
    ({"_notifier": object()}, "notification_uncontrolled"),
    ({"component_intel": {"enabled": True}}, "third_party_lookup_uncontrolled"),
    ({"payload_gen": SimpleNamespace(enable_web_browsing=True)}, "third_party_lookup_uncontrolled"),
])
def test_uncontrolled_routes_are_listed_with_a_reason(tmp_path, change, reason):
    owner = _owner(tmp_path)
    engine = SimpleNamespace(**{
        "enable_checkpoint": True,
        "tls_scan_enabled": False, "checks": ["xss"], "sasori_crawl": False, "_mfa_solver": None,
        "header_manager": SimpleNamespace(refresh_cmd=""), "oob_sink": None, "_notifier": None,
        "component_intel": {"enabled": False}, "payload_gen": SimpleNamespace(enable_web_browsing=False),
        **change})
    assert phase_gate.unsupported_reasons(engine, owner) == ([reason] if reason else [])


def test_shared_hybrid_owner_is_untouched_when_prepare_refuses(tmp_path):
    from wscan.engine import ScanEngine

    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "hybrid", target_url=URL, checks=["xss"],
        intent=_intent(), mode=pc.Mode.HYBRID)
    assert owner is not None, receipt
    try:
        engine = ScanEngine(
            url=URL, output_dir=str(tmp_path / "hybrid"), checks=["xss"], llm_provider="none",
            open_report=False, enable_ai_analysis=False, enable_waf_detection=False,
            enable_payload_learning=False, enable_community_payloads=False,
            enable_component_intel=False, enable_tls_scan=False,
            phase_owner=owner)
        with pytest.raises(phase_gate.PhaseUnsupported) as refused:
            asyncio.run(engine.run())
        assert "mode_unsupported" in refused.value.reasons
        assert owner._closed is False
        assert owner.execution_state.status == pc.Status.RUNNING
        assert owner.fact_provider is None
    finally:
        owner.close()


def test_api_request_context_get_counts_hops_and_blocks_after_stop(tmp_path):
    from wscan.scanners.base import BaseScanner

    class _StubScanner(BaseScanner):
        CHECK_TYPE = "security_headers"

        async def scan_field(self, *args, **kwargs):
            return []

    owner = _owner(tmp_path)
    ctrl = ScanController()
    owner.attach_controller(ctrl)
    calls = []

    class _FakeResp:
        def __init__(self, status, headers, url):
            self.status, self.headers, self.url = status, headers, url

        async def text(self):
            return "ok"

    class _FakeReqCtx:
        async def get(self, url, headers=None, **kwargs):
            calls.append(url)
            if url.endswith("/hop1"):
                return _FakeResp(302, {"location": URL + "/hop2"}, url)
            return _FakeResp(200, {}, url)

    scanner = _StubScanner.__new__(_StubScanner)
    scanner.engine = SimpleNamespace(
        controller=ctrl, phase_owner=owner, request_logger=None, wave_errors=[], timeout=5.0,
        browser=SimpleNamespace(_context=SimpleNamespace(request=_FakeReqCtx()), DEFAULT_USER_AGENT="UA"),
        _probe_inconclusive=False, _js_handled_forms=set(),
    )
    scanner.monitor = None
    scanner.findings = []

    resp = asyncio.run(scanner._get(URL + "/hop1"))
    assert resp is not None and resp.status_code == 200
    assert calls == [URL + "/hop1", URL + "/hop2"]
    assert _counts(owner) == (2, 0, 0)

    _cancel(owner, pc.ControlCommandKind.CANCEL)
    with pytest.raises(AbortScan):
        asyncio.run(scanner._get(URL + "/hop2"))
    assert len(calls) == 2


def test_observe_tls_handshake_is_gated_and_blocked_when_fenced(tmp_path, monkeypatch):
    from wscan import transport_security as ts

    owner = _owner(tmp_path)
    attempts = []

    async def fake_open(*args, **kwargs):
        attempts.append(args)
        raise OSError("fixture connect refused")

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    guard = lambda: phase_gate.send_guard(owner, "https://127.0.0.1:9443", "TLS")
    facts, gaps = asyncio.run(ts.observe_tls("127.0.0.1", 9443, 1.0, send_guard=guard))
    assert gaps == ["tls_handshake_unavailable"] and len(attempts) == 1
    assert _counts(owner) == (1, 0, 0)

    _cancel(owner, pc.ControlCommandKind.CANCEL)
    with pytest.raises(AbortScan):
        asyncio.run(ts.observe_tls("127.0.0.1", 9443, 1.0, send_guard=guard))
    assert len(attempts) == 1
    # 負の対照: send_guard が無ければ同じ呼び出しは open_connection へ届く。
    asyncio.run(ts.observe_tls("127.0.0.1", 9443, 1.0))
    assert len(attempts) == 2


def test_auth_header_route_aborts_on_phase_fence_without_continuing(tmp_path):
    from wscan.browser import BrowserManager

    owner = _owner(tmp_path)
    _cancel(owner, pc.ControlCommandKind.CANCEL)
    bm = BrowserManager.__new__(BrowserManager)
    bm._browser = SimpleNamespace(_vulix_phase_owner=owner)
    bm.header_scope_origins = ("http://127.0.0.1:9000",)
    bm.extra_headers = {"X-Fixture": "1"}
    bm._runtime_scope_check = None
    events = []

    async def warn():
        events.append("warn")

    bm._warn_header_request_fallback = warn

    class _FakeRoute:
        request = SimpleNamespace(url=URL, method="GET", headers={})

        async def fetch(self, **kwargs):
            events.append("fetch")
            return object()

        async def fulfill(self, **kwargs):
            events.append("fulfill")

        async def abort(self):
            events.append("abort")

        async def continue_(self):
            events.append("continue")

    asyncio.run(bm._auth_header_route(_FakeRoute(), _FakeRoute.request))
    assert events == ["abort"]


def test_route_body_read_failure_records_document_gap_and_incomplete_terminal(tmp_path):
    from wscan.browser import BrowserManager
    from wscan.engine import ScanEngine

    owner = _owner(tmp_path)
    engine = ScanEngine.__new__(ScanEngine)
    engine.phase_owner = owner
    engine.wave_errors = []
    events = []

    async def broken_body():
        raise TimeoutError("fixture response body unavailable")

    response = SimpleNamespace(status=200, headers={"content-type": "text/html"}, body=broken_body)

    class FakeRoute:
        request = SimpleNamespace(url=URL, method="GET", headers={}, resource_type="document",
                                  is_navigation_request=lambda: True, frame=object())

        async def fetch(self, **kwargs):
            return response

        async def abort(self):
            events.append("abort")

        async def fulfill(self, **kwargs):
            events.append("fulfill")

        async def continue_(self):
            events.append("continue")

    bm = BrowserManager.__new__(BrowserManager)
    bm._browser = SimpleNamespace(
        _vulix_phase_owner=owner, _vulix_active_goto=lambda _frame: None,
        _vulix_document_refused=lambda: engine.wave_errors.append("phase_document_not_judged"),
    )
    bm.header_scope_origins = ("http://127.0.0.1:9000",)
    bm.extra_headers = {}
    bm._runtime_scope_check = None

    async def no_warning():
        events.append("warning")

    bm._warn_header_request_fallback = no_warning
    asyncio.run(bm._auth_header_route(FakeRoute(), FakeRoute.request))
    assert events == ["abort"]
    assert engine.wave_errors == ["phase_document_not_judged"]
    assert engine._terminal_status() == "incomplete"
    owner.close()


# ── R1–R10 反証テスト ────────────────────────────────────────────────────


def test_r1_start_tls_and_connect_gate_before_first_byte_and_count_tls_once(tmp_path):
    """R1: start_tls.started と CONNECT を含めて最初の 1 byte 直前に判定し、TLS 送信後の停止も 1 と数える。"""
    # 1) connect_tcp 後に停止 → start_tls.started / CONNECT で AbortScan、0 byte / used=0
    for event_name, req_method in (
        ("connection.start_tls.started", b"GET"),
        ("http11.send_request_headers.started", b"CONNECT"),
    ):
        owner = _owner(tmp_path / f"pre-{event_name}-{req_method.decode()}")
        wrote = []

        class _PreStopTransport(httpx.HTTPTransport):
            def handle_request(self, request):
                _cancel(owner, pc.ControlCommandKind.PAUSE)
                request.extensions["trace"](event_name, {"request": SimpleNamespace(method=req_method)})
                wrote.append(1)
                return httpx.Response(200)

        with pytest.raises(AbortScan):
            with httpx.Client(**phase_gate.client_kwargs(
                    _engine(owner), {"transport": _PreStopTransport()})) as client:
                client.get(URL)
        assert wrote == [] and _counts(owner) == (0, 0, 0)
        owner.close()

    # 2) start_tls.started 後に停止 → header 書き出し直前の recheck で AbortScan、TLS 分は used=1
    owner_tls = _owner(tmp_path / "after-tls")
    wrote_headers = []

    class _AfterTlsStopTransport(httpx.HTTPTransport):
        def handle_request(self, request):
            request.extensions["trace"]("connection.start_tls.started", {})
            _cancel(owner_tls, pc.ControlCommandKind.PAUSE)
            request.extensions["trace"]("http11.send_request_headers.started",
                                        {"request": SimpleNamespace(method=b"GET")})
            wrote_headers.append(1)
            return httpx.Response(200)

    with pytest.raises(AbortScan):
        with httpx.Client(**phase_gate.client_kwargs(
                _engine(owner_tls), {"transport": _AfterTlsStopTransport()})) as client:
            client.get(URL)
    assert wrote_headers == [] and _counts(owner_tls) == (1, 0, 0)
    assert owner_tls.execution_state.status == pc.Status.PAUSED
    owner_tls.close()

    # 3) CONNECT → start_tls → header は 1 回の送信として 1 だけ数える
    owner_ok = _owner(tmp_path / "connect-tls-header")

    class _FullProxyTransport(httpx.HTTPTransport):
        def handle_request(self, request):
            request.extensions["trace"]("http11.send_request_headers.started",
                                        {"request": SimpleNamespace(method=b"CONNECT")})
            request.extensions["trace"]("connection.start_tls.started", {})
            request.extensions["trace"]("http11.send_request_headers.started",
                                        {"request": SimpleNamespace(method=b"GET")})
            return httpx.Response(200)

    with httpx.Client(**phase_gate.client_kwargs(
            _engine(owner_ok), {"transport": _FullProxyTransport()})) as client:
        assert client.get(URL).status_code == 200
    assert _counts(owner_ok) == (1, 0, 0)
    owner_ok.close()


@pytest.mark.parametrize("mode", ["sync", "async"])
def test_r2_llm_transport_refuses_send_after_pool_wait_when_fenced(mode):
    """R2: LLM も request hook 通過後（pool 待ち後）の TLS/header 直前で停止を確かめる。"""
    from wscan import llm_privacy

    fenced_flag = [False]
    wrote = []

    class _SyncLLM(httpx.HTTPTransport):
        def handle_request(self, request):
            fenced_flag[0] = True
            request.extensions["trace"]("http11.send_request_headers.started", {})
            wrote.append(1)
            return httpx.Response(200, json={})

    class _AsyncLLM(httpx.AsyncHTTPTransport):
        async def handle_async_request(self, request):
            fenced_flag[0] = True
            await request.extensions["trace"]("connection.start_tls.started", {})
            wrote.append(1)
            return httpx.Response(200, json={})

    spec = llm_gate.ConnectionSpec("fixture", "ollama", "http://127.0.0.1:11434")
    policy = llm_privacy.build_policy("local_only", False, None)
    token = llm_gate.phase_fence.set(lambda: fenced_flag[0])
    try:
        with llm_gate.bind_spec(spec, purpose="fixture", operation="POST /api/generate", policy=policy) as bound:
            with pytest.raises(llm_gate.LLMDenied, match="phase_fenced"):
                if mode == "sync":
                    with llm_gate.sync_client(transport=_SyncLLM(), trust_env=False) as client:
                        client.post("http://127.0.0.1:11434/api/generate", json={})
                else:
                    async def run_async():
                        async with llm_gate.async_client(transport=_AsyncLLM(), trust_env=False) as client:
                            await client.post("http://127.0.0.1:11434/api/generate", json={})

                    asyncio.run(run_async())
            assert bound.denied == "phase_fenced"
    finally:
        llm_gate.phase_fence.reset(token)
    assert wrote == []


def test_r3_cors_grant_denial_aborts_and_never_marks_unit_completed(tmp_path):
    """R3: grants_valid=False 等の run 全体の拒否は AbortScan を投げ、CORS の広い except に取られない。"""
    from unittest.mock import AsyncMock
    from wscan.engine import CrawledPage, ScanEngine

    owner = _owner(tmp_path)
    owner.advance_phase(pc.Phase.EXPLORE)
    owner.fact_provider = lambda *_: {**_allow(), "grants_valid": False}
    engine = ScanEngine(
        url=URL, output_dir=str(tmp_path / "scan"), checks=["cors"], llm_provider="none",
        phase_owner=owner, open_report=False, enable_ai_analysis=False,
        enable_component_intel=False, enable_tls_scan=False, enable_payload_learning=False,
    )
    engine._init_checkpoint()
    engine._maybe_relogin_for_page = AsyncMock()
    engine._sync_cookies_from_browser = AsyncMock()
    engine._recover_if_dialog_flood = AsyncMock()
    engine._recovered_page_healthy = AsyncMock(return_value=True)
    engine._page_recovery_failed = lambda *_: False
    engine._match_pre_attack_flows = lambda *_: []
    engine._dialog_wedged_since = lambda *_: False
    engine.scanners["cors"].current_page_pair = lambda *_: {
        "request": {"url": URL}, "response": {"status": 200, "headers": {}},
    }
    with pytest.raises(AbortScan):
        asyncio.run(engine._attack_one_page(
            CrawledPage(url=URL, depth=0, html="", forms=[], url_params=[]),
            {}, run_pre_attack_flows=False,
        ))
    assert owner.fence_active()
    assert not engine.checkpoint.completed_units
    assert engine.scan_matrix == []
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    owner.close()


def test_r4_send_facts_tracks_artifact_validity_and_mid_scan_policy_or_session_drift(tmp_path):
    """R4/G1: artifact_refs・範囲規則の指紋・再ログイン失敗を製品の経路を通して判定する。"""
    from dataclasses import replace
    from wscan.engine import ScanEngine

    owner = _owner(tmp_path / "stale")
    engine = SimpleNamespace(
        target_url=URL, target_urls=[URL], access_urls=[], exclude_urls=[], login_url="",
        controller=ScanController(), scan_aborted=False, _browser=None,
    )
    owner.fact_provider = lambda u, m, r: phase_gate.send_facts(engine, owner, u, m, r)
    assert owner.fact_provider(URL, "GET", "")["artifacts_valid"] is True

    # 1) artifact_refs が STALE なら拒否
    st = owner.execution_state
    owner.execution_state = replace(
        st, artifact_refs=tuple(replace(a, validity=pc.ArtifactValidity.STALE) for a in st.artifact_refs))
    facts = owner.fact_provider(URL, "GET", "")
    assert facts["artifacts_valid"] is False and facts["prerequisites_current"] is False
    with pytest.raises(PhaseFenceBlocked, match="artifact_stale"):
        owner.reserve_send(URL)
    owner.close()

    # 2) artifact_refs が空なら拒否
    owner_empty = _owner(tmp_path / "empty")
    owner_empty.execution_state = replace(owner_empty.execution_state, artifact_refs=())
    owner_empty.fact_provider = lambda u, m, r: phase_gate.send_facts(engine, owner_empty, u, m, r)
    assert owner_empty.fact_provider(URL, "GET", "")["artifacts_valid"] is False
    with pytest.raises(PhaseFenceBlocked, match="artifact_stale"):
        owner_empty.reserve_send(URL)
    owner_empty.close()

    # 3) prepare() で束縛した範囲規則の指紋が途中で変わったら次の送信で止める（秘密を含まない指紋）
    owner_pol = _owner(tmp_path / "policy")
    pol_engine = ScanEngine(
        url=URL, output_dir=str(tmp_path / "policy" / "scan"), checks=["security_headers"],
        llm_provider="none", open_report=False, enable_ai_analysis=False,
        enable_component_intel=False, enable_tls_scan=False, phase_owner=owner_pol,
    )
    assert phase_gate.prepare(pol_engine) is owner_pol
    bound_rev = owner_pol.execution_state.artifact_refs[0].policy_revision
    assert bound_rev.startswith("policy-") and bound_rev != "policy-v1" and URL not in bound_rev
    with _client(owner_pol, lambda _req: httpx.Response(200)) as client:
        assert client.get(URL).status_code == 200
        # 製品の送信範囲（exclude_urls）が途中で変わる
        pol_engine.exclude_urls.add("http://127.0.0.1:9000/admin")
        assert owner_pol.fact_provider(URL, "GET", "")["policy_valid"] is False
        assert owner_pol.fact_provider(URL, "GET", "")["artifacts_valid"] is False
        with pytest.raises(AbortScan):
            client.get(URL)
    assert owner_pol.fence_active()
    owner_pol.close()

    # 4) セッション失効後の自動再ログイン: 成功なら継続、失敗なら次の送信で止める（再ログイン自身は止めない）
    owner_sess = _owner(tmp_path / "session")
    sess_engine = ScanEngine(
        url=URL, output_dir=str(tmp_path / "session" / "scan"), checks=["security_headers"],
        llm_provider="none", open_report=False, enable_ai_analysis=False,
        enable_component_intel=False, enable_tls_scan=False,
        login_url="http://127.0.0.1:9000/login", auth_user="fixture", auth_pass="fixture-pass",
        phase_owner=owner_sess,
    )
    assert phase_gate.prepare(sess_engine) is owner_sess
    fake_browser = SimpleNamespace(
        auth_user="fixture", auth_pass="fixture-pass",
        auto_login=lambda *a, **k: True, last_login_assessment=None, page=None, network=None,
    )

    relogin_outcomes = [True, False]
    during_relogin_allowed = []

    async def fake_auto_login(_br):
        # 再ログイン自身の送信は session_valid=True のまま通る
        during_relogin_allowed.append(owner_sess.fact_provider("http://127.0.0.1:9000/login", "POST", "")["session_valid"])
        from wscan.login_surface import LoginAssessment, FAILURE, SUCCESS
        success = relogin_outcomes.pop(0)
        _br.last_login_assessment = LoginAssessment(SUCCESS if success else FAILURE)
        return success

    sess_engine._auto_login = fake_auto_login
    # 1 回目: 401 検知 → 再ログイン成功 → 継続して送信できる
    assert asyncio.run(sess_engine._relogin_if_needed(fake_browser, status=401, final_url=URL, body="")) is True
    assert during_relogin_allowed == [True]
    with _client(owner_sess, lambda _req: httpx.Response(200)) as client:
        assert client.get(URL).status_code == 200
        # 2 回目: 401 検知 → 再ログイン失敗 → session_valid=False で次の送信を AbortScan
        assert asyncio.run(sess_engine._relogin_if_needed(fake_browser, status=401, final_url=URL, body="")) is False
        assert during_relogin_allowed == [True, True]
        assert owner_sess.fact_provider(URL, "GET", "")["session_valid"] is False
        with pytest.raises(AbortScan):
            client.get(URL)
    assert owner_sess.fence_active()
    owner_sess.close()


@pytest.mark.parametrize("outcome", ["exception", "incomplete", "challenge", None])
@pytest.mark.parametrize("forced", [False, True])
def test_uncertain_relogin_does_not_invalidate_authoritative_session(tmp_path, outcome, forced):
    from wscan.engine import ScanEngine
    from wscan.login_surface import LoginAssessment

    owner = _owner(tmp_path)
    engine = ScanEngine(
        url=URL, output_dir=str(tmp_path / "scan"), checks=["security_headers"],
        llm_provider="none", open_report=False, enable_ai_analysis=False,
        enable_component_intel=False, enable_tls_scan=False, phase_owner=owner,
        login_url=URL + "/login", auth_user="fixture", auth_pass="fixture-pass",
    )
    phase_gate.prepare(engine)
    browser = SimpleNamespace(auto_login=True, last_login_assessment=None, auth_user="fixture", auth_pass="fixture-pass")
    engine._browser = browser

    async def login(_browser):
        if outcome == "exception":
            raise ConnectionError("fixture")
        browser.last_login_assessment = LoginAssessment(outcome) if outcome else None
        return False

    engine._auto_login = login
    try:
        result = (engine._force_relogin(URL) if forced else
                  engine._relogin_if_needed(browser, status=401, final_url=URL, body=""))
        assert not asyncio.run(result)
        assert owner.fact_provider(URL, "GET", "")["session_valid"]
        assert not getattr(engine, "_relogin_failed", False)
    finally:
        owner.close()


def test_forced_relogin_definite_failure_invalidates_session(tmp_path):
    from wscan.engine import ScanEngine
    from wscan.login_surface import LoginAssessment, FAILURE

    owner = _owner(tmp_path)
    engine = ScanEngine(url=URL, output_dir=str(tmp_path / "scan"), checks=["security_headers"],
                        llm_provider="none", open_report=False, enable_ai_analysis=False,
                        enable_component_intel=False, enable_tls_scan=False, phase_owner=owner,
                        login_url=URL + "/login", auth_user="fixture", auth_pass="fixture-pass")
    phase_gate.prepare(engine)
    engine._browser = SimpleNamespace(auto_login=True, auth_user="fixture", auth_pass="fixture-pass",
                                      last_login_assessment=LoginAssessment(FAILURE))

    async def rejected(_browser):
        return False

    engine._auto_login = rejected
    try:
        assert not asyncio.run(engine._force_relogin(URL))
        assert not owner.fact_provider(URL, "GET", "")["session_valid"]
    finally:
        owner.close()


def test_policy_fingerprint_redacts_secrets_but_live_rules_detect_secret_changes(tmp_path, monkeypatch):
    from wscan.engine import ScanEngine

    owner = _owner(tmp_path)
    url = "http://fixture:fixture-password@127.0.0.1:9000/app?token=fixture-token"
    engine = ScanEngine(
        url=url, output_dir=str(tmp_path / "scan"), checks=["security_headers"],
        llm_provider="none", open_report=False, enable_ai_analysis=False,
        enable_component_intel=False, enable_tls_scan=False, phase_owner=owner,
    )
    hashed = []
    sha256 = phase_gate.hashlib.sha256
    monkeypatch.setattr(phase_gate.hashlib, "sha256", lambda data: (hashed.append(data), sha256(data))[1])
    try:
        engine.target_urls = [url]
        phase_gate.prepare(engine)
        original = phase_gate.policy_fingerprint(engine)
        assert owner.fact_provider(URL, "GET", "")["policy_valid"]
        engine.target_urls = [url.replace("fixture-token", "changed-token")]
        assert phase_gate.policy_fingerprint(engine) == original
        assert not owner.fact_provider(URL, "GET", "")["policy_valid"]
        for raw in hashed:
            assert not any(value in raw for value in (b"fixture-password", b"fixture-token", b"changed-token"))
        assert "_send_policy_rules" not in (tmp_path / "scan" / "checkpoint.json").read_text()
    finally:
        owner.close()


class _EventSurface:
    def __init__(self):
        self.events = {}

    def on(self, name, callback):
        self.events.setdefault(name, []).append(callback)

    def emit(self, name, event=None):
        for callback in self.events.get(name, ()):
            callback() if event is None else callback(event)


async def _browser_guard_fixture(owner, native_goto=None, engine=None, relay=None):
    cdp, network, page, context, browser = (_EventSurface() for _ in range(5))
    page.frames = [object()]
    page.context = context
    context.pages = [page]
    browser.contexts = [context]

    async def send(method, params=None):
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "frame"}}}

    async def session(*_):
        return network

    async def root_session():
        return cdp

    async def nothing(*_):
        pass

    cdp.send = network.send = send
    context.new_cdp_session = session
    context.add_init_script = context.route_web_socket = nothing
    page.goto = native_goto or nothing
    browser.new_context = nothing
    browser.new_browser_cdp_session = root_session
    await phase_gate.guard_browser(engine or _engine(owner),
                                   SimpleNamespace(_browser=browser, _active_proxy_relay=relay))
    return cdp, network, page, context, browser


def _paused(rid, **extra):
    return dict(requestId=rid, networkId="network-" + rid, frameId="frame",
                request={"url": URL, "method": "GET"}, resourceType="Fetch", **extra)


async def _flush_events():
    for _ in range(8):
        await asyncio.sleep(0)


def test_the_relay_admits_only_destinations_the_gate_allowed(tmp_path):
    """許可一覧は判定の事実からだけできる。範囲外や判定の無い宛先は入らない。"""
    owner = _owner(tmp_path)
    facts = owner.fact_provider
    owner.fact_provider = lambda url, *args: {**facts(url, *args), "action_in_scope": "outside" not in url}
    approved = phase_gate._approved_endpoints(owner)
    assert approved is phase_gate._approved_endpoints(owner) and approved == set()
    for url in ("http://Example.test./a", "https://[0:0:0:0:0:0:0:1]:8443/", "http://日本.test:81/",
                "http://outside.test/", ""):
        owner.fact_provider(url, "GET", "")
    assert approved == {("example.test.", 80), ("::1", 8443), ("xn--wgv71a.test", 81)}
    owner.close()


@pytest.mark.parametrize("kind", ["socks", "http"])
def test_an_unapproved_destination_does_not_get_through_the_relay(kind):
    from wscan import proxy_relay

    async def exercise():
        reached = []

        async def serve(reader, writer):
            head = await reader.readuntil(b"\r\n\r\n")
            reached.append(head.split(b"\r\n")[0])
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            writer.close()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        if kind == "socks":
            relay = proxy_relay.SocksGate()
            await relay.start()
        else:  # 上流 proxy の代わりに、受けた開始行を記録する受信側を置く。
            relay = await proxy_relay.start_proxy_relay(f"http://127.0.0.1:{port}", allow_unauthenticated=True)
            relay.approved = set()
        relay_port = int(relay.url.rpartition(":")[2])

        async def ask(target):
            reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
            if kind == "socks":
                writer.write(b"\x05\x01\x00")
                assert await reader.readexactly(2) == b"\x05\x00"
                writer.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + target.to_bytes(2, "big"))
                if (await reader.readexactly(10))[1]:
                    writer.close()
                    return 403
                writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            else:
                writer.write(f"GET http://127.0.0.1:{target}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            status = int((await reader.readline()).split()[1])
            writer.close()
            return status

        try:
            assert await ask(port) == 403 and reached == []
            relay.approved.add(("127.0.0.1", port))
            assert await ask(port) == 200 and len(reached) == 1
            assert await ask(port + 1) == 403 and len(reached) == 1
            if kind == "http":
                reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
                writer.write(b"CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n")
                assert b"403" in await reader.readline() and len(reached) == 1
                writer.close()
        finally:
            await relay.close()
            server.close()

    asyncio.run(asyncio.wait_for(exercise(), 30))


@pytest.mark.parametrize("stop", [None, pc.ControlCommandKind.PAUSE, pc.ControlCommandKind.CANCEL,
                                  pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY])
def test_the_gate_answers_every_authentication_challenge(tmp_path, stop):
    """対象には資格情報を出さない。proxy には中継の値を 1 回だけ返し、停止後は返さない。"""
    owner = _owner(tmp_path)

    async def exercise():
        cdp, *_ = await _browser_guard_fixture(owner, relay=SimpleNamespace(
            username="u", password="p", authenticates=False))
        calls = []

        async def send(method, params=None):
            assert method == "Fetch.continueWithAuth"
            calls.append(params["authChallengeResponse"])

        cdp.send = send
        if stop:
            _cancel(owner, stop)
        for source in ("Server", "Proxy", "Proxy"):
            cdp.emit("Fetch.authRequired", {"requestId": "r", "authChallenge": {"source": source}})
            await _flush_events()
        cancel = {"response": "CancelAuth"}
        provide = {"response": "ProvideCredentials", "username": "u", "password": "p"}
        assert calls == [cancel, cancel if stop else provide, cancel]
        # 一時停止で打ち切った認証は、407 を結果と読まずに単位をやり直す。
        assert bool(getattr(owner, "pause_background", 0)) is (stop == pc.ControlCommandKind.PAUSE)

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_only_authority_interception_takes_over_target_authentication():
    """権限の無い実行は今までどおり。権限付きは page 単位の傍受でも認証要求を受けて打ち切る。"""
    params, answer = browser_module._header_fetch_enable_params, browser_module._fetch_auth_response
    assert "handleAuthRequests" not in params(None)
    assert "handleAuthRequests" not in params(SimpleNamespace(authenticates=False))
    assert params(None, True)["handleAuthRequests"] is True
    owner = SimpleNamespace(pause_pending=lambda: False, sends_halted=lambda: False)
    assert answer("Server", None, set(), "r") == {"response": "Default"}
    assert answer("Server", None, set(), "r", owner) == {"response": "CancelAuth"}


@pytest.mark.parametrize("content_type,padded", [
    (None, True), ("", True), ("text/html; charset=shift_jis", True), ("text/plain", True),
    ("application/json", True), ("application/problem+json", True), ("application/xhtml+xml", True),
    ("image/png", False), ("application/pdf", False), ("application/octet-stream", False), ("font/woff2", False),
])
def test_an_empty_error_document_is_padded_only_where_the_body_stays_empty(content_type, padded):
    headers = [] if content_type is None else [{"name": "Content-Type", "value": content_type}]
    assert phase_gate._can_pad_empty_error(headers) is padded
    assert phase_gate._can_pad_empty_error(headers + [{"name": "Content-Disposition",
                                                       "value": "attachment; filename=a"}]) is False


def test_authority_registers_no_route_that_would_take_authentication_from_the_gate():
    async def exercise(authority):
        routes = []

        async def route(*args):
            routes.append(args)

        manager = BrowserManager(headless=True)
        manager._context = SimpleNamespace(route=route)
        manager.require_prefetch_off = authority
        assert await manager.install_runtime_scope_guard(ScopePolicy(target_urls=("http://127.0.0.1",)))
        assert manager._runtime_scope_check is not None
        return len(routes)

    assert [asyncio.run(exercise(False)), asyncio.run(exercise(True))] == [1, 0]


def test_same_url_failure_cannot_settle_another_request_during_handoff(tmp_path):
    owner = _owner(tmp_path)

    async def exercise():
        cdp, network, _, context, _ = await _browser_guard_fixture(owner)
        entered, release = asyncio.Event(), asyncio.Event()

        async def send(method, params=None):
            if method == "Fetch.continueRequest" and params["requestId"] == "first":
                entered.set()
                await release.wait()

        cdp.send = send
        cdp.emit("Fetch.requestPaused", _paused("first"))
        await entered.wait()
        cdp.emit("Fetch.requestPaused", _paused("second"))
        await _flush_events()
        context.emit("requestfailed", SimpleNamespace(url=URL, method="GET"))
        network.emit("Network.loadingFailed", {"requestId": "network-second"})
        cdp.emit("Fetch.requestPaused", _paused("second", responseErrorReason="Aborted"))
        await _flush_events()
        assert owner.in_flight_count == 1
        _cancel(owner, pc.ControlCommandKind.PAUSE)
        assert owner.execution_state.status == pc.Status.STOPPING
        release.set()
        await _flush_events()
        assert owner.execution_state.status == pc.Status.STOPPING
        cdp.emit("Fetch.requestPaused", _paused("first", responseStatusCode=200))
        await _flush_events()
        assert owner.execution_state.status == pc.Status.PAUSED
        assert _counts(owner) == (2, 0, 0)

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


@pytest.mark.parametrize("terminal", [
    "failure", "response", "page", "context", "browser", "error", "cancel", "destroyed", "canceled_failure",
])
def test_browser_terminal_events_wait_for_handoff_return(tmp_path, terminal):
    owner = _owner(tmp_path)

    async def exercise():
        cdp, network, page, context, browser = await _browser_guard_fixture(owner)
        entered, release = asyncio.Event(), asyncio.Event()

        async def send(method, params=None):
            if method == "Fetch.continueRequest":
                entered.set()
                await release.wait()
                if terminal == "error":
                    raise ConnectionError("fixture")

        cdp.send = send
        cdp.emit("Fetch.requestPaused", _paused("first"))
        await entered.wait()
        if terminal in ("failure", "cancel", "canceled_failure"):
            network.emit("Network.loadingFailed", {
                "requestId": "network-first", "canceled": terminal == "canceled_failure"})
            if terminal == "cancel":
                for task in asyncio.all_tasks():
                    if task.get_coro().__qualname__.endswith("guard_browser.<locals>.decide"):
                        task.cancel()
        elif terminal == "response":
            cdp.emit("Fetch.requestPaused", _paused("first", responseStatusCode=200))
        elif terminal in ("page", "context"):
            (page if terminal == "page" else context).emit("close")
        elif terminal == "browser":
            browser.emit("disconnected")
        elif terminal == "destroyed":
            cdp.emit("Target.targetDestroyed", {"targetId": "frame"})
        await _flush_events()
        _cancel(owner, pc.ControlCommandKind.PAUSE)
        assert owner.in_flight_count == 1
        assert owner.execution_state.status == pc.Status.STOPPING
        release.set()
        await _flush_events()
        assert owner.in_flight_count == (1 if terminal in ("page", "destroyed", "canceled_failure") else 0)
        assert owner.execution_state.status == (
            pc.Status.STOPPING if terminal in ("page", "destroyed", "canceled_failure") else pc.Status.PAUSED)
        if terminal == "canceled_failure":
            network.emit("Network.loadingFailed", {"requestId": "network-first", "canceled": False})
        else:
            network.emit("Network.loadingFailed", {"requestId": "network-first"})
        assert owner.in_flight_count == 0
        assert owner.execution_state.status == pc.Status.PAUSED
        page.emit("close")
        browser.emit("disconnected")
        assert _counts(owner) == (1, 0, 0)

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


@pytest.mark.parametrize("resource_type,alive", [
    ("XHR", False),  # 消えた frame（popup の最初の遷移・削除した iframe）。
    ("Ping", False),  # beacon は frame より長く生きる。
    ("XHR", True),  # 親の process へ戻った iframe は target だけが消える。
])
def test_destroyed_target_alone_does_not_return_a_request_slot(tmp_path, resource_type, alive):
    owner = _owner(tmp_path)

    async def exercise():
        cdp, network, _, _, _ = await _browser_guard_fixture(owner)

        async def send(method, params=None):
            if method == "Page.getFrameTree":
                children = [{"frame": {"id": "gone"}}] if alive else []
                return {"frameTree": {"frame": {"id": "frame"}, "childFrames": children}}

        network.send = send
        cdp.emit("Fetch.requestPaused", {**_paused("first"), "frameId": "gone", "resourceType": resource_type})
        await _flush_events()
        cdp.emit("Target.targetDestroyed", {"targetId": "other"})
        await _flush_events()
        assert owner.in_flight_count == 1
        cdp.emit("Target.targetDestroyed", {"targetId": "gone"})
        await _flush_events()
        assert owner.in_flight_count == 1

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_response_stage_drops_only_the_speculation_rules_header(tmp_path):
    owner, calls = _owner(tmp_path), []

    async def exercise():
        cdp, *_ = await _browser_guard_fixture(owner)

        async def send(method, params=None):
            calls.append((method, params))

        cdp.send = send
        keep = [{"name": "Set-Cookie", "value": "a=1"}, {"name": "Set-Cookie", "value": "b=2"}]
        rules = {"name": "Speculation-Rules", "value": '"/rules.json"'}
        for rid, headers in (("plain", keep), ("rules", [keep[0], rules, keep[1]])):
            cdp.emit("Fetch.requestPaused", _paused(rid, responseStatusCode=200, responseHeaders=headers))
        await _flush_events()
        assert calls == [
            ("Fetch.continueResponse", {"requestId": "plain"}),
            ("Fetch.continueResponse", {"requestId": "rules", "responseCode": 200, "responseHeaders": keep})]

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_browser_unknown_identity_keeps_slot_after_page_close(tmp_path):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})

    async def exercise():
        cdp, network, page, context, browser = await _browser_guard_fixture(owner)
        event = _paused("unknown")
        del event["networkId"]
        cdp.emit("Fetch.requestPaused", event)
        await _flush_events()
        network.emit("Network.loadingFailed", {"requestId": "unrelated"})
        context.emit("requestfailed", SimpleNamespace(url=URL, method="GET"))
        assert owner.in_flight_count == 1
        page.emit("close")
        assert owner.in_flight_count == 1
        browser.emit("disconnected")
        assert owner.in_flight_count == 0
        ticket = await owner.reserve_send_async(URL)
        owner.settle_send(ticket)
        assert _counts(owner) == (1, 0, 0)

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


@pytest.mark.parametrize("stage", ["waiting", "reserved", "dispatched"])
@pytest.mark.parametrize("failure", ["timeout", "cancel", "abort", "fail_request"])
def test_goto_failure_cancels_only_unsent_document_at_each_reservation_stage(tmp_path, stage, failure):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner = _owner(tmp_path, budget_limits={"concurrency": 1})

    async def exercise():
        fixture, calls = {}, []
        fail, submitted, finish_handoff = asyncio.Event(), asyncio.Event(), asyncio.Event()
        error = AbortScan("fixture") if failure == "abort" else NavigationTimeout("fixture")

        async def goto(*args, **kwargs):
            cdp, network = fixture["cdp"], fixture["network"]
            network.emit("Network.requestWillBeSent", {"requestId": "network-main", "frameId": "frame", "type": "Document", "request": {"url": URL}})
            event = _paused("main")
            event["resourceType"] = "Document"
            cdp.emit("Fetch.requestPaused", event)
            await fail.wait()
            raise error

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto)
        fixture.update(cdp=cdp, network=network)

        async def send(method, params=None):
            calls.append((method, params))
            if method == "Fetch.continueRequest":
                submitted.set()
                await finish_handoff.wait()
            if method == "Fetch.failRequest" and failure == "fail_request":
                raise RuntimeError("fixture: failRequest failed")

        cdp.send = send
        old = None
        if stage == "waiting":
            old = owner.reserve_send(URL)
            owner.dispatch_send(old)
        elif stage == "reserved":
            reserve = owner.reserve_send_async

            async def reserved(*args):
                ticket = await reserve(*args)
                if failure == "cancel":
                    task.cancel()
                else:
                    fail.set()  # 呼出元は予約後・dispatch 前に失敗を確定する。
                return ticket

            owner.reserve_send_async = reserved

        task = asyncio.create_task(page.goto(URL))
        if stage == "dispatched":
            await submitted.wait()
        else:
            await _flush_events()
        if failure == "cancel":
            task.cancel()
        else:
            fail.set()
        with pytest.raises(asyncio.CancelledError if failure == "cancel" else type(error)) as caught:
            await task
        if failure != "cancel":
            assert caught.value is error
        assert not owner._slot_waiters
        if stage != "dispatched":
            assert not any(method == "Fetch.continueRequest" for method, _ in calls)
            assert any(method == "Fetch.failRequest" for method, _ in calls)
            assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
            if old:
                assert owner.in_flight_count == 1
                owner.settle_send(old)
            assert owner.in_flight_count == 0
        else:
            assert owner.in_flight_count == 1
            assert not any(method == "Fetch.failRequest" for method, _ in calls)
            network.emit("Network.loadingFailed", {"requestId": "network-main"})
            assert owner.in_flight_count == 1  # handoff はまだ戻っていない。
        finish_handoff.set()
        await _flush_events()
        assert owner.in_flight_count == 0
        assert not owner._open_tickets

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_failed_operation_does_not_cancel_a_prior_normal_goto(tmp_path):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})

    async def exercise():
        ready, finish = asyncio.Event(), asyncio.Event()
        calls = []

        async def native_goto(*args, **kwargs):
            network.emit("Network.requestWillBeSent", {
                "requestId": "network-normal", "frameId": "frame", "type": "Document",
                "request": {"url": URL},
            })
            cdp.emit("Fetch.requestPaused", {**_paused("normal"), "resourceType": "Document"})
            await _flush_events()
            ready.set()
            await finish.wait()
            return "normal navigation completed"

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, native_goto)

        async def send(method, params=None):
            calls.append((method, (params or {}).get("requestId")))

        cdp.send = send
        cdp.emit("Fetch.requestPaused", _paused("held"))
        await _flush_events()
        task = asyncio.create_task(page.goto(URL))
        await ready.wait()
        with pytest.raises(TimeoutError):
            async with page._vulix_drop_on_failure():
                raise TimeoutError("independent operation failed")
        network.emit("Network.loadingFailed", {"requestId": "network-held"})
        for _ in range(20):
            await asyncio.sleep(0)
        finish.set()
        assert await task == "normal navigation completed"
        return calls

    try:
        calls = asyncio.run(exercise())
        assert ("Fetch.continueRequest", "normal") in calls
        assert not any(method == "Fetch.failRequest" and rid == "normal" for method, rid in calls)
    finally:
        owner.close()


def test_non_lifo_operation_exit_does_not_restore_cancelled_goto(tmp_path):
    owner = _owner(tmp_path)

    async def exercise():
        started, fail_outer = asyncio.Event(), asyncio.Event()
        calls = []

        async def native_goto(*args, **kwargs):
            started.set()
            await fail_outer.wait()
            raise TimeoutError("outer goto failed first")

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, native_goto)

        async def send(method, params=None):
            calls.append((method, (params or {}).get("requestId")))

        cdp.send = send
        outer_task = asyncio.create_task(page.goto(URL))
        await started.wait()
        async with page._vulix_drop_on_failure():
            fail_outer.set()
            with pytest.raises(TimeoutError):
                await outer_task
        # 外側 goto が先に失敗して終了し、重なっていた drop_on_failure が後から正常終了しても、
        # 終了済みの cancelled nav が復元されず、後続の通常 non-goto Document が継続できる。
        network.emit("Network.requestWillBeSent", {
            "requestId": "network-later", "frameId": "frame", "type": "Document",
            "request": {"url": URL},
        })
        cdp.emit("Fetch.requestPaused", {**_paused("later"), "resourceType": "Document"})
        cdp.emit("Fetch.requestPaused", {**_paused("later-no-net"), "resourceType": "Document"})
        await _flush_events()
        return calls

    try:
        calls = asyncio.run(exercise())
        assert ("Fetch.continueRequest", "later") in calls
        assert ("Fetch.continueRequest", "later-no-net") in calls
        assert not any(method == "Fetch.failRequest" and rid in ("later", "later-no-net")
                       for method, rid in calls)
    finally:
        owner.close()


def test_document_replacement_does_not_release_an_unanswered_fetch_slot(tmp_path):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})

    async def exercise():
        cdp, network, _, _, _ = await _browser_guard_fixture(owner)
        continued = []

        async def send(method, params=None):
            if method == "Fetch.continueRequest":
                continued.append(params["requestId"])

        cdp.send = send
        network.emit("Network.requestWillBeSent", {
            "requestId": "network-old", "frameId": "frame", "type": "Fetch", "request": {"url": URL},
        })
        cdp.emit("Fetch.requestPaused", _paused("old"))
        await _flush_events()
        assert continued == ["old"] and owner.in_flight_count == 1

        network.emit("Page.frameNavigated", {"frame": {"id": "frame"}})
        await _flush_events()
        assert owner.in_flight_count == 1

        cdp.emit("Fetch.requestPaused", _paused("new"))
        await _flush_events()
        assert continued == ["old"] and owner.in_flight_count == 1

        network.emit("Network.loadingFailed", {"requestId": "network-old"})
        await _flush_events()
        assert continued == ["old", "new"] and owner.in_flight_count == 1

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_browser_slot_wait_timeout_fails_unsent_request_and_marks_incomplete(tmp_path, monkeypatch):
    from wscan.engine import ScanEngine

    monkeypatch.setattr(phase_gate, "_BROWSER_SLOT_WAIT_LIMIT", 0.01)
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})
    old = owner.reserve_send(URL)
    owner.dispatch_send(old)
    engine = SimpleNamespace(phase_owner=owner, wave_errors=[])

    async def exercise():
        calls = []
        cdp, _, _, _, _ = await _browser_guard_fixture(owner, engine=engine)

        async def send(method, params=None):
            calls.append((method, (params or {}).get("requestId")))

        cdp.send = send
        cdp.emit("Fetch.requestPaused", _paused("queued"))
        await asyncio.sleep(.05)
        assert ("Fetch.failRequest", "queued") in calls
        assert not any(method == "Fetch.continueRequest" for method, _ in calls)
        assert owner.in_flight_count == 1
        assert "phase_concurrency_wait_timeout" in engine.wave_errors
        assert not owner._slot_waiters and not owner._open_tickets.keys() - {old.ticket_id}

    try:
        asyncio.run(exercise())
        terminal = ScanEngine.__new__(ScanEngine)
        terminal.phase_owner = owner
        terminal.wave_errors = engine.wave_errors
        assert terminal._terminal_status() == "incomplete"
        owner.settle_send(old)  # only an actual terminal event permits releasing the old slot.
        assert owner.in_flight_count == 0
    finally:
        owner.close()


def test_goto_timeout_does_not_cancel_fetch_image_iframe_or_other_page_waiters(tmp_path):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner = _owner(tmp_path, budget_limits={"concurrency": 1})

    async def exercise():
        fixture, continued = {}, []
        fail = asyncio.Event()

        async def goto(*args, **kwargs):
            cdp, network = fixture["cdp"], fixture["network"]
            network.emit("Network.requestWillBeSent", {"requestId": "network-main", "frameId": "frame", "type": "Document", "request": {"url": URL}})
            event = _paused("main")
            event["resourceType"] = "Document"
            cdp.emit("Fetch.requestPaused", event)
            await fail.wait()
            raise NavigationTimeout("fixture")

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto)
        fixture.update(cdp=cdp, network=network)

        async def send(method, params=None):
            if method == "Fetch.continueRequest":
                continued.append(params["requestId"])
                cdp.emit("Fetch.requestPaused", _paused(params["requestId"], responseStatusCode=200))

        cdp.send = send
        old = owner.reserve_send(URL)
        owner.dispatch_send(old)
        task = asyncio.create_task(page.goto(URL))
        await _flush_events()
        for rid, kind, frame in (("fetch", "Fetch", "frame"), ("image", "Image", "frame"),
                                 ("iframe", "Document", "child"), ("other", "Document", "other-page")):
            event = _paused(rid)
            event.update(resourceType=kind, frameId=frame)
            cdp.emit("Fetch.requestPaused", event)
        await _flush_events()
        fail.set()
        with pytest.raises(NavigationTimeout):
            await task
        assert len(owner._slot_waiters) == 4
        owner.settle_send(old)
        for _ in range(40):
            await _flush_events()
            if len(continued) == 4 and not owner.in_flight_count:
                break
        assert set(continued) == {"fetch", "image", "iframe", "other"}
        assert not owner._slot_waiters
        assert owner.in_flight_count == 0

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_goto_unknown_document_identity_is_not_sent_and_records_reason(tmp_path):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner, fixture = _owner(tmp_path), {}
    engine = SimpleNamespace(phase_owner=owner, wave_errors=[])

    async def exercise():
        async def goto(*args, **kwargs):
            fixture["cdp"].emit("Fetch.requestPaused", {**_paused("main"), "resourceType": "Document"})
            await _flush_events()
            raise NavigationTimeout("fixture")

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto, engine)
        fixture.update(cdp=cdp, network=network)
        with pytest.raises(NavigationTimeout):
            await page.goto(URL)
        assert _counts(owner) == (0, 0, 0)
        assert "phase_navigation_identity_ambiguous" in engine.wave_errors

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def _emit_document(fixture, rid):
    fixture["network"].emit("Network.requestWillBeSent", {
        "requestId": "network-" + rid, "frameId": "frame", "type": "Document", "request": {"url": URL}})
    fixture["cdp"].emit("Fetch.requestPaused", {**_paused(rid), "resourceType": "Document"})


@pytest.mark.parametrize("fails", [True, False])
def test_goto_sends_redirect_documents_and_drops_late_response_only_after_failure(tmp_path, fails):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner, fixture, calls = _owner(tmp_path), {}, []
    engine = SimpleNamespace(phase_owner=owner, wave_errors=[])

    async def exercise():
        async def goto(*args, **kwargs):
            # 画面の script による転送は、同じ goto の中の 2 件目の main Document になる。
            _emit_document(fixture, "entry")
            _emit_document(fixture, "moved")
            await _flush_events()
            if fails:
                raise NavigationTimeout("fixture")

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto, engine)
        fixture.update(cdp=cdp, network=network)

        async def send(method, params=None):
            calls.append((method, params["requestId"]))
            return {"body": "", "base64Encoded": True}  # Fetch.getResponseBody の形

        cdp.send = send
        if fails:
            with pytest.raises(NavigationTimeout):
                await page.goto(URL)
        else:
            await page.goto(URL)
        assert [c for c in calls if c[0] == "Fetch.continueRequest"] == [
            ("Fetch.continueRequest", "entry"), ("Fetch.continueRequest", "moved")]
        cdp.emit("Fetch.requestPaused", {**_paused("moved"), "resourceType": "Document", "responseStatusCode": 200})
        await _flush_events()
        assert calls[-1] == ("Fetch.failRequest" if fails else "Fetch.continueResponse", "moved")
        assert engine.wave_errors == (["phase_navigation_failed"] if fails else [])

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_goto_timeout_cancels_every_unsent_main_document_of_that_goto(tmp_path):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner, fixture, calls = _owner(tmp_path, budget_limits={"concurrency": 1}), {}, []

    async def exercise():
        async def goto(*args, **kwargs):
            _emit_document(fixture, "entry")
            _emit_document(fixture, "moved")
            await _flush_events()
            raise NavigationTimeout("fixture")

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto)
        fixture.update(cdp=cdp, network=network)

        async def send(method, params=None):
            calls.append((method, params["requestId"]))

        cdp.send = send
        old = owner.reserve_send(URL)
        owner.dispatch_send(old)
        with pytest.raises(NavigationTimeout):
            await page.goto(URL)
        owner.settle_send(old)
        await _flush_events()
        assert sorted(calls) == [("Fetch.failRequest", "entry"), ("Fetch.failRequest", "moved")]
        assert not owner._slot_waiters and not owner._open_tickets

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


def test_goto_cleanup_finishes_before_next_goto_and_late_paused_event_cannot_send(tmp_path):
    from playwright.async_api import TimeoutError as NavigationTimeout

    owner, fixture = _owner(tmp_path, budget_limits={"concurrency": 1}), {}

    async def exercise():
        calls, entered_fail, release_fail = [], asyncio.Event(), asyncio.Event()

        async def goto(url, **kwargs):
            calls.append(url)
            rid = "first" if len(calls) == 1 else "next"
            fixture["network"].emit("Network.requestWillBeSent", {
                "requestId": "network-" + rid, "frameId": "frame", "type": "Document", "request": {"url": URL}})
            if rid == "first":
                fixture["cdp"].emit("Fetch.requestPaused", {**_paused(rid), "resourceType": "Document"})
                await _flush_events()
                raise NavigationTimeout("fixture")
            return "next navigation"

        cdp, network, page, _, _ = await _browser_guard_fixture(owner, goto)
        fixture.update(cdp=cdp, network=network)
        old = owner.reserve_send(URL)
        owner.dispatch_send(old)
        continued = []

        async def send(method, params=None):
            if method == "Fetch.failRequest":
                entered_fail.set()
                await release_fail.wait()
            if method == "Fetch.continueRequest":
                continued.append(params["requestId"])

        cdp.send = send
        first = asyncio.create_task(page.goto(URL))
        await entered_fail.wait()
        next_goto = asyncio.create_task(page.goto(URL + "/next"))
        await _flush_events()
        assert len(calls) == 1 and not first.done()
        release_fail.set()
        with pytest.raises(NavigationTimeout):
            await first
        assert await next_goto == "next navigation"
        owner.settle_send(old)
        # 別 session の遅い通知も、失敗した goto の network identity のまま拒否する。
        cdp.emit("Fetch.requestPaused", {**_paused("first"), "resourceType": "Document"})
        await _flush_events()
        assert not continued
        assert not owner._slot_waiters and not owner._open_tickets

    try:
        asyncio.run(asyncio.wait_for(exercise(), 2))
    finally:
        owner.close()


def test_r5_r6_concurrency_limit_sync_refuse_async_wait_and_stopping_to_paused(tmp_path):
    """R5/R6: 同期は待たずに断り、非同期は空きを待ち、PAUSE は送信中の精算後に paused になる。"""
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})
    one = owner.reserve_send(URL)
    owner.dispatch_send(one)
    # 同期は待たずに concurrency_limit_reached で断り、run は閉じない
    with pytest.raises(PhaseFenceBlocked, match="concurrency_limit_reached"):
        owner.reserve_send(URL)
    assert not owner.fence_active()

    # 非同期は空きを待ち、精算で起きて取得できる
    async def wait_then_acquire():
        task = asyncio.create_task(owner.reserve_send_async(URL))
        await asyncio.sleep(0.03)
        assert not task.done()
        owner.settle_send(one)
        return await asyncio.wait_for(task, timeout=2)

    two = asyncio.run(wait_then_acquire())
    owner.dispatch_send(two)
    assert owner.in_flight_count == 1

    # 送信中に PAUSE → stopping、精算完了で paused へ移る
    _cancel(owner, pc.ControlCommandKind.PAUSE)
    assert owner.execution_state.status == pc.Status.STOPPING
    owner.settle_send(two)
    assert owner.in_flight_count == 0
    assert owner.execution_state.status == pc.Status.PAUSED
    owner.close()


def test_r7_ticket_registry_rejects_foreign_and_second_dispatch(tmp_path):
    """R7/G3: 未登録の券と 2 回目の dispatch を断り、精算済み ID を無制限に溜めない。"""
    from wscan.phase_runtime import SendTicket

    owner = _owner(tmp_path)
    assert not hasattr(owner, "_settled_ticket_ids")
    foreign = SendTicket("forged", URL, "GET")
    for fn in (owner.dispatch_send, owner.recheck_send, owner.settle_send):
        with pytest.raises(PhaseFenceBlocked, match="invalid_send_ticket"):
            fn(foreign)
    forged_closed = SendTicket("forged-closed", URL, "GET", owner_epoch=0, closed=True)
    with pytest.raises(PhaseFenceBlocked, match="invalid_send_ticket"):
        owner.settle_send(forged_closed)
    assert _counts(owner) == (0, 0, 0)

    ticket = owner.reserve_send(URL)
    with pytest.raises(PhaseFenceBlocked, match="ticket_not_dispatched"):
        owner.recheck_send(ticket)
    owner.dispatch_send(ticket)
    with pytest.raises(PhaseFenceBlocked, match="ticket_already_dispatched"):
        owner.dispatch_send(ticket)
    owner.recheck_send(ticket)
    owner.settle_send(ticket)
    owner.settle_send(ticket)  # 正規券の二重精算は冪等
    assert not owner._open_tickets and not owner._ticket_dispatched
    assert _counts(owner) == (1, 0, 0)
    owner.close()


def test_r8_unknown_reserved_and_unknown_llm_never_coerce_to_zero(tmp_path):
    """R8: reserved=None と LLM 不明は budget_unknown で断り、復元・snapshot で 0 に変えない。"""
    from dataclasses import replace
    from wscan import llm_budget
    from wscan.engine import ScanEngine

    # 1) reserved["target_requests"] が None なら budget_unknown
    owner = _owner(tmp_path / "res", budget_limits={"target_requests": 10})
    b = owner.execution_state.budget_ref
    owner.execution_state = replace(
        owner.execution_state, budget_ref=replace(b, reserved={**b.reserved, "target_requests": None}))
    with pytest.raises(PhaseFenceBlocked, match="budget_unknown"):
        owner.reserve_send(URL)
    owner.close()

    # 2) LLM の不明（None）は復元・snapshot で 0 にならず、上限あり予約は budget_unknown で断る
    owner_llm = _owner(tmp_path / "llm")
    owner_llm.checkpoint_state.llm_usage = {
        "requests": 1, "input_tokens": None, "output_tokens": None, "cost_usd": None, "pending": {},
    }
    assert owner_llm.sync_checkpoint_fields(owner_llm.checkpoint_state)
    state = llm_budget.ScanBudgetState(llm_budget.ScanBudget(tokens=100, cost_usd=10.0))
    engine = ScanEngine.__new__(ScanEngine)
    engine.enable_checkpoint = True
    engine.phase_owner = owner_llm
    engine.output_dir = tmp_path / "llm" / "scan"
    engine.payload_gen = SimpleNamespace(scan_budget_state=state)
    engine.all_findings = []
    engine.wave_errors = []
    engine._init_checkpoint()
    assert state.snapshot()["input_tokens"] is None and state.snapshot()["cost_usd"] is None
    used = owner_llm.execution_state.budget_ref.used
    assert used["llm_tokens"] is None and used["llm_cost_usd"] is None

    async def try_reserve():
        async with llm_budget.reserve(None, state, provider="ollama", base_url="", model="m",
                                      input_tokens=1, output_tokens=1):
            pass

    with pytest.raises(llm_budget.BudgetBlocked, match="budget_unknown"):
        asyncio.run(try_reserve())
    owner_llm.close()


def test_r9_unlimited_llm_ledger_wired_only_for_authority_owner(tmp_path):
    """R9: 権限付きの検査だけ上限無しの LLM 観測台帳を作り、通常・記録専用は変えない。"""
    from wscan import llm_budget
    from wscan.engine import ScanEngine

    common = dict(
        url=URL, checks=["security_headers"], llm_provider="ollama", ollama_url="http://127.0.0.1:9001",
        open_report=False, enable_component_intel=False, enable_tls_scan=False,
    )
    plain = ScanEngine(output_dir=str(tmp_path / "plain"), **common)
    assert plain.payload_gen.scan_budget_state is None

    rec_owner, _ = PhaseRunOwner.start_new(
        output_base=tmp_path / "rec", scan_dir=tmp_path / "rec" / "scan",
        target_url=URL, checks=["security_headers"], intent=_intent(), recording_only=True)
    rec_engine = ScanEngine(output_dir=str(tmp_path / "rec" / "scan"), phase_owner=rec_owner, **common)
    assert rec_engine.payload_gen.scan_budget_state is None
    rec_owner.close()

    auth_owner = _owner(tmp_path / "auth")
    auth_engine = ScanEngine(output_dir=str(tmp_path / "auth" / "scan"), phase_owner=auth_owner, **common)
    budget_state = auth_engine.payload_gen.scan_budget_state
    assert budget_state is not None
    assert budget_state.budget.tokens is None and budget_state.budget.cost_usd is None
    assert budget_state.on_change == auth_engine._persist_llm_usage
    assert llm_budget.budgeted(auth_engine.payload_gen) is False
    auth_owner.close()


def test_r10_directory_fsync_failure_is_strict_only_for_authority_head(tmp_path, monkeypatch):
    """R10: directory fsync の失敗は権限付きの系譜 head のみ例外にし、Agent marker は main と同じ。"""
    import os as _os
    import stat as _stat
    from wscan import phase_runtime as pr

    real_fsync = _os.fsync

    def fail_dir_fsync(fd):
        if _stat.S_ISDIR(_os.fstat(fd).st_mode):
            raise OSError("fixture dir fsync failed")
        return real_fsync(fd)

    owner = _owner(tmp_path / "auth")
    monkeypatch.setattr(pr.os, "fsync", fail_dir_fsync)
    marker = pr.write_legacy_agent_state_pointer(
        tmp_path / "agent",
        identity=pc.ExecutionIdentity("s", "r", "l", 1),
        revision=1,
    )
    assert marker.exists()
    with pytest.raises(PhaseFenceBlocked, match="persistence_failed"):
        owner.reserve_send(URL)
    assert owner.fence_active()
    owner.close()


@pytest.mark.parametrize("limit", [1, 2])
def test_full_concurrency_does_not_stop_a_phase_boundary(tmp_path, limit):
    owner = _owner(tmp_path, budget_limits={"concurrency": limit})
    for _ in range(limit):
        owner.dispatch_send(owner.reserve_send(URL))  # 応答待ちで枠が埋まる
    owner.advance_phase(pc.Phase.EXPLORE)
    state = owner.execution_state
    assert (state.phase, state.admission_closed, state.reason_code) == (pc.Phase.EXPLORE, False, None)
    with pytest.raises(PhaseFenceBlocked, match="concurrency_limit_reached"):
        owner.reserve_send(URL)  # 枠そのものは送信ごとに守る


@pytest.mark.parametrize("kind", [pc.ControlCommandKind.PAUSE, pc.ControlCommandKind.CANCEL,
                                 pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY])
def test_control_commands_keep_their_meaning_while_concurrency_is_full(tmp_path, kind):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})
    try:
        ticket = owner.reserve_send(URL)
        owner.dispatch_send(ticket)
        _cancel(owner, kind)
        assert owner.execution_state.reason_code != "budget_exhausted"
        assert owner.in_flight_count == 1
        owner.settle_send(ticket)
        if kind == pc.ControlCommandKind.PAUSE:
            assert owner.execution_state.status == pc.Status.PAUSED
    finally:
        owner.close()


def test_slots_left_in_flight_do_not_block_a_continuation(tmp_path):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})
    owner.dispatch_send(owner.reserve_send(URL))
    _cancel(owner)
    owner.finish_execution("aborted")
    source = pc.SourceRef(owner.identity.scan_id, owner.identity.run_id, owner.revision,
                          owner.execution_state.phase_visit_id)
    owner.close()
    resumed, receipt = PhaseRunOwner.open_continuation(
        output_base=tmp_path, source_dir=tmp_path / "scan", new_scan_dir=tmp_path / "next",
        target_url=URL, checks=["xss"], intent=_intent(pc.StartIntentKind.CHECKPOINT_RESUME, source))
    assert resumed is not None, receipt
    resumed.close()


def test_real_request_exhaustion_still_blocks_continuation(tmp_path):
    owner = _owner(tmp_path, budget_limits={"concurrency": 1, "target_requests": 1})
    owner.dispatch_send(owner.reserve_send(URL))
    _cancel(owner)
    owner.finish_execution("aborted")
    source = pc.SourceRef(owner.identity.scan_id, owner.identity.run_id, owner.revision,
                          owner.execution_state.phase_visit_id)
    owner.close()
    resumed, receipt = PhaseRunOwner.open_continuation(
        output_base=tmp_path, source_dir=tmp_path / "scan", new_scan_dir=tmp_path / "next",
        target_url=URL, checks=["xss"], intent=_intent(pc.StartIntentKind.CHECKPOINT_RESUME, source))
    assert resumed is None
    assert receipt.reason_code == "budget_exhausted"


@pytest.mark.parametrize("markup", [
    b'<script type=speculationrules>{}</script>',
    b'<SCRIPT  TYPE = " SpeculationRules\n">{}</SCRIPT>',
    b"<script nonce=a data-x='>' type='speculationrules'>{}</script>",
    b'<script/type=speculationrules>{}</script>',
    b'<script type="speculation&#114;ules">{}</script>',
    b'<script type="&#x73;peculationrule&#115">{}</script>',
    b'<template shadowrootmode=open><script type=speculationrules>{}</script></template>',
    b'<!-- <script x="--> <script type=speculationrules>{}</script>',
    b'<h:script type="speculationrules">{}</h:script>',
    "<é:script type=speculationrules>{}</é:script>".encode(),
])
def test_documents_with_rule_like_tags_are_not_displayed(markup):
    assert phase_gate.document_body_judgeable(b"<p>\x93\xfa</p>" + markup) is False


@pytest.mark.parametrize("markup", [
    b"<script>s.type = 'speculationrules'</script>",
    b'<script type=module>"speculationrules"</script>',
    b'<script type=text/plain type=speculationrules></script>',
    b'<p type=speculationrules>speculationrules</p>',
    b'<script type="speculationrules-x">{}</script>',
])
def test_other_documents_are_left_byte_for_byte(markup):
    assert phase_gate.document_body_judgeable(markup) is True


def test_documents_that_cannot_be_judged_are_reported():
    def headers(**values):
        return [{"name": k.replace("_", "-"), "value": v} for k, v in values.items()]

    judge = phase_gate.document_headers_judgeable
    limit = phase_gate._DOCUMENT_BODY_LIMIT
    assert judge(headers(content_type="text/html; charset=shift_jis")) is True
    assert judge([]) is True
    assert judge(headers(content_type="image/png")) is False
    assert judge(headers(content_type="text/html", content_disposition="attachment")) is False
    assert judge(headers(content_type="multipart/x-mixed-replace; boundary=a")) is None
    assert judge(headers(content_type="text/html; charset=UTF-16LE")) is None
    assert judge(headers(content_type='text/html; charset="unicode"')) is None
    assert judge(headers(content_type="")) is True
    assert judge(headers(content_type="garbage")) is True
    assert judge(headers(content_type="text/html") + headers(content_type="image/png")) is True
    assert judge(headers(content_type="text/html", content_disposition="inline")
                 + headers(content_disposition="attachment")) is True
    assert judge(headers(content_type="text/html", content_length=str(limit + 1))) is None
    assert phase_gate.document_body_judgeable(b"\xff\xfe<\x00") is False
    assert phase_gate.document_body_judgeable(b'<!DOCTYPE x [<!ENTITY a "b">]>') is False
    assert phase_gate.document_body_judgeable(b"a" * (limit + 1)) is False
    assert phase_gate.document_body_judgeable(b"<\x00s\x00") is False
    # ISO-2022-JP の切替を挟んで隠した規則は判定しない。普通の日本語の本文は通す。
    assert phase_gate.document_body_judgeable(b"<scr\x1b(Bipt type=specu\x1b(Jlationrules>{}</script>") is False
    japanese = "<p>漢字</p><script>x</script>".encode("iso-2022-jp")
    assert phase_gate.document_body_judgeable(japanese) is True
    # 属性を読み直させる本文は、時間を使わずに判定できないとする。
    for heavy in (b"<script " * 20_000 + b"a " * 20_000, b"<script " * 20_000 + b'a="' + b"x" * 4_000_000):
        started = time.monotonic()
        assert phase_gate.document_body_judgeable(heavy) is False
        assert time.monotonic() - started < 1


def test_document_inspection_never_changes_script_strings_or_response_evidence():
    # 通常の script の文字列にも見える tag がある。CSP hash と元本文を変えてはいけない。
    body = b'''<script nonce="n">const sample = '<script type=speculationrules>{}</scr' + 'ipt>';</script>'''
    assert phase_gate.document_body_judgeable(body) is False
    assert phase_gate.document_body_judgeable(b'<script nonce="n">document.title="ok"</script>') is True


@pytest.mark.parametrize("recording", [False, True])
def test_document_refusal_is_incomplete_only_for_authority(tmp_path, recording):
    from wscan.engine import ScanEngine
    engine = ScanEngine.__new__(ScanEngine)
    engine.wave_errors = ["phase_document_not_judged"]
    engine.phase_owner = SimpleNamespace(recording_only=recording)
    assert engine._terminal_status() == ("done" if recording else "incomplete")


def test_only_authority_changes_how_the_browser_is_launched(tmp_path, monkeypatch):
    """権限なし・記録専用の起動呼び出しは変えない。権限付きは通常の起動へ戻らない。"""

    calls = []

    class Chromium:
        async def launch(self, **kwargs):
            calls.append(("launch", kwargs))
            raise RuntimeError("stop here")

        async def launch_persistent_context(self, profile, **kwargs):
            calls.append(("persistent", kwargs))
            raise RuntimeError("stop here")

    async def stop():
        pass

    async def start():
        return SimpleNamespace(chromium=Chromium(), stop=stop)

    monkeypatch.setattr(browser_module, "async_playwright", lambda: SimpleNamespace(start=start))
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    manager = browser_module.BrowserManager(headless=True)  # 同じ manager を順に使い回す
    plain = ("launch", {"headless": True,
                        "args": ["--disable-web-security", "--disable-features=IsolateOrigins"]})
    # 権限付きは Playwright の無効化一覧を上書きせず、名前解決を止め、中継を必ず通す。
    prefetch_off = ("persistent", {
        "headless": True, "channel": "chromium",
        "args": ["--disable-web-security", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                 "--disable-site-isolation-trials"]})

    for owner, expected, error in (
            (None, plain, "stop here"),
            (SimpleNamespace(recording_only=False), prefetch_off, "prefetch_off_browser_unavailable"),
            (SimpleNamespace(recording_only=True), plain, "stop here"),
    ):
        calls.clear()
        phase_gate.prepare_launch(SimpleNamespace(phase_owner=owner), manager)
        with pytest.raises(Exception, match=error):
            asyncio.run(manager.init())
        relayed = [kwargs.pop("proxy")["server"] for kind, kwargs in calls if kind == "persistent"]
        assert calls == [expected]
        assert all(server.startswith("socks5://127.0.0.1:") for server in relayed)
        assert bool(relayed) == (expected is prefetch_off) and manager._proxy_relay is None
        assert list(tmp_path.glob("wscan-profile-*")) == []

    # 権限付きで中継できない proxy は、起動せずに断る (browser が proxy を直接使うと宛先を限れない)。
    calls.clear()
    socks = browser_module.BrowserManager(headless=True, proxy="socks5://127.0.0.1:1080")
    phase_gate.prepare_launch(SimpleNamespace(phase_owner=SimpleNamespace(recording_only=False)), socks)
    with pytest.raises(phase_gate.PhaseUnsupported, match="authority_proxy_unsupported"):
        asyncio.run(socks.init())
    assert calls == []


def test_async_send_guard_and_httpx_bound_concurrency_wait(tmp_path, monkeypatch):
    """concurrency=1 が占有中でも route.fetch と httpx の予約待ちは有限時間で打ち切り、枠を汚さない。"""
    from wscan.browser import BrowserManager
    from wscan.engine import ScanEngine

    monkeypatch.setattr(phase_gate, "_BROWSER_SLOT_WAIT_LIMIT", 0.05)
    owner = _owner(tmp_path, budget_limits={"concurrency": 1})
    held = owner.reserve_send(URL)
    owner.dispatch_send(held)
    wave_errors: list[str] = []
    events: list[str] = []

    class _FakeRoute:
        request = SimpleNamespace(
            url=URL, method="GET", headers={}, resource_type="fetch",
            is_navigation_request=lambda: False, frame=object(),
        )

        async def fetch(self, **kwargs):
            events.append("fetch")
            return object()

        async def fulfill(self, **kwargs):
            events.append("fulfill")

        async def abort(self):
            events.append("abort")

        async def continue_(self):
            events.append("continue")

    bm = BrowserManager.__new__(BrowserManager)
    bm._browser = SimpleNamespace(
        _vulix_phase_owner=owner,
        _vulix_active_goto=lambda _frame: None,
        _vulix_concurrency_wait_timeout=lambda: wave_errors.append("phase_concurrency_wait_timeout"),
    )
    bm.header_scope_origins = ("http://127.0.0.1:9000",)
    bm.extra_headers = {"X-Fixture": "1"}
    bm._runtime_scope_check = None

    async def no_warning():
        events.append("warn")

    bm._warn_header_request_fallback = no_warning

    async def exercise():
        await bm._auth_header_route(_FakeRoute(), _FakeRoute.request)
        assert events == ["abort"]
        assert wave_errors == ["phase_concurrency_wait_timeout"]
        assert owner.in_flight_count == 1
        assert not owner._slot_waiters
        assert owner.execution_state.budget_ref.reserved["target_requests"] == 0

        called = []
        transport = httpx.MockTransport(lambda req: (called.append(str(req.url)), httpx.Response(200))[1])
        kwargs = phase_gate.client_kwargs(
            SimpleNamespace(phase_owner=owner),
            {"transport": transport, "timeout": 0.02, "trust_env": False},
        )
        async with httpx.AsyncClient(**kwargs) as client:
            with pytest.raises(phase_gate.PhaseFenceBlocked, match="concurrency_wait_timeout"):
                await client.get(URL)
        assert called == []
        assert owner.in_flight_count == 1
        assert not owner._slot_waiters
        assert owner.execution_state.budget_ref.reserved["target_requests"] == 0

        # 予約待ち中に navigation が取り消されたら、枠が空いても dispatch せず abort する。
        goto = {"cancelled": False}
        bm._browser = SimpleNamespace(
            _vulix_phase_owner=owner,
            _vulix_active_goto=lambda _frame: goto,
            _vulix_concurrency_wait_timeout=lambda: wave_errors.append("phase_concurrency_wait_timeout"),
        )
        nav_events: list[str] = []

        class _NavRoute(_FakeRoute):
            request = SimpleNamespace(
                url=URL, method="GET", headers={}, resource_type="document",
                is_navigation_request=lambda: True, frame=object(),
            )

            async def fetch(self, **kwargs):
                nav_events.append("fetch")
                return object()

            async def abort(self):
                nav_events.append("abort")

        monkeypatch.setattr(phase_gate, "_BROWSER_SLOT_WAIT_LIMIT", 1.0)
        used_before = owner.execution_state.budget_ref.used["target_requests"]
        waiter = asyncio.create_task(bm._auth_header_route(_NavRoute(), _NavRoute.request))
        await asyncio.sleep(0.02)
        goto["cancelled"] = True
        owner.settle_send(held)
        await waiter
        assert nav_events == ["abort"]
        assert owner.execution_state.budget_ref.used["target_requests"] == used_before
        assert owner.in_flight_count == 0
        assert owner.execution_state.budget_ref.reserved["target_requests"] == 0

    try:
        asyncio.run(exercise())
        terminal = ScanEngine.__new__(ScanEngine)
        terminal.phase_owner = owner
        terminal.wave_errors = wave_errors
        assert terminal._terminal_status() == "incomplete"
    finally:
        owner.close()
