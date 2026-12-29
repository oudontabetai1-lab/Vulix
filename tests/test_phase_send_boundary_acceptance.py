"""Owned loopback/real Chromium acceptance of the send boundary; excluded from required CI.

不変条件は 1 つ: 対象が受け取った件数は、owner が「送った」と数えた件数を超えない
（判定を通らない経路があれば超える）。止めた後は、その数が増えない。
"""
import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import threading
import time
from types import SimpleNamespace

import httpx
import pytest

from wscan import phase_contract as pc, phase_gate
from wscan.browser import BrowserManager
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan
from wscan.phase_runtime import SEND_FACTS, PhaseRunOwner


pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="owned loopback Chromium opt-in")

_PAGE = b"""<!doctype html><title>t</title><img src="/img.png"><iframe src="/frame"></iframe>
<a href="/next?q=1">next</a><a href="/redirect">r</a>
<form action="/search" method="get"><input name="q"></form>
<script>
fetch('/fetch'); fetch('/redirect'); navigator.sendBeacon('/beacon', 'x');
try { new Worker('/worker.js'); } catch (e) {}
try { new SharedWorker('/shared.js'); } catch (e) {}
try { new WebSocket('ws://' + location.host + '/ws'); } catch (e) {}
try { navigator.serviceWorker.register('/sw.js'); } catch (e) {}
window.open('/popup');
</script>"""
_LOGIN = b"""<!doctype html><title>login</title><form action="/session" method="post">
<input name="username"><input name="password" type="password"><button type="submit">Sign in</button></form>"""
_FRAME = b"""<!doctype html><script>fetch('/frame-fetch');
try { new WebSocket('ws://' + location.host + '/ws-frame'); } catch (e) {}
const f = document.createElement('iframe'); document.body.append(f);
try { new f.contentWindow.WebSocket('ws://' + location.host + '/ws-blank'); } catch (e) {}
try { new f.contentWindow.Worker('/worker-blank.js'); } catch (e) {}
</script>"""


class Target:
    def __init__(self):
        self.hits: list[str] = []
        self.on_hit = None
        self.delay: dict[str, float] = {}
        self.close_paths: set[str] = set()
        self.bodies: dict[str, bytes] = {}
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                target.hits.append(self.path)
                if target.on_hit:
                    target.on_hit(self.path)
                if self.path in target.close_paths:
                    self.close_connection = True
                    return
                time.sleep(target.delay.get(self.path, 0))
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/" and "sid=fixture" in (self.headers.get("Cookie") or ""):
                    body = _PAGE + b'<a href="/logout">Logout</a>'
                else:
                    body = {"/": _PAGE, "/frame": _FRAME, "/login": _LOGIN, **target.bodies}.get(
                        self.path, b"<p>ok</p>")
                if self.path == "/session":
                    self.send_response(303)
                    self.send_header("Set-Cookie", "sid=fixture; Path=/")
                    self.send_header("Location", "/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_HEAD = do_OPTIONS = do_PUT = do_DELETE = do_TRACE = do_PATCH = _serve

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def target():
    server = Target()
    try:
        yield server
    finally:
        server.server.shutdown()
        server.server.server_close()


def start_owner(directory, url, checks, *, limits=None, boundaries=None, fault_hook=None):
    spec = pc.ExecutionSpec(
        schema_version=1, depth=pc.Depth.FULL, start_phase=pc.Phase.PREPARE, end_phase=pc.Phase.FINALIZE,
        boundaries=boundaries or tuple(pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO)
                                       for p in pc.SUPPORTED_BOUNDARY_PHASES))
    owner, receipt = PhaseRunOwner.start_new(
        output_base=directory, scan_dir=directory / "scan", target_url=url, checks=checks,
        budget_limits=limits, fault_hook=fault_hook,
        intent=pc.StartIntent(command_id="start", kind=pc.StartIntentKind.START, execution=spec,
                              source=None, rerun_phase=None, config={}))
    assert owner is not None, receipt
    return owner


def command(owner, kind):
    receipt, _ = owner.apply_command(pc.ControlCommand(
        command_id=f"cmd-{kind.value}", identity=owner.identity,
        expected_revision=owner.revision, kind=kind))
    assert not isinstance(receipt, pc.Rejection), receipt


def make_engine(url, directory, owner, checks, **kwargs):
    options = dict(
        url=url, output_dir=str(directory), checks=checks, llm_provider="none", depth=1,
        concurrency=1, request_delay=0, timeout=5, fast_mode=True, max_payloads=5,
        open_report=False, enable_ai_analysis=False,
        enable_waf_detection=False, enable_payload_learning=False, enable_community_payloads=False,
        enable_component_intel=False, enable_tls_scan=False, enable_payload_evolution=False,
        enable_payload_mutation=False, enable_adaptive_payloads=False, enable_sitemap_crawl=False,
        phase_owner=owner)
    options.update(kwargs)
    return ScanEngine(**options)


CHECKS = ["xss", "security_headers", "cors", "http_methods", "info_disclosure"]


def run_scan(target, tmp_path, *, hook=None, checks=CHECKS, limits=None, boundaries=None,
             fault_hook=None, engine_kwargs=None):
    owner = start_owner(tmp_path, target.url, checks, limits=limits, boundaries=boundaries,
                        fault_hook=fault_hook)
    engine = make_engine(target.url, tmp_path / "scan", owner, checks, **(engine_kwargs or {}))
    stopped_at: list[int] = []
    if hook:
        hook(target, owner, engine, stopped_at)
    asyncio.run(engine.run())
    used = owner.execution_state.budget_ref.used
    assert len(target.hits) <= used["target_requests"], (len(target.hits), used, target.hits)
    return owner, engine, stopped_at


def test_full_run_counts_every_request_and_closes_uncontrolled_channels(target, tmp_path):
    owner, engine, _ = run_scan(target, tmp_path)
    assert owner.execution_state.status == pc.Status.PARTIAL, engine.wave_errors
    for expected in ("/", "/frame", "/fetch", "/frame-fetch", "/redirect", "/final", "/popup", "/beacon"):
        assert expected in target.hits, target.hits
    closed = {"/ws", "/ws-frame", "/ws-blank", "/worker.js", "/worker-blank.js", "/shared.js", "/sw.js"}
    assert not closed & set(target.hits), sorted(closed & set(target.hits))
    used = owner.execution_state.budget_ref.used
    assert used["concurrency"] == 0 and used["work_steps"] > 0 and used["active_seconds"] > 0
    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
    phases = [visit.phase.value for visit in owner.execution_state.phase_visits]
    assert phases == ["prepare", "discover", "explore", "validate", "finalize"]


# ページ読込（"/"・"/fetch"）、APIRequestContext と httpx の検査（"/final" や OPTIONS 後）で止める。
@pytest.mark.parametrize("trigger", ["/", "/fetch", "/redirect", "/.env", "/search", 25, 60])
@pytest.mark.parametrize("kind", [
    pc.ControlCommandKind.CANCEL,
    pc.ControlCommandKind.PAUSE,
    pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY,
])
def test_nothing_is_sent_after_stop(target, tmp_path, trigger, kind):
    def hook(target, owner, engine, stopped_at):
        def on_hit(path):
            if stopped_at or not (len(target.hits) == trigger if isinstance(trigger, int)
                                  else path.split("?")[0] == trigger):
                return
            command(owner, kind)
            stopped_at.append(owner.execution_state.budget_ref.used["target_requests"])

        target.on_hit = on_hit

    owner, engine, stopped_at = run_scan(target, tmp_path, hook=hook)
    assert stopped_at, f"trigger not reached: {target.hits}"
    assert len(target.hits) <= stopped_at[0], (stopped_at, target.hits)
    assert owner.execution_state.budget_ref.used["target_requests"] == stopped_at[0]
    assert (tmp_path / "scan" / "report.html").exists()


@pytest.mark.parametrize("limit", [1, 4, 30])
def test_request_budget_is_never_exceeded(target, tmp_path, limit):
    closed = []

    def hook(target, owner, engine, stopped_at):
        close = owner._close_admission
        owner._close_admission = lambda reason: (closed.append(reason), close(reason))

    owner, _, _ = run_scan(target, tmp_path, hook=hook, limits={"target_requests": limit})
    # 予約済みで未送信の要求は停止時に解放されるので、使用数が上限に届くとは限らない。
    # 送信を許可した後にブラウザが取り消した要求は届かないので、受信数は使用数を下回り得る。
    assert len(target.hits) <= owner.execution_state.budget_ref.used["target_requests"] <= limit, target.hits
    assert closed[:1] == ["budget_exhausted"], closed


def test_step_budget_stops_new_work(target, tmp_path):
    owner, _, _ = run_scan(target, tmp_path, limits={"work_steps": 1})
    assert owner.execution_state.budget_ref.used["work_steps"] == 1


@pytest.mark.parametrize("fail_from", [2, 6, 40])
def test_nothing_is_sent_after_save_failure(target, tmp_path, fail_from):
    saves = []

    def fault(stage):
        if stage == "before_snapshot":
            saves.append(len(target.hits))
            if len(saves) >= fail_from:
                raise OSError("fixture disk failure")

    run_scan(target, tmp_path, fault_hook=fault)
    assert len(saves) >= fail_from
    # 失敗した保存より後に届くのは、その前に送信開始を確定した分だけ（run_scan の不変条件）。
    assert len(target.hits) <= saves[fail_from - 1] + 8, (saves[fail_from - 1], target.hits)


def test_stop_boundary_after_discover_skips_attack(target, tmp_path):
    boundaries = tuple(pc.BoundaryRule(
        after=p, action=pc.BoundaryAction.STOP if p == pc.Phase.DISCOVER else pc.BoundaryAction.AUTO)
        for p in pc.SUPPORTED_BOUNDARY_PHASES)
    owner, engine, _ = run_scan(target, tmp_path, boundaries=boundaries)
    phases = [visit.phase.value for visit in owner.execution_state.phase_visits]
    assert phases == ["prepare", "discover", "finalize"], phases
    assert owner.execution_state.budget_ref.used["work_steps"] == 0


@pytest.mark.parametrize("mode", ["cdp", "route"])
def test_header_injection_paths_stay_gated(target, tmp_path, monkeypatch, mode):
    """ヘッダ付与の傍受（CDP、使えないときは route.fetch）でも数え漏れが無い。"""
    if mode == "route":
        async def no_cdp(*args):
            raise RuntimeError("fixture: CDP unavailable")

        monkeypatch.setattr(BrowserManager, "_attach_header_interception", no_cdp)
    modes = []

    def hook(target, owner, engine, stopped_at):
        attack = engine._phase_attack

        async def observed(*args):
            modes.append(engine._browser._header_intercept_mode)
            await attack(*args)

        engine._phase_attack = observed

    owner, _, _ = run_scan(target, tmp_path, checks=["security_headers", "xss"], hook=hook,
                           engine_kwargs={"headers": {"X-Fixture": "1"}})
    assert modes == [mode]
    assert "/fetch" in target.hits
    # route.fetch は 1 回の送信を 2 重に数えない。
    assert owner.execution_state.budget_ref.used["target_requests"] <= len(target.hits) + 5


@pytest.mark.parametrize("options,reason", [
    ({"checks": ["xss", "websocket"]}, "websocket_frames_uncontrolled"),
    ({"enable_component_intel": True}, "third_party_lookup_uncontrolled"),
])
def test_uncontrolled_configuration_is_refused_before_any_request(target, tmp_path, options, reason):
    checks = options.get("checks", ["xss"])
    owner = start_owner(tmp_path, target.url, checks)
    try:
        engine = make_engine(target.url, tmp_path / "scan", owner, checks,
                             **{k: v for k, v in options.items() if k != "checks"})
        with pytest.raises(phase_gate.PhaseUnsupported) as refused:
            asyncio.run(engine.run())
        assert reason in refused.value.reasons
        assert target.hits == []
        assert not owner._closed
    finally:
        owner.close()


def test_pool_wait_is_not_in_flight_and_stop_cancels_the_waiter(target, tmp_path):
    """接続待ちの間に止めると、待っていた要求は出ない（実 transport の送信直前の判定）。"""
    owner = start_owner(tmp_path, target.url, ["xss"])
    engine = make_engine(target.url, tmp_path / "scan", owner, ["xss"])
    owner.fact_provider = lambda *a: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    target.delay["/slow"] = 0.6

    async def exercise():
        async with httpx.AsyncClient(**engine.httpx_client_kwargs(
                limits=httpx.Limits(max_connections=1))) as client:
            first = asyncio.ensure_future(client.get(target.url + "slow"))
            while "/slow" not in target.hits:
                await asyncio.sleep(0.01)
            second = asyncio.ensure_future(client.get(target.url + "waiting"))
            await asyncio.sleep(0.1)
            assert owner.in_flight_count == 1  # 1 件目は送信済みで応答待ち、2 件目は順番待ち
            assert owner.execution_state.budget_ref.reserved["target_requests"] == 1
            command(owner, pc.ControlCommandKind.CANCEL)
            done = await asyncio.gather(first, second, return_exceptions=True)
            return done

    _, second = asyncio.run(exercise())
    assert isinstance(second, AbortScan), second
    assert target.hits == ["/slow"]
    budget = owner.execution_state.budget_ref
    assert budget.used["target_requests"] == 1 and budget.reserved["target_requests"] == 0
    owner.close()


def test_login_preauth_and_waf_detection_stay_gated(target, tmp_path):
    owner, engine, _ = run_scan(
        target, tmp_path, checks=["security_headers", "xss"],
        engine_kwargs={"login_url": target.url + "login", "auth_user": "fixture", "auth_pass": "fixture-pass",
                       "enable_waf_detection": True})
    assert "/session" in target.hits, target.hits
    phases = [visit.phase.value for visit in owner.execution_state.phase_visits]
    assert phases == ["prepare", "discover", "explore", "discover", "explore", "validate", "finalize"], (
        phases, engine.wave_errors)


@pytest.mark.parametrize("use_proxy", [False, True])
def test_r1_tls_and_proxy_connect_send_zero_bytes_after_tcp_pause(tmp_path, use_proxy, monkeypatch):
    """R1: TCP 接続完了直後に PAUSE したとき、TLS ClientHello も proxy CONNECT も 1 byte も出ない。"""
    import socket as _socket

    owner = start_owner(tmp_path, "https://127.0.0.1:9443/", ["xss"])
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    listener = _socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(3)
    port = listener.getsockname()[1]
    received = []

    def accept_one():
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(2)
            received.append(conn.recv(4096))

    thread = threading.Thread(target=accept_one, daemon=True)
    thread.start()
    orig_trace = phase_gate.GuardedTransport._on_trace
    paused = []

    def pause_after_tcp(self, ticket, name, info):
        if name.endswith("connect_tcp.complete") and not paused:
            command(owner, pc.ControlCommandKind.PAUSE)
            paused.append(True)
        return orig_trace(self, ticket, name, info)

    try:
        monkeypatch.setattr(phase_gate.GuardedTransport, "_on_trace", pause_after_tcp)
        kwargs = dict(timeout=2, trust_env=False, verify=False)
        if use_proxy:
            kwargs["proxy"] = f"http://127.0.0.1:{port}"
        url = "https://127.0.0.1:9443/" if use_proxy else f"https://127.0.0.1:{port}/"
        with pytest.raises(AbortScan):
            with httpx.Client(**phase_gate.client_kwargs(
                    type("E", (), {"phase_owner": owner})(), kwargs)) as client:
                client.get(url)
        thread.join(timeout=3)
        assert paused and received == [b""]
        assert owner.execution_state.budget_ref.used["target_requests"] == 0
        assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
    finally:
        listener.close()
        owner.close()


def test_r2_llm_client_blocks_second_request_waiting_in_pool_after_cancel(tmp_path):
    """R2: llm_gate.async_client で pool 待ち中に CANCEL された 2 件目は対象へ届かない。"""
    from wscan import llm_gate, llm_privacy

    entered, release = threading.Event(), threading.Event()
    hits = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            hits.append(self.path)
            if len(hits) == 1:
                entered.set()
                release.wait(4)
            body = b"{}"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_port}"
    owner = start_owner(tmp_path, base, ["xss"])
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    token = llm_gate.phase_fence.set(owner.report_sends_closed)
    try:
        async def exercise():
            with llm_gate.bind_spec(
                llm_gate.ConnectionSpec("fixture", "ollama", base),
                purpose="fixture", operation="POST /api/generate",
                policy=llm_privacy.build_policy("local_only", False, None),
            ):
                async with llm_gate.async_client(
                    timeout=3, trust_env=False, limits=httpx.Limits(max_connections=1),
                ) as client:
                    first = asyncio.create_task(client.post(base + "/api/generate?first", json={}))
                    assert await asyncio.to_thread(entered.wait, 2)
                    second_hook_done = asyncio.Event()

                    async def after_hook(request):
                        if "second" in str(request.url):
                            second_hook_done.set()

                    client.event_hooks["request"].append(after_hook)
                    second = asyncio.create_task(client.post(base + "/api/generate?second", json={}))
                    await asyncio.wait_for(second_hook_done.wait(), 2)
                    await asyncio.sleep(0.05)
                    command(owner, pc.ControlCommandKind.CANCEL)
                    release.set()
                    return await asyncio.gather(first, second, return_exceptions=True)

        first_res, second_res = asyncio.run(exercise())
        assert isinstance(first_res, httpx.Response) and first_res.status_code == 200
        assert isinstance(second_res, llm_gate.LLMDenied)
        assert hits == ["/api/generate?first"]
    finally:
        release.set()
        llm_gate.phase_fence.reset(token)
        owner.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_r5_r6_browser_concurrency_one_subresources_drain_and_abort_no_leak(target, tmp_path):
    """R5/R6: concurrency=1 で iframe/下位資源が固まらず、PAUSE は stopping→paused、abort でも枠が漏れない。"""
    from playwright.async_api import async_playwright

    owner = start_owner(tmp_path / "drain", target.url, ["xss"], limits={"concurrency": 1})
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    slow_entered, release = threading.Event(), threading.Event()
    orig_on_hit = target.on_hit

    def on_hit(path):
        if path.startswith("/slow"):
            slow_entered.set()
            release.wait(3)
        if orig_on_hit:
            orig_on_hit(path)

    target.on_hit = on_hit
    try:
        async def exercise():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    ctx = await browser.new_context(service_workers="block")
                    page = await ctx.new_page()
                    await phase_gate.guard_browser(
                        type("E", (), {"phase_owner": owner})(),
                        type("M", (), {"_browser": browser})(),
                    )
                    # iframe・img・fetch・redirect・popup を含む通常ページが concurrency=1 で固まらない
                    await page.goto(target.url, wait_until="load")
                    await asyncio.sleep(0.2)
                    assert "/frame" in target.hits and "/fetch" in target.hits and "/final" in target.hits

                    # 2 本同時 fetch → concurrency=1 なので 1 本だけ対象へ届き、PAUSE で stopping→paused
                    task = asyncio.create_task(
                        page.evaluate("Promise.allSettled([fetch('/slow1'), fetch('/slow2')])"))
                    assert await asyncio.to_thread(slow_entered.wait, 2)
                    await asyncio.sleep(0.15)
                    assert sum(p.startswith("/slow") for p in target.hits) == 1
                    assert owner.in_flight_count == 1
                    assert owner.execution_state.budget_ref.used["concurrency"] == 1
                    command(owner, pc.ControlCommandKind.PAUSE)
                    assert owner.execution_state.status == pc.Status.STOPPING
                    release.set()
                    await task
                    await asyncio.sleep(0.1)
                    assert owner.in_flight_count == 0
                    assert owner.execution_state.budget_ref.used["concurrency"] == 0
                    assert owner.execution_state.status == pc.Status.PAUSED
                    assert sum(p.startswith("/slow") for p in target.hits) == 1
                finally:
                    await browser.close()

        asyncio.run(exercise())
    finally:
        release.set()
        owner.close()

    # JS AbortController で応答前に取り消しても送信枠は漏れず、使用数は残る。
    owner_abort = start_owner(tmp_path / "abort", target.url, ["xss"], limits={"concurrency": 1})
    owner_abort.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner_abort.advance_phase(pc.Phase.DISCOVER)
    release_hang = threading.Event()
    target.on_hit = lambda path: release_hang.wait(3) if path == "/hang" else None
    try:
        async def exercise_abort():
            async with async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                try:
                    ctx = await browser.new_context(service_workers="block")
                    page = await ctx.new_page()
                    await phase_gate.guard_browser(
                        type("E", (), {"phase_owner": owner_abort})(),
                        type("M", (), {"_browser": browser})(),
                    )
                    await page.goto(target.url + "ok")
                    before = owner_abort.execution_state.budget_ref.used["target_requests"]
                    await page.evaluate("""async () => {
                        const c = new AbortController();
                        const p = fetch('/hang', {signal: c.signal}).catch(() => {});
                        setTimeout(() => c.abort(), 120);
                        await p;
                    }""")
                    await asyncio.sleep(0.15)
                    assert owner_abort.in_flight_count == 0
                    assert owner_abort.execution_state.budget_ref.used["concurrency"] == 0
                    assert owner_abort.execution_state.budget_ref.used["target_requests"] >= before + 1
                finally:
                    await browser.close()

        asyncio.run(exercise_abort())
    finally:
        release_hang.set()
        owner_abort.close()


def test_same_url_failure_during_handoff_cannot_confirm_pause(target, tmp_path):
    """実 Chromium の barrier: 他要求の失敗で handoff 中の要求を精算しない。"""
    from types import SimpleNamespace
    from playwright.async_api import async_playwright

    target.close_paths.add("/same")
    owner = start_owner(tmp_path, target.url, ["security_headers"])
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)

    async def exercise():
        held, release = asyncio.Event(), asyncio.Event()
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                ctx = await browser.new_context()
                page = await ctx.new_page()
                cdp = await browser.new_browser_cdp_session()
                native, first = cdp.send, []

                def mark(event):
                    if event["request"]["url"] == target.url + "same" and not first:
                        first.append(event["requestId"])

                async def delayed(method, params=None):
                    if method == "Fetch.continueRequest" and first and params["requestId"] == first[0]:
                        held.set()
                        await release.wait()
                    return await native(method, params)

                async def session():
                    return cdp

                cdp.on("Fetch.requestPaused", mark)
                cdp.send = delayed
                browser.new_browser_cdp_session = session
                await phase_gate.guard_browser(SimpleNamespace(phase_owner=owner), SimpleNamespace(_browser=browser))
                await page.goto(target.url + "plain")
                await page.evaluate("void fetch('/same').catch(()=>{})")
                await asyncio.wait_for(held.wait(), 2)
                async with page.expect_event("requestfailed"):
                    await page.evaluate("void fetch('/same').catch(()=>{})")
                await asyncio.sleep(.1)
                assert owner.in_flight_count == 1
                command(owner, pc.ControlCommandKind.PAUSE)
                assert owner.execution_state.status == pc.Status.STOPPING
                release.set()
                for _ in range(100):
                    if owner.execution_state.status == pc.Status.PAUSED:
                        break
                    await asyncio.sleep(.01)
                assert owner.execution_state.status == pc.Status.PAUSED
                received_at_pause = len(target.hits)
                await asyncio.sleep(.15)
                assert len(target.hits) == received_at_pause
                assert owner.in_flight_count == 0
            finally:
                release.set()
                await browser.close()

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


@pytest.mark.parametrize("action", ["cancel", "page", "context"])
def test_browser_cancel_navigation_and_close_release_concurrency_one(target, tmp_path, action):
    from types import SimpleNamespace
    from playwright.async_api import async_playwright

    owner = start_owner(tmp_path, target.url, ["security_headers"], limits={"concurrency": 1})
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    entered, release = threading.Event(), threading.Event()

    def on_hit(path):
        if path == "/hang":
            entered.set()
            release.wait(3)

    target.on_hit = on_hit

    async def exercise():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                ctx = await browser.new_context()
                page = await ctx.new_page()
                await phase_gate.guard_browser(SimpleNamespace(phase_owner=owner), SimpleNamespace(_browser=browser))
                await page.goto(target.url + "plain")
                await page.evaluate("window.cancel=new AbortController(); void fetch('/hang',{signal:cancel.signal}).catch(()=>{})")
                assert await asyncio.to_thread(entered.wait, 2)
                assert owner.in_flight_count == 1
                if action == "cancel":
                    await page.evaluate("cancel.abort()")
                elif action == "page":
                    await page.close()
                    page = await ctx.new_page()
                else:
                    await ctx.close()
                    ctx = await browser.new_context()
                    page = await ctx.new_page()
                for _ in range(100):
                    if not owner.in_flight_count:
                        break
                    await asyncio.sleep(.01)
                assert owner.in_flight_count == 0
                await page.goto(target.url + "done", timeout=2000)
                assert "/done" in target.hits
                assert owner.in_flight_count == 0
                assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
            finally:
                release.set()
                await browser.close()

    try:
        asyncio.run(exercise())
    finally:
        release.set()
        owner.close()


def _guarded(tmp_path, url, limits=None):
    owner = start_owner(tmp_path, url, ["security_headers"], limits=limits)
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    return owner


def _in_guarded_page(owner, body, *, args=(), channel=None):
    """権限付きの判定を張った実 Chromium の page で ``body(browser, context, page)`` を実行する。"""
    from types import SimpleNamespace
    from playwright.async_api import async_playwright

    async def exercise():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True, channel=channel, args=list(args))
            try:
                context = await browser.new_context()
                page = await context.new_page()
                await phase_gate.guard_browser(SimpleNamespace(phase_owner=owner), SimpleNamespace(_browser=browser))
                await body(browser, context, page)
            finally:
                await browser.close()

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


_REDIRECTS = {
    "inline": b"<script>location.href='/moved'</script><p>entry</p>",
    "replace": b"<head><script>location.replace('/moved')</script></head>",
    "autoform": b"<form method=post action=/moved id=f></form><script>document.getElementById('f').submit()</script>",
    "onready": b"<script>document.addEventListener('DOMContentLoaded',()=>{location.href='/moved'})</script>",
}


@pytest.mark.parametrize("shape", _REDIRECTS)
def test_goto_follows_a_script_redirect_made_while_loading(target, tmp_path, shape):
    target.bodies = {"/entry": _REDIRECTS[shape], "/moved": b"<title>moved</title>"}

    async def body(browser, context, page):
        await page.goto(target.url + "entry", timeout=3000)
        await page.wait_for_url(target.url + "moved", timeout=3000)
        assert await page.title() == "moved"

    _in_guarded_page(_guarded(tmp_path, target.url), body)


@pytest.mark.parametrize("pending", ["entry", "moved"])
def test_goto_timeout_during_a_redirect_sends_nothing_later(target, tmp_path, pending):
    target.bodies = {"/entry": b"<script>location.replace('/moved')</script>",
                     "/moved": b"<script>location.replace('/late')</script>"}
    release = threading.Event()
    target.on_hit = lambda path: release.wait(5) if path == "/" + pending else None
    owner = _guarded(tmp_path, target.url)

    async def body(browser, context, page):
        from playwright.async_api import TimeoutError as NavigationTimeout
        try:
            with pytest.raises(NavigationTimeout):
                await page.goto(target.url + "entry", timeout=700)
        finally:
            release.set()
        await asyncio.sleep(.8)
        assert target.hits == (["/entry"] if pending == "entry" else ["/entry", "/moved"])
        assert owner.in_flight_count == 0

    _in_guarded_page(owner, body)


@pytest.mark.parametrize("shape,released", [
    ("popup_close", True), ("iframe_removed", True),
    ("iframe_back_with_keepalive", False), ("iframe_removed_with_beacon", False),
])
def test_destroyed_target_returns_slots_only_when_the_frame_is_gone(target, tmp_path, shape, released):
    entered, release = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered.set(), release.wait(5)) if path == "/hang" else None
    owner = _guarded(tmp_path, target.url)
    other = target.url.replace("127.0.0.1", "localhost")

    async def body(browser, context, page):
        await page.goto(target.url + "plain")
        cdp = await browser.new_browser_cdp_session()
        if shape == "popup_close":
            await page.evaluate("window.w = window.open('/hang'); void 0")
        else:
            await page.evaluate("""u => new Promise(done => {
                const f = document.createElement('iframe'); f.id = 'f'; f.onload = done; f.src = u;
                document.body.append(f); })""", other + "frame-plain")
            frame = page.frames[1]
            # target が消える経路を通すので、実際に別 process になっていることを確かめる。
            targets = (await cdp.send("Target.getTargets"))["targetInfos"]
            assert any(t["type"] == "iframe" for t in targets)
            if shape == "iframe_removed":
                await frame.evaluate("void fetch('/hang').catch(() => {})")
            elif shape == "iframe_back_with_keepalive":
                await frame.evaluate("u => { fetch(u, {keepalive: true, mode: 'no-cors'}).catch(() => {}) }", "/hang")
            else:
                await frame.evaluate("u => { navigator.sendBeacon(u, 'x') }", "/hang")
        assert await asyncio.to_thread(entered.wait, 2)
        assert owner.in_flight_count == 1
        if shape == "popup_close":
            await page.evaluate("window.w.close()")
        elif shape == "iframe_back_with_keepalive":
            await page.evaluate("u => { document.getElementById('f').src = u }", target.url + "plain?back")
        else:
            await page.evaluate("document.getElementById('f').remove()")
        await asyncio.sleep(.5)
        assert owner.in_flight_count == (0 if released else 1)
        release.set()
        for _ in range(100):
            if not owner.in_flight_count:
                break
            await asyncio.sleep(.01)
        assert owner.in_flight_count == 0

    try:
        # headless shell は site を分けないので、別 process の iframe は full の Chromium で作る。
        _in_guarded_page(owner, body, channel="chromium")
    finally:
        release.set()


_RULES = b'{"prefetch":[{"source":"list","urls":["/speculated"],"eagerness":"immediate"}]}'
_RULES_TAG = b"<script type=speculationrules>" + _RULES + b"</script>"
# ページの script から規則を入れる形。R は規則の本文。
_INSERT = "const s = document.createElement('script'); s.type = 'speculationrules'; s.textContent = R;"
_SPECULATION = {
    "html": None, "header": None, "header_route": None,
    "append": _INSERT + "document.head.append(s)",
    "type_later": "const s = document.createElement('script'); document.head.append(s);"
                  "s.type = 'speculationrules'; s.textContent = R",
    "shadow_root": _INSERT + "const h = document.createElement('div'); document.body.append(h);"
                   "h.attachShadow({mode: 'open'}).append(s)",
    "popup_write": "window.open('').document.write('<script type=speculationrules>' + R + '</scr' + 'ipt>')",
}


@pytest.mark.parametrize("shape", _SPECULATION)
def test_speculation_rules_send_nothing_even_after_pause(target, tmp_path, monkeypatch, shape):
    from types import SimpleNamespace

    target.bodies = {"/html": _RULES_TAG, "/rules.json": _RULES}
    if shape.startswith("header"):
        original = target.server.RequestHandlerClass.send_response

        def with_header(handler, *args):
            original(handler, *args)
            if handler.path == "/header":
                handler.send_header("Speculation-Rules", '"/rules.json"')

        monkeypatch.setattr(target.server.RequestHandlerClass, "send_response", with_header)
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 8})

    async def body(browser, context, page):
        if shape == "header_route":
            manager = SimpleNamespace(_browser=browser, extra_headers={"X-Fixture": "1"},
                                      header_scope_origins={target.url.rstrip("/")}, _runtime_scope_check=None)
            await context.route("**/header", lambda route: BrowserManager._auth_header_route(
                manager, route, route.request))
        if _SPECULATION[shape] is None:
            await page.goto(target.url + ("header" if shape.startswith("header") else shape))
        else:
            await page.goto(target.url + "plain")
            command(owner, pc.ControlCommandKind.PAUSE)
            await page.evaluate("R => {" + _SPECULATION[shape] + "}", _RULES.decode())
        await asyncio.sleep(1)
        assert "/speculated" not in target.hits and "/rules.json" not in target.hits, target.hits

    _in_guarded_page(owner, body)


@pytest.mark.parametrize("limit,finish", [(1, "response"), (1, "page"), (1, "context"), (2, "response")])
def test_navigation_behind_header_wait_obeys_limit_and_caller_timeout(target, tmp_path, limit, finish):
    from types import SimpleNamespace
    from playwright.async_api import async_playwright, TimeoutError as NavigationTimeout

    owner = start_owner(tmp_path, target.url, ["security_headers"], limits={"concurrency": limit})
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    entered, release = threading.Event(), threading.Event()

    def on_hit(path):
        if path == "/hang":
            entered.set()
            release.wait(5)

    target.on_hit = on_hit

    async def exercise():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                ctx = await browser.new_context()
                page = await ctx.new_page()
                await phase_gate.guard_browser(SimpleNamespace(phase_owner=owner), SimpleNamespace(_browser=browser))
                await page.goto(target.url + "plain")
                await page.evaluate("void fetch('/hang').catch(()=>{})")
                assert await asyncio.to_thread(entered.wait, 2)
                if limit == 1:
                    with pytest.raises(NavigationTimeout):
                        await page.goto(target.url + "next", timeout=300)
                    assert "/next" not in target.hits
                    assert owner.in_flight_count == 1
                    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
                else:
                    await page.goto(target.url + "next", timeout=2000)
                    assert target.hits.count("/next") == 1
                if finish == "page":
                    await page.close()
                    page = await ctx.new_page()
                elif finish == "context":
                    await ctx.close()
                    ctx = await browser.new_context()
                    page = await ctx.new_page()
                release.set()
                for _ in range(100):
                    if not owner.in_flight_count:
                        break
                    await asyncio.sleep(.01)
                assert owner.in_flight_count == 0
                await asyncio.sleep(.1)
                assert target.hits.count("/next") == (0 if limit == 1 else 1)
                assert not owner._slot_waiters
                await page.goto(target.url + "done", timeout=2000)
                assert "/done" in target.hits
            finally:
                release.set()
                await browser.close()

    try:
        asyncio.run(exercise())
    finally:
        release.set()
        owner.close()


def test_authoritative_crawl_navigation_timeout_records_gap_without_completed_units(target, tmp_path):
    from playwright.async_api import async_playwright

    owner = start_owner(tmp_path, target.url, ["security_headers"], limits={"concurrency": 1})
    engine = make_engine(target.url + "next", tmp_path / "scan", owner, ["security_headers"])
    engine.navigation_retries = 0
    engine._init_checkpoint()
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    entered, release = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered.set(), release.wait(5)) if path == "/hang" else None

    async def exercise():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            try:
                manager = engine._browser
                manager._browser = browser
                manager._context = await browser.new_context()
                manager.page = await manager._context.new_page()
                manager.timeout = 300
                await phase_gate.guard_browser(engine, manager)
                await manager.page.goto(target.url + "plain")
                await manager.page.evaluate("void fetch('/hang').catch(()=>{})")
                assert await asyncio.to_thread(entered.wait, 2)
                assert await engine._phase_crawl() == []
                assert "/next" not in target.hits
                assert "TimeoutError" in manager.last_navigation_error
                assert any(row["location"] == "navigation" and row["status"] == "error"
                           for row in engine.scan_matrix)
                assert engine.coverage_summary()["unreached"]
                assert not engine.checkpoint.completed_units
            finally:
                release.set()
                await browser.close()

    try:
        asyncio.run(exercise())
        owner.advance_phase(pc.Phase.EXPLORE)
        owner.advance_phase(pc.Phase.VALIDATE)
        owner.finish_execution(engine._terminal_status())
        assert owner.execution_state.status == pc.Status.PARTIAL
    finally:
        owner.close()


@pytest.mark.parametrize("_repeat", range(5))
def test_g2_header_route_fetch_with_concurrency_one_loads_and_counts_once(target, tmp_path, monkeypatch, _repeat):
    """上限 1 で完走し、取消された handoff も含む各送信試行を 1 回だけ数える。"""
    from collections import Counter
    from urllib.parse import urlsplit

    async def no_cdp(*args):
        raise RuntimeError("fixture: CDP unavailable")

    monkeypatch.setattr(BrowserManager, "_attach_header_interception", no_cdp)
    dispatched, request_paths, failed_handoffs = {}, {}, {}
    dispatch, guard = PhaseRunOwner.dispatch_send, phase_gate.guard_browser

    async def observed_guard(engine, manager):
        cdp = await manager._browser.new_browser_cdp_session()
        native_send = cdp.send
        cdp.on("Fetch.requestPaused", lambda e: request_paths.__setitem__(
            e["requestId"], urlsplit(e["request"]["url"]).path))

        async def observed_send(method, params=None):
            try:
                return await native_send(method, params)
            except Exception:
                if method == "Fetch.continueRequest":
                    rid = params["requestId"]
                    failed_handoffs[rid] = request_paths[rid]
                raise

        async def session():
            return cdp

        cdp.send = observed_send
        manager._browser.new_browser_cdp_session = session
        await guard(engine, manager)

    def counted_dispatch(self, ticket):
        assert ticket.ticket_id not in dispatched
        dispatch(self, ticket)
        dispatched[ticket.ticket_id] = urlsplit(ticket.url).path

    monkeypatch.setattr(phase_gate, "guard_browser", observed_guard)
    monkeypatch.setattr(PhaseRunOwner, "dispatch_send", counted_dispatch)
    modes = []

    def hook(target, owner, engine, stopped_at):
        attack = engine._phase_attack

        async def observed(*args):
            modes.append(engine._browser._header_intercept_mode)
            await attack(*args)

        engine._phase_attack = observed

    owner, _, _ = run_scan(
        target, tmp_path, checks=["security_headers"], limits={"concurrency": 1},
        hook=hook, engine_kwargs={"headers": {"X-Fixture": "1"}},
    )
    assert modes == ["route"]
    assert "/frame" in target.hits and "/fetch" in target.hits and "/final" in target.hits
    used = owner.execution_state.budget_ref.used
    assert used["concurrency"] == 0
    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
    assert used["target_requests"] == len(dispatched)
    # 画面の移動で取り消された redirect は、CDP 続行失敗でも送信試行の使用数に残す。
    assert Counter(dispatched.values()) == Counter(target.hits) + Counter(failed_handoffs.values())


@pytest.mark.parametrize("unfinished", [True, False])
def test_a_navigation_that_never_completes_ends_as_incomplete(target, tmp_path, unfinished):
    target.bodies = {"/": b'<title>t</title><a href="/slow">slow</a>'}
    target.delay = {"/slow": 4 if unfinished else 0}
    owner, engine, _ = run_scan(target, tmp_path, checks=["security_headers"],
                                engine_kwargs={"depth": 2, "timeout": 1, "navigation_retries": 0})
    assert "/slow" in target.hits
    assert engine._terminal_status() == ("incomplete" if unfinished else "done"), engine.wave_errors
    assert owner.execution_state.status == pc.Status.PARTIAL
    assert (owner.execution_state.reason_code == "driver_incomplete") is unfinished


def test_route_fallback_drops_the_late_response_of_a_failed_goto(target, tmp_path):
    from types import SimpleNamespace

    target.bodies = {"/slow": b"<script>location.href='/after-late'</script>"}
    target.delay = {"/slow": 1.5}

    async def body(browser, context, page):
        manager = SimpleNamespace(_browser=browser, extra_headers={"X-Fixture": "1"},
                                  header_scope_origins={target.url.rstrip("/")}, _runtime_scope_check=None)
        await context.route("**/*", lambda r: BrowserManager._auth_header_route(manager, r, r.request))
        with pytest.raises(Exception, match="Timeout"):
            await page.goto(target.url + "slow", timeout=500)
        await asyncio.sleep(2)
        assert target.hits == ["/slow"]
        await page.goto(target.url + "next", timeout=3000)  # 次の遷移は通る
        assert target.hits == ["/slow", "/next"]

    _in_guarded_page(_guarded(tmp_path, target.url), body)


def test_site_per_process_is_refused_before_anything_is_sent(target, tmp_path, monkeypatch):
    from playwright.async_api import BrowserType

    launch, asked = BrowserType.launch, []

    async def isolated(self, *args, **kwargs):
        asked.extend(kwargs.get("args", ()))
        kwargs["args"] = [*kwargs.get("args", ()), "--site-per-process"]
        return await launch(self, *args, **kwargs)

    monkeypatch.setattr(BrowserType, "launch", isolated)
    with pytest.raises(phase_gate.PhaseUnsupported, match="site_per_process_unsupported"):
        run_scan(target, tmp_path, checks=["security_headers"])
    assert target.hits == []
    # 権限付きの検査の起動には、site を分けない引数が付いている。
    assert "--disable-site-isolation-trials" in asked


@pytest.mark.parametrize("how", ["parent_src", "self_location"])
def test_a_cross_site_iframe_navigation_is_sent_in_the_full_browser(target, tmp_path, how):
    owner, manager = _guarded(tmp_path, target.url), SimpleNamespace()
    phase_gate.prepare_launch(SimpleNamespace(phase_owner=owner), manager)
    other = target.url.replace("127.0.0.1", "localhost")

    async def body(browser, context, page):
        await page.goto(target.url + "plain")
        await page.evaluate("""u => new Promise(done => {
            const f = document.createElement('iframe'); f.id = 'f'; f.onload = done; f.src = u;
            document.body.append(f); })""", other + "frame-plain")
        if how == "parent_src":
            await page.evaluate("u => { document.getElementById('f').src = u }", other + "moved")
        else:
            await page.frames[1].evaluate("u => { location = u }", other + "moved")
        for _ in range(200):
            if "/moved" in target.hits:
                break
            await asyncio.sleep(.01)
        assert "/moved" in target.hits

    _in_guarded_page(owner, body, args=manager.extra_launch_args, channel="chromium")
