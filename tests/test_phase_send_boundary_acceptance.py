"""Owned loopback/real Chromium acceptance of the send boundary; excluded from required CI.

不変条件は 1 つ: 対象が受け取った件数は、owner が「送った」と数えた件数を超えない
（判定を通らない経路があれば超える）。止めた後は、その数が増えない。
"""
import asyncio
import base64
import gzip
import hashlib
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import socket
import tempfile
import threading
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from wscan import browser as browser_module, phase_contract as pc, phase_gate
from wscan.browser import BrowserManager
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan
from wscan.phase_runtime import SEND_FACTS, PhaseRunOwner
from wscan.runtime_scope_guard import ScopePolicy


@pytest.mark.parametrize("trial", range(3))
@pytest.mark.parametrize("finish", ["response", "context_close", "node_timeout"])
def test_api_cancel_keeps_slot_until_node_finishes(tmp_path, trial, finish):
    """受信側の生存接続と checkpoint の要求数・枠を突き合わせる。"""
    from playwright.async_api import async_playwright
    from tests.test_phase_controls_depth import _owner, _direct_scanner, _finite_bounds

    async def run():
        hits, live, peak = [], set(), [0]
        first, release = asyncio.Event(), asyncio.Event()
        handlers = set()

        async def handle(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                path = header.split(b" ")[1].decode()
                hits.append(path)
                live.add(writer)
                peak[0] = max(peak[0], len(live))
                if path == "/slow":
                    first.set()
                    eof = asyncio.create_task(reader.read())
                    ready = asyncio.create_task(release.wait())
                    _, pending = await asyncio.wait((eof, ready), return_when=asyncio.FIRST_COMPLETED)
                    for pending_task in pending:
                        pending_task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                live.discard(writer)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                live.discard(writer)
                writer.close()
                await writer.wait_closed()
                handlers.discard(task)

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        root = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        owner = _owner(tmp_path, budget_limits={**_finite_bounds(), "concurrency": 1}, url=root + "/slow")
        try:
            async with server, async_playwright() as playwright:
                context = await playwright.request.new_context()
                scanner = _direct_scanner(owner, context.get)
                scanner.engine.timeout = .35 if finish == "node_timeout" else 2
                task = asyncio.create_task(scanner._get(root + "/slow"))
                await asyncio.wait_for(first.wait(), 3)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await asyncio.wait_for(task, .25)
                assert owner.in_flight_count == 1
                second = asyncio.create_task(scanner._get(root + "/fast")) if finish == "response" else None
                await asyncio.sleep(.05)
                assert hits == ["/slow"]
                assert owner.execution_state.budget_ref.used["concurrency"] == 1
                if finish == "context_close":
                    await context.dispose()
                elif finish == "response":
                    release.set()
                await phase_gate.drain_api_requests(owner)
                if second is not None:
                    await second
                assert owner.in_flight_count == 0
                assert owner.execution_state.budget_ref.used["concurrency"] == 0
                assert owner.execution_state.budget_ref.used["target_requests"] == len(hits)
                from wscan.checkpoint import load_checkpoint
                saved = load_checkpoint(owner.scan_dir).execution["budget_ref"]
                assert saved["used"]["target_requests"] == len(hits)
                assert saved["reserved"]["concurrency"] == 0
                assert peak[0] == 1
                await context.dispose()
        finally:
            release.set()
            server.close()
            await server.wait_closed()
            if handlers:
                await asyncio.gather(*tuple(handlers), return_exceptions=True)
            owner.close()

    asyncio.run(run())


@pytest.mark.parametrize("depth,expected", [(pc.Depth.QUICK, ["/seed"]),
                                            (pc.Depth.ADAPTIVE, ["/seed", "/extra"])])
@pytest.mark.parametrize("status", [200, 302])
def test_finite_engine_reads_only_approved_seeds(tmp_path, depth, expected, status):
    from wscan import phase_depth
    from tests.test_phase_controls_depth import _owner, _finite_bounds

    async def run():
        hits = []

        async def handle(reader, writer):
            data = await reader.readuntil(b"\r\n\r\n")
            hits.append(data.split(b" ")[1].decode())
            body = b'<!doctype html><script>fetch("/hidden")</script><a href="/crawl">link</a>'
            start = b"HTTP/1.1 200 OK\r\n" if status == 200 else b"HTTP/1.1 302 Found\r\nLocation: /unapproved\r\n"
            writer.write(start + b"Content-Type: text/html\r\nConnection: close\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        root = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        owner = _owner(tmp_path, depth=depth, budget_limits=_finite_bounds(), url=root + "/seed")
        owner._read_plan = phase_depth.ReadPlan(
            (phase_depth.ApprovedRead(root + "/seed", pc.SideEffectClass.OBSERVATION_ONLY),),
            (phase_depth.ApprovedRead(root + "/extra", pc.SideEffectClass.OBSERVATION_ONLY),))
        engine = ScanEngine(url=root + "/seed", output_dir=str(owner.scan_dir), phase_owner=owner,
                            checks=["security_headers", "xss"], llm_provider="none", request_delay=0,
                            open_report=False, enable_ai_analysis=False, enable_waf_detection=False,
                            enable_payload_learning=False, enable_community_payloads=False,
                            enable_component_intel=False, enable_tls_scan=False)
        async with server:
            await engine.run()
            scanner = engine.scanners["security_headers"]
            await scanner._response_pair(root + "/seed#fragment")
            assert await scanner._response_pair(root + "/unobserved") == {}
        assert hits == expected
        saved = json.loads((owner.scan_dir / "checkpoint.json").read_text())["execution"]
        assert saved["budget_ref"]["used"]["target_requests"] == len(hits)
        assert saved["status"] == "partial"
        assert saved["reason_code"] == "planned_depth_stop"
        assert saved["coverage"]["full_fulfillment"] != "satisfied"
        assert (owner.scan_dir / "report.html").exists()
        assert all(w["state"] == "complete" for w in saved["work_refs"] if w["logical_id"].startswith("seed:"))

    import json
    asyncio.run(run())


@pytest.mark.parametrize("state", [pc.WorkState.COMPLETE, pc.WorkState.UNKNOWN])
def test_finite_seed_replay_reaches_receiver_zero_times(tmp_path, state):
    from wscan import phase_depth
    from tests.test_phase_controls_depth import _owner, _finite_bounds

    async def run():
        hits = []
        async def handle(reader, writer):
            hits.append(1)
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/seed"
        owner = _owner(tmp_path, budget_limits=_finite_bounds(), url=url)
        owner._read_plan = phase_depth.ReadPlan((phase_depth.ApprovedRead(url, pc.SideEffectClass.OBSERVATION_ONLY),))
        lid = phase_depth.seed_id(url)
        assert owner.evaluate_transport_fence(logical_id=lid, side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY).allowed
        owner.settle_action(lid, outcome=state)
        engine = ScanEngine(url=url, output_dir=str(owner.scan_dir), phase_owner=owner,
                            checks=["security_headers", "xss"], llm_provider="none", open_report=False,
                            enable_ai_analysis=False, enable_waf_detection=False, enable_payload_learning=False,
                            enable_component_intel=False, enable_tls_scan=False)
        async with server:
            await engine.run()
        assert hits == []
        from wscan.checkpoint import load_checkpoint
        saved = load_checkpoint(owner.scan_dir).execution
        assert saved["budget_ref"]["used"]["target_requests"] == 0
        assert saved["budget_ref"]["reserved"]["target_requests"] == 0

    asyncio.run(run())


def test_same_engine_continues_quick_adaptive_and_full_without_replaying_reads(tmp_path, monkeypatch):
    from wscan import phase_depth
    from tests.test_phase_controls_depth import _owner, _finite_bounds, _pause

    async def run():
        hits, full_phases = [], []
        async def handle(reader, writer):
            data = await reader.readuntil(b"\r\n\r\n")
            hits.append(data.split(b" ")[1].decode())
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        root = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        owner = _owner(tmp_path, budget_limits=_finite_bounds(), url=root + "/seed")
        owner._read_plan = phase_depth.ReadPlan(
            (phase_depth.ApprovedRead(root + "/seed", pc.SideEffectClass.OBSERVATION_ONLY),),
            (phase_depth.ApprovedRead(root + "/extra", pc.SideEffectClass.OBSERVATION_ONLY),))
        engine = ScanEngine(url=root + "/seed", checks=["security_headers", "xss"], llm_provider="none",
                            phase_owner=owner, output_dir=str(owner.scan_dir), open_report=False,
                            enable_ai_analysis=False, enable_waf_detection=False, enable_payload_learning=False,
                            enable_component_intel=False, enable_tls_scan=False)
        observe = phase_depth.observe_seed

        async def deepen(engine, url):
            result = await observe(engine, url)
            _pause(owner, "pause-" + str(len(hits)))
            receipt, _ = owner.apply_command(pc.ContinueWithDepthCommand(
                command_id="deepen-" + str(len(hits)), identity=owner.identity,
                expected_revision=owner.revision, expected_plan_revision=owner.execution_state.plan_revision,
                phase_visit_id=owner.execution_state.phase_visit_id,
                target_depth=pc.Depth.ADAPTIVE if len(hits) == 1 else pc.Depth.FULL))
            assert isinstance(receipt, pc.CommandReceipt)
            return result

        async def crawl():
            full_phases.append("crawl")
            return []

        async def plan(*args):
            full_phases.append("plan")
            return {}

        async def attack(*args):
            full_phases.append("attack")

        async def verify():
            full_phases.append("verify")

        monkeypatch.setattr(phase_depth, "observe_seed", deepen)
        engine._phase_crawl, engine._phase_plan, engine._phase_attack = crawl, plan, attack
        engine._phase_verify = verify
        async with server:
            await engine.run()
        assert hits == ["/seed", "/extra"]
        assert full_phases == ["crawl", "plan", "attack", "verify"]
        assert owner.execution_state.spec.depth == pc.Depth.FULL
        assert owner.execution_state.budget_ref.used["target_requests"] == len(hits)

    asyncio.run(run())


pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="owned loopback Chromium opt-in")

_NO_EXTERNAL = "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE *.localhost"


@pytest.mark.parametrize("authority", [False, True])
@pytest.mark.parametrize("shape", ["refused", "empty_image"])
def test_navigation_failure_does_not_interrupt_the_next_page(tmp_path, authority, shape):
    """失敗直後の次ページを再試行なしで検査でき、対象への再取得もない。"""
    def handle(path):
        if path == "/empty":
            return 404, [("Content-Type", "image/png")], b""
        return 200, [("Content-Type", "text/html")], b"<link rel=icon href=data:,><p>after</p>"

    server, hits = _listen("127.0.0.1", handle)
    base = f"http://127.0.0.1:{server.server_port}"
    with socket.socket() as refused:
        refused.bind(("127.0.0.1", 0))
        refused_port = refused.getsockname()[1]
    bad = f"http://127.0.0.1:{refused_port}/refused" if shape == "refused" else base + "/empty"

    async def run():
        owner = _guarded(tmp_path, base + "/", limits={"concurrency": 1}) if authority else None
        manager = BrowserManager(headless=True, target_url=base, timeout=2)
        try:
            if owner:
                await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner, wave_errors=[]), manager)
            else:
                await manager.init()
            attempts = []
            goto = manager.page.goto

            async def counted(url, **kwargs):
                attempts.append(url)
                return await goto(url, **kwargs)

            manager.page.goto = counted
            assert await manager.navigate(bad, retries=0) is False
            expected_error = ("ERR_SOCKS_CONNECTION_FAILED" if authority else "ERR_CONNECTION_REFUSED") if shape == "refused" else "ERR_HTTP_RESPONSE_CODE_FAILURE" if authority else "HTTP 404"
            assert expected_error in manager.last_navigation_error
            assert manager.last_navigation_status == (404 if shape == "empty_image" and not authority else None)
            assert await manager.navigate(base + "/after", retries=0) is True
            assert manager.last_navigation_error == ""
            assert manager.last_navigation_status == 200
            assert attempts == [bad, base + "/after"]
            assert hits == (["/empty", "/after"] if shape == "empty_image" else ["/after"])
        finally:
            await manager.close()
            if owner:
                owner.close()

    try:
        asyncio.run(asyncio.wait_for(run(), 20))
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture(autouse=True)
def full_browser_never_reaches_outside(monkeypatch):
    """製品の規則を持たない full の起動 (対照など) にも、loopback 以外の名前解決を止める引数を足す。"""
    from playwright.async_api import BrowserType

    for name in ("launch", "launch_persistent_context"):
        async def blocked(self, *args, _original=getattr(BrowserType, name), **kwargs):
            given = kwargs.get("args") or []
            if kwargs.get("channel") == "chromium" and not any(a.startswith("--host-resolver-rules") for a in given):
                kwargs["args"] = [*given, _NO_EXTERNAL]  # 後勝ちなので、製品の規則があるときは足さない。
            return await _original(self, *args, **kwargs)

        monkeypatch.setattr(BrowserType, name, blocked)


class _Everything:
    """判定口を張らずに権限付きの起動だけを試すときの、中継の許可一覧 (宛先は loopback の模擬だけ)。"""

    def __contains__(self, place):
        return True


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
    paused: list = []
    later_steps: list = []
    unit_open: list = []

    def cancel_while_paused(owner):
        # 一時停止は検査を終えない。待っている間の受信数と状態を控えてから中止する。
        time.sleep(1.5)
        paused.append((len(target.hits), owner.execution_state.status))
        command(owner, pc.ControlCommandKind.CANCEL)

    def hook(target, owner, engine, stopped_at):
        begin_step = owner.begin_step

        def counted_step():
            begin_step()
            if stopped_at:
                later_steps.append(len(target.hits))

        owner.begin_step = counted_step

        def on_hit(path):
            if stopped_at or not (len(target.hits) == trigger if isinstance(trigger, int)
                                  else path.split("?")[0] == trigger):
                return
            unit_open.append(owner._unit_open)
            command(owner, kind)
            stopped_at.append(owner.execution_state.budget_ref.used["target_requests"])
            if kind == pc.ControlCommandKind.PAUSE:
                threading.Thread(target=cancel_while_paused, args=(owner,), daemon=True).start()

        target.on_hit = on_hit

    owner, engine, stopped_at = run_scan(target, tmp_path, hook=hook)
    assert stopped_at, f"trigger not reached: {target.hits}"
    if kind == pc.ControlCommandKind.PAUSE:
        assert [status for _, status in paused] == [pc.Status.PAUSED], paused
        assert paused[0][0] <= stopped_at[0], (stopped_at, paused)
    if kind == pc.ControlCommandKind.STOP_AT_SAFE_BOUNDARY and unit_open == [True]:
        # 始めた単位は送り切り、次の単位は始めずに partial で終わる。
        assert later_steps == [], (stopped_at, later_steps)
        assert (owner.execution_state.status, owner.execution_state.reason_code) == (
            pc.Status.PARTIAL, "stopped_at_safe_boundary")
    else:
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
    navigate = BrowserManager.navigate

    async def drained_navigation(self, url, **kwargs):
        # 件数を比べる試験では、前画面の未完了 fetch を次の遷移で取り消さない。
        # 送信開始後の取消も使用数には残るので、受信件数との固定差では二重計上を判定できない。
        return await navigate(self, url, **{**kwargs, "wait_until": "networkidle"})

    monkeypatch.setattr(BrowserManager, "navigate", drained_navigation)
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

    # JS AbortController で応答前に取り消しても送信枠は context 終了まで保持し、使用数は残る。
    owner_abort = start_owner(tmp_path / "abort", target.url, ["xss"], limits={"concurrency": 1})
    owner_abort.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner_abort.advance_phase(pc.Phase.DISCOVER)
    entered_hang, release_hang = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered_hang.set(), release_hang.wait(3)) if path == "/hang" else None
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
                    await page.evaluate("window._ac = new AbortController(); window._p = fetch('/hang', {signal: _ac.signal}).catch(() => {}); void 0")
                    assert await asyncio.to_thread(entered_hang.wait, 2)
                    await page.evaluate("async () => { window._ac.abort(); await window._p; }")
                    await asyncio.sleep(0.15)
                    # canceled=True だけでは送信枠を返さず、context.close で漏れなく解放される。
                    assert owner_abort.in_flight_count == 1
                    assert owner_abort.execution_state.budget_ref.used["concurrency"] == 1
                    assert owner_abort.execution_state.budget_ref.used["target_requests"] >= before + 1
                    await ctx.close()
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
def test_browser_cancel_navigation_and_close_release_concurrency_one(target, tmp_path, monkeypatch, action):
    from types import SimpleNamespace
    from playwright.async_api import Error as PlaywrightError, async_playwright

    owner = start_owner(tmp_path, target.url, ["security_headers"], limits={"concurrency": 1})
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.advance_phase(pc.Phase.DISCOVER)
    engine = ScanEngine.__new__(ScanEngine)
    engine.phase_owner = owner
    engine.wave_errors = []
    if action != "context":
        monkeypatch.setattr(phase_gate, "_BROWSER_SLOT_WAIT_LIMIT", 0.3)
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
                await phase_gate.guard_browser(engine, SimpleNamespace(_browser=browser))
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
                if action == "context":
                    for _ in range(100):
                        if not owner.in_flight_count:
                            break
                        await asyncio.sleep(.01)
                    assert owner.in_flight_count == 0
                else:
                    # cancel / page close だけでは送信枠を返さず、上限待ち超過で未送信拒否し incomplete にする。
                    await asyncio.sleep(0.2)
                    assert owner.in_flight_count == 1
                    with pytest.raises(PlaywrightError):
                        await page.goto(target.url + "blocked", timeout=2000)
                    assert "/blocked" not in target.hits
                    assert owner.in_flight_count == 1
                    assert "phase_concurrency_wait_timeout" in engine.wave_errors
                    assert engine._terminal_status() == "incomplete"
                    assert not owner._slot_waiters
                    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
                    await ctx.close()
                    assert owner.in_flight_count == 0
                    ctx = await browser.new_context()
                    page = await ctx.new_page()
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
            browser = await pw.chromium.launch(
                headless=True, channel=channel, args=list(args),
                executable_path=os.environ.get("WSCAN_ACCEPTANCE_CHROME"),
            )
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


@pytest.mark.parametrize("shape,expects_response", [
    ("popup_close", False), ("iframe_removed", False),
    ("iframe_back_with_keepalive", True), ("iframe_removed_with_beacon", True),
])
def test_destroyed_target_returns_slots_only_when_the_frame_is_gone(target, tmp_path, shape, expects_response):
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
        # target 破棄・popup 閉鎖・iframe 削除だけでは未完了要求の送信枠を返さない。
        assert owner.in_flight_count == 1
        release.set()
        if expects_response:
            for _ in range(100):
                if not owner.in_flight_count:
                    break
                await asyncio.sleep(.01)
            assert owner.in_flight_count == 0
        else:
            await asyncio.sleep(.2)
            assert owner.in_flight_count == 1
            if shape == "popup_close":
                # 初回遷移が未 commit の popup は page 未生成のため、browser 終了で精算される。
                await browser.close()
            else:
                await context.close()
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
# script が DOM の操作を差し替えた画面。静的な規則は本文で、後から足す規則は握った実体で外す。
_HOSTILE = (b"<script>Element.prototype.remove = Element.prototype.getAttribute = () => '';"
            b"Array.prototype[Symbol.iterator] = function* () {}</script>")
_SPECULATION = {
    "html": None, "header": None, "header_route": None, "html_route": None,
    "shadow_static": None, "override_static": None,
    "popup_static": "window.open('/html')",
    "popup_added": "const w = window.open('/plain'); setTimeout(() => w.eval(" + repr(
        "const s = document.createElement('script'); s.type = 'speculationrules';"
        "s.textContent = " + repr(_RULES.decode()) + "; document.head.append(s)") + "), 500)",
    "override_added": "Element.prototype.remove = Element.prototype.getAttribute = () => '';"
                      + _INSERT + "document.head.append(s)",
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

    target.bodies = {
        "/html": _RULES_TAG, "/rules.json": _RULES, "/override_static": _HOSTILE + _RULES_TAG,
        "/shadow_static": b"<div><template shadowrootmode=closed>" + _RULES_TAG + b"</template></div>",
    }
    if shape.startswith("header"):
        original = target.server.RequestHandlerClass.send_response

        def with_header(handler, *args):
            original(handler, *args)
            if handler.path == "/header":
                handler.send_header("Speculation-Rules", '"/rules.json"')

        monkeypatch.setattr(target.server.RequestHandlerClass, "send_response", with_header)
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 8})

    async def body(browser, context, page):
        path = shape.removesuffix("_route")
        if shape.endswith("_route"):
            manager = SimpleNamespace(_browser=browser, extra_headers={"X-Fixture": "1"},
                                      header_scope_origins={target.url.rstrip("/")}, _runtime_scope_check=None)
            await context.route("**/" + path, lambda route: BrowserManager._auth_header_route(
                manager, route, route.request))
        if _SPECULATION[shape] is None:
            if path in ("html", "shadow_static", "override_static"):
                with pytest.raises(Exception, match="ERR_|aborted"):
                    await page.goto(target.url + path)
            else:
                await page.goto(target.url + path)
        else:
            await page.goto(target.url + "plain")
            command(owner, pc.ControlCommandKind.PAUSE)
            await page.evaluate("R => {" + _SPECULATION[shape] + "}", _RULES.decode())
        await asyncio.sleep(1.5 if shape == "popup_added" else 1)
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
                retains_hang = (finish == "page") or (limit == 2 and finish == "response")
                if retains_hang:
                    # page close・文書交代でブラウザが取り消した未完了要求は context 終了まで枠を保持する。
                    await asyncio.sleep(.2)
                    assert owner.in_flight_count == 1
                else:
                    for _ in range(100):
                        if not owner.in_flight_count:
                            break
                        await asyncio.sleep(.01)
                    assert owner.in_flight_count == 0
                await asyncio.sleep(.1)
                assert target.hits.count("/next") == (0 if limit == 1 else 1)
                assert not owner._slot_waiters
                if finish == "page":
                    await ctx.close()
                    assert owner.in_flight_count == 0
                    ctx = await browser.new_context()
                    page = await ctx.new_page()
                await page.goto(target.url + "done", timeout=2000)
                assert "/done" in target.hits
                if limit == 2 and finish == "response":
                    assert owner.in_flight_count == 1
                    await ctx.close()
                assert owner.in_flight_count == 0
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

    navigate = BrowserManager.navigate

    async def drained_navigation(self, url, **kwargs):
        # 件数を比べる試験では、前画面の未完了 fetch を次の遷移で取り消さない。
        return await navigate(self, url, **{**kwargs, "wait_until": "networkidle"})

    monkeypatch.setattr(BrowserManager, "navigate", drained_navigation)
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

    asked = []

    def isolated(launch):
        async def wrapped(self, *args, **kwargs):
            asked.extend(kwargs.get("args", ()))
            kwargs["args"] = [*kwargs.get("args", ()), "--site-per-process"]
            return await launch(self, *args, **kwargs)

        return wrapped

    for name in ("launch", "launch_persistent_context"):
        monkeypatch.setattr(BrowserType, name, isolated(getattr(BrowserType, name)))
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


_LEAVE = {
    "goto": "location.href = '/plain?n'", "reload": "location.reload()", "back": "history.back()",
    "cross": "location.href = location.origin.replace('127.0.0.1', 'localhost') + '/plain?n'",
    "push": "history.pushState({}, '', '/pushed')",
    "hash": "location.hash = 'same-document'", "download": "location.href='/download'",
    "204": "location.href='/204'",
    "iframe": "const f=document.createElement('iframe'); f.src='/child'; document.body.append(f)",
}
_HANGING = {
    "fetch": "void fetch('/hang').catch(() => {})",
    "img": "const i = new Image(); i.src = '/hang'; document.body.append(i)",
    "beacon": "navigator.sendBeacon('/hang', 'x')",
}


@pytest.mark.parametrize("send,leave", [
    ("fetch", "goto"), ("fetch", "cross"), ("img", "reload"), ("fetch", "back"),
    ("fetch", "push"), ("beacon", "goto"), ("beacon", "cross"),
    ("fetch", "hash"), ("fetch", "iframe"), ("fetch", "download"), ("fetch", "204"),
])
def test_only_completed_or_failed_requests_return_their_slot(target, tmp_path, monkeypatch, send, leave):
    handler = target.server.RequestHandlerClass
    serve = handler._serve

    def special(self):
        if self.path not in ("/download", "/204"):
            return serve(self)
        target.hits.append(self.path)
        self.send_response(204 if self.path == "/204" else 200)
        if self.path == "/download":
            self.send_header("Content-Disposition", "attachment; filename=fixture.txt")
        self.send_header("Content-Length", "0")
        self.end_headers()

    monkeypatch.setattr(handler, "do_GET", special)
    entered, release = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered.set(), release.wait(5)) if path == "/hang" else None
    owner = _guarded(tmp_path, target.url)

    async def body(browser, context, page):
        hang_request_ids, terminal_request_ids = set(), set()
        session = await context.new_cdp_session(page)
        session.on("Network.requestWillBeSent", lambda e: hang_request_ids.add(e["requestId"])
                   if e.get("request", {}).get("url", "").endswith("/hang") else None)
        session.on("Network.loadingFailed", lambda e: terminal_request_ids.add(e["requestId"])
                   if not e.get("canceled") else None)
        session.on("Network.responseReceived", lambda e: terminal_request_ids.add(e["requestId"]))
        await session.send("Network.enable")
        await page.goto(target.url + "plain?0")
        await page.goto(target.url + "plain")
        await page.evaluate("() => {" + _HANGING[send] + "}")
        assert await asyncio.to_thread(entered.wait, 2)
        before_leave = len(target.hits)
        await page.evaluate("() => {" + _LEAVE[leave] + "}")
        await asyncio.sleep(.7)
        ended_after_leave = bool(hang_request_ids & terminal_request_ids)
        # Chromium may report a Ping failure when the initiating document leaves,
        # while the keepalive request is still in flight at the target. canceled=True
        # is therefore not terminal evidence for slot accounting.
        expected = 0 if ended_after_leave and send != "beacon" else 1
        assert owner.in_flight_count == expected
        if expected:
            assert "/hang" not in target.hits[before_leave:]
        release.set()
        for _ in range(200):
            if not owner.in_flight_count:
                break
            await asyncio.sleep(.01)
        if owner.in_flight_count:
            await context.close()  # only context shutdown proves these requests cannot continue.
        assert owner.in_flight_count == 0

    try:
        _in_guarded_page(owner, body)
    finally:
        release.set()


@pytest.mark.parametrize("closed_by", ["cancel", "facts"])
def test_keepalive_keeps_its_slot_and_stop_scope_still_apply(target, tmp_path, closed_by):
    release = threading.Event()
    target.on_hit = lambda path: release.wait(5) if path.startswith("/hang") else None
    owner = start_owner(tmp_path, target.url, ["security_headers"], limits={"concurrency": 2})
    refused = []
    owner.fact_provider = lambda url, *_: dict.fromkeys(SEND_FACTS, not (url in refused or "/outside" in url))
    owner.advance_phase(pc.Phase.DISCOVER)

    async def received(path):
        for _ in range(200):
            if path in target.hits:
                return True
            await asyncio.sleep(.01)
        return False

    async def body(browser, context, page):
        terminal_events = []
        session = await context.new_cdp_session(page)
        session.on("Network.requestWillBeSent", lambda e: terminal_events.append(
            ("sent", e["requestId"], e.get("request", {}).get("url")))
            if "/hang" in e.get("request", {}).get("url", "") else None)
        session.on("Network.loadingFailed", lambda e: terminal_events.append(("failed", dict(e))))
        session.on("Network.responseReceived", lambda e: terminal_events.append(("response", dict(e)))
                   if e.get("requestId") in {row[1] for row in terminal_events if row[0] == "sent"} else None)
        await session.send("Network.enable")
        keepalive = "p => { fetch(p, {keepalive: true}).catch(() => {}) }"
        await page.goto(target.url + "plain")
        await page.evaluate(keepalive, "/hang1")
        assert await received("/hang1")
        await page.goto(target.url + "plain?n")
        assert owner.in_flight_count == 1, repr(terminal_events)  # 文書交代では未完了の keepalive slot を返さない。
        await page.evaluate(keepalive, "/hang2")
        assert await received("/hang2") and owner.in_flight_count == 2
        await page.evaluate(keepalive, "/hang3")
        await asyncio.sleep(.3)
        assert "/hang3" not in target.hits and owner.in_flight_count == 2
        if closed_by == "cancel":
            command(owner, pc.ControlCommandKind.CANCEL)
        else:
            refused.append(target.url.rstrip("/") + "/hang3")
        await asyncio.sleep(.5)
        assert "/hang3" not in target.hits and owner.in_flight_count == 2
        release.set()
        await asyncio.sleep(.3)
        if owner.in_flight_count:
            await context.close()
        assert owner.in_flight_count == 0

    try:
        _in_guarded_page(owner, body)
    finally:
        release.set()


def _serve_document(target, monkeypatch, path, headers, body, *, finish=True):
    handler = target.server.RequestHandlerClass
    serve = handler._serve

    def document(self):
        if self.path != path:
            return serve(self)
        target.hits.append(self.path)
        self.send_response(200)
        for name, value in headers:
            self.send_header(name, value)
        if finish:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()
        if not finish:  # 本文が終わらない文書。
            time.sleep(3)

    monkeypatch.setattr(handler, "do_GET", document)


def test_a_judged_document_keeps_its_original_body_encoding_policy_and_cookies(target, tmp_path, monkeypatch):
    script = b"document.title = document.characterSet + ':ran'"
    digests = " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(x).digest()).decode()}'" for x in (script, _RULES))
    body = (b"<script>" + script + b"</script><p id=p>" + "漢字".encode("shift_jis") + b"</p>")
    _serve_document(target, monkeypatch, "/doc", [
        ("Content-Type", "text/html; charset=shift_jis"), ("Content-Encoding", "gzip"),
        ("Content-Security-Policy", "script-src " + digests), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"),
    ], gzip.compress(body))
    owner = _guarded(tmp_path, target.url)

    async def ordinary_body():
        from playwright.async_api import async_playwright
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            try:
                page = await browser.new_page()
                return await (await page.goto(target.url + "doc")).body()
            finally:
                await browser.close()

    original = asyncio.run(ordinary_body())  # Chromium 自体が本文を UTF-8 に戻す場合も同じ証拠にする。
    target.hits.clear()

    async def check(browser, context, page):
        response = await page.goto(target.url + "doc")
        await asyncio.sleep(.5)
        assert await page.title() == "Shift_JIS:ran"
        assert await page.inner_text("#p") == "漢字"
        assert {c["name"] for c in await context.cookies()} == {"a", "b"}
        assert "content-security-policy" in response.headers
        assert response.headers["content-encoding"] == "gzip"
        assert await response.body() == original  # 通常経路と同じ本文を証拠に使う。
        assert "/speculated" not in target.hits

    _in_guarded_page(owner, check)


@pytest.mark.parametrize("shape", ["unfinished", "too_large", "rule", "script_string", "undecodable"])
def test_only_the_document_that_cannot_be_judged_is_withheld(target, tmp_path, monkeypatch, shape):
    monkeypatch.setattr(phase_gate, "_DOCUMENT_BODY_WAIT", .7)
    if shape == "too_large":
        monkeypatch.setattr(phase_gate, "_DOCUMENT_BODY_LIMIT", 4096)
    body = (b'''<script>const sample='<script type=speculationrules>{}</scr'+'ipt>';</script>'''
            if shape == "script_string" else _RULES_TAG + b"x" * 8192)
    content_type = "text/html; charset=utf-16le" if shape == "undecodable" else "text/html"
    _serve_document(target, monkeypatch, "/doc", [("Content-Type", content_type)], body,
                    finish=shape != "unfinished")
    owner = _guarded(tmp_path, target.url)
    engine = SimpleNamespace(phase_owner=owner, wave_errors=[])

    async def exercise():
        from playwright.async_api import async_playwright, Error
        async with async_playwright() as pw:
            browser = await pw.chromium.launch()
            try:
                page = await (await browser.new_context()).new_page()
                await phase_gate.guard_browser(engine, SimpleNamespace(_browser=browser))
                with pytest.raises(Error):
                    await page.goto(target.url + "doc", timeout=5000)
                assert "phase_document_not_judged" in engine.wave_errors
                await asyncio.sleep(.5)  # 失敗した遷移のエラー画面が出終わるのを待つ。
                await page.goto(target.url + "plain")  # 検査は続く。
                assert "/speculated" not in target.hits
            finally:
                await browser.close()

    try:
        asyncio.run(exercise())
    finally:
        owner.close()


@pytest.mark.parametrize("operation", ["reload", "click", "submit", "location"])
def test_a_failed_operation_leaves_no_navigation_to_send_later(target, tmp_path, operation):
    target.bodies["/form"] = b"<a id=a href='/next'>a</a><form action='/posted'><button id=b>go</button></form>"
    release = threading.Event()
    target.on_hit = lambda path: release.wait(8) if path == "/hang" else None
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 1})

    async def submit(page):
        manager = SimpleNamespace(page=page, sleep_factor=1)
        async with BrowserManager._form_submit_wait(manager, {}, 0):
            await (await page.query_selector("#b")).click(timeout=600)

    async def body(browser, context, page):
        await page.goto(target.url + "form")
        # 失敗した操作より前から待っている要求は、取り消さない。
        await page.evaluate("void fetch('/hang').catch(() => {}); void fetch('/queued').catch(() => {})")
        for _ in range(200):
            if "/hang" in target.hits:
                break
            await asyncio.sleep(.01)
        if operation == "location":  # 成功を返した遷移は、枠が空いた後に送る（普通の遅い遷移と同じ）。
            await page.evaluate("location.href = '/next'")
        else:
            with pytest.raises(Exception, match="Timeout"):
                await {"reload": lambda: page.reload(timeout=600), "click": lambda: page.click("#a", timeout=600),
                       "submit": lambda: submit(page)}[operation]()
        before = list(target.hits)
        release.set()
        await asyncio.sleep(1.2)
        late = target.hits[len(before):]
        assert ("/next" in late) if operation == "location" else ([x for x in late if x != "/queued"] == []), late
        if operation != "location":
            assert "/queued" in target.hits
        assert owner.in_flight_count == 0

    try:
        _in_guarded_page(owner, body)
    finally:
        release.set()


@pytest.mark.parametrize("operation", ["reload", "click", "submit"])
def test_failed_operation_discards_its_late_document_before_it_can_send(target, tmp_path, operation):
    target.bodies["/form"] = b"<a id=a href='/late'>a</a><form method=post action='/late'><button id=b>go</button></form>"
    target.bodies["/late"] = b"<script>location.href='/after-late'</script>"
    target.delay["/late"] = .9

    async def body(browser, context, page):
        await page.goto(target.url + "form")
        if operation == "reload":
            target.delay["/form"] = .9
            target.bodies["/form"] = target.bodies["/late"]
        with pytest.raises(Exception, match="Timeout"):
            if operation == "submit":
                manager = SimpleNamespace(page=page, sleep_factor=1)
                async with BrowserManager._form_submit_wait(manager, {}, 0):
                    await (await page.query_selector("#b")).click(timeout=200)
            elif operation == "click":
                await page.click("#a", timeout=200)
            else:
                await page.reload(timeout=200)
        mark = list(target.hits)
        await asyncio.sleep(1.2)
        assert target.hits == mark
        await page.goto(target.url + "plain")
        assert target.hits[-1] == "/plain"

    _in_guarded_page(_guarded(tmp_path, target.url), body)


def test_failed_set_content_discards_only_its_unsent_requests(target, tmp_path):
    entered, release = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered.set(), release.wait(5)) if path == "/hang" else None
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 1})

    async def body(browser, context, page):
        from playwright.async_api import TimeoutError as NavigationTimeout
        queued = threading.Event()
        page.on("request", lambda request: queued.set() if request.url.endswith("/img") else None)
        await page.goto(target.url + "plain")
        await page.evaluate("void fetch('/hang').catch(()=>{})")
        assert await asyncio.to_thread(entered.wait, 2)
        with pytest.raises(NavigationTimeout):
            await page.set_content("<img src='/img'>", timeout=400)
        assert await asyncio.to_thread(queued.wait, 1)
        before = list(target.hits)
        release.set()
        await asyncio.sleep(1)
        assert "/img" not in target.hits[len(before):], target.hits
        await page.goto(target.url + "next")
        assert target.hits[-1] == "/next"
        assert owner.in_flight_count == 0

    try:
        _in_guarded_page(owner, body)
    finally:
        release.set()


def test_failed_location_wait_discards_its_unsent_document(target, tmp_path):
    entered, release = threading.Event(), threading.Event()
    target.on_hit = lambda path: (entered.set(), release.wait(5)) if path == "/hang" else None
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 1})

    async def body(browser, context, page):
        from playwright.async_api import TimeoutError as NavigationTimeout
        await page.goto(target.url + "plain")
        await page.evaluate("void fetch('/hang').catch(()=>{})")
        assert await asyncio.to_thread(entered.wait, 2)
        await page.evaluate("location.href='/next'")
        with pytest.raises(NavigationTimeout):
            await page.wait_for_url("**/next", timeout=400)
        before = list(target.hits)
        release.set()
        await asyncio.sleep(1)
        assert "/next" not in target.hits[len(before):], target.hits
        await page.goto(target.url + "after")
        assert target.hits[-1] == "/after"
        assert owner.in_flight_count == 0

    try:
        _in_guarded_page(owner, body)
    finally:
        release.set()


from playwright.async_api import async_playwright
from tests.test_phase_controls_depth import _owner, _direct_scanner, _finite_bounds
from wscan import phase_depth


@pytest.mark.parametrize("surface", ["cli", "screen"])
@pytest.mark.parametrize("approve_second", [True, False])
def test_discover_confirmation_is_bound_to_each_visit(tmp_path, surface, approve_second):
    from dataclasses import replace
    from wscan.monitor import MonitorServer
    from wscan.phase_runtime import PhaseFenceBlocked
    from wscan.checkpoint import load_checkpoint

    async def run():
        hits, records, stopped_at = [], [], []
        server, root = await _depth_fix_receiver(
            hits, b'<!doctype html><form><input name="username"></form>')
        url = root + "/login"
        owner = _owner(tmp_path, depth=pc.Depth.FULL, url=url,
                       budget_limits={**_finite_bounds(), "target_requests": 100},
                       discover_action=pc.BoundaryAction.CONFIRM)
        monitor = MonitorServer(port=0) if surface == "screen" else None
        if monitor is not None:
            monitor.bind_phase_owner(owner)
        engine = ScanEngine(url=url, phase_owner=owner, monitor=monitor, output_dir=str(owner.scan_dir),
                            checks=["security_headers"], llm_provider="none", login_url=url,
                            auth_user="fixture", auth_pass="fixture", depth=1, request_delay=0,
                            enable_waf_detection=False, open_report=False, enable_ai_analysis=False,
                            enable_component_intel=False, enable_tls_scan=False, enable_payload_learning=False,
                            enable_community_payloads=False, enable_sitemap_crawl=False)
        async def login(*args, **kwargs):
            return False
        engine._auto_login = login

        def inspect_confirmation(conf):
            assert isinstance(conf, pc.ConfirmationRecord)
            assert not engine.controller.abort_requested()
            assert owner.open_boundary_confirmation(pc.Phase.EXPLORE).confirmation_id == conf.confirmation_id
            visit = owner.execution_state.phase_visit_id
            assert all(old_visit != visit and old_id != conf.confirmation_id for old_visit, old_id in records)
            if records:
                stale, _ = owner.apply_command(pc.ControlCommand(
                    command_id="old-approval", identity=owner.identity, expected_revision=owner.revision,
                    kind=pc.ControlCommandKind.CONFIRM_BOUNDARY, phase_visit_id=visit,
                    confirmation_id=records[0][1]))
                assert isinstance(stale, pc.Rejection)
            with pytest.raises(PhaseFenceBlocked):
                owner.reserve_send(url)
            records.append((visit, conf.confirmation_id))
            approved = len(records) == 1 or approve_second
            if not approved:
                stopped_at.append(len(hits))
                assert engine.all_findings
            return approved

        if surface == "cli":
            confirm = engine._await_authority_cli_confirmation
            async def decide(**kwargs):
                conf = owner.open_boundary_confirmation(pc.Phase.EXPLORE)
                approved = inspect_confirmation(conf)
                return await confirm(**kwargs, input_fn=lambda prompt: "y" if approved else "n")
            engine._await_authority_cli_confirmation = decide
        else:
            wait = monitor._wait_authority_confirmation
            async def decide(bound_owner, conf, **kwargs):
                approved = inspect_confirmation(conf)
                receipt, _ = owner.apply_command(pc.ControlCommand(
                    command_id="decision-" + str(len(records)), identity=owner.identity,
                    expected_revision=owner.revision,
                    kind=pc.ControlCommandKind.CONFIRM_BOUNDARY if approved else pc.ControlCommandKind.REFUSE_BOUNDARY,
                    phase_visit_id=owner.execution_state.phase_visit_id, confirmation_id=conf.confirmation_id),
                    guard_facts=replace(owner._default_guard_facts(), decided_by="operator",
                                        next_visit_id="visit-screen-" + str(len(records)),
                                        exit_transition_id="tr-screen-exit-" + str(len(records)),
                                        enter_transition_id="tr-screen-enter-" + str(len(records))))
                assert isinstance(receipt, pc.CommandReceipt), receipt
                return await wait(bound_owner, conf, **kwargs)
            monitor._wait_authority_confirmation = decide
        async with server:
            await engine.run()
        assert len(records) == 2
        if approve_second:
            assert not engine.scan_aborted
            assert any(v.phase == pc.Phase.VALIDATE for v in owner.execution_state.phase_visits)
        else:
            assert engine.scan_aborted and len(hits) == stopped_at[0]
        saved = load_checkpoint(owner.scan_dir)
        assert saved.findings and len(saved.execution["phase_visits"]) >= 4

    asyncio.run(run())

async def _depth_fix_receiver(hits, body=b"<!doctype html><title>Fixture</title><p>ok</p>"):
    async def handle(reader, writer):
        try:
            header = await reader.readuntil(b"\r\n\r\n")
            hits.append(header.split(b" ")[1].decode())
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"

@pytest.mark.parametrize("trial", range(3))
def test_receiver_gets_no_request_if_cancel_precedes_rpc(tmp_path, trial):
    async def run():
        hits = []
        server, root = await _depth_fix_receiver(hits)
        owner = _owner(tmp_path, depth=pc.Depth.FULL, budget_limits=_finite_bounds(), url=root)
        async with server, async_playwright() as playwright:
            context = await playwright.request.new_context()
            scanner = _direct_scanner(owner, context.get)
            task = asyncio.create_task(scanner._get(root + "/cancelled"))
            def cancel():
                receipt, _ = owner.apply_command(pc.ControlCommand(
                    command_id="cancel-before-node", identity=owner.identity,
                    expected_revision=owner.revision, kind=pc.ControlCommandKind.CANCEL))
                assert isinstance(receipt, pc.CommandReceipt)
            asyncio.get_running_loop().call_soon(cancel)
            await asyncio.gather(task, return_exceptions=True)
            await phase_gate.drain_api_requests(owner)
            await context.dispose()
        owner.close()
        assert hits == [], hits
    asyncio.run(run())

def test_full_handoff_inspects_every_previously_read_seed(tmp_path):
    from tests.test_phase_controls_depth import _pause
    async def run():
        hits, inspected = [], []
        server, root = await _depth_fix_receiver(hits)
        urls = (root + "/", root + "/unlinked")
        owner = _owner(tmp_path, budget_limits={**_finite_bounds(), "target_requests": 100}, url=urls[0])
        owner._read_plan = phase_depth.ReadPlan(tuple(
            phase_depth.ApprovedRead(u, pc.SideEffectClass.OBSERVATION_ONLY) for u in urls))
        engine = ScanEngine(url=urls[0], phase_owner=owner, output_dir=str(owner.scan_dir),
                            checks=["security_headers", "clickjacking"], llm_provider="none", depth=1,
                            concurrency=1, request_delay=0, enable_waf_detection=False,
                            open_report=False, enable_ai_analysis=False,
                            enable_component_intel=False, enable_tls_scan=False,
                            enable_payload_learning=False, enable_community_payloads=False,
                            enable_sitemap_crawl=False)
        scan = engine.scanners["clickjacking"].scan_page
        async def page_scan(url):
            inspected.append(url)
            return await scan(url)
        engine.scanners["clickjacking"].scan_page = page_scan
        observe = phase_depth.observe_seed
        async def deepen(engine, url):
            result = await observe(engine, url)
            if url == urls[-1]:
                _pause(owner)
                receipt, _ = owner.apply_command(pc.ContinueWithDepthCommand(
                    command_id="full-after-second-seed", identity=owner.identity,
                    expected_revision=owner.revision, expected_plan_revision=owner.execution_state.plan_revision,
                    phase_visit_id=owner.execution_state.phase_visit_id, target_depth=pc.Depth.FULL))
                assert isinstance(receipt, pc.CommandReceipt)
            return result
        phase_depth.observe_seed = deepen
        try:
            async with server:
                await engine.run()
        finally:
            phase_depth.observe_seed = observe
        assert set(urls) <= set(inspected), {"inspected": inspected, "hits": hits,
                                           "status": owner.execution_state.status.value}
    asyncio.run(run())


# ── 先読みを切った起動（権限付きの検査） ─────────────────────────────────


def _declarative_rules(rules):
    return ("<div><template shadowrootmode=closed><script type=speculationrules>"
            + rules + "</script></template></div>")


def _unjudged_speculation(shape, other):
    """本文の判定と script の除去が捕まえられない先読み規則。``other`` は範囲外の受信側。"""
    rules = json.dumps({"prefetch": [{"source": "list", "eagerness": "immediate",
                                      "urls": ["/speculated", other + "speculated"]}]})
    declarative = _declarative_rules(rules)
    encoded = base64.b64encode(declarative.encode()).decode()
    bodies = {
        "/pop": ("<head><script>const s=document.createElement('script');s.type='speculation'+'rules';"
                 f"s.textContent={json.dumps(rules)};document.head.append(s)</script></head>").encode(),
        "/written": f"<script>document.write(atob('{encoded}'))</script><p>x</p>".encode(),
    }
    script = {
        "popup_before_load": "window.open('/pop')",
        "docwrite_closed_shadow": "location.href='/written'",
        "blob_closed_shadow": f"location.href=URL.createObjectURL(new Blob([{json.dumps(declarative)}],"
                              "{type:'text/html'}))",
    }[shape]
    return bodies, script


@pytest.fixture
def profiles(tmp_path, monkeypatch):
    """一時 profile の作り先。検査の後に残っていないことを見る。"""
    directory = tmp_path / "profiles"
    directory.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(directory))
    return lambda: sorted(p.name for p in directory.glob("wscan-profile-*"))


@pytest.mark.parametrize("prefetch_off", [True, False])
@pytest.mark.parametrize("shape", ["popup_before_load", "docwrite_closed_shadow", "blob_closed_shadow"])
def test_speculation_the_gate_cannot_see_is_stopped_only_by_the_launch(target, tmp_path, shape, prefetch_off):
    """``prefetch_off=False`` は対照: 同じ判定口でも、設定を書かない起動では範囲外へ届く。"""
    other = Target()
    try:
        target.bodies, script = _unjudged_speculation(shape, other.url)
        owner = _guarded(tmp_path, target.url, limits={"concurrency": 8})
        owner.fact_provider = lambda url, *_: dict.fromkeys(SEND_FACTS, not url.startswith(other.url))

        async def attack(page):
            await page.goto(target.url + "plain")
            await page.evaluate("() => {" + script + "}")
            for _ in range(20):
                if other.hits:
                    break
                await asyncio.sleep(.1)

        if prefetch_off:
            async def run():
                manager = BrowserManager(headless=True)
                await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
                try:
                    await attack(manager.page)
                finally:
                    await manager.close()

            try:
                asyncio.run(run())
            finally:
                owner.close()
            assert other.hits == [] and "/speculated" not in target.hits, (other.hits, target.hits)
        else:
            _in_guarded_page(owner, lambda browser, context, page: attack(page), channel="chromium")
            assert other.hits == ["/speculated"]
    finally:
        other.server.shutdown()
        other.server.server_close()


async def _paused_page_sends_nothing(owner, target, page, name):
    """goto は送る前に再開を待ち、画面内の fetch はすぐ断られる。再開で 1 回だけ送り、中止で打ち切る。"""
    def control(kind, round_name):
        receipt, _ = owner.apply_command(pc.ControlCommand(
            command_id=f"{name}-{round_name}-{kind.value}", identity=owner.identity,
            expected_revision=owner.revision, kind=kind))
        assert not isinstance(receipt, pc.Rejection), receipt

    async def fetch(path):
        return await asyncio.wait_for(page.evaluate(
            "u => fetch(u).then(() => 'sent', () => 'refused')", target.url + path), 5)

    await page.goto(target.url + name)
    control(pc.ControlCommandKind.PAUSE, "resume")
    waiting = asyncio.ensure_future(page.goto(target.url + name + "-resumed"))
    assert await fetch(name + "-fetch") == "refused"
    await asyncio.sleep(1)
    assert not waiting.done() and not [hit for hit in target.hits if hit.startswith(f"/{name}-")]
    control(pc.ControlCommandKind.RESUME, "resume")
    assert (await asyncio.wait_for(waiting, 10)).status == 200
    assert target.hits.count(f"/{name}-resumed") == 1
    assert await fetch(name + "-fetch-again") == "sent"
    if name != "later":
        return
    control(pc.ControlCommandKind.PAUSE, "cancel")
    waiting = asyncio.ensure_future(page.goto(target.url + name + "-cancelled"))
    await asyncio.sleep(1)
    assert not waiting.done()
    control(pc.ControlCommandKind.CANCEL, "cancel")
    with pytest.raises(AbortScan):
        await asyncio.wait_for(waiting, 5)
    assert f"/{name}-cancelled" not in target.hits


def test_the_browsers_own_pages_are_judged_and_nothing_is_sent_before_the_gate(target, tmp_path, profiles):
    owner = _guarded(tmp_path, target.url, limits={"concurrency": 8})

    async def run():
        manager = BrowserManager(headless=True)
        await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
        try:
            default = manager._profile_context
            assert default in manager._browser.contexts and default.pages
            assert target.hits == []
            page = default.pages[0]  # 起動時に開いた画面
            await page.goto(target.url + "plain")
            await asyncio.sleep(1)  # full の Chromium が取りに行く favicon も判定口を通る。
            assert owner.execution_state.budget_ref.used["target_requests"] == len(target.hits) >= 1
            # 起動時の page も後から開いた page も、一時停止中は何も送らず有限の時間で次の状態になる。
            for name, current in (("default", page), ("later", manager.page)):
                await _paused_page_sends_nothing(owner, target, current, name)
        finally:
            await manager.close()

    try:
        asyncio.run(run())
    finally:
        owner.close()
    assert profiles() == []


def test_the_profile_is_private_and_removed_after_a_scan(target, tmp_path, profiles, monkeypatch):
    from playwright.async_api import BrowserType

    launch, seen = BrowserType.launch_persistent_context, []

    async def record(self, profile, **kwargs):
        with open(os.path.join(profile, "Default", "Preferences"), encoding="utf-8") as fh:
            seen.append((os.stat(profile).st_mode & 0o777, json.load(fh), kwargs.get("channel")))
        return await launch(self, profile, **kwargs)

    monkeypatch.setattr(BrowserType, "launch_persistent_context", record)
    run_scan(target, tmp_path, checks=["security_headers"])
    assert seen == [(0o700, {"net": {"network_prediction_options": 2}}, "chromium")]
    assert target.hits and profiles() == []


@pytest.mark.parametrize("failure", ["full_browser_missing", "preference_not_applied"])
def test_an_unusable_launch_is_refused_before_anything_is_sent(target, tmp_path, profiles, monkeypatch, failure):
    from playwright.async_api import BrowserType
    from wscan import browser as browser_module

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("権限付きの検査が通常の起動へ戻った")

    async def missing(*_args, **_kwargs):
        raise RuntimeError("Executable doesn't exist")

    monkeypatch.setattr(BrowserType, "launch", forbidden)
    if failure == "full_browser_missing":
        monkeypatch.setattr(BrowserType, "launch_persistent_context", missing)
    else:
        monkeypatch.setattr(browser_module, "_PREFETCH_OFF_PREFERENCES", {})
    with pytest.raises(phase_gate.PhaseUnsupported, match="prefetch_off_browser_unavailable"):
        run_scan(target, tmp_path, checks=["security_headers"])
    assert target.hits == [] and profiles() == []


@pytest.mark.parametrize("interruption", ["guard_error", "scan_cancel", "close_cancel"])
def test_the_profile_is_removed_when_interrupted(target, tmp_path, profiles, monkeypatch, interruption):
    owner = start_owner(tmp_path, target.url, ["security_headers"])
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)

    async def refuse(*_args):
        raise RuntimeError("guard failed")

    async def run():
        if interruption == "guard_error":
            monkeypatch.setattr(phase_gate, "guard_browser", refuse)
            with pytest.raises(RuntimeError, match="guard failed"):
                await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), BrowserManager())
        elif interruption == "scan_cancel":
            target.delay["/"] = 1
            engine = make_engine(target.url, tmp_path / "scan", owner, ["security_headers"])
            task = asyncio.ensure_future(engine.run())
            for _ in range(400):
                if target.hits:
                    break
                await asyncio.sleep(.05)
            assert profiles()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            manager = BrowserManager()
            await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
            task = asyncio.ensure_future(manager.close())
            await asyncio.sleep(0)
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    try:
        asyncio.run(run())
    finally:
        owner.close()
    assert profiles() == []


def test_a_profile_that_cannot_be_removed_is_recorded(target, tmp_path, profiles, monkeypatch):
    import shutil

    with monkeypatch.context() as patch:
        patch.setattr(shutil, "rmtree", lambda *a, **k: None)
        _, engine, _ = run_scan(target, tmp_path, checks=["security_headers"])
    assert "phase_browser_profile_not_removed" in engine.wave_errors
    assert len(profiles()) == 1


@pytest.mark.parametrize("name", ["scoped_headers", "scoped_headers_popup", "proxy_407"])
def test_proxy_and_header_settings_hold_under_the_prefetch_off_launch(tmp_path, profiles, monkeypatch, name):
    """proxy の中継・範囲限定の追加ヘッダ・worker の context の実ブラウザ回帰を、この起動で繰り返す。"""
    from playwright.async_api import BrowserType
    from tests import test_proxy_relay as relay

    init, launch, used = BrowserManager.__init__, BrowserType.launch_persistent_context, []

    def prefetch_off(self, *args, **kwargs):
        init(self, *args, **kwargs)
        self.require_prefetch_off = True

    start = BrowserManager.init

    async def admit_all(self):
        await start(self)
        self._proxy_relay.approved = _Everything()

    monkeypatch.setattr(BrowserManager, "init", admit_all)
    async def record(self, *args, **kwargs):
        used.append("proxy" in kwargs)
        return await launch(self, *args, **kwargs)

    async def full_browser_401(page, url):
        # 判定口を張らないこの起動では、full の Chromium は対象の 401 を応答にしない。
        with pytest.raises(Exception, match="ERR_INVALID_AUTH_CREDENTIALS"):
            await page.goto(url)
        await page.wait_for_timeout(500)  # エラー画面への遷移を終える。

    monkeypatch.setattr(relay, "_expect_target_401", full_browser_401)
    monkeypatch.setattr(BrowserManager, "__init__", prefetch_off)
    monkeypatch.setattr(BrowserType, "launch_persistent_context", record)
    if name == "proxy_407":
        relay.test_browser_recovers_from_one_407_and_gives_up_on_a_wrong_password()
    else:
        relay.test_browser_scoped_headers_work_with_an_authenticated_proxy(name.endswith("popup"))
    assert used and all(used)
    assert profiles() == []


def test_prefetch_off_launch_keeps_proxy_credentials_away_from_targets(profiles):
    """対象の認証要求・popup・iframe・別 context でも、proxy の資格情報は対象へ出ない。"""
    from playwright.async_api import Error
    from tests import test_proxy_relay as relay

    async def challenge(page, url):
        try:  # 版と proxy の扱いで、401 の応答か遷移の失敗になる。
            assert (await page.goto(url)).status == 401
        except Error as exc:
            assert "ERR_INVALID_AUTH_CREDENTIALS" in str(exc)
            await page.wait_for_timeout(500)

    async def run():
        async with relay.Lab() as lab:
            http = f"http://127.0.0.1:{lab.http}"
            https = f"https://127.0.0.1:{lab.https}"
            manager = BrowserManager(headless=True, timeout=10, proxy=lab.proxy, target_url=http)
            manager.require_prefetch_off = True
            await manager.init()
            manager._proxy_relay.approved = _Everything()
            try:
                assert relay.PASSWORD not in manager._browser_proxy
                worker = await manager.create_worker()
                for base in (http, https):
                    for page in (manager.page, worker.page):
                        await challenge(page, base + "/basic")
                        await challenge(page, base + "/digest")
                        await page.goto(base + "/")
                        assert (await page.context.request.get(base + "/basic-api")).status == 401
                        await page.evaluate("""() => {
                            void fetch('/basic-fetch').catch(() => {}); window.open('/basic-popup');
                            const f = document.createElement('iframe'); f.src = '/basic-frame'; document.body.append(f);
                        }""")
                        await asyncio.sleep(1)
                await worker.close()
            finally:
                await manager.close()
            paths = {path for path, _ in lab.target_seen}
            assert {"/basic", "/digest", "/basic-api", "/basic-fetch", "/basic-popup", "/basic-frame"} <= paths
            assert lab.leaked() == []
            assert "proxy-authorization" not in {name for _, headers in lab.target_seen for name, _ in headers}
            forwarded = [dict(headers).get("proxy-authorization") for _, _, headers in lab.proxy_seen]
            assert forwarded and set(forwarded) == {relay.UPSTREAM_AUTH}

    asyncio.run(asyncio.wait_for(run(), 90))
    assert profiles() == []


@pytest.mark.parametrize("prefetch_off", [False, True])
def test_context_settings_apply_in_both_launches(prefetch_off):
    """mTLS・User-Agent・viewport・追加ヘッダ・storage_state が、どちらの起動でも同じに効く。"""
    import ssl
    from tests import test_proxy_relay as relay
    from wscan.tls_config import TLSConfig

    async def run():
        seen = []

        async def serve(reader, writer):
            _, headers = await relay._head(reader)
            sent = dict(headers)
            seen.append((bool(writer.get_extra_info("peercert")), sent.get("user-agent"),
                         sent.get("x-extra"), sent.get("cookie")))
            writer.write(relay._response(200, b"<link rel=icon href=data:,><p>ok</p>",
                                         "Set-Cookie: sid=kept", "Connection: close"))
            await writer.drain()
            writer.close()

        cert, key = relay._cert_files()
        context = relay._server_tls()
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cert)
        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=context)
        url = f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}/"
        manager = BrowserManager(headless=True, target_url=url, extra_headers={"X-Extra": "1"},
                                 header_scope_enforce=False,
                                 tls_config=TLSConfig(client_cert=cert, client_key=key))
        manager.require_prefetch_off = prefetch_off
        try:
            await manager.init()
            if prefetch_off:
                manager._proxy_relay.approved = _Everything()
            await manager.page.goto(url)
            viewport = await manager.page.evaluate("[innerWidth, innerHeight]")
            worker = await manager.create_worker()
            await worker.page.goto(url)
            await worker.close()
        finally:
            await manager.close()
            server.close()
        agent = BrowserManager.DEFAULT_USER_AGENT
        assert viewport == [1280, 800]
        assert seen == [(True, agent, "1", None), (True, agent, "1", "sid=kept")]

    asyncio.run(asyncio.wait_for(run(), 60))


_REFLECT = {
    # 同じ入力を、生のまま返す側と無害化して返す側。
    "/reflect": lambda q: f"<p>{q}</p>",
    "/reflect-safe": lambda q: f"<p>{html.escape(q)}</p>",
    "/dom": lambda q: "<div id=o></div><script>o.innerHTML = new URLSearchParams(location.search)"
                      ".get('q') || ''</script>",
    "/dom-safe": lambda q: "<div id=o></div><script>o.textContent = new URLSearchParams(location.search)"
                           ".get('q') || ''</script>",
}


@pytest.mark.parametrize("status", [200, 401])
def test_full_browser_finds_what_the_headless_shell_finds(tmp_path, profiles, status):
    """``status=401`` は、入力を映すページがどれも Basic の認証要求を返す対象。

    401 のページはどちらの起動でも攻撃の対象にならないので、検出と受信した path が同じことを見る。
    """
    hits = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            parts = urlsplit(self.path)
            hits.append(parts.path)
            page = _REFLECT.get(parts.path)
            body = (page(parse_qs(parts.query).get("q", [""])[0]) if page
                    else "".join(f"<a href='{p}?q=a'>{p}</a>" for p in _REFLECT)).encode()
            self.send_response(status if page else 200)
            if page and status == 401:
                self.send_header("WWW-Authenticate", 'Basic realm="t"')
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url, checks = f"http://127.0.0.1:{server.server_port}/", ["xss", "dom_xss", "security_headers"]

    def findings(name, owner):
        engine = make_engine(url, tmp_path / name, owner, checks, depth=2)
        asyncio.run(engine.run())
        return (sorted((f.check_type, urlsplit(f.url).path, f.field_name, f.severity)
                       for f in engine.all_findings),
                sorted(set(engine.wave_errors) & {"phase_navigation_failed", "phase_concurrency_wait_timeout"}))

    try:
        shell = findings("shell", None)  # 通常の起動 (headless shell)
        shell_paths = set(hits) - {"/favicon.ico"}
        hits.clear()
        assert profiles() == []
        full = findings("full", start_owner(tmp_path, url, checks))
    finally:
        server.shutdown()
        server.server_close()
    assert shell[0] == full[0] and full[1] == []
    assert set(hits) - {"/favicon.ico"} == shell_paths >= set(_REFLECT)
    paths = {(check, path) for check, path, _, _ in full[0]}
    if status == 200:
        assert ("xss", "/reflect") in paths and ("dom_xss", "/dom") in paths
    assert not {path for check, path in paths if check != "security_headers"} & {"/reflect-safe", "/dom-safe"}


@pytest.mark.parametrize("limit", [1, 4])
@pytest.mark.parametrize("settings", ["plain", "scoped_headers", "proxy", "proxy_scoped_headers"])
def test_a_target_401_is_a_response_and_the_slot_comes_back(tmp_path, monkeypatch, settings, limit):
    """遷移・redirect の先・fetch・XHR・iframe・popup の 401。資格情報も余分な要求も出さない。"""
    from tests import test_proxy_relay as relay

    answered, answer = [], browser_module._fetch_auth_response

    def recorded(source, relay_, seen, key, owner=None):
        result = answer(source, relay_, seen, key, owner)
        answered.append((source, result["response"]))
        return result

    monkeypatch.setattr(browser_module, "_fetch_auth_response", recorded)

    async def run():
        async with relay.Lab() as lab:
            base = f"http://127.0.0.1:{lab.http}"
            owner = _guarded(tmp_path, base + "/", limits={"concurrency": limit})
            options = dict(headless=True, timeout=5, target_url=base)
            if "proxy" in settings:
                options["proxy"] = lab.proxy
            if "headers" in settings:
                options.update(extra_headers={"X-K": "v"}, header_scope_origins={base},
                               popup_header_intercept=True)
            manager = BrowserManager(**options)
            try:
                await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
                # 検査と同じく範囲の判定も張る。route を張ると認証要求が判定口へ来ず、ここで止まる。
                assert await manager.install_runtime_scope_guard(
                    ScopePolicy(target_urls=(base,)), target_only=False, allow_passive_assets=True)
                page = manager.page
                for path in ("/basic", "/digest", "/go?/basic-after"):
                    response = await page.goto(base + path)
                    assert (response.status, await response.body()) == (401, b"401")
                    assert "www-authenticate" in response.headers
                    assert await page.evaluate("document.body.innerText") == "401"
                await page.goto(base + "/")
                assert await page.evaluate("""async () => {
                    const status = async url => (await fetch(url)).status;
                    const xhr = () => new Promise(done => {
                        const r = new XMLHttpRequest(); r.onloadend = () => done(r.status);
                        r.open('GET', '/basic-xhr'); r.send(); });
                    const frame = () => new Promise(done => {
                        const f = document.createElement('iframe'); f.src = '/basic-frame';
                        f.onload = () => done(f.contentDocument.body.innerText); document.body.append(f); });
                    return [await status('/basic-fetch'), await status('/digest-fetch'),
                            await status('/go?/basic-redirected'), await xhr(), await frame()];
                }""") == [401, 401, 401, 401, "401"]
                async with page.expect_popup() as opened:
                    await page.evaluate("window.open('/basic-popup'); null")
                popup = await opened.value
                await popup.wait_for_load_state()
                assert await popup.evaluate("document.body.innerText") == "401"
                await popup.close()
                worker = await manager.create_worker()
                assert (await worker.page.goto(base + "/basic-worker")).status == 401
                assert (await page.goto(base + "/after")).status == 200
                await asyncio.sleep(1)  # full の Chromium が取りに行く favicon も精算し終える。
                assert owner.in_flight_count == 0
                # favicon は、送る判定の後で browser が取り消すことがある（数え過ぎる側）。
                assert owner.execution_state.budget_ref.used["target_requests"] >= len(lab.target_seen)
                # 判定口を通らない context.request も、対象の 401 に資格情報を返さず proxy は通る。
                assert (await page.context.request.get(base + "/basic-api")).status == 401
                await worker.close()
            finally:
                await manager.close()
                owner.close()
            paths = [path for path, _ in lab.target_seen if path != "/favicon.ico"]
            assert paths == [
                "/basic", "/digest", "/go?/basic-after", "/basic-after", "/", "/basic-fetch", "/digest-fetch",
                "/go?/basic-redirected", "/basic-redirected", "/basic-xhr", "/basic-frame", "/basic-popup",
                "/basic-worker", "/after", "/basic-api"]
            names = {name for _, headers in lab.target_seen for name, _ in headers}
            assert not names & {"authorization", "proxy-authorization"} and lab.leaked() == []
            # 認証を求める path は browser から 11 件。context.request は browser の認証要求にならない。
            challenged = [path for path in paths[:-1] if path.startswith(("/basic", "/digest"))]
            assert [r for source, r in answered if source == "Server"] == ["CancelAuth"] * len(challenged)

    asyncio.run(asyncio.wait_for(run(), 60))


@pytest.mark.parametrize("limit", [1, 4])
def test_a_configured_authorization_header_still_reaches_the_target(tmp_path, limit):
    """ヘッダで渡した対象の認証は今までどおり届き、通らなければ 401 が応答になる (答え直さない)。"""
    from tests import test_proxy_relay as relay

    configured = "Basic " + base64.b64encode(b"tu:tp").decode()

    async def run():
        async with relay.Lab() as lab:
            base = f"http://127.0.0.1:{lab.http}"
            owner = _guarded(tmp_path, base + "/", limits={"concurrency": limit})
            manager = BrowserManager(headless=True, timeout=5, target_url=base, proxy=lab.proxy,
                                     extra_headers={"Authorization": configured}, header_scope_origins={base})
            try:
                await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
                assert (await manager.page.goto(base + "/own")).status == 200
                assert (await manager.page.goto(base + "/basic")).status == 401
            finally:
                await manager.close()
                owner.close()
            assert [(path, dict(headers).get("authorization")) for path, headers in lab.target_seen
                    if path != "/favicon.ico"] == [("/own", configured), ("/basic", configured)]
            assert lab.leaked() == []

    asyncio.run(asyncio.wait_for(run(), 60))


_EMPTY_TYPES = ["", "text/html", "text/plain", "application/json", "application/xml"]


@pytest.mark.parametrize("shape", ["length", "chunked", "gzip"])
def test_an_empty_error_document_is_the_same_response_as_in_the_headless_shell(tmp_path, shape):
    """本文が空の 4xx / 5xx を、full 版だけのエラー画面にしない。

    状態・本文・Content-Type・Cookie は headless shell と同じ。DOM は full 版が同じ型の 200 を描く形と同じ
    （full 版は文字の文書を shell と違う形で描くので、shell とは比べない）。
    """
    from playwright.async_api import async_playwright

    hits = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            hits.append(self.path)
            parts = urlsplit(self.path)
            query = parse_qs(parts.query)
            if parts.path != "/e":
                return self._send(200, {"Content-Type": "text/html"}, b"<link rel=icon href=data:,><p>ok</p>")
            status, kind = int(query["s"][0]), query.get("t", [""])[0]
            headers = {"X-Empty": "1", "Set-Cookie": f"c{status}=1; Path=/"}
            if kind:
                headers["Content-Type"] = kind
            if status == 401:
                headers["WWW-Authenticate"] = 'Basic realm="t"'
            if shape == "gzip":
                headers["Content-Encoding"] = "gzip"
            self._send(200 if "ok" in query else status, headers, gzip.compress(b"") if shape == "gzip" else b"")

        def _send(self, status, headers, body):
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            if shape == "chunked" and not body:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"0\r\n\r\n")
            else:
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    paths = [f"/e?s={status}&t={kind}" for status in (401, 404, 500) for kind in _EMPTY_TYPES]

    async def observe(page, suffix=""):
        rows = []
        for path in paths:
            response = await page.goto(base + path + suffix)
            headers = response.headers
            rows.append((path, response.status, await response.body(), headers.get("x-empty"),
                         headers.get("content-type"), await page.evaluate("document.cookie"),
                         await page.content()))
        return rows

    async def iframe(page):
        await page.goto(base + "/")
        return await page.evaluate("""() => new Promise(done => {
            const f = document.createElement('iframe'); f.src = '/e?s=404&t=text/html';
            f.onload = () => done([f.contentDocument.URL.endsWith('text/html'), f.contentDocument.body.innerHTML]);
            document.body.append(f); })""")

    async def run():
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True, args=[_NO_EXTERNAL])
            try:
                shell = await observe(await (await browser.new_context()).new_page())
            finally:
                await browser.close()
        owner = _guarded(tmp_path, base + "/", limits={"concurrency": 1})
        manager = BrowserManager(headless=True, timeout=5, target_url=base)
        try:
            await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
            page = manager.page
            hits.clear()
            full = await observe(page)
            assert [hit for hit in hits if hit != "/favicon.ico"] == paths  # 本文の取り直しも無い。
            ordinary = await observe(page, "&ok=1")
            frame = await iframe(page)
            # 画像などは満たすと本文の読み取りに残るので、遷移の失敗のまま（検査は incomplete になる）。
            with pytest.raises(Exception, match="ERR_HTTP_RESPONSE_CODE_FAILURE"):
                await page.goto(base + "/e?s=404&t=image/png")
            return shell, full, ordinary, frame
        finally:
            await manager.close()
            owner.close()

    try:
        shell, full, ordinary, frame = asyncio.run(asyncio.wait_for(run(), 90))
    finally:
        server.shutdown()
        server.server_close()
    assert [row[:-1] for row in full] == [row[:-1] for row in shell]
    for got, usual in zip(full, ordinary):
        if got[4] in (None, "text/plain"):  # BOM で文字の表示になり、空の <pre> が付く（text は無い）。
            assert re.sub(r"<[^>]+>", "", got[-1]) == ""
        else:
            assert got[-1] == usual[-1]
    assert {row[2] for row in full} == {b""} and frame == [True, ""]


def test_dropping_the_route_does_not_widen_what_reaches_a_server(tmp_path):
    """route を張る権限なしの起動を対照に、同じ操作で各受信側へ届くものを比べる。"""
    def page_of(other):
        return f"""<!doctype html><link rel=icon href=data:,><p>p</p><script>
            const other = '{other}';
            window.run = async () => {{
                const done = node => new Promise(d => {{ node.onload = node.onerror = d; document.body.append(node); }});
                const frame = url => {{ const f = document.createElement('iframe'); f.src = url; return done(f); }};
                await fetch(other + '/fetch').catch(() => 0);
                await fetch('/skip').catch(() => 0);
                await fetch('/ok').catch(() => 0);
                await fetch('/redirect').catch(() => 0);
                const image = new Image(); image.src = other + '/passive.png'; await done(image);
                await frame(other + '/frame'); await frame('/inner');
                window.open(other + '/popup'); window.open('/own-popup');
                await new Promise(d => setTimeout(d, 1500));
                return typeof Worker;
            }};</script>""".encode()

    def observe(authority):
        seen = {"inside": [], "outside": []}
        other = {}

        def handle(side):
            def answer(path):
                if side == "inside" and path == "/redirect":
                    return 302, [("Location", other["url"] + "/redirected")], b""
                if side == "inside" and path == "/":
                    return 200, [("Content-Type", "text/html")], page_of(other["url"])
                inner = b"<script>fetch('/from-frame'); fetch('" + other["url"].encode() + b"/from-frame-out')</script>"
                return 200, [("Content-Type", "text/html")], inner if path == "/inner" else b"<p>ok</p>"
            return answer

        class Seen(list):
            pass

        servers = {}
        for side in seen:
            server, hits = _listen("127.0.0.1", handle(side))
            original = server.RequestHandlerClass.do_GET

            def do_get(handler, side=side, original=original):
                if handler.path != "/favicon.ico":
                    seen[side].append((handler.path, handler.headers.get("X-K")))
                original(handler)

            server.RequestHandlerClass.do_GET = do_get
            servers[side] = server
        base, other["url"] = (f"http://127.0.0.1:{servers[side].server_port}" for side in ("inside", "outside"))

        async def run():
            options = dict(headless=True, timeout=5, target_url=base, extra_headers={"X-K": "v"},
                           header_scope_origins={base}, popup_header_intercept=True)
            manager = BrowserManager(**options)
            owner = _guarded(tmp_path / str(authority), base + "/") if authority else None
            try:
                if authority:
                    await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
                else:
                    await manager.init()
                assert await manager.install_runtime_scope_guard(
                    ScopePolicy(target_urls=(base,), exclude_urls=(base + "/skip",)),
                    target_only=False, allow_passive_assets=True)
                worker = await manager.create_worker()
                for page in (manager.page, worker.page):
                    await page.goto(base + "/")
                    worker_type = await page.evaluate("window.run()")
                    assert worker_type == ("undefined" if authority else "function")
                await worker.close()
            finally:
                await manager.close()
                if owner is not None:
                    owner.close()

        try:
            asyncio.run(asyncio.wait_for(run(), 60))
        finally:
            for server in servers.values():
                server.shutdown()
                server.server_close()
        return {side: {path for path, _ in rows} for side, rows in seen.items()}, seen

    control, _ = observe(False)
    gated, rows = observe(True)
    # 範囲内は同じものが届く。範囲外は増えない（redirect の先は route が見ないので、判定口の方が厳しい）。
    assert gated["inside"] == control["inside"] >= {"/", "/ok", "/redirect", "/inner", "/from-frame", "/own-popup"}
    assert "/skip" not in gated["inside"]
    assert gated["outside"] <= control["outside"]
    assert gated["outside"] == {"/passive.png"} and control["outside"] - gated["outside"] <= {"/redirected"}
    assert {value for _, value in rows["inside"]} == {"v"} and {value for _, value in rows["outside"]} == {None}


def test_the_scope_is_still_enforced_and_recorded_without_the_route(tmp_path):
    """権限付きでは範囲の route を張らない。同じ判定と記録を判定口で行う。"""
    servers = [_listen("127.0.0.1", lambda path: (200, [("Content-Type", "text/html")], b"<p>ok</p>"))
               for _ in range(2)]
    (inside, inside_hits), (outside, outside_hits) = servers
    base, other = (f"http://127.0.0.1:{server.server_port}" for server, _ in servers)
    blocked, routes = [], []

    async def run():
        owner = _guarded(tmp_path, base + "/")
        manager = BrowserManager(headless=True, timeout=5, target_url=base)
        try:
            await phase_gate.init_guarded_browser(SimpleNamespace(phase_owner=owner), manager)
            manager._context.route = lambda *args: routes.append(args)
            assert await manager.install_runtime_scope_guard(
                ScopePolicy(target_urls=(base,), exclude_urls=(base + "/skip",)),
                on_block=lambda url, reason, action: blocked.append((urlsplit(url).path, reason, action)),
                target_only=False, allow_passive_assets=True)
            page = manager.page
            await page.goto(base + "/")
            assert await page.evaluate("""async other => {
                const got = url => fetch(url).then(() => 'sent', () => 'blocked');
                const image = new Image(); const loaded = new Promise(d => { image.onload = image.onerror = d; });
                image.src = other + '/passive.png'; await loaded;
                return [await got(other + '/x'), await got('/skip'), await got('/ok')];
            }""", other) == ["blocked", "blocked", "sent"]
            with pytest.raises(Exception, match="ERR_BLOCKED_BY_CLIENT"):
                await page.goto(other + "/nav")
            await page.wait_for_timeout(500)  # エラー画面への遷移を終える。
            manager._spa_scope_check = (manager._context, lambda url: not url.endswith("/spa"))
            assert await page.goto(base + "/") and await page.evaluate(
                "fetch('/spa').then(() => 'sent', () => 'blocked')") == "blocked"
            await manager.clear_scope_route()
            assert await page.evaluate("fetch('/spa').then(r => r.status)") == 200
        finally:
            await manager.close()
            owner.close()

    try:
        asyncio.run(asyncio.wait_for(run(), 60))
    finally:
        for server, _ in servers:
            server.shutdown()
            server.server_close()
    assert routes == []
    assert [path for path in outside_hits if path != "/favicon.ico"] == ["/passive.png"]
    assert "/skip" not in inside_hits and inside_hits.count("/spa") == 1
    # CDP は fetch() を XHR と通知するので、記録の種別は固定しない。
    assert {path for path, _, _ in blocked} >= {"/x", "/skip", "/nav"}
    assert ("/nav", "navigation") in {(path, action) for path, _, action in blocked}


def test_a_target_401_page_does_not_fail_the_scan(target, tmp_path, monkeypatch):
    target.bodies["/"] = b"<a href='/private'>private</a>"
    original = target.server.RequestHandlerClass.send_response

    def challenge(handler, code, *args):
        if handler.path != "/private":
            return original(handler, code, *args)
        original(handler, 401)
        handler.send_header("WWW-Authenticate", 'Basic realm="t"')

    monkeypatch.setattr(target.server.RequestHandlerClass, "send_response", challenge)
    _, engine, _ = run_scan(target, tmp_path, checks=["security_headers"], limits={"concurrency": 1},
                            engine_kwargs={"depth": 2})
    assert "/private" in target.hits
    assert not {"phase_navigation_failed", "phase_concurrency_wait_timeout"} & set(engine.wave_errors)


def _listen(host, handle):
    """``handle(path)`` の (status, headers, body) を返す loopback の受信側。(server, hits)。"""
    hits: list[str] = []

    class Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if host == "::1" else socket.AF_INET

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            status, headers, body = handle(self.path)
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = Server((host, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, hits


@pytest.mark.parametrize("host", ["127.0.0.1", "[::1]", "localhost", "LocalHost", "localhost.",
                                  "app.localhost", "テスト.localhost"])
def test_every_destination_the_gate_allows_is_reached(tmp_path, host):
    """対象の書き方、access_urls への redirect、別 host の受動資産。判定口が許す宛先は中継も通す。"""
    html_type = [("Content-Type", "text/html; charset=utf-8")]
    assets, asset_hits = _listen("127.0.0.1", lambda path: (200, [("Content-Type", "image/png")], b""))
    visit, visit_hits = _listen("127.0.0.1", lambda path: (200, html_type, b"<p>visited</p>"))
    access = f"http://localhost:{visit.server_port}/"
    # iframe にして、エンジンのリンク抽出ではなく browser の要求だけで確かめる。
    page = f"<img src='http://cdn.localhost:{assets.server_port}/i.png'><iframe src='/go'></iframe>".encode()
    target, target_hits = _listen("::1" if host == "[::1]" else "127.0.0.1", lambda path: (
        (302, [("Location", access + "final")], b"") if path == "/go" else (200, html_type, page)))
    url = f"http://{host}:{target.server_port}/"
    owner = start_owner(tmp_path, url, ["security_headers"])
    engine = make_engine(url, tmp_path / "scan", owner, ["security_headers"], depth=2, access_urls=[access])
    try:
        asyncio.run(engine.run())
    finally:
        for server in (target, assets, visit):
            server.shutdown()
            server.server_close()
    assert {"/", "/go"} <= set(target_hits) and "/i.png" in asset_hits and "/final" in visit_hits, (
        target_hits, asset_hits, visit_hits, engine.wave_errors)
    assert "phase_navigation_failed" not in engine.wave_errors


@pytest.mark.parametrize("limited", [True, False])
def test_only_approved_destinations_leave_through_a_user_proxy(tmp_path, monkeypatch, limited):
    """30 秒の間、browser 自身の要求が利用者の proxy に届かない。``limited=False`` は対照。"""
    if not limited:
        monkeypatch.setattr(phase_gate, "_approved_endpoints", lambda owner: None)
    form = (b"<form method=post action=/login><input name=username autocomplete=username>"
            b"<input type=password name=password><input type=submit></form>"
            b"<form><input name=name autocomplete=name><input name=cc autocomplete=cc-number></form>")

    async def run():
        url, to_proxy, to_target = "http://127.0.0.1:65000/", [], []  # proxy が返すので listen しない。

        async def proxy(reader, writer):
            try:
                head = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError:
                return
            method, destination = head.split(b"\r\n")[0].decode("latin-1").split()[:2]
            if destination.startswith(url):  # 対象あては proxy がページを返す。
                to_target.append(destination)
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\n"
                             b"Content-Length: %d\r\n\r\n" % len(form) + form)
            else:
                to_proxy.append(f"{method} {destination.split('?')[0]}")
                writer.write(b"HTTP/1.1 502 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(proxy, "127.0.0.1", 0)
        owner = _guarded(tmp_path, url, limits={"concurrency": 8})
        owner.fact_provider = lambda u, *_: dict.fromkeys(SEND_FACTS, u.startswith(url))
        manager = BrowserManager(headless=True, timeout=10, target_url=url,
                                 proxy=f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}")
        engine = SimpleNamespace(phase_owner=owner, wave_errors=[])
        try:
            await phase_gate.init_guarded_browser(engine, manager)
            await manager.page.goto(url)
            await manager.page.fill("[name=username]", "alice")
            await manager.page.fill("[name=password]", "not-a-real-password")
            await manager.page.click("[type=submit]")
            await asyncio.sleep(30)
            used = owner.execution_state.budget_ref.used["target_requests"]
        finally:
            await manager.close()
            owner.close()
            server.close()
        if not limited:
            assert to_proxy, "対照で browser 自身の要求が出ない (この試験は何も確かめていない)"
            return
        assert to_proxy == [] and engine.wave_errors == []
        assert used == len(to_target) >= 2

    asyncio.run(asyncio.wait_for(run(), 90))
