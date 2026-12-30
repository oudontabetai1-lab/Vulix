"""型付き開始を serve の実行ループと実 engine で通す（loopback だけ。WSCAN_E2E=1）。"""
import asyncio
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import uvicorn

import main
from wscan import checkpoint as cp, phase_api, phase_contract as pc
from wscan.monitor import MonitorServer
from wscan.phase_settings import normalize_execution

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 で実ブラウザ")

_SECURE = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
    "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp", "Cache-Control": "no-store",
}


class Target:
    """受けた path を数える。secure なら安全側の header を返す。"""

    def __init__(self, secure=False):
        self.hits: list[str] = []
        self.delay = 0.0
        target = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                target.hits.append(self.path)
                time.sleep(target.delay)
                body = b'<!doctype html><title>t</title><a href="/a">a</a><a href="/b">b</a>'
                self.send_response(200)
                for name, value in (_SECURE if secure else {}).items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_HEAD = do_POST = do_OPTIONS = do_GET

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def targets():
    made = []

    def make(secure=False):
        made.append(Target(secure))
        return made[-1]

    yield make
    for target in made:
        target.close()


def start_body(target, depth="full", *, target_requests=20, boundary="auto", extras=(),
               command_id="start-1", execution_limits=True):
    execution = {"schema_version": 1, "depth": depth, "start_phase": "prepare", "end_phase": "finalize",
                 "boundaries": [{"after": p.value, "action": boundary if p == pc.Phase.DISCOVER else "auto"}
                                for p in pc.SUPPORTED_BOUNDARY_PHASES]}
    config = {"url": target.url, "checks": ["security_headers"], "llm": "none", "execution": execution,
              "concurrency": 1, "request_delay": 0, "depth": 1, "headless": True}
    if execution_limits:
        config["execution_limits"] = {"target_requests": target_requests, "active_seconds": 120,
                                      "work_steps": 50, "concurrency": 1}
    if extras:
        config["target_urls"] = [target.url + path for path in extras]
    approved = {}
    if depth != "full":
        approved["read_approval"] = normalize_execution(config).read_approval()
    return {"config": config, "command_id": command_id, "start_intent": {
        "command_id": command_id, "kind": "start", "config": config, "execution": execution}, **approved}


class Operator:
    """画面の代わりに開始と操作を送る。"""

    def __init__(self, monitor, http):
        self.monitor, self.http = monitor, http

    async def start(self, body, via="http"):
        if via == "http":
            response = await self.http.post("/api/v1/scan", json=body)
            assert response.status_code == 200, response.text
        else:
            rejected = self.monitor._handle_client_message(
                json.dumps({"action": "start_scan", **body}), "fixture")
            assert rejected is None, rejected
        assert self.monitor.scan_request_event.is_set()
        self.scan_id = self.monitor.api_scan_id

    async def view(self):
        return (await self.http.get(f"/api/v1/scans/{self.scan_id}/execution")).json()["phase_execution"]

    async def wait(self, ready, timeout=15):
        view = None
        try:
            async with asyncio.timeout(timeout):
                while not ready(view := await self.view()):
                    await asyncio.sleep(0.05)
        except TimeoutError:
            raise AssertionError(f"not ready: {view}") from None
        return view

    async def command(self, kind, **extra):
        for attempt in range(20):  # driver が進むと revision がずれるので取り直す
            view = await self.view()
            response = await self.http.post(f"/api/v1/scans/{self.scan_id}/execution/commands", json={
                "command_id": f"op-{kind}-{attempt}", "kind": kind, "identity": view["identity"],
                "expected_revision": view["revision"], **extra})
            if response.status_code == 200:
                return
            await asyncio.sleep(0.02)
        raise AssertionError(response.text)


def serve_once(monkeypatch, tmp_path, start, operate=None):
    """run_serve を実 engine で 1 検査だけ回し、保存された最後の実行状態を返す。"""
    import wscan.monitor as monitor_module

    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(monitor_module, "OUTPUT_BASE", output)
    monkeypatch.setattr(phase_api, "start_enabled", lambda: True)
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("WSCAN_NO_AUTO_OPEN", "1")
    monkeypatch.chdir(tmp_path)
    done, servers, errors, calls, context = asyncio.Event(), [], [], [], {}

    class _Server:
        should_exit = False

        def __init__(self, config):
            servers.append(self)

        async def serve(self):
            await done.wait()

    async def on_awaiting(monitor):
        calls.append(None)
        try:
            if len(calls) == 1:
                context["http"] = httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=monitor.app), base_url="http://127.0.0.1")
                operator = context["operator"] = Operator(monitor, context["http"])
                await start(operator)
                if operate:
                    context["task"] = asyncio.create_task(operate(operator))
                return
            if "task" in context:
                await asyncio.wait_for(context["task"], 10)
            await context["http"].aclose()
        except BaseException as exc:
            errors.append(exc)
            monitor.scan_request_event.clear()
        servers[0].should_exit = True
        done.set()

    monkeypatch.setattr(uvicorn, "Server", _Server)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", on_awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(MonitorServer, "send_scan_complete_notification", AsyncMock())
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    asyncio.run(asyncio.wait_for(main.run_serve(SimpleNamespace(
        port=0, host="127.0.0.1", auth_token="", insecure=False, no_open_browser=True,
        open_browser=False, allowed_hosts=[], denied_hosts=[], retention_days=0,
        retention_max_scans=0, scan_timeout_minutes=0, trust_proxy=False, allowed_ws_origins=[],
    )), 180))
    if errors:
        raise errors[0]
    states = [cp.load_checkpoint(path.parent) for path in output.glob("*/checkpoint.json")]
    assert len(states) == 1, "同じ開始から 2 つの検査を作らない"
    return states[0]


@pytest.mark.parametrize("via", ["http", "ws"])
def test_quick_reads_only_the_entered_url(monkeypatch, tmp_path, targets, via):
    target = targets()
    saved = serve_once(monkeypatch, tmp_path,
                       lambda op: op.start(start_body(target, "quick"), via))
    assert target.hits == ["/"]
    assert saved.execution["status"] == "partial"
    assert saved.execution["budget_ref"]["used"]["target_requests"] == 1
    assert saved.findings


@pytest.mark.parametrize("via", ["http", "ws"])
def test_adaptive_stops_at_the_request_limit(monkeypatch, tmp_path, targets, via):
    target = targets()
    body = start_body(target, "adaptive", target_requests=2, extras=("a", "b", "c"))
    saved = serve_once(monkeypatch, tmp_path, lambda op: op.start(body, via))
    assert len(target.hits) == 2 and target.hits[0] == "/"
    assert saved.execution["budget_ref"]["used"]["target_requests"] == 2
    assert saved.execution["status"] != "completed"


def test_adaptive_does_not_expand_on_the_safe_target(monkeypatch, tmp_path, targets):
    target = targets(secure=True)
    saved = serve_once(monkeypatch, tmp_path,
                       lambda op: op.start(start_body(target, "adaptive", extras=("a", "b"))))
    assert target.hits == ["/"]
    assert not saved.findings


@pytest.mark.parametrize("via, limit", [("http", 3), ("ws", 1)])
def test_full_never_sends_more_than_the_limit(monkeypatch, tmp_path, targets, via, limit):
    target = targets()
    saved = serve_once(monkeypatch, tmp_path,
                       lambda op: op.start(start_body(target, target_requests=limit), via))
    assert 1 <= len(target.hits) <= limit, target.hits
    assert saved.execution["budget_ref"]["used"]["target_requests"] == len(target.hits)


def test_full_without_limits_completes_the_vulnerable_target(monkeypatch, tmp_path, targets):
    target = targets()
    saved = serve_once(monkeypatch, tmp_path,
                       lambda op: op.start(start_body(target, execution_limits=False)))
    assert target.hits and saved.findings
    assert saved.execution["status"] in {s.value for s in pc.TERMINAL_STATUSES}


@pytest.mark.parametrize("decision, final", [("confirm_boundary", {"completed", "partial"}),
                                             ("cancel", {"canceled"})])
def test_operator_decides_after_discovery(monkeypatch, tmp_path, targets, decision, final):
    target = targets()
    before: list[str] = []

    async def operate(op):
        view = await op.wait(lambda v: v.get("pending_confirmation"))
        await asyncio.sleep(0.5)
        before.extend(target.hits)
        extra = ({"phase_visit_id": view["phase_visit_id"],
                  "confirmation_id": view["pending_confirmation"]["confirmation_id"]}
                 if decision == "confirm_boundary" else {})
        await op.command(decision, **extra)

    saved = serve_once(monkeypatch, tmp_path, lambda op: op.start(
        start_body(target, boundary="confirm", execution_limits=False)), operate)
    assert before and saved.execution["status"] in final, saved.execution["reason_code"]
    if decision == "cancel":
        assert target.hits == before


@pytest.mark.parametrize("kind", ["stop_at_safe_boundary", "cancel"])
def test_operator_stops_a_running_scan(monkeypatch, tmp_path, targets, kind):
    target = targets()
    target.delay = 1.0

    async def operate(op):
        async with asyncio.timeout(60):
            while not target.hits:
                await asyncio.sleep(0.02)
        await op.command(kind)

    body = start_body(target, "adaptive", extras=("a", "b", "c"))
    saved = serve_once(monkeypatch, tmp_path, lambda op: op.start(body), operate)
    assert target.hits == ["/"], "受理した停止の後は新しい送信を始めない"
    assert saved.execution["status"] == ("partial" if kind == "stop_at_safe_boundary" else "canceled")
    if kind == "stop_at_safe_boundary":
        assert saved.execution["reason_code"] == "stopped_at_safe_boundary"


def test_resent_start_during_the_run_does_not_create_a_second(monkeypatch, tmp_path, targets):
    target = targets()
    target.delay = 0.5
    body = start_body(target, "quick")

    async def operate(op):
        response = await op.http.post("/api/v1/scan", json=body)
        assert response.status_code == 200 and response.json()["scan_id"] == op.scan_id
        other = start_body(target, "quick", command_id="start-2")
        response = await op.http.post("/api/v1/scan", json=other)
        assert (response.status_code, response.json()["reason_code"]) == (409, "scan_already_running")

    serve_once(monkeypatch, tmp_path, lambda op: op.start(body), operate)
    assert target.hits == ["/"]


@pytest.mark.parametrize("via", ["http", "ws"])
@pytest.mark.parametrize("shown,sent", [
    ("?view=profile", "?action=delete&id=1"),
    ("?page=1,http://listed.invalid/", "admin/reset?page=1,http://listed.invalid/"),
    ("?token=first-secret", "?token=second-secret"),
])
def test_unapproved_url_never_reaches_target(monkeypatch, tmp_path, targets, via, shown, sent):
    target = targets()

    async def start(op):
        first = start_body(target, "quick")
        first["config"]["url"] = target.url + shown
        checked = (await op.http.post("/api/v1/scan/check", json={"config": first["config"]})).json()
        second = start_body(target, "quick")
        second["config"]["url"] = target.url + sent
        second["read_approval"] = checked["read_approval"]
        if via == "http":
            response = await op.http.post("/api/v1/scan", json=second)
            assert response.status_code == 409
            assert response.json()["reason_code"] == "read_approval_required"
        else:
            emitted = AsyncMock()
            with monkeypatch.context() as patch:
                patch.setattr(op.monitor, "emit", emitted)
                op.monitor._handle_client_message(
                    json.dumps({"action": "start_scan", **second}), "fixture")
                await asyncio.sleep(0)
            emitted.assert_awaited_once()
            kind, payload = emitted.await_args.args
            assert kind == "scan_rejected" and payload["status_code"] == 409
            assert payload["reason_code"] == "read_approval_required"
        assert target.hits == [] and not op.monitor.scan_request_event.is_set()
        # 拒否の後も serve は利用可能。承認済みの別の要求だけを実行する。
        await op.start(start_body(target, "quick", command_id="approved-start"), via)

    saved = serve_once(monkeypatch, tmp_path, start)
    assert target.hits == ["/"]
    assert saved.execution["status"] == "partial"


@pytest.mark.parametrize("via", ["http", "ws"])
def test_elapsed_get_uses_budget_terminal(monkeypatch, tmp_path, targets, via):
    target = targets()
    target.delay = 2
    body = start_body(target, "quick")
    body["config"]["execution_limits"]["active_seconds"] = 1
    saved = serve_once(monkeypatch, tmp_path, lambda op: op.start(body, via))
    assert saved.execution["status"] == "canceled"
    assert "active_seconds" in saved.execution["budget_ref"]["exhausted_dimensions"]


def test_target_timeout_with_budget_remaining_stays_failed(monkeypatch, tmp_path, targets):
    from playwright.async_api import APIRequestContext, TimeoutError
    target = targets()

    async def timeout(*args, **kwargs):
        raise TimeoutError("fixture target timeout")

    monkeypatch.setattr(APIRequestContext, "get", timeout)
    saved = serve_once(monkeypatch, tmp_path, lambda op: op.start(start_body(target, "quick")))
    assert saved.execution["status"] == "failed"
    assert "active_seconds" not in saved.execution["budget_ref"]["exhausted_dimensions"]
