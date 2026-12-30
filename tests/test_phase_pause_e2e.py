"""実 engine・loopback Chromium で、権限付きの検査の一時停止・再開・区切り停止を確かめる。"""
import asyncio
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import time
import uuid
from urllib.parse import parse_qs, urlsplit

import pytest

from wscan import phase_contract as pc, phase_runtime as runtime
from wscan.engine import ScanEngine
from wscan.monitor import MonitorServer


pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="owned loopback Chromium opt-in")

CHECKS = ["security_headers", "xss"]


@pytest.fixture
def target():
    """脆弱（反射する）と安全（エスケープする）の対。`on_hit` は要求ごとに呼ぶ。"""
    site = {"hits": [], "on_hit": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            self._page(parse_qs(data).get("c", [""])[0], "POST " + self.path + " " + data)

        def do_GET(self):
            query = parse_qs(urlsplit(self.path).query)
            self._page(query.get("q", query.get("s", [""]))[0], self.path)

        def _page(self, value, hit):
            site["hits"].append(hit)
            if site["on_hit"]:
                site["on_hit"]()
            if urlsplit(self.path).path != "/vuln":
                value = html.escape(value)
            body = ('<!doctype html><title>t</title>'
                    '<form method=get action="/vuln"><input name=q></form>'
                    '<form method=get action="/safe"><input name=s></form>'
                    f'<form method=post action="/post"><input name=c></form><p>{value}</p>').encode()
            time.sleep(0.03)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    site["url"] = f"http://127.0.0.1:{server.server_port}/"
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def command(owner, kind):
    for _ in range(100):
        result, _ = owner.apply_operator_command(pc.ControlCommand(
            command_id=f"{kind}-{uuid.uuid4().hex[:8]}", identity=owner.identity,
            expected_revision=owner.revision, kind=pc.ControlCommandKind(kind)), principal="test")
        if getattr(result, "reason_code", None) != "stale_revision":
            return result
    return result


def wait_status(owner, *statuses, timeout=40):
    deadline = time.monotonic() + timeout
    while owner.execution_state.status not in statuses and time.monotonic() < deadline:
        time.sleep(0.02)
    return owner.execution_state.status


def start(tmp_path, url, confirm=None, *, checks=None, concurrency=1, monitor=None):
    checks = CHECKS if checks is None else checks
    spec = pc.ExecutionSpec(
        schema_version=1, depth=pc.Depth.FULL, start_phase=pc.Phase.PREPARE, end_phase=pc.Phase.FINALIZE,
        boundaries=tuple(pc.BoundaryRule(
            after=p, action=pc.BoundaryAction.CONFIRM if p == confirm else pc.BoundaryAction.AUTO)
            for p in pc.SUPPORTED_BOUNDARY_PHASES))
    owner, _ = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", target_url=url, checks=checks,
        intent=pc.StartIntent(command_id="start", kind=pc.StartIntentKind.START, execution=spec,
                              source=None, rerun_phase=None, config={}))
    engine = ScanEngine(
        url=url, output_dir=str(owner.scan_dir), phase_owner=owner, checks=checks, llm_provider="none",
        concurrency=concurrency, monitor=monitor,
        request_delay=0, depth=1, max_payloads=8, open_report=False, enable_ai_analysis=False, enable_waf_detection=False,
        enable_payload_learning=False, enable_community_payloads=False, enable_component_intel=False,
        enable_tls_scan=False)
    return owner, engine


def outcome(owner, engine, url):
    saved = json.loads((owner.scan_dir / "checkpoint.json").read_text())
    findings = sorted((f.check_type, f.url.replace(url, "/"), f.field_name, f.payload)
                      for f in engine.all_findings)
    units = sorted(u.replace(url.rstrip("/"), "") for u in saved.get("completed_units", []))
    return findings, units, saved["execution"]


def drive(owner, engine, before=None):
    async def run():
        try:
            if before:
                before()
            await asyncio.wait_for(engine.run(), 150)
        finally:
            owner.close()

    asyncio.run(run())


def pause_and_resume(site, owner, log, *, phase):
    """一時停止して受信が増えないことを確かめてから再開する。"""
    command(owner, "pause")
    status = wait_status(owner, pc.Status.PAUSED)
    count = len(site["hits"])
    time.sleep(1.0)
    log.append((phase, status, len(site["hits"]) - count, owner.execution_state.phase.value))
    command(owner, "resume")


def test_pause_in_every_phase_then_resume_matches_an_uninterrupted_scan(target, tmp_path):
    url = target["url"]
    owner, engine = start(tmp_path / "base", url)
    drive(owner, engine)
    findings, units, execution = outcome(owner, engine, url)
    assert any(f[0] == "xss" and f[2] == "q" for f in findings)
    assert not any(f[0] == "xss" and f[2] != "q" for f in findings)
    posts = sum(hit.startswith("POST ") for hit in target["hits"])
    assert posts

    target["hits"].clear()
    owner, engine = start(tmp_path / "paused", url)
    log, seen, busy, threads = [], set(), threading.Lock(), []

    def operate(phase):
        with busy:
            pause_and_resume(target, owner, log, phase=phase)

    def spawn(phase):
        threads.append(threading.Thread(target=operate, args=(phase,)))
        threads[-1].start()

    def on_hit():
        # 各 phase の最初の要求と、以後 12 要求ごとに止める（連続の pause / resume）。
        phase = owner.execution_state.phase.value
        if owner.execution_state.status == pc.Status.RUNNING and not busy.locked() and (
                phase not in seen or len(target["hits"]) % 15 == 0):
            seen.add(phase)
            spawn(phase)

    def before():
        spawn("prepare")  # 最初の要求より前
        wait_status(owner, pc.Status.PAUSED)

    target["on_hit"] = on_hit
    drive(owner, engine, before)
    for thread in threads:
        thread.join(60)
    target["on_hit"] = None
    paused_findings, paused_units, paused_execution = outcome(owner, engine, url)
    assert {"discover", "explore", "validate"} <= {entry[3] for entry in log}, log
    assert all(entry[1] == pc.Status.PAUSED and entry[2] == 0 for entry in log), log
    assert (paused_findings, paused_units) == (findings, units), (log, engine.wave_errors)
    assert (paused_execution["status"], paused_execution["reason_code"]) == (
        execution["status"], execution["reason_code"])
    assert sum(hit.startswith("POST ") for hit in target["hits"]) == posts, log  # 状態を変える要求は送り直さない


def test_pause_around_a_confirmation(target, tmp_path):
    monitor = MonitorServer(port=0)
    owner, engine = start(tmp_path, target["url"], confirm=pc.Phase.DISCOVER, monitor=monitor)
    monitor.bind_phase_owner(owner)
    log, asked, threads = [], [], []
    original = monitor._wait_authority_confirmation
    record_phase = engine._record_phase
    before_confirmation = []

    def pause_from_thread(phase):
        thread = threading.Thread(target=pause_and_resume, args=(target, owner, log), kwargs={"phase": phase})
        threads.append(thread)
        thread.start()
        assert wait_status(owner, pc.Status.PAUSED) == pc.Status.PAUSED
        return thread

    async def record(phase, **kwargs):
        if phase == "explore" and not before_confirmation:
            assert owner.execution_state.pending_confirmation is None
            before_confirmation.append(owner.revision)
            pause_from_thread("before")  # 確認待ちが作られる直前
        return await record_phase(phase, **kwargs)

    async def confirm(owner, pending, **kwargs):
        assert kwargs["interactive_kind"] == "phase_boundary"
        count = len(target["hits"])
        waiter = asyncio.create_task(original(owner, pending, **kwargs))
        await asyncio.sleep(0)
        assert monitor._phase_disconnect_event is not None and not waiter.done()
        assert len(target["hits"]) == count
        asked.append(pending.confirmation_id)
        approved, _ = owner.apply_operator_command(pc.ControlCommand(
            command_id="approve", identity=owner.identity, expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id=pending.phase_visit_id, confirmation_id=pending.confirmation_id), principal="test")
        assert not isinstance(approved, pc.Rejection), approved
        approved = await asyncio.wait_for(waiter, 5)
        assert approved[0] is True
        pause_from_thread("after")  # Monitor が承認を返した直後
        return approved

    monitor._wait_authority_confirmation = confirm
    engine._record_phase = record
    try:
        drive(owner, engine)
    finally:
        monitor.cancel_disconnect_grace()
        for thread in threads:
            thread.join(10)
            assert not thread.is_alive()
    findings, _, execution = outcome(owner, engine, target["url"])
    assert asked and [e[1:3] for e in log] == [(pc.Status.PAUSED, 0)] * 2, (log, engine.wave_errors)
    assert any(f[0] == "xss" for f in findings)
    assert execution["status"] == "partial"


def _at_first_explore_hit(site, owner, action):
    done = threading.Event()

    def on_hit():
        if (not done.is_set() and owner.execution_state.phase == pc.Phase.EXPLORE
                and any("q=" in hit for hit in site["hits"])):
            done.set()
            thread = threading.Thread(target=action)
            thread.start()

    site["on_hit"] = on_hit
    return done


def test_stop_at_safe_boundary_finishes_the_unit_and_ends_partial(target, tmp_path):
    owner, engine = start(tmp_path, target["url"])
    results = []
    stopped = _at_first_explore_hit(target, owner, lambda: results.append(command(owner, "stop_at_safe_boundary")))
    drive(owner, engine)
    assert stopped.is_set()
    _, units, execution = outcome(owner, engine, target["url"])
    assert (execution["status"], execution["reason_code"]) == ("partial", "stopped_at_safe_boundary")
    assert units, engine.wave_errors  # 始めた単位は終える
    assert not any(hit.startswith("POST ") for hit in target["hits"])  # 次の単位は始めない
    assert execution["receipts"][results[0].command_id]["state"] == "applied"


@pytest.mark.parametrize("end", ["cancel", "stop_at_safe_boundary", "save_failure"])
def test_waiting_pause_ends_promptly(target, tmp_path, monkeypatch, end):
    owner, engine = start(tmp_path, target["url"])
    measured = []

    def operate():
        command(owner, "pause")
        wait_status(owner, pc.Status.PAUSED)
        time.sleep(0.5)
        measured.append(time.monotonic())
        if end == "save_failure":
            def fail(*args, **kwargs):
                raise OSError("disk full")
            monkeypatch.setattr(runtime.cp, "save_checkpoint", fail)
            command(owner, "resume")
        else:
            command(owner, end)

    _at_first_explore_hit(target, owner, operate)
    drive(owner, engine)
    assert measured and time.monotonic() - measured[0] < 60
    status = owner.execution_state.status
    if end == "cancel":
        assert status == pc.Status.CANCELED
    elif end == "stop_at_safe_boundary":
        assert (status, owner.execution_state.reason_code) == (pc.Status.PARTIAL, "stopped_at_safe_boundary")
    else:
        assert owner.execution_state.admission_closed


@pytest.mark.parametrize("depth,expected", [(pc.Depth.QUICK, ["/seed"]), (pc.Depth.ADAPTIVE, ["/seed", "/extra"])])
def test_finite_depth_pause_does_not_resend_or_skip_reads(target, tmp_path, depth, expected):
    from wscan import phase_depth
    from tests.test_phase_controls_depth import _finite_bounds, _owner

    url = target["url"]
    owner = _owner(tmp_path, depth=depth, budget_limits=_finite_bounds(), url=url + "seed")
    owner._read_plan = phase_depth.ReadPlan(
        (phase_depth.ApprovedRead(url + "seed", pc.SideEffectClass.OBSERVATION_ONLY),),
        (phase_depth.ApprovedRead(url + "extra", pc.SideEffectClass.OBSERVATION_ONLY),))
    engine = ScanEngine(url=url + "seed", output_dir=str(owner.scan_dir), phase_owner=owner, checks=CHECKS,
                        llm_provider="none", request_delay=0, open_report=False, enable_ai_analysis=False,
                        enable_waf_detection=False, enable_payload_learning=False,
                        enable_community_payloads=False, enable_component_intel=False, enable_tls_scan=False)
    log, threads = [], []

    def before():
        threads.append(threading.Thread(
            target=pause_and_resume, args=(target, owner, log), kwargs={"phase": "start"}))
        threads[0].start()
        wait_status(owner, pc.Status.PAUSED)

    drive(owner, engine, before)
    threads[0].join(30)
    assert log[0][1:3] == (pc.Status.PAUSED, 0), log
    assert target["hits"] == expected
    assert (owner.execution_state.status, owner.execution_state.reason_code) == (
        pc.Status.PARTIAL, "planned_depth_stop")
