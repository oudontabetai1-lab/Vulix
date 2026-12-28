"""Owned loopback/real Chromium acceptance; explicitly excluded from required CI."""
import asyncio
import contextlib
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
import socket
import threading
import time

import pytest
import httpx

from wscan import checkpoint as cp, phase_contract as pc, phase_runtime as runtime
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan
from wscan.monitor import MonitorServer


pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="owned loopback Chromium opt-in")


@pytest.fixture
def target():
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.command, self.path))
            body = b'<!doctype html><html><head><title>Fixture</title></head><body>Local fixture</body></html>'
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
    try:
        yield f"http://127.0.0.1:{server.server_port}/", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def _engine(target, directory, *, recording, **kwargs):
    return ScanEngine(
        url=target, output_dir=str(directory), checks=["security_headers"],
        llm_provider="none", depth=1, concurrency=1, request_delay=0,
        open_report=False, enable_ai_analysis=False, enable_waf_detection=False,
        enable_payload_learning=False, enable_community_payloads=False,
        enable_component_intel=False, enable_tls_scan=False,
        enable_payload_evolution=False, enable_payload_mutation=False,
        enable_adaptive_payloads=False, enable_sitemap_crawl=False,
        record_phase_execution=recording, **kwargs)


def _findings(engine):
    keys = ("check_type", "severity", "url", "field_name", "payload", "evidence",
            "confidence", "evidence_type", "verification_state", "verification_note", "source")
    return [{key: value for key, value in finding.to_dict().items() if key in keys}
            for finding in engine.all_findings]


@pytest.mark.parametrize("scenario", ["normal", "abort", "exception", "cancel", "no_checkpoint",
                                     "phase_write_failure", "initial_write_failure", "lock_unsupported",
                                     "storage_path_blocked", "postauth_revisit", "prepare_exception",
                                     "incomplete"])
def test_loopback_requests_findings_and_exit_unchanged(target, tmp_path, monkeypatch, scenario):
    url, requests = target
    results = []
    for recording in (False, True):
        requests.clear()
        monitor = MonitorServer(port=0)
        directory = tmp_path / ("recorded" if recording else "baseline")
        engine = _engine(url, directory, recording=recording, monitor=monitor,
                         enable_checkpoint=scenario != "no_checkpoint")
        attack = engine._phase_attack
        async def altered_attack(*args):
            await attack(*args)
            if scenario == "abort":
                raise AbortScan("fixture abort")
            if scenario == "exception":
                raise RuntimeError("fixture error")
            if scenario == "cancel":
                raise asyncio.CancelledError()
            if scenario == "postauth_revisit":
                engine.auth_bypass_detected = True
            if scenario == "incomplete":
                engine.wave_errors.append("authentication_incomplete:fixture")
        async def empty_postauth():
            return []
        engine._phase_attack = altered_attack
        engine._phase_crawl_postauth = empty_postauth
        if scenario == "prepare_exception":
            async def fail_init():
                raise RuntimeError("fixture preparation failure")
            engine._browser.init = fail_init
        writes = []
        save = cp.save_checkpoint
        def counted_save(*args, **kwargs):
            writes.append(1)
            return save(*args, **kwargs)
        with monkeypatch.context() as patch:
            if recording and scenario == "storage_path_blocked":
                (directory / runtime.RECORDING_LOCK_NAME).mkdir()
            patch.setattr(cp, "save_checkpoint", counted_save)
            if recording and scenario in ("phase_write_failure", "initial_write_failure"):
                persist = runtime.PhaseRunOwner._persist_recording
                phase_writes = []
                def fail_phase(*args, **kwargs):
                    phase_writes.append(1)
                    if len(phase_writes) >= (2 if scenario == "phase_write_failure" else 1):
                        raise OSError("fixture persistence failure")
                    return persist(*args, **kwargs)
                patch.setattr(runtime.PhaseRunOwner, "_persist_recording", fail_phase)
            if recording and scenario == "lock_unsupported":
                patch.setattr(runtime, "_interprocess_lock_available", lambda: False)
            started = time.perf_counter()
            try:
                asyncio.run(engine.run())
            except (RuntimeError, asyncio.CancelledError) as exc:
                assert scenario in ("exception", "cancel", "prepare_exception"), type(exc).__name__
            elapsed = time.perf_counter() - started
        results.append({"requests": list(requests), "findings": _findings(engine),
                        "status": engine._terminal_status(), "wave_errors": engine.wave_errors,
                        "writes": len(writes), "seconds": elapsed})
        if recording:
            view = monitor.phase_execution_projection()
            assert view == monitor._scan_snapshot_event()["data"]["phase_execution"]
            if scenario in ("phase_write_failure", "initial_write_failure", "lock_unsupported",
                            "storage_path_blocked", "no_checkpoint"):
                assert view["availability"] == "unsupported"
                assert view["reason_code"]
                if scenario != "no_checkpoint":
                    assert cp.load_checkpoint(directory).execution["availability"] == "unsupported"
            else:
                assert view["availability"] == "supported", view
                assert view["status"] in ("partial", "canceled", "failed")
                assert view["observed_status"] == engine._terminal_status()
                assert all(visit["outcome"] != "active" for visit in view["visits"])
                if scenario == "exception":
                    assert next(v for v in view["visits"] if v["phase"] == "explore")["outcome"] == "partial"
                if scenario == "postauth_revisit":
                    assert [visit["phase"] for visit in view["visits"]].count("discover") == 2
            owner = engine.phase_owner
            if owner is not None:
                assert owner._closed
                assert not runtime._RecordingWriterLease.active(directory)
            assert not any(str(tmp_path) in key for key in runtime._ActiveWriterLease._local_leases)
    for key in ("requests", "findings", "status", "wave_errors"):
        assert results[0][key] == results[1][key], (scenario, key)
    assert results[1]["writes"] <= results[0]["writes"] + 9
    print(json.dumps({"scenario": scenario, "baseline": {k: results[0][k] for k in ("writes", "seconds", "status")},
                      "recorded": {k: results[1][k] for k in ("writes", "seconds", "status")},
                      "requests": [[*key, n] for key, n in Counter(requests).items()],
                      "finding_count": len(results[1]["findings"])}))


@pytest.mark.parametrize("legacy", [False, True])
def test_loopback_resume_preserves_checkpoint_work_and_source_bytes(target, tmp_path, legacy):
    url, requests = target
    result = []
    recorded = None
    for recording in (False, True):
        lane = tmp_path / ("recorded" if recording else "baseline")
        source = _engine(url, lane / "source", recording=recording and not legacy)
        asyncio.run(source.run())
        source_bytes = cp.checkpoint_path(source.output_dir).read_bytes()
        requests.clear()
        resumed = _engine(url, lane / "resumed", recording=recording, resume_dir=str(source.output_dir))
        asyncio.run(resumed.run())
        result.append((list(requests), _findings(resumed), resumed._terminal_status()))
        assert cp.checkpoint_path(source.output_dir).read_bytes() == source_bytes
        if recording:
            recorded = resumed
    assert result[0] == result[1]
    assert recorded.phase_owner is not None
    view = recorded.phase_owner.read_only_projection()
    assert view["availability"] == "supported", view
    assert view["phase_history_provenance"] == "legacy_unknown"
    if not legacy:
        old = runtime.stored_phase_projection(recorded.output_dir.parent / "source")
        assert old["availability"] == "supported", old
    source_cp = cp.load_checkpoint(recorded.output_dir.parent / "source")
    resumed_cp = cp.load_checkpoint(recorded.output_dir)
    assert source_cp.completed_units <= resumed_cp.completed_units
    assert source_cp.payload_fingerprints == resumed_cp.payload_fingerprints


def test_damaged_recording_never_recovers_during_resume(target, tmp_path, monkeypatch):
    url, requests = target
    engine = _engine(url, tmp_path / "source", recording=True)
    with monkeypatch.context() as patch:
        def fail(*args, **kwargs):
            raise OSError("fixture write error")
        patch.setattr(runtime.PhaseRunOwner, "_persist_recording", fail)
        asyncio.run(engine.run())
    resumed = _engine(url, tmp_path / "resumed", recording=True, resume_dir=str(engine.output_dir))
    asyncio.run(resumed.run())
    assert resumed.phase_owner is None
    assert resumed._terminal_status() == "done"
    assert cp.load_checkpoint(resumed.output_dir).execution["reason_code"] == "phase_resume_unsupported"


def test_cli_scan_creates_recording_owner_and_exits_normally(target, tmp_path):
    url, requests = target
    result = subprocess.run([
        sys.executable, "main.py", "scan", url, "--checks", "security_headers",
        "--no-monitor", "--headless", "--llm", "none", "--depth", "1",
        "--no-ai-analysis", "--no-waf-detection", "--no-payload-learning",
        "--no-community-payloads", "--no-adaptive-payloads", "--no-sitemap-crawl",
        "--output", str(tmp_path / "cli")],
        env={**os.environ, "WSCAN_STATE_DIR": str(tmp_path / "state"),
             "WSCAN_NO_AUTO_OPEN": "1", "PLAYWRIGHT_HTML_OPEN": "never"},
        capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr[-1500:]
    view = runtime.stored_phase_projection(tmp_path / "cli")
    assert view["availability"] == "supported", view
    assert view["observed_status"] == "done"
    assert [v["phase"] for v in view["visits"]] == [p.value for p in pc.PHASE_ORDER]
    assert requests


def test_serve_scan_http_and_websocket_reconnect_share_committed_state(target, tmp_path, monkeypatch):
    import main
    import wscan.engine as engine_module
    import wscan.monitor as monitor_module
    import websockets
    url, requests = target
    monkeypatch.setattr(engine_module, "OUTPUT_BASE", tmp_path)
    monkeypatch.setattr(monitor_module, "OUTPUT_BASE", tmp_path)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1",
                                       "--port", str(port), "--no-open-browser"])
    async def exercise():
        task = asyncio.create_task(main.run_serve(main.parse_args()))
        try:
            async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{port}", trust_env=False) as client:
                async with asyncio.timeout(20):
                    while True:
                        try:
                            ready = await client.get("/api/v1/scan/status")
                            if ready.status_code == 200:
                                break
                        except httpx.TransportError:
                            pass
                        await asyncio.sleep(0.05)
                accepted = await client.post("/api/v1/scan", json={"config": {
                    "url": url, "checks": ["security_headers"], "llm": "none", "depth": 1,
                    "enable_ai_analysis": False, "enable_waf_detection": False,
                    "enable_payload_learning": False, "enable_community_payloads": False,
                    "enable_component_intel": False, "enable_sitemap_crawl": False,
                    "enable_tls_scan": False, "enable_payload_evolution": False,
                    "enable_payload_mutation": False, "enable_adaptive_payloads": False,
                    "headless": True, "open_report": False, "request_delay": 0}})
                assert accepted.status_code == 200, accepted.text
                scan_id = accepted.json()["scan_id"]
                async with asyncio.timeout(30):
                    while True:
                        response = await client.get(f"/api/v1/scans/{scan_id}/execution")
                        # 受付直後は engine がまだ出力フォルダを作っていない。
                        # 存在しない検査を live cache で返さない API の契約に合わせて待つ。
                        if response.status_code == 404:
                            assert not task.done()
                            await asyncio.sleep(0.05)
                            continue
                        assert response.status_code == 200, response.text
                        view = response.json()["phase_execution"]
                        if view.get("observed_status") == "done":
                            break
                        assert not task.done(), task.exception() if task.done() else ""
                        await asyncio.sleep(0.05)
                before = list(requests)
                for _ in range(2):
                    async with websockets.connect(f"ws://127.0.0.1:{port}/ws") as ws:
                        async with asyncio.timeout(10):
                            while True:
                                event = json.loads(await ws.recv())
                                if event["type"] == "scan_snapshot":
                                    assert event["data"]["phase_execution"] == view
                                    break
                repeated = await client.get(f"/api/v1/scans/{scan_id}/execution")
                assert repeated.json()["phase_execution"] == view
                assert requests == before
                assert runtime.stored_phase_projection(tmp_path / scan_id) == view
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
    asyncio.run(exercise())
