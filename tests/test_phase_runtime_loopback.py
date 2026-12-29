"""Real loopback transport evidence for phase runtime action fences."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from wscan import checkpoint as cp, phase_contract as pc, scan_resume
from wscan.injection_point import InjectionPoint
from wscan.intervention import AbortScan, ScanController
from wscan.monitor import MonitorServer
from wscan.phase_runtime import PhaseRunOwner
from wscan.scanners.base import BaseScanner


def _spec() -> pc.ExecutionSpec:
    return pc.ExecutionSpec(
        schema_version=1,
        depth=pc.Depth.FULL,
        start_phase=pc.Phase.DISCOVER,
        end_phase=pc.Phase.FINALIZE,
        boundaries=(
            pc.BoundaryRule(after=pc.Phase.PREPARE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.DISCOVER, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.EXPLORE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.VALIDATE, action=pc.BoundaryAction.AUTO),
        ),
    )


def _start_owner(tmp_path: Path, name: str, *, fault_hook=None, controller=None, mode=pc.Mode.NORMAL) -> PhaseRunOwner:
    base = tmp_path / "output"
    owner, receipt = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / name,
        target_url="http://127.0.0.1:9000/app",
        checks=["xss", "sqli"],
        intent=pc.StartIntent(
            command_id=f"cmd-start-{name}",
            kind=pc.StartIntentKind.START,
            execution=_spec(),
            source=None,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
        lineage_id=f"lin-{name}",
        fault_hook=fault_hook,
        controller=controller,
        mode=mode,
    )
    assert owner is not None and isinstance(receipt, pc.CommandReceipt)
    return owner


class _DummyScanner(BaseScanner):
    CHECK_TYPE = "xss"

    async def scan_field(self, *args, **kwargs):
        return []


def _make_stub_scanner(owner: PhaseRunOwner | None, controller: ScanController | None = None):
    ctrl = controller or ScanController()
    if owner is not None:
        owner.attach_controller(ctrl)
    scanner = _DummyScanner.__new__(_DummyScanner)
    scanner.engine = SimpleNamespace(
        controller=ctrl,
        phase_owner=owner,
        request_logger=None,
        wave_errors=[],
        timeout=5.0,
        _probe_inconclusive=False,
        _js_handled_forms=set(),
    )
    scanner.monitor = None
    scanner.findings = []
    return scanner


def _corrupt_head_evidence(owner: PhaseRunOwner, kind: str) -> tuple[Path, bytes]:
    from wscan.phase_runtime import _lineage_head_path

    head_path = _lineage_head_path(owner.output_base, owner.lineage_id)
    ptr = json.loads(head_path.read_text(encoding="utf-8"))
    if kind == "digest":
        ptr["digest"] = "0" * 64
        head_path.write_text(json.dumps(ptr), encoding="utf-8")
        return head_path, head_path.read_bytes()
    if kind == "revision":
        ptr["revision"] += 1
        head_path.write_text(json.dumps(ptr), encoding="utf-8")
        return head_path, head_path.read_bytes()
    snap = owner.output_base / ptr["checkpoint_relpath"] / "checkpoint.json"
    if kind == "missing_snapshot":
        snap.unlink()
        return snap, b"<missing>"
    if kind == "corrupt_snapshot":
        snap.write_text("{broken-json", encoding="utf-8")
        return snap, snap.read_bytes()
    raise AssertionError(kind)


def _read_evidence(path: Path) -> bytes:
    return path.read_bytes() if path.exists() else b"<missing>"


def test_r3_direct_api_get_redirect_and_token_refresh_fenced_real_loopback(tmp_path: Path):
    """Real loopback HTTP server proving R3 direct API GET, redirect hops, token refresh, and persist-fail send 0 requests."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import httpx

    hits: list[str] = []
    pause_on_redirect: dict[str, object] = {"owner": None}

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            hits.append(self.path)
            if self.path.startswith("/api/redirect"):
                own = pause_on_redirect.get("owner")
                if isinstance(own, PhaseRunOwner):
                    own.apply_command(
                        pc.ControlCommand(
                            command_id="cmd-pause-on-redirect-hop",
                            identity=own.identity,
                            expected_revision=own.revision,
                            kind=pc.ControlCommandKind.PAUSE,
                        )
                    )
                self.send_response(302)
                self.send_header("Location", "/api/final")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        ctrl = ScanController()
        owner = _start_owner(tmp_path, "scan_r3_loopback", controller=ctrl)
        scanner = _make_stub_scanner(owner, ctrl)
        ip = InjectionPoint.for_url_param(f"{base_url}/api/search?q=1", "q")

        # 1. Positive control (unfenced): direct _apply_api_get_payload hits real loopback server.
        body, pair = asyncio.run(scanner._apply_api_get_payload(ip, "probe1"))
        assert '"ok":true' in body and pair["response"]["status"] == 200
        assert len(hits) == 1

        # 2. Exact R3 interleaving: log_payload_test runs while unfenced -> PAUSE -> _apply_api_get_payload -> 0 sends!
        asyncio.run(scanner.log_payload_test("q", "probe2", "xss_equiv", ip.url))
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-r3-pause-after-log",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        assert owner.fence_active() is True
        with pytest.raises(asyncio.TimeoutError):  # 一時停止中は送らずに待つ
            asyncio.run(asyncio.wait_for(scanner._apply_api_get_payload(ip, "probe2"), 0.3))
        assert len(hits) == 1

        # 3. Sibling _refresh_httpx_token MUST also refuse to send while fenced (0 hits).
        async def _try_refresh():
            async with httpx.AsyncClient() as client:
                return await scanner._refresh_httpx_token(
                    client,
                    f"{base_url}/api/form",
                    {"csrf_token": "old"},
                    {"X-CSRF-Token": "old"},
                    "json",
                )

        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(asyncio.wait_for(_try_refresh(), 0.3))
        assert len(hits) == 1

        # 4. Resume, then verify mid-redirect PAUSE blocks the /api/final hop (0 requests to /api/final)!
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-r3-resume",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.RESUME,
            )
        )
        pause_on_redirect["owner"] = owner
        ip_redir = InjectionPoint.for_url_param(f"{base_url}/api/redirect?q=1", "q")
        with pytest.raises(asyncio.TimeoutError):
            asyncio.run(asyncio.wait_for(scanner._apply_api_get_payload(ip_redir, "hop"), 0.3))
        assert any(p.startswith("/api/redirect") for p in hits)
        assert not any(p.startswith("/api/final") for p in hits)
        owner.close()

        # 5. Pre-send persistence failure on _apply_api_get_payload -> 0 loopback requests!
        before_hits = len(hits)
        owner_fail = _start_owner(
            tmp_path,
            "scan_r3_persist_fail",
            fault_hook=lambda stage: (_ for _ in ()).throw(OSError("disk full")) if stage == "before_send_persist" else None,
        )
        scanner_fail = _make_stub_scanner(owner_fail)
        with pytest.raises(AbortScan, match="persistence_failed"):
            asyncio.run(scanner_fail._apply_api_get_payload(ip, "blocked"))
        assert len(hits) == before_hits
        owner_fail.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_real_stale_durable_owner_vs_newer_head_and_serve_to_target_zero_sends(tmp_path: Path, monkeypatch):
    """Real loopback target server proving stale durable owner and rejected serve resume send 0 target requests."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from fastapi.testclient import TestClient
    import wscan.monitor as monitor_mod
    from wscan import scan_resume

    target_hits: list[str] = []

    class _TargetHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            target_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>ok</body></html>")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        target_url = f"http://127.0.0.1:{port}/app"
        base = tmp_path / "output"

        # 1. Real stale durable owner vs newer head (NO synthetic GuardFacts!).
        owner_a, _ = PhaseRunOwner.start_new(
            output_base=base,
            scan_dir=base / "scan_stale_A",
            target_url=target_url,
            checks=["xss"],
            intent=pc.StartIntent(
                command_id="cmd-stale-start-a",
                kind=pc.StartIntentKind.START,
                execution=_spec(),
                source=None,
                rerun_phase=None,
                config=MappingProxyType({}),
            ),
            lineage_id="lin-real-stale",
        )
        assert owner_a is not None
        scanner_a = _make_stub_scanner(owner_a)
        ip = InjectionPoint.for_url_param(f"{target_url}?q=1", "q")
        # Owner A sends 1 legitimate real loopback request while current.
        body, pair = asyncio.run(scanner_a._apply_api_get_payload(ip, "ok1"))
        assert pair["response"]["status"] == 200
        assert len(target_hits) == 1

        # Pause A and release lease, then commit continuation B (owner_epoch=2) as new durable head.
        owner_a.apply_command(
            pc.ControlCommand(
                command_id="cmd-stale-pause-a",
                identity=owner_a.identity,
                expected_revision=owner_a.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        ref_a = pc.SourceRef(
            owner_a.identity.scan_id,
            owner_a.identity.run_id,
            owner_a.revision,
            owner_a.execution_state.phase_visit_id,
        )
        owner_a.close()

        owner_b, rec_b = PhaseRunOwner.open_continuation(
            output_base=base,
            source_dir=base / "scan_stale_A",
            new_scan_dir=base / "scan_newer_B",
            target_url=target_url,
            checks=["xss"],
            intent=pc.StartIntent(
                command_id="cmd-stale-open-b",
                kind=pc.StartIntentKind.CHECKPOINT_RESUME,
                execution=_spec(),
                source=ref_a,
                rerun_phase=None,
                config=MappingProxyType({}),
            ),
        )
        assert owner_b is not None and isinstance(rec_b, pc.CommandReceipt)
        assert owner_b.owner_epoch == 2

        # Even if stale owner_a had its in-memory admission reopened, durable head check against B(epoch=2)
        # MUST reject with identity_mismatch and send 0 requests to the real loopback target!
        owner_a.execution_state = owner_a.execution_state.__class__(
            **{
                **{f: getattr(owner_a.execution_state, f) for f in owner_a.execution_state.__dataclass_fields__},
                "status": pc.Status.RUNNING,
                "admission_closed": False,
                "control_intent": None,
            }
        )
        scanner_a.engine.controller.clear_phase_fence()
        with pytest.raises(AbortScan, match="identity_mismatch"):
            asyncio.run(scanner_a._apply_api_get_payload(ip, "stale_send"))
        assert len(target_hits) == 1

        # Newer owner B CAN send to the real loopback target (negative mutation control proving target works).
        scanner_b = _make_stub_scanner(owner_b)
        body_b, pair_b = asyncio.run(scanner_b._apply_api_get_payload(ip, "ok2"))
        assert pair_b["response"]["status"] == 200
        assert len(target_hits) == 2
        owner_b.apply_command(
            pc.ControlCommand(
                command_id="cmd-stale-pause-b",
                identity=owner_b.identity,
                expected_revision=owner_b.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        owner_b.close()

        # 2. Real serve-to-target rejected source (done -> 409) sends 0 target requests!
        hits_before_serve = len(target_hits)
        done_dir = base / "20260101_000001"
        done_dir.mkdir(parents=True, exist_ok=True)
        cp.save_checkpoint(
            done_dir,
            cp.CheckpointState(target_url=target_url, checks=["xss"], completed_units={"u1"}),
        )
        (done_dir / "evidence.json").write_text(
            json.dumps({"status": "done", "target": target_url, "findings": []}),
            encoding="utf-8",
        )
        monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", base)
        mon = MonitorServer(port=0, auth_token="tok-serve")
        client = TestClient(mon.app, base_url="http://127.0.0.1:8765")
        resp = client.post(
            "/api/v1/scan",
            json={"config": {"url": target_url, "checks": ["xss"], "resume_scan_id": "20260101_000001"}},
            headers={"Origin": "http://127.0.0.1:8765", "Authorization": "Bearer tok-serve"},
        )
        assert resp.status_code == 409
        assert resp.json()["reason_code"] == "resume_rejected"
        assert not mon.scan_request_event.is_set()

        # Also verify phase_source_ingress_check rejects stale ancestor A (409) with 0 target requests.
        res_stale, err_stale = scan_resume.phase_source_ingress_check(
            base / "scan_stale_A",
            pc.StartIntent(
                command_id="cmd-serve-stale",
                kind=pc.StartIntentKind.CHECKPOINT_RESUME,
                execution=_spec(),
                source=ref_a,
                rerun_phase=None,
                config=MappingProxyType({}),
            ),
            output_base=base,
            target_url=target_url,
            checks=["xss"],
        )
        assert res_stale is None and err_stale is not None and err_stale[0] == 409
        assert err_stale[1] == "stale_executable_source"
        assert len(target_hits) == hits_before_serve
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        ("digest", "head_digest_mismatch"),
        ("revision", "head_revision_mismatch"),
        ("missing_snapshot", "head_snapshot_missing"),
        ("corrupt_snapshot", "head_snapshot_corrupt"),
    ],
)
def test_h1_corrupt_durable_head_blocks_real_api_get_without_repair(tmp_path: Path, damage: str, reason: str):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from wscan.phase_runtime import _lineage_head_path, reconcile_lineage_head

    target_hits: list[str] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            target_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    owner = None
    try:
        target = f"http://127.0.0.1:{server.server_port}/api"
        owner = _start_owner(tmp_path, f"scan_h1_{damage}")
        scanner = _make_stub_scanner(owner)
        ip = InjectionPoint.for_url_param(f"{target}?q=old", "q")
        # Positive control proves the actual local target and current owner work.
        _, response = asyncio.run(scanner._apply_api_get_payload(ip, "control"))
        assert response["response"]["status"] == 200
        assert len(target_hits) == 1

        evidence_path, corrupted_bytes = _corrupt_head_evidence(owner, damage)
        head_path = _lineage_head_path(owner.output_base, owner.lineage_id)
        pointer_before = head_path.read_bytes()
        snapshot_before = _read_evidence(evidence_path)
        reconciled = reconcile_lineage_head(owner.output_base, owner.lineage_id)
        assert reconciled.reconciled is False
        if damage == "revision":
            assert reconciled.unreconciled_reason == "head_digest_mismatch"
        else:
            assert reconciled.unreconciled_reason == reason
        assert head_path.read_bytes() == pointer_before
        assert _read_evidence(evidence_path) == snapshot_before == corrupted_bytes

        with pytest.raises(AbortScan, match=reason):
            asyncio.run(scanner._apply_api_get_payload(ip, "blocked"))
        assert len(target_hits) == 1
        assert head_path.read_bytes() == pointer_before
        assert _read_evidence(evidence_path) == snapshot_before
    finally:
        if owner is not None:
            owner.close()
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    ("damage", "reason"),
    [
        ("digest", "head_digest_mismatch"),
        ("revision", "head_revision_mismatch"),
        ("missing_snapshot", "head_snapshot_missing"),
        ("corrupt_snapshot", "head_snapshot_corrupt"),
    ],
)
def test_h1_corrupt_durable_head_blocks_cdp_and_source_without_repair(tmp_path: Path, damage: str, reason: str):
    from wscan.llm_agent_browser import AgentBrowserScanner
    from wscan.phase_runtime import _lineage_head_path

    owner = _start_owner(tmp_path, f"scan_h1_cdp_{damage}", mode=pc.Mode.AGENT)
    evidence_path, corrupted_bytes = _corrupt_head_evidence(owner, damage)
    head_path = _lineage_head_path(owner.output_base, owner.lineage_id)
    pointer_before = head_path.read_bytes()
    snapshot_before = _read_evidence(evidence_path)

    scanner = AgentBrowserScanner(
        target_url="http://127.0.0.1:9000/app",
        target_urls=["http://127.0.0.1:9000/app"],
        phase_owner=owner,
    )
    calls: list[str] = []

    class _Fetch:
        async def enable(self, params=None, session_id=None):
            return None

        async def failRequest(self, params=None, session_id=None):
            calls.append("fail")

        async def continueRequest(self, params=None, session_id=None):
            calls.append("continue")

    registered = {}

    class _Register:
        def requestPaused(self, callback):
            registered["paused"] = callback

    cdp = SimpleNamespace(send=SimpleNamespace(Fetch=_Fetch()), register=SimpleNamespace(Fetch=_Register()))

    async def exercise():
        assert await scanner._enable_fetch_for_cdp_target(cdp, "h1-session", "h1-target")
        registered["paused"](
            {"requestId": f"request-{damage}", "request": {"url": "http://127.0.0.1:9000/app", "method": "GET"}},
            "h1-session",
        )
        await asyncio.gather(*tuple(scanner._request_event_tasks), return_exceptions=True)

    try:
        asyncio.run(exercise())
        assert calls == ["fail"]
        assert head_path.read_bytes() == pointer_before
        assert _read_evidence(evidence_path) == snapshot_before == corrupted_bytes

        source_ref = pc.SourceRef(
            owner.identity.scan_id,
            owner.identity.run_id,
            owner.revision,
            owner.execution_state.phase_visit_id,
        )
        continuation, rejection = PhaseRunOwner.open_continuation(
            output_base=owner.output_base,
            source_dir=owner.scan_dir,
            new_scan_dir=owner.output_base / f"scan_h1_rejected_{damage}",
            target_url="http://127.0.0.1:9000/app",
            checks=["xss"],
            intent=pc.StartIntent(
                command_id=f"cmd-h1-source-{damage}",
                kind=pc.StartIntentKind.CHECKPOINT_RESUME,
                execution=_spec(),
                source=source_ref,
                rerun_phase=None,
                config=MappingProxyType({}),
            ),
            acquire_writer_lease=False,
        )
        assert continuation is None and isinstance(rejection, pc.Rejection)
        expected_source_rejection = {
            "missing_snapshot": "artifact_missing",
            "corrupt_snapshot": "artifact_corrupt",
        }.get(damage, "lineage_head_unreconciled")
        assert rejection.reason_code == expected_source_rejection
        assert head_path.read_bytes() == pointer_before
        assert _read_evidence(evidence_path) == snapshot_before
    finally:
        owner.close()


@pytest.mark.parametrize(
    ("fault_stage", "cmd_kind", "expected_disk_status"),
    [
        ("after_pointer_before_ack", pc.ControlCommandKind.PAUSE, "paused"),
        ("after_snapshot_before_pointer", pc.ControlCommandKind.CANCEL, "stopping"),
        ("after_snapshot_before_pointer", pc.ControlCommandKind.PAUSE, "paused"),
    ],
)
def test_stale_in_memory_owner_cannot_bypass_or_rollback_durable_control_over_loopback_cdp_and_persist(
    tmp_path: Path,
    fault_stage: str,
    cmd_kind: pc.ControlCommandKind,
    expected_disk_status: str,
):
    """Committed durable PAUSE/CANCEL survives post-commit faults with 0 loopback hits and 0 disk rollback."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from wscan.phase_runtime import _lineage_head_path, reconcile_lineage_head

    target_hits: list[str] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            target_hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    class _Crash(RuntimeError):
        pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    owner = None
    try:
        target = f"http://127.0.0.1:{server.server_port}/api"
        fault_armed = {"stage": ""}

        def _hook(stage: str) -> None:
            if fault_armed["stage"] and stage == fault_armed["stage"]:
                raise _Crash(f"fault at {stage}")

        ctrl = ScanController()
        owner = _start_owner(
            tmp_path,
            f"scan_durable_{fault_stage}_{cmd_kind.value}",
            fault_hook=_hook,
            controller=ctrl,
            mode=pc.Mode.AGENT,
        )
        scanner = _make_stub_scanner(owner, ctrl)
        ip = InjectionPoint.for_url_param(f"{target}?q=old", "q")

        # Positive control: unfenced owner delivers one real loopback request.
        _, resp = asyncio.run(scanner._apply_api_get_payload(ip, "ok"))
        assert resp["response"]["status"] == 200
        assert len(target_hits) == 1

        # Trigger durable control commit and crash at the requested stage.
        stale_mem_snapshot = owner.execution_state
        fault_armed["stage"] = fault_stage
        cmd = pc.ControlCommand(
            command_id=f"cmd-ctrl-{fault_stage}-{cmd_kind.value}",
            identity=owner.identity,
            expected_revision=1,
            kind=cmd_kind,
        )
        with pytest.raises(_Crash):
            owner.apply_command(cmd)
        fault_armed["stage"] = ""

        if fault_stage == "after_snapshot_before_pointer":
            reconciled = reconcile_lineage_head(owner.output_base, owner.lineage_id)
            assert reconciled.reconciled is True
            assert reconciled.head_state is not None
            assert reconciled.head_state.revision == 2
            assert reconciled.head_state.status.value == expected_disk_status
            # Memory is still stale rev 1 / running before any retry.
            assert owner.revision == 1
        else:
            # after_pointer_before_ack already updated in-memory state and installed the fence.
            assert owner.revision == 2
            assert owner.fence_active() is True
            assert ctrl.phase_fenced() is True

        head_path = _lineage_head_path(owner.output_base, owner.lineage_id)
        cp_path = cp.checkpoint_path(owner.scan_dir)
        head_bytes_before = head_path.read_bytes()
        cp_bytes_before = cp_path.read_bytes()
        head_before = json.loads(head_bytes_before.decode("utf-8"))
        cp_before = json.loads(cp_bytes_before.decode("utf-8"))
        assert head_before["revision"] == 2
        assert head_before["status"] == expected_disk_status
        assert cp_before["execution"]["revision"] == 2
        assert cp_before["execution"]["status"] == expected_disk_status
        assert cp_before["execution"]["admission_closed"] is True

        # 1. Real loopback GET MUST fail closed with 0 new hits and byte-identical durable files.
        # 保存済みの一時停止を持つ owner は中止せず待つ。それ以外は中止する。
        waits = cmd_kind == pc.ControlCommandKind.PAUSE and owner.pause_pending()
        with pytest.raises(asyncio.TimeoutError if waits else AbortScan):
            asyncio.run(asyncio.wait_for(scanner._apply_api_get_payload(ip, "blocked"), 0.3))
        assert len(target_hits) == 1
        assert head_path.read_bytes() == head_bytes_before
        assert cp_path.read_bytes() == cp_bytes_before

        # 2. CDP Fetch admission MUST reject with byte-identical durable files.
        # Reset memory back to stale rev 1 (for after_snapshot or simulated stale handle) and verify fail-closed.
        owner.execution_state = stale_mem_snapshot
        owner._persistence_failed = False
        ctrl.clear_phase_fence()
        cdp_dec, cdp_lid = owner.admit_cdp_fetch_request("req-stale-1", f"{target}?q=cdp")
        assert cdp_dec.allowed is False
        assert cdp_lid == ""
        assert owner.fence_active() is True
        assert ctrl.phase_fenced() is True
        assert head_path.read_bytes() == head_bytes_before
        assert cp_path.read_bytes() == cp_bytes_before

        # 3. Stale persist_adapter_state MUST reject fail-closed without rolling back disk.
        owner.execution_state = stale_mem_snapshot
        owner._persistence_failed = False
        ctrl.clear_phase_fence()
        assert owner.persist_adapter_state("agent", {"step": 99}) is False
        assert owner.fence_active() is True
        assert ctrl.phase_fenced() is True
        assert head_path.read_bytes() == head_bytes_before
        assert cp_path.read_bytes() == cp_bytes_before

        # 4. Stale sync_checkpoint_fields MUST reject fail-closed without rolling back disk.
        owner.execution_state = stale_mem_snapshot
        owner._persistence_failed = False
        ctrl.clear_phase_fence()
        assert owner.sync_checkpoint_fields() is False
        assert owner.fence_active() is True
        assert ctrl.phase_fenced() is True
        assert head_path.read_bytes() == head_bytes_before
        assert cp_path.read_bytes() == cp_bytes_before

        # 5. Stale loopback GET from stale rev 1 handle MUST also reject via durable parity check.
        owner.execution_state = stale_mem_snapshot
        owner._persistence_failed = False
        ctrl.clear_phase_fence()
        with pytest.raises(AbortScan, match="head_revision_mismatch"):
            asyncio.run(scanner._apply_api_get_payload(ip, "blocked-stale-mem"))
        assert len(target_hits) == 1
        assert owner.fence_active() is True
        assert ctrl.phase_fenced() is True
        assert head_path.read_bytes() == head_bytes_before
        assert cp_path.read_bytes() == cp_bytes_before
    finally:
        if owner is not None:
            owner.close()
        server.shutdown()
        server.server_close()
