"""記録専用 owner の非権限性と読取り契約（対象送信なし）。"""
from dataclasses import replace
import json

import pytest
from fastapi.testclient import TestClient

from wscan import checkpoint as cp, phase_contract as pc, phase_runtime as runtime
from wscan.monitor import MonitorServer


def _spec():
    return pc.ExecutionSpec(1, pc.Depth.FULL, pc.Phase.PREPARE, pc.Phase.FINALIZE,
                            tuple(pc.BoundaryRule(p, pc.BoundaryAction.AUTO)
                                  for p in pc.SUPPORTED_BOUNDARY_PHASES))


def _owner(tmp_path, name="recorded", **kwargs):
    owner, receipt = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / name,
        target_url="http://127.0.0.1/", checks=["security_headers"],
        intent=pc.StartIntent(f"start-{name}", pc.StartIntentKind.START, _spec(), None, None, {}),
        **kwargs)
    assert isinstance(receipt, pc.CommandReceipt)
    return owner


def test_recording_is_fixed_rejects_commands_without_receipts_or_fences(tmp_path, monkeypatch):
    owner = _owner(tmp_path, recording_only=True)
    try:
        with pytest.raises(AttributeError):
            owner.recording_only = False
        def forbidden(*args, **kwargs):
            pytest.fail("recording consulted action authority")
        monkeypatch.setattr(owner, "_check_durable_head_owner_current", forbidden)
        monkeypatch.setattr(pc, "evaluate_action", forbidden)
        ctrl = type("Controller", (), {"install_phase_fence": forbidden,
                                        "clear_phase_fence": forbidden})()
        owner.attach_controller(ctrl)
        before = cp.checkpoint_path(owner.scan_dir).read_bytes()
        for kind in pc.ControlCommandKind:
            receipt, state = owner.apply_command(pc.ControlCommand(
                f"control-{kind.value}", owner.identity, owner.revision, kind))
            assert isinstance(receipt, pc.Rejection)
            assert receipt.reason_code == "recording_only_commands_unsupported"
            assert state is owner.execution_state
        result, _ = owner.apply_command({"kind": "set_depth", "depth": "quick"})
        assert isinstance(result, pc.Rejection)
        assert owner.evaluate_transport_fence(logical_id="probe").allowed
        assert owner.in_flight_count == 0 and not owner.fence_active()
        assert cp.checkpoint_path(owner.scan_dir).read_bytes() == before
    finally:
        owner.close()


def test_existing_authority_default_and_old_data_remain_readable(tmp_path):
    owner = _owner(tmp_path)
    try:
        assert owner.recording_only is False
        raw = cp.load_checkpoint(owner.scan_dir).execution
        assert "recording_only" not in raw
        assert runtime.execution_state_from_dict(raw) == owner.execution_state
        receipt, _ = owner.apply_command(pc.ControlCommand(
            "pause", owner.identity, owner.revision, pc.ControlCommandKind.PAUSE))
        assert isinstance(receipt, pc.CommandReceipt) and owner.fence_active()
    finally:
        owner.close()


def test_recording_revisits_close_without_inventing_coverage(tmp_path):
    owner = _owner(tmp_path, recording_only=True)
    try:
        for phase in (pc.Phase.DISCOVER, pc.Phase.EXPLORE, pc.Phase.DISCOVER,
                      pc.Phase.EXPLORE, pc.Phase.VALIDATE, pc.Phase.FINALIZE):
            owner.record_phase(phase)
        owner.finish_recording("done")
        raw = cp.load_checkpoint(owner.scan_dir).execution
        assert raw["recording_only"] is True
        assert "recording_format" not in raw
        assert raw["spec"]["depth"] == "full"
        assert isinstance(raw["phase_visits"][0], dict)
        assert isinstance(raw["phase_transitions"][0], dict)
        assert all(key not in raw for key in ("receipts", "budget_ref", "work_refs", "artifact_refs"))
        assert raw["coverage"]["required_counts"] is None
        assert raw["coverage"]["optional_count"] is None and raw["work_counts"] is None
        state = runtime.execution_state_from_dict(raw)
        assert isinstance(pc.validate_phase_history(state), pc.PhaseHistorySummary)
        view = owner.read_only_projection()
        assert view == runtime.stored_phase_projection(owner.scan_dir)
        assert [v["phase"] for v in view["visits"]].count("discover") == 2
        assert all(v["outcome"] != "active" for v in view["visits"])
        assert view["observed_status"] == "done" and view["status"] == "partial"
        assert view["coverage"]["full_fulfillment"] == "unknown"
    finally:
        owner.close()


@pytest.mark.parametrize("recording_only", [False, True])
def test_authority_continuation_rejects_recording_evidence_before_mutation(tmp_path, recording_only):
    owner = _owner(tmp_path, recording_only=True)
    owner.record_phase(pc.Phase.DISCOVER)
    owner.close()
    state = owner.execution_state
    source = pc.SourceRef(state.identity.scan_id, state.identity.run_id,
                          state.revision, state.phase_visit_id)
    before = cp.checkpoint_path(owner.scan_dir).read_bytes()
    intent = pc.StartIntent("resume", pc.StartIntentKind.CHECKPOINT_RESUME,
                            _spec(), source, None, {})
    result, rejection = runtime.PhaseRunOwner.open_continuation(
        output_base=tmp_path, source_dir=owner.scan_dir, new_scan_dir=tmp_path / "next",
        target_url="http://127.0.0.1/", checks=["security_headers"], intent=intent,
        recording_only=recording_only)
    assert not (tmp_path / runtime.LINEAGE_CONTROL_DIRNAME).exists()
    assert result is None and rejection.reason_code == "recording_only_source"
    assert not (tmp_path / "next").exists()
    assert cp.checkpoint_path(owner.scan_dir).read_bytes() == before


def test_recording_publish_uses_single_checkpoint_commit_and_does_not_repair_on_read(tmp_path, monkeypatch):
    owner = _owner(tmp_path, recording_only=True)
    previous = owner.read_only_projection()
    path = cp.checkpoint_path(owner.scan_dir)
    before = path.read_bytes()
    def fail(*args):
        assert owner.read_only_projection() == previous
        assert runtime.stored_phase_projection(owner.scan_dir) == previous
        raise OSError("synthetic write failure")
    try:
        with monkeypatch.context() as patch:
            patch.setattr(cp, "save_checkpoint", fail)
            with pytest.raises(OSError):
                owner.record_phase(pc.Phase.DISCOVER)
        with pytest.raises(runtime.PhaseRuntimeError):
            owner.record_phase(pc.Phase.DISCOVER)
        assert owner.read_only_projection() == previous
        assert path.read_bytes() == before
        owner.disable_recording("phase_commit_failed")
        # No failed recording may continue to claim a supported running writer.
        assert runtime.stored_phase_projection(owner.scan_dir)["reason_code"] == "phase_writer_interrupted"
        assert path.read_bytes() == before
        cp.save_checkpoint(owner.scan_dir, owner.checkpoint_state)
        assert runtime.stored_phase_projection(owner.scan_dir)["reason_code"] == "phase_commit_failed"
        assert not runtime._RecordingWriterLease.active(owner.scan_dir)
        assert not (tmp_path / runtime.LINEAGE_CONTROL_DIRNAME).exists()
    finally:
        owner.close()


def test_execution_api_uses_auth_and_snapshot_without_starting_or_cross_scan_mix(tmp_path, monkeypatch):
    import wscan.monitor as monitor_module
    monkeypatch.setattr(monitor_module, "OUTPUT_BASE", tmp_path)
    owner = _owner(tmp_path, recording_only=True)
    monitor = MonitorServer(auth_token="fixture-token")
    monitor.current_scan_id = monitor.api_scan_id = "recorded"
    monitor.bind_phase_owner(owner)
    client = TestClient(monitor.app)
    headers = {"Authorization": "Bearer fixture-token"}
    try:
        assert client.get("/api/v1/scans/recorded/execution").status_code == 401
        before = cp.checkpoint_path(owner.scan_dir).read_bytes()
        for _ in range(2):
            response = client.get("/api/v1/scans/recorded/execution", headers=headers)
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            assert response.json()["phase_execution"] == monitor._scan_snapshot_event()["data"]["phase_execution"]
        assert cp.checkpoint_path(owner.scan_dir).read_bytes() == before
        assert not monitor.scan_request_event.is_set() and monitor.command_queue.empty()
        monitor._begin_scan_snapshot()
        assert monitor.phase_owner is None
        assert monitor._phase_unavailable_reason is None
        assert monitor.phase_execution_projection()["availability"] == "unsupported"
        response = client.get("/api/v1/scans/recorded/execution", headers=headers)
        assert response.json()["phase_execution"] == owner.read_only_projection()
        assert client.get("/api/v1/scans/missing/execution", headers=headers).status_code == 404
    finally:
        owner.close()


def test_legacy_and_untrusted_metadata_never_invent_completion_or_expose_secrets(tmp_path):
    directory = tmp_path / "legacy"
    directory.mkdir()
    cp.save_checkpoint(directory, cp.CheckpointState())
    assert runtime.stored_phase_projection(directory)["availability"] == "legacy"
    assert runtime.stored_phase_projection(directory)["status"] == "unknown"
    owner = _owner(tmp_path, recording_only=True)
    try:
        tainted = replace(owner.execution_state,
                          reason_code="http://user:password@localhost/?token=fixture")
        raw = runtime.execution_state_to_dict(tainted) | {"recording_only": True}
        view = json.dumps(runtime.recording_phase_projection(raw))
        for secret in ("password", "user:", "token=", str(tmp_path)):
            assert secret not in view
    finally:
        owner.close()


@pytest.mark.parametrize("fulfillment", list(pc.CoverageFulfillment))
def test_coverage_fulfillment_round_trips_every_enum(tmp_path, fulfillment):
    owner = _owner(tmp_path)
    try:
        state = replace(owner.execution_state, coverage=replace(
            owner.execution_state.coverage, full_fulfillment=fulfillment))
        raw = runtime.execution_state_to_dict(state)
        assert raw["coverage"]["full_fulfillment"] == fulfillment.value
        assert runtime.execution_state_from_dict(raw) == state
    finally:
        owner.close()


@pytest.mark.parametrize("legacy_bool", [False, True])
@pytest.mark.parametrize("depth", list(pc.Depth))
def test_old_coverage_boolean_uses_full_fulfillment_only_when_known(tmp_path, legacy_bool, depth):
    owner = _owner(tmp_path)
    try:
        raw = runtime._coverage_to_dict(owner.execution_state.coverage)
        raw.update(full_fulfillment=legacy_bool, fulfillment="partial", requested_depth=depth.value)
        restored = runtime._coverage_from_dict(raw)
        assert restored.full_fulfillment == (pc.CoverageFulfillment.PARTIAL if depth == pc.Depth.FULL
                                             else pc.CoverageFulfillment.UNKNOWN)
        raw.pop("fulfillment")
        assert runtime._coverage_from_dict(raw).full_fulfillment == pc.CoverageFulfillment.UNKNOWN
    finally:
        owner.close()


def test_recording_unit_save_is_one_write_without_read_fsync_or_lineage(tmp_path, monkeypatch):
    owner = _owner(tmp_path, recording_only=True)
    original = cp.save_checkpoint
    calls = []
    def save(*args):
        calls.append(1)
        return original(*args)
    def forbidden(*args, **kwargs):
        pytest.fail("per-unit recording added durable I/O")
    try:
        monkeypatch.setattr(cp, "save_checkpoint", save)
        monkeypatch.setattr(runtime.os, "fsync", forbidden)
        monkeypatch.setattr(owner, "_check_durable_head_owner_current", forbidden)
        monkeypatch.setattr(runtime.Path, "read_text", forbidden)
        monkeypatch.setattr(runtime, "_atomic_write_json_0600", forbidden)
        owner.checkpoint_state.completed_units.add("fixture-unit")
        assert owner.sync_checkpoint_fields(owner.checkpoint_state)
        assert calls == [1]
        assert not (tmp_path / runtime.LINEAGE_CONTROL_DIRNAME).exists()
    finally:
        owner.close()


def test_killed_writer_is_unknown_read_only_and_resume_starts_fresh(tmp_path):
    import os
    from pathlib import Path
    import subprocess
    import sys
    # Real process death releases flock without a cleanup handler or persisted rewrite.
    program = """
import time
from pathlib import Path
from tests.test_phase_recording import _owner
from wscan import phase_contract as pc
owner = _owner(Path(__import__('sys').argv[1]), recording_only=True)
owner.record_phase(pc.Phase.DISCOVER)
print('ready', flush=True)
time.sleep(30)
"""
    process = subprocess.Popen([sys.executable, "-c", program, str(tmp_path)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                               env={**os.environ, "WSCAN_NO_AUTO_OPEN": "1", "PLAYWRIGHT_HTML_OPEN": "never"})
    try:
        assert process.stdout.readline().strip() == "ready"
        assert runtime.stored_phase_projection(tmp_path / "recorded")["status"] == "running"
        process.kill()
        process.wait(timeout=10)
        assert process.returncode < 0
        source = tmp_path / "recorded"
        before = cp.checkpoint_path(source).read_bytes()
        assert runtime.stored_phase_projection(source)["reason_code"] == "phase_writer_interrupted"
        assert cp.checkpoint_path(source).read_bytes() == before
        from wscan.engine import ScanEngine
        for index in range(10):
            directory = tmp_path / f"resumed-{index}"
            engine = ScanEngine("http://127.0.0.1/", output_dir=str(directory), checks=["security_headers"],
                                llm_provider="none", record_phase_execution=True, resume_dir=str(source),
                                open_report=False, enable_payload_learning=False)
            engine.checkpoint = cp.load_checkpoint(source)
            engine.checkpoint.completed_units.add("current-progress")
            engine._start_phase_recording()
            owner = engine.phase_owner
            assert owner is not None
            try:
                raw = cp.load_checkpoint(directory).execution
                assert raw["identity"]["scan_id"] == directory.name
                assert raw["recording_source_scan_id"] == source.name
                assert raw["recording_history_inherited"] is False
                assert len(raw["phase_visits"]) == 1
                assert "receipts" not in raw
                assert "budget_ref" not in raw and "artifact_refs" not in raw
                assert raw == engine.checkpoint.execution
                assert "current-progress" in cp.load_checkpoint(directory).completed_units
                owner.record_phase(pc.Phase.DISCOVER)
                owner.finish_recording("done")
            finally:
                owner.close()
            source = directory
        assert not (tmp_path / runtime.LINEAGE_CONTROL_DIRNAME).exists()
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)


@pytest.mark.parametrize("bad_json", ["{invalid", "[]", '{"execution":"broken"}', '{"execution":{}}'])
def test_corrupt_checkpoint_is_not_legacy(tmp_path, bad_json):
    directory = tmp_path / "corrupt"
    directory.mkdir()
    cp.checkpoint_path(directory).write_text(bad_json)
    view = runtime.stored_phase_projection(directory)
    assert view["availability"] == "unsupported"
    assert view["reason_code"] == "phase_history_unreadable"


@pytest.mark.parametrize("entry", ["checkpoint.json", "scan_config.json", "agent_state.json", runtime.RECORDING_LOCK_NAME])
def test_stored_projection_rejects_symlink_metadata(tmp_path, entry):
    directory = tmp_path / "scan"
    directory.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"agent_mode":true}')
    (directory / entry).symlink_to(outside)
    assert runtime.stored_phase_projection(directory)["reason_code"] == "phase_history_unreadable"


def test_cross_scan_identity_and_symlink_directory_are_rejected(tmp_path):
    owner = _owner(tmp_path, recording_only=True)
    try:
        directory = tmp_path / "forged"
        directory.mkdir()
        cp.checkpoint_path(directory).write_bytes(cp.checkpoint_path(owner.scan_dir).read_bytes())
        assert runtime.stored_phase_projection(directory)["reason_code"] == "phase_history_unreadable"
        alias = tmp_path / "alias"
        alias.symlink_to(owner.scan_dir, target_is_directory=True)
        assert runtime.stored_phase_projection(alias)["reason_code"] == "phase_history_unreadable"
    finally:
        owner.close()


def test_internal_files_listing_download_request_paths_and_deleted_scan(tmp_path, monkeypatch):
    import io
    import zipfile
    from wscan.request_paths import resolve_request_path, RequestPathError
    import wscan.monitor as module
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    owner = _owner(tmp_path, recording_only=True)
    control = tmp_path / runtime.LINEAGE_CONTROL_DIRNAME
    control.mkdir()
    (control / "fixture.head.json").write_text("{}")
    monitor = MonitorServer()
    monitor.current_scan_id = monitor.api_scan_id = "recorded"
    monitor.bind_phase_owner(owner)
    client = TestClient(monitor.app)
    try:
        scans = client.get("/api/v1/scans").json()["scans"]
        assert all(item["id"] != runtime.LINEAGE_CONTROL_DIRNAME for item in scans)
        (tmp_path / "alias").symlink_to(owner.scan_dir, target_is_directory=True)
        for suffix in ("execution", "download", "resume"):
            assert client.get(f"/api/v1/scans/alias/{suffix}").status_code == 404
            assert client.get(f"/api/v1/scans/.phase_lineages/{suffix}").status_code == 404
            assert client.get(f"/api/v1/scans/{'a' * 300}/{suffix}").status_code == 404
        assert client.delete("/api/v1/scans/.phase_lineages").status_code == 404
        assert client.get(f"/reports/recorded/{runtime.RECORDING_LOCK_NAME}").status_code == 404
        archive = client.get("/api/v1/scans/recorded/download")
        assert archive.status_code == 200
        assert not any(runtime.RECORDING_LOCK_NAME in name for name in zipfile.ZipFile(io.BytesIO(archive.content)).namelist())
        for field, path in (("output_dir", control), ("payloads_file", control / "fixture.head.json"),
                            ("payloads_file", owner.scan_dir / runtime.RECORDING_LOCK_NAME)):
            with pytest.raises(RequestPathError):
                resolve_request_path(field, str(path), base=tmp_path)
        monitor.retention_max_scans = 1
        monitor.prune_old_scans()
        assert control.exists()
        owner.close()
        assert client.delete("/api/v1/scans/recorded").status_code == 200
        assert client.get("/api/v1/scans/recorded/execution").status_code == 404
        assert not owner.scan_dir.exists()
    finally:
        owner.close()


def test_snapshot_reset_clears_phase_binding_even_with_same_scan_id(tmp_path):
    owner = _owner(tmp_path, recording_only=True)
    monitor = MonitorServer()
    monitor.current_scan_id = monitor.api_scan_id = "recorded"
    try:
        monitor.bind_phase_owner(owner, unavailable_reason="mode_unsupported")
        monitor._begin_scan_snapshot()
        assert monitor.phase_owner is None
        assert monitor._phase_unavailable_reason is None
        assert monitor._phase_scan_id == ""
        assert monitor.phase_execution_projection()["reason_code"] == "phase_recording_not_started"
    finally:
        owner.close()


def test_scan_identity_precedes_reason_and_start_notification_preserves_binding():
    import asyncio
    monitor = MonitorServer()
    monitor.api_scan_id = "first"
    monitor.bind_phase_owner(None, unavailable_reason="mode_unsupported")
    asyncio.run(monitor.emit_scan_started({"agent_mode": True}))
    assert monitor.phase_execution_projection()["reason_code"] == "mode_unsupported"
    monitor.api_scan_id = "second"
    assert monitor.phase_execution_projection()["reason_code"] == "phase_recording_not_started"


@pytest.mark.parametrize("boundary", ["phase", "finish"])
def test_phase_only_save_failures_do_not_change_legacy_errors(tmp_path, monkeypatch, boundary):
    import asyncio
    from wscan.engine import ScanEngine
    engine = ScanEngine("http://127.0.0.1/", output_dir=str(tmp_path / "recorded"),
                        checks=["security_headers"], llm_provider="none", record_phase_execution=True,
                        open_report=False, enable_payload_learning=False)
    engine.checkpoint = cp.CheckpointState()
    engine._start_phase_recording()
    owner = engine.phase_owner
    before = cp.checkpoint_path(owner.scan_dir).read_bytes()
    def fail(*args, **kwargs):
        raise OSError("fixture persistence error")
    monkeypatch.setattr(cp, "save_checkpoint", fail)
    if boundary == "phase":
        asyncio.run(engine._record_phase("discover"))
    else:
        engine._finish_phase_recording("done")
    assert not engine.wave_errors
    assert engine._terminal_status() == "done"
    assert owner._closed
    assert engine._phase_recording_unavailable == "phase_commit_failed"
    assert cp.checkpoint_path(owner.scan_dir).read_bytes() == before
    assert runtime.stored_phase_projection(owner.scan_dir)["reason_code"] == "phase_writer_interrupted"
    # A legacy checkpoint save failure still has its original observability.
    assert engine._save_checkpoint() is False
    assert any(item.startswith("checkpoint_save: OSError:") for item in engine.wave_errors)


def test_execution_api_lock_probe_cannot_reject_starting_writer(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    import subprocess
    import sys
    import threading
    owner = _owner(tmp_path, recording_only=True)
    owner.close()
    program = """
import sys
from pathlib import Path
from fastapi.testclient import TestClient
from wscan import phase_runtime as runtime
from wscan import monitor as module
module.OUTPUT_BASE = Path(sys.argv[1])
lock = runtime._os_lock_fd
def hold_probe(fd, *, nonblocking):
    acquired = lock(fd, nonblocking=nonblocking)
    if acquired:
        print('probe locked', flush=True)
        sys.stdin.readline()
    return acquired
runtime._os_lock_fd = hold_probe
response = TestClient(module.MonitorServer().app, base_url='http://127.0.0.1').get('/api/v1/scans/recorded/execution')
print(response.status_code, flush=True)
"""
    process = subprocess.Popen([sys.executable, "-c", program, str(tmp_path)],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, env={**os.environ, "WSCAN_NO_AUTO_OPEN": "1",
                                               "PLAYWRIGHT_HTML_OPEN": "never"})
    attempted = threading.Event()
    results = []
    lease = runtime._RecordingWriterLease(owner.scan_dir)
    lock = runtime._os_lock_fd
    def observe_attempt(fd, *, nonblocking):
        acquired = lock(fd, nonblocking=nonblocking)
        if not acquired:
            attempted.set()
        return acquired
    def begin_writer():
        results.append(lease.acquire())
    writer = threading.Thread(target=begin_writer)
    try:
        assert process.stdout.readline().strip() == "probe locked"
        monkeypatch.setattr(runtime, "_os_lock_fd", observe_attempt)
        writer.start()
        assert attempted.wait(timeout=5), "writer did not overlap the API lock probe"
        process.stdin.write("release\n")
        process.stdin.flush()
        writer.join(timeout=5)
        assert not writer.is_alive()
        assert results == [True], "transient API probe rejected the starting writer"
        assert process.stdout.readline().strip() == "200"
        assert process.wait(timeout=5) == 0
        # A real writer still excludes another writer after bounded retries.
        other = runtime._RecordingWriterLease(owner.scan_dir)
        assert other.acquire() is False
    finally:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)
        if writer.ident is not None:
            writer.join(timeout=5)
        lease.release()


def test_recording_readback_unknown_budget_and_authority_discovery(tmp_path):
    owner = _owner(tmp_path, recording_only=True)
    try:
        raw = cp.load_checkpoint(owner.scan_dir).execution
        state = runtime.execution_state_from_dict(raw)
        assert state.coverage.known_required_count is None
        assert state.coverage.fulfillment == pc.CoverageFulfillment.UNKNOWN
        assert state.coverage.frontier == pc.FrontierState.UNKNOWN
        assert state.budget_ref.limits == state.budget_ref.used == state.budget_ref.reserved == {}
        assert runtime._scan_lineage_snapshots(tmp_path, owner.lineage_id) == []
    finally:
        owner.close()


def test_lock_name_case_variants_blocked_everywhere(tmp_path, monkeypatch):
    import io, zipfile
    import wscan.monitor as module
    from wscan.request_paths import resolve_request_path, RequestPathError
    monkeypatch.setattr(module, "OUTPUT_BASE", tmp_path)
    directory = tmp_path / "scan"
    directory.mkdir()
    for name in (".PHASE-RECORDING.LOCK", ".Phase-Recording.Lock", ".phase-recording.lock"):
        (directory / name).touch()
    client = TestClient(MonitorServer().app)
    for name in (".PHASE-RECORDING.LOCK", ".Phase-Recording.Lock", ".phase-recording.lock"):
        assert client.get(f"/reports/scan/{name}").status_code == 404
        with pytest.raises(RequestPathError):
            resolve_request_path("payloads_file", str(directory / name), base=tmp_path)
    response = client.get("/api/v1/scans/scan/download")
    assert response.status_code == 200
    assert zipfile.ZipFile(io.BytesIO(response.content)).namelist() == []


def test_late_scan_id_preserves_only_current_unsupported_reason():
    import asyncio
    monitor = MonitorServer()
    monitor.bind_phase_owner(None, unavailable_reason="mode_unsupported")
    monitor.bind_scan_dir("agent-first")
    asyncio.run(monitor.emit_scan_started({}))
    assert monitor.phase_execution_projection()["reason_code"] == "mode_unsupported"
    monitor.bind_scan_dir("next")
    assert monitor.phase_execution_projection()["reason_code"] == "phase_recording_not_started"
    monitor._begin_scan_snapshot()
    monitor.bind_scan_dir("last")
    assert monitor.phase_execution_projection()["reason_code"] == "phase_recording_not_started"
