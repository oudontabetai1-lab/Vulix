"""選んだフェーズからのやり直し。実際の開始受付と engine の結線を通す（browser・対象通信なし）。"""
import asyncio
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_phase_start_wiring import (  # noqa: F401  fixture
    TARGET, checkpoints, client, config, finish, interrupted_source, opened, output, post, server,
    start_body,
)
from wscan import checkpoint as cp, phase_contract as pc, phase_depth, phase_gate
from wscan.engine import ScanEngine
from wscan.phase_settings import normalize_execution
from wscan.scanners.base import BaseScanner

SKIPPED = ["page", TARGET]


def _digests(directory: Path) -> dict[str, str]:
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.rglob("*")) if p.is_file()}


@pytest.fixture
def reads(monkeypatch):
    """承認済みの読み取りを、対象へ出さずに受ける。"""
    calls = []

    async def get(self, url):
        calls.append(url)
        return SimpleNamespace(status_code=200, headers={"content-type": "text/html"}, text="",
                               url=url, body_unavailable=False, probe_binding=None)

    monkeypatch.setattr(BaseScanner, "_get", get)
    return calls


def engine_for(server, **kwargs):
    return ScanEngine(url=TARGET, checks=["security_headers"], llm_provider="none", monitor=server,
                      output_dir=server.reserved_output_dir(), enable_component_intel=False,
                      enable_tls_scan=False, enable_ai_analysis=False, enable_waf_detection=False, **kwargs)


def quick(limits=None, **extra):
    return config("quick", **({"limits": limits} if limits else {}), **extra)


def approval(cfg):
    return normalize_execution(cfg).read_approval()


def finished_source(server, output, *, limits=None, unknown=False):
    """1 回読み終えて完了した Quick の検査。完了の印・検出・飛ばす指定を持つ。"""
    cfg = quick(limits)
    scan_id = post(server, start_body(cfg, read_approval=approval(cfg))).json()["scan_id"]
    engine = engine_for(server, phase_owner=server.phase_owner)
    phase_gate.prepare(engine)
    engine._phase_authority_active = True
    engine._init_checkpoint()

    async def run():
        assert await phase_depth.run(engine) is True
        await engine._record_phase("finalize")

    asyncio.run(run())
    owner = server.phase_owner
    if unknown:
        lid = phase_depth.seed_id(TARGET)
        assert owner.settle_action(lid, outcome=pc.WorkState.UNKNOWN)
    engine.checkpoint.completed_units.add("form::done")
    engine.checkpoint.payload_fingerprints = {"form::done": {"complete": True}}
    engine._user_skips = {tuple(SKIPPED)}
    engine._save_checkpoint()
    engine._finish_phase_recording("done")
    owner.close()
    finish(server)
    directory = output / scan_id
    (directory / "evidence.json").write_text(json.dumps({"status": "done", "findings": []}))
    return scan_id


def rerun_body(output, scan_id, phase="discover", command_id="rerun-1", limits=None):
    state = cp.load_checkpoint(output / scan_id).execution
    cfg = quick(limits, resume_scan_id=scan_id)
    cfg["execution"].update(start_phase=phase, end_phase=phase)
    source = {"scan_id": scan_id, "run_id": state["identity"]["run_id"], "revision": state["revision"],
              "phase_visit_id": state["phase_visit_id"]}
    body = start_body(cfg, command_id, "phase_rerun", source, read_approval=approval(cfg))
    body["start_intent"]["rerun_phase"] = phase
    return body


def open_rerun(server):
    engine = engine_for(server, resume_dir=server.resume_dir(server.scan_request_data))
    server.open_phase_resume(engine)
    phase_gate.prepare(engine)
    engine._phase_authority_active = True
    engine._init_checkpoint()
    return engine


def test_rerun_sends_again_and_leaves_the_source_untouched(opened, server, output, reads):
    scan_id = finished_source(server, output)
    source_dir = output / scan_id
    before = _digests(source_dir)
    head = cp.load_checkpoint(source_dir)
    used = head.execution["budget_ref"]["used"]["target_requests"]
    assert reads == [TARGET] and used == 0  # 送信口を差し替えているので使用数は増えない
    # 通常の再開は、今までどおり完了した検査を断る。
    view = client(server).get(f"/api/v1/scans/{scan_id}/execution").json()["operator"]
    assert view["rerun_phases"] == ["prepare", "discover"]
    info = f"/api/v1/scans/{scan_id}/resume"
    assert client(server).get(info).json()["resumable"] is False
    assert client(server).get(info + "?rerun=1").json()["resumable"] is True
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1  # 見るだけでは始めない

    body = rerun_body(output, scan_id)
    accepted = post(server, body)
    assert accepted.status_code == 200, accepted.text
    assert server.resume_error(server.scan_request_data) is None  # serve の実行ループの確認
    engine = open_rerun(server)
    state = engine.phase_owner.execution_state
    assert state.source.scan_id == scan_id and state.phase == pc.Phase.DISCOVER
    assert not [w for w in state.work_refs if w.state == pc.WorkState.COMPLETE]
    assert engine.checkpoint.completed_units == set() and not engine.checkpoint.payload_fingerprints
    assert engine._user_skips == {tuple(SKIPPED)}
    assert state.budget_ref.limits == head.execution["budget_ref"]["limits"]
    assert state.budget_ref.used["work_steps"] == head.execution["budget_ref"]["used"]["work_steps"]
    assert asyncio.run(phase_depth.run(engine)) is True
    assert reads == [TARGET, TARGET]  # 完了の印では飛ばさない
    finish(server)

    replay = post(server, body)
    assert replay.status_code == 200 and replay.json()["receipt"]["command_id"] == "rerun-1"
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 2
    assert _digests(source_dir) == before


def test_rerun_does_not_resend_unknown_work_and_says_so(opened, server, output, reads):
    scan_id = finished_source(server, output, unknown=True)
    assert post(server, rerun_body(output, scan_id)).status_code == 200
    engine = open_rerun(server)
    assert asyncio.run(phase_depth.run(engine)) is True
    assert reads == [TARGET] and "phase_unknown_outcome_skipped" in engine.wave_errors


@pytest.mark.parametrize("phase", ["explore", "validate", "finalize"])
def test_later_phases_are_refused_before_anything_is_created(opened, server, output, reads, phase):
    scan_id = finished_source(server, output)
    refused = post(server, rerun_body(output, scan_id, phase))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "continuation_artifact_unavailable")
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


def test_exhausted_budget_is_refused_with_the_reason(opened, server, output, reads):
    limits = {"target_requests": 3, "active_seconds": 30, "work_steps": 1, "concurrency": 1}
    scan_id = finished_source(server, output, limits=limits)
    execution = cp.load_checkpoint(output / scan_id).execution
    assert execution["budget_ref"]["used"]["work_steps"] == 1
    refused = post(server, rerun_body(output, scan_id, limits=limits))
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "budget_exhausted")
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


def test_rerun_needs_the_read_approval(opened, server, output, reads):
    scan_id = finished_source(server, output)
    body = rerun_body(output, scan_id)
    del body["read_approval"]
    refused = post(server, body)
    assert (refused.status_code, refused.json()["reason_code"]) == (409, "read_approval_required")
    assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1


def test_a_running_source_is_refused(opened, server, output, reads):
    scan_id = interrupted_source(server, output, release=False)
    writer = server.phase_owner
    try:
        from wscan.phase_runtime import _ActiveWriterLease
        state = writer.identity
        lease = _ActiveWriterLease(output, state.lineage_id, state.owner_epoch + 1)
        assert lease.acquire()  # 別の書き手がいる
        try:
            refused = post(server, rerun_body(output, scan_id))
        finally:
            lease.release()
        assert (refused.status_code, refused.json()["reason_code"]) == (409, "lineage_active_conflict")
        assert not server.scan_request_event.is_set() and len(checkpoints(output)) == 1
    finally:
        server.release_phase_start()
