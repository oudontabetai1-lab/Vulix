"""Canonical phase runtime persistence, CAS, OS lock, crash recovery, receipts, and source ingress tests."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

from wscan import agent_harness, checkpoint as cp, output_masks, phase_contract as pc, scan_resume, url_scope
from wscan.phase_runtime import (
    HEAD_POINTER_SCHEMA_VERSION,
    LEGACY_AGENT_POINTER_SCHEMA_VERSION,
    LINEAGE_CONTROL_DIRNAME,
    PhaseRunOwner,
    _compute_state_digest,
    execution_state_from_dict,
    execution_state_to_dict,
    reconcile_lineage_head,
)
from wscan.test_values_runtime import ValueRuntime


def _spec(
    *,
    depth: pc.Depth = pc.Depth.FULL,
    start_phase: pc.Phase = pc.Phase.DISCOVER,
    end_phase: pc.Phase = pc.Phase.FINALIZE,
    boundaries: tuple[pc.BoundaryRule, ...] | None = None,
) -> pc.ExecutionSpec:
    if boundaries is None:
        boundaries = (
            pc.BoundaryRule(after=pc.Phase.PREPARE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.DISCOVER, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.EXPLORE, action=pc.BoundaryAction.AUTO),
            pc.BoundaryRule(after=pc.Phase.VALIDATE, action=pc.BoundaryAction.AUTO),
        )
    return pc.ExecutionSpec(
        schema_version=1,
        depth=depth,
        start_phase=start_phase,
        end_phase=end_phase,
        boundaries=boundaries,
    )


def _start_intent(command_id: str = "cmd-start-1", *, spec: pc.ExecutionSpec | None = None) -> pc.StartIntent:
    return pc.StartIntent(
        command_id=command_id,
        kind=pc.StartIntentKind.START,
        execution=spec or _spec(),
        source=None,
        rerun_phase=None,
        config=MappingProxyType({}),
    )


def _ref(state: pc.ExecutionState) -> pc.SourceRef:
    return pc.SourceRef(
        scan_id=state.identity.scan_id,
        run_id=state.identity.run_id,
        revision=state.revision,
        phase_visit_id=state.phase_visit_id,
    )


class _SimulatedCrash(RuntimeError):
    pass


def test_cas_revision_and_owner_epoch_fencing(tmp_path: Path):
    base = tmp_path / "output"
    owner, receipt = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_a",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss", "sqli"],
        intent=_start_intent("cmd-start-cas"),
        lineage_id="lin-cas-1",
    )
    assert owner is not None
    assert isinstance(receipt, pc.CommandReceipt)
    assert owner.revision == 1

    # Stale expected_revision rejects without mutating persisted state.
    stale_cmd = pc.ControlCommand(
        command_id="cmd-pause-stale",
        identity=owner.identity,
        expected_revision=99,
        kind=pc.ControlCommandKind.PAUSE,
    )
    rej, st = owner.apply_command(stale_cmd)
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "stale_revision"
    assert st.revision == 1

    # Stale owner_epoch rejects with identity_mismatch.
    wrong_epoch_facts = pc.GuardFacts(current_owner_epoch=owner.owner_epoch + 1)
    pause_cmd = pc.ControlCommand(
        command_id="cmd-pause-1",
        identity=owner.identity,
        expected_revision=1,
        kind=pc.ControlCommandKind.PAUSE,
    )
    rej2, st2 = owner.apply_command(pause_cmd, guard_facts=wrong_epoch_facts)
    assert isinstance(rej2, pc.Rejection)
    assert rej2.reason_code == "identity_mismatch"
    assert st2.revision == 1

    # Valid expected_revision + owner_epoch advances revision atomically in checkpoint + head pointer.
    rec, st3 = owner.apply_command(pause_cmd)
    assert isinstance(rec, pc.CommandReceipt)
    assert rec.state == pc.ReceiptState.APPLIED
    assert st3.revision == 2
    assert st3.admission_closed is True

    # Verify head pointer has ONLY minimal pointer metadata (no copied budget/work/findings/ledger).
    head_path = base / LINEAGE_CONTROL_DIRNAME / "lin-cas-1.head.json"
    head_data = json.loads(head_path.read_text(encoding="utf-8"))
    assert head_data["schema_version"] == HEAD_POINTER_SCHEMA_VERSION
    assert head_data["revision"] == 2
    for forbidden_key in ("budget_ref", "work_refs", "findings", "attempt_ledger", "phase_visits"):
        assert forbidden_key not in head_data
    owner.close()


def test_duplicate_receipt_lookup_runs_before_stale_revision_and_rejects_body_conflict(tmp_path: Path):
    base = tmp_path / "output"
    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_dup",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=_start_intent("cmd-start-dup"),
        lineage_id="lin-dup-1",
    )
    assert owner is not None

    pause_cmd = pc.ControlCommand(
        command_id="cmd-ctrl-1",
        identity=owner.identity,
        expected_revision=1,
        kind=pc.ControlCommandKind.PAUSE,
    )
    first_rec, st1 = owner.apply_command(pause_cmd)
    assert isinstance(first_rec, pc.CommandReceipt)
    assert st1.revision == 2

    # Advance revision to 3 via resume.
    resume_cmd = pc.ControlCommand(
        command_id="cmd-ctrl-2",
        identity=owner.identity,
        expected_revision=2,
        kind=pc.ControlCommandKind.RESUME,
    )
    rec2, st2 = owner.apply_command(resume_cmd)
    assert isinstance(rec2, pc.CommandReceipt)
    assert st2.revision == 3

    # Replay cmd-ctrl-1 with now-STALE expected_revision=1: MUST replay receipt, NOT reject stale_revision!
    replay_rec, st_replay = owner.apply_command(pause_cmd)
    assert isinstance(replay_rec, pc.CommandReceipt)
    assert replay_rec.command_id == first_rec.command_id
    assert replay_rec.applied_revision == 2
    assert st_replay.revision == 3

    # Same command_id with different semantic body MUST reject command_id_conflict (even when stale).
    conflict_cmd = pc.ControlCommand(
        command_id="cmd-ctrl-1",
        identity=owner.identity,
        expected_revision=1,
        kind=pc.ControlCommandKind.CANCEL,
    )
    conflict_rej, st_conf = owner.apply_command(conflict_cmd)
    assert isinstance(conflict_rej, pc.Rejection)
    assert conflict_rej.reason_code == "command_id_conflict"
    assert st_conf.revision == 3
    owner.close()


def test_crash_points_reconciliation_and_unreconciled_fail_closed(tmp_path: Path):
    base = tmp_path / "output"
    crash_stage = {"stage": ""}

    def hook(stage: str) -> None:
        if stage == crash_stage["stage"]:
            raise _SimulatedCrash(f"simulated crash at {stage}")

    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_crash",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=_start_intent("cmd-start-crash"),
        lineage_id="lin-crash-1",
        fault_hook=hook,
    )
    assert owner is not None

    # 1. Crash BEFORE snapshot: nothing mutates on disk or in memory.
    crash_stage["stage"] = "before_snapshot"
    with pytest.raises(_SimulatedCrash):
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-before-snap",
                identity=owner.identity,
                expected_revision=1,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
    assert owner.revision == 1
    head_before = json.loads((base / LINEAGE_CONTROL_DIRNAME / "lin-crash-1.head.json").read_text(encoding="utf-8"))
    assert head_before["revision"] == 1

    # 2. Crash AFTER snapshot BEFORE pointer: checkpoint has rev 2, head still has rev 1.
    crash_stage["stage"] = "after_snapshot_before_pointer"
    pause_cmd = pc.ControlCommand(
        command_id="cmd-after-snap",
        identity=owner.identity,
        expected_revision=1,
        kind=pc.ControlCommandKind.PAUSE,
    )
    with pytest.raises(_SimulatedCrash):
        owner.apply_command(pause_cmd)
    head_stale = json.loads((base / LINEAGE_CONTROL_DIRNAME / "lin-crash-1.head.json").read_text(encoding="utf-8"))
    assert head_stale["revision"] == 1
    cp_on_disk = cp.load_checkpoint(base / "scan_crash")
    assert cp_on_disk is not None and cp_on_disk.execution is not None
    assert cp_on_disk.execution["revision"] == 2

    # Reconciliation deterministically advances head to rev 2; client retry gets original receipt.
    crash_stage["stage"] = ""
    reconciled = reconcile_lineage_head(base, "lin-crash-1")
    assert reconciled.reconciled is True
    assert reconciled.head_state is not None
    assert reconciled.head_state.revision == 2

    retry_rec, st_after = owner.apply_command(pause_cmd)
    assert isinstance(retry_rec, pc.CommandReceipt)
    assert retry_rec.applied_revision == 2
    assert st_after.revision == 2

    # 3. Crash AFTER pointer BEFORE ACK: retry returns receipt without duplicating revision.
    crash_stage["stage"] = "after_pointer_before_ack"
    resume_cmd = pc.ControlCommand(
        command_id="cmd-after-ptr",
        identity=owner.identity,
        expected_revision=2,
        kind=pc.ControlCommandKind.RESUME,
    )
    with pytest.raises(_SimulatedCrash):
        owner.apply_command(resume_cmd)
    crash_stage["stage"] = ""
    ack_retry, st_ack = owner.apply_command(resume_cmd)
    assert isinstance(ack_retry, pc.CommandReceipt)
    assert ack_retry.applied_revision == 3
    assert st_ack.revision == 3
    owner.close()

    # 4. Corrupt digest in head pointer fails closed (never falls back to older checkpoint).
    head_path = base / LINEAGE_CONTROL_DIRNAME / "lin-crash-1.head.json"
    ptr = json.loads(head_path.read_text(encoding="utf-8"))
    ptr["digest"] = "0" * 64
    head_path.write_text(json.dumps(ptr), encoding="utf-8")
    bad = reconcile_lineage_head(base, "lin-crash-1")
    assert bad.reconciled is False
    assert bad.unreconciled_reason == "head_digest_mismatch"

    # Restore valid digest, then introduce competing/forked continuation successors -> fail closed.
    cp_latest = cp.load_checkpoint(base / "scan_crash")
    assert cp_latest is not None and cp_latest.execution is not None
    ptr["digest"] = _compute_state_digest(cp_latest.execution)
    head_path.write_text(json.dumps(ptr), encoding="utf-8")
    assert reconcile_lineage_head(base, "lin-crash-1").reconciled is True

    prev_ref = {
        "scan_id": "scan_crash",
        "run_id": owner.identity.run_id,
        "revision": 3,
        "phase_visit_id": owner.execution_state.phase_visit_id,
    }
    for fork_name in ("scan_fork_1", "scan_fork_2"):
        fdir = base / fork_name
        fdir.mkdir(parents=True)
        fork_exec = execution_state_to_dict(owner.execution_state)
        fork_exec["identity"]["scan_id"] = fork_name
        fork_exec["identity"]["run_id"] = f"run-{fork_name}"
        fork_exec["identity"]["owner_epoch"] = 2
        fork_exec["revision"] = 1
        fork_exec["previous_commit"] = prev_ref
        fork_cp = cp.CheckpointState(target_url="http://127.0.0.1:9000/app", checks=["xss"], execution=fork_exec)
        cp.save_checkpoint(fdir, fork_cp)

    fork_res = reconcile_lineage_head(base, "lin-crash-1")
    assert fork_res.reconciled is False
    assert fork_res.unreconciled_reason == "conflicting_successors"
    assert len(fork_res.conflicting_heads) == 2


def test_cross_process_os_lock_rejects_active_writer_conflict(tmp_path: Path):
    base = tmp_path / "output"
    owner_a, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_lock_a",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=_start_intent("cmd-start-lock"),
        lineage_id="lin-lock-1",
    )
    assert owner_a is not None
    # Pause cleanly so the source itself is resumable; the OS lock alone blocks continuation.
    rec_p, _ = owner_a.apply_command(
        pc.ControlCommand(
            command_id="cmd-lock-pause",
            identity=owner_a.identity,
            expected_revision=owner_a.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec_p, pc.CommandReceipt)
    owner_a.close()

    # Hold the OS writer flock from an independent child process.
    lock_file = base / LINEAGE_CONTROL_DIRNAME / "lin-lock-1.writer.lock"
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, sys, time; "
                f"f = open({str(lock_file)!r}, 'r+'); "
                "fcntl.flock(f.fileno(), fcntl.LOCK_EX); "
                "print('LOCKED', flush=True); "
                "sys.stdin.read()"
            ),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "LOCKED"
        resume_intent = pc.StartIntent(
            command_id="cmd-resume-while-locked",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=_ref(owner_a.execution_state),
            rerun_phase=None,
            config=MappingProxyType({}),
        )
        new_owner, rej = PhaseRunOwner.open_continuation(
            output_base=base,
            source_dir=base / "scan_lock_a",
            new_scan_dir=base / "scan_lock_b",
            target_url="http://127.0.0.1:9000/app",
            checks=["xss"],
            intent=resume_intent,
        )
        assert new_owner is None
        assert isinstance(rej, pc.Rejection)
        assert rej.reason_code == "lineage_active_conflict"
    finally:
        if holder.stdin:
            holder.stdin.close()
        holder.wait(timeout=5)


def test_phase_d01_stale_ancestor_rejected_on_resume_and_rerun_inherits_latest_head_once(tmp_path: Path):
    base = tmp_path / "output"
    target = "http://127.0.0.1:9000/app"

    # A40: initial scan consumes 40 requests, records work w1 complete.
    owner_a, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_A",
        target_url=target,
        checks=["xss", "sqli"],
        intent=_start_intent("cmd-a-start"),
        lineage_id="lin-d01",
        budget_limits={"target_requests": 100, "active_seconds": 3600, "work_steps": 100},
    )
    assert owner_a is not None
    w1 = owner_a.make_work_ref("work-1")
    assert owner_a.admit_action(w1).allowed is True
    assert owner_a.settle_action("work-1", outcome=pc.WorkState.COMPLETE).real
    # Commit budget=40 on A.
    owner_a.execution_state = owner_a.execution_state.__class__(
        **{
            **{f: getattr(owner_a.execution_state, f) for f in owner_a.execution_state.__dataclass_fields__},
            "budget_ref": pc.BudgetSnapshot(
                limits=MappingProxyType({"target_requests": 100, "active_seconds": 3600, "work_steps": 100}),
                used=MappingProxyType({"target_requests": 40, "active_seconds": 40, "work_steps": 10}),
                reserved=MappingProxyType({"target_requests": 0, "active_seconds": 0, "work_steps": 0}),
                exhausted_dimensions=(),
                as_of_revision=owner_a.revision,
            ),
        }
    )
    owner_a.sync_checkpoint_fields()
    rec_pa, _ = owner_a.apply_command(
        pc.ControlCommand(
            command_id="cmd-a-pause",
            identity=owner_a.identity,
            expected_revision=owner_a.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec_pa, pc.CommandReceipt)
    ref_a40 = _ref(owner_a.execution_state)
    owner_a.close()

    # B80: continuation from A40 advances budget to 80 and leaves work-2 as UNKNOWN.
    owner_b, rec_b = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_A",
        new_scan_dir=base / "scan_B",
        target_url=target,
        checks=["xss", "sqli"],
        intent=pc.StartIntent(
            command_id="cmd-b-resume",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=ref_a40,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
    )
    assert owner_b is not None and isinstance(rec_b, pc.CommandReceipt)
    w2 = owner_b.make_work_ref("work-2")
    assert owner_b.admit_action(w2).allowed is True
    assert owner_b.settle_action("work-2", outcome=pc.WorkState.UNKNOWN, reason_code="crash_after_send")
    owner_b.execution_state = owner_b.execution_state.__class__(
        **{
            **{f: getattr(owner_b.execution_state, f) for f in owner_b.execution_state.__dataclass_fields__},
            "budget_ref": pc.BudgetSnapshot(
                limits=MappingProxyType({"target_requests": 100, "active_seconds": 3600, "work_steps": 100}),
                used=MappingProxyType({"target_requests": 80, "active_seconds": 80, "work_steps": 20}),
                reserved=MappingProxyType({"target_requests": 0, "active_seconds": 0, "work_steps": 0}),
                exhausted_dimensions=(),
                as_of_revision=owner_b.revision,
            ),
        }
    )
    owner_b.sync_checkpoint_fields()
    rec_pb, _ = owner_b.apply_command(
        pc.ControlCommand(
            command_id="cmd-b-pause",
            identity=owner_b.identity,
            expected_revision=owner_b.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec_pb, pc.CommandReceipt)
    ref_b80 = _ref(owner_b.execution_state)
    owner_b.close()

    # Ordinary checkpoint_resume targeting stale ancestor A40 MUST reject stale_executable_source.
    stale_owner, stale_rej = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_A",
        new_scan_dir=base / "scan_C_bad",
        target_url=target,
        checks=["xss", "sqli"],
        intent=pc.StartIntent(
            command_id="cmd-c-stale-resume",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=ref_a40,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
    )
    assert stale_owner is None
    assert isinstance(stale_rej, pc.Rejection)
    assert stale_rej.reason_code == "stale_executable_source"

    # Explicit phase_rerun citing older evidence A40 MUST succeed and inherit B80 budget=80 + unknown work-2 ONCE.
    rerun_owner, rerun_rec = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_A",
        new_scan_dir=base / "scan_C_rerun",
        target_url=target,
        checks=["xss", "sqli"],
        intent=pc.StartIntent(
            command_id="cmd-c-rerun",
            kind=pc.StartIntentKind.PHASE_RERUN,
            execution=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.DISCOVER),
            source=ref_a40,
            rerun_phase=pc.Phase.DISCOVER,
            config=MappingProxyType({}),
        ),
    )
    assert rerun_owner is not None and isinstance(rerun_rec, pc.CommandReceipt)
    assert rerun_owner.execution_state.source == ref_a40
    assert rerun_owner.execution_state.inherited_head == ref_b80
    assert rerun_owner.execution_state.previous_commit == ref_b80
    assert rerun_owner.execution_state.budget_ref.used["target_requests"] == 80
    # Auto-replay of unknown work-2 is blocked on C!
    blocked_decision = rerun_owner.admit_action(rerun_owner.make_work_ref("work-2"))
    assert blocked_decision.allowed is False
    assert blocked_decision.reason_code == "unknown_outcome_blocks_auto_replay"
    rerun_owner.close()


def test_phase_d02_done_keeps_ordinary_409_while_allowing_explicit_phase_rerun(tmp_path: Path):
    base = tmp_path / "output"
    target = "http://127.0.0.1:9000/app"

    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_done",
        target_url=target,
        checks=["xss"],
        intent=_start_intent("cmd-done-start", spec=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.FINALIZE)),
        lineage_id="lin-d02",
    )
    assert owner is not None
    # Transition Discover -> Finalize -> Completed (terminal done).
    rec_close, st_fin = owner.apply_command(
        pc.CloseToFinalizeCommand(
            command_id="cmd-to-finalize",
            identity=owner.identity,
            expected_revision=1,
            phase_visit_id=owner.execution_state.phase_visit_id,
            exit_outcome=pc.PhaseVisitOutcome.COMPLETED,
            reason_code="discover_done",
            next_visit_id="visit-fin-1",
            exit_transition_id="tr-exit-d1",
            enter_transition_id="tr-enter-f1",
        )
    )
    assert isinstance(rec_close, pc.CommandReceipt)
    rec_comp, st_done = owner.apply_command(
        pc.CompleteFinalizeCommand(
            command_id="cmd-complete",
            identity=owner.identity,
            expected_revision=st_fin.revision,
            phase_visit_id="visit-fin-1",
            exit_transition_id="tr-exit-f1",
            terminal_status=pc.Status.COMPLETED,
            reason_code="all_required_done",
        ),
        guard_facts=pc.GuardFacts(
            current_owner_epoch=owner.owner_epoch,
            local_save_succeeded=True,
            has_required_gaps=False,
            full_coverage_satisfied=True,
        ),
    )
    assert isinstance(rec_comp, pc.CommandReceipt)
    assert st_done.status == pc.Status.COMPLETED
    (base / "scan_done" / "evidence.json").write_text(
        json.dumps({"status": "done", "target": target, "findings": []}),
        encoding="utf-8",
    )
    done_ref = _ref(st_done)
    owner.close()

    # 1. Existing ordinary scan_resume.blocked_reason MUST still return 409 on done!
    blocked = scan_resume.blocked_reason(base / "scan_done", "done", {})
    assert blocked is not None and blocked[0] == 409

    # 2. phase_source_ingress_check rejects ordinary checkpoint_resume on done with 409.
    res_ord, err_ord = scan_resume.phase_source_ingress_check(
        base / "scan_done",
        pc.StartIntent(
            command_id="cmd-ord-resume-done",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=done_ref,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
        output_base=base,
        target_url=target,
        checks=["xss"],
    )
    assert res_ord is None
    assert err_ord is not None and err_ord[0] == 409 and err_ord[1] == "terminal_source_not_resumable"

    # 3. Explicit phase_rerun on compatible done succeeds and opens a fresh visit!
    rerun_intent = pc.StartIntent(
        command_id="cmd-rerun-done",
        kind=pc.StartIntentKind.PHASE_RERUN,
        execution=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.DISCOVER),
        source=done_ref,
        rerun_phase=pc.Phase.DISCOVER,
        config=MappingProxyType({}),
    )
    res_rerun, err_rerun = scan_resume.phase_source_ingress_check(
        base / "scan_done",
        rerun_intent,
        output_base=base,
        target_url=target,
        checks=["xss"],
    )
    assert err_rerun is None and res_rerun is not None
    owner2, rec2 = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_done",
        new_scan_dir=base / "scan_done_rerun",
        target_url=target,
        checks=["xss"],
        intent=rerun_intent,
    )
    assert owner2 is not None and isinstance(rec2, pc.CommandReceipt)
    assert owner2.execution_state.phase == pc.Phase.DISCOVER
    assert owner2.execution_state.phase_visit_id != done_ref.phase_visit_id
    owner2.close()


def test_phase_d03_multi_visit_history_roundtrip_d1_e1_d2_finalize_d3(tmp_path: Path):
    base = tmp_path / "output"
    target = "http://127.0.0.1:9000/app"

    # D1 -> E1 -> D2 (partial via interruption) -> Finalize -> D3 (phase_rerun).
    owner1, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_d03_1",
        target_url=target,
        checks=["xss"],
        intent=_start_intent("cmd-d03-start", spec=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.FINALIZE)),
        lineage_id="lin-d03",
    )
    assert owner1 is not None
    d1_id = owner1.execution_state.phase_visit_id

    # D1 -> E1
    r1, st = owner1.apply_command(
        pc.BoundaryReachedCommand(
            command_id="cmd-d1-to-e1",
            identity=owner1.identity,
            expected_revision=st_rev if (st_rev := owner1.revision) else 1,
            phase_visit_id=d1_id,
            target_phase=pc.Phase.EXPLORE,
            visit_outcome=pc.PhaseVisitOutcome.COMPLETED,
            reason_code="discover_complete",
            next_visit_id="visit-e1",
            exit_transition_id="tr-exit-d1",
            enter_transition_id="tr-enter-e1",
        ),
        guard_facts=pc.GuardFacts(current_owner_epoch=owner1.owner_epoch, preapproved_for_auto=True, visit_work_count=1),
    )
    assert isinstance(r1, pc.CommandReceipt) and st.phase == pc.Phase.EXPLORE

    # E1 -> D2 (revisit Discover)
    r2, st = owner1.apply_command(
        pc.BoundaryReachedCommand(
            command_id="cmd-e1-to-d2",
            identity=owner1.identity,
            expected_revision=st.revision,
            phase_visit_id="visit-e1",
            target_phase=pc.Phase.DISCOVER,
            visit_outcome=pc.PhaseVisitOutcome.COMPLETED,
            reason_code="revisit_discover",
            next_visit_id="visit-d2",
            exit_transition_id="tr-exit-e1",
            enter_transition_id="tr-enter-d2",
        ),
        guard_facts=pc.GuardFacts(
            current_owner_epoch=owner1.owner_epoch,
            preapproved_for_auto=True,
            revisit_budget_available=True,
            visit_work_count=1,
        ),
    )
    assert isinstance(r2, pc.CommandReceipt) and st.phase == pc.Phase.DISCOVER

    # D2 exits partial -> Finalize -> CompletedPartial
    r3, st = owner1.apply_command(
        pc.CloseToFinalizeCommand(
            command_id="cmd-d2-partial-fin",
            identity=owner1.identity,
            expected_revision=st.revision,
            phase_visit_id="visit-d2",
            exit_outcome=pc.PhaseVisitOutcome.PARTIAL,
            reason_code="budget_limit_reached",
            next_visit_id="visit-fin",
            exit_transition_id="tr-exit-d2",
            enter_transition_id="tr-enter-fin",
        )
    )
    assert isinstance(r3, pc.CommandReceipt) and st.phase == pc.Phase.FINALIZE
    r4, st = owner1.apply_command(
        pc.CompleteFinalizeCommand(
            command_id="cmd-fin-partial",
            identity=owner1.identity,
            expected_revision=st.revision,
            phase_visit_id="visit-fin",
            exit_transition_id="tr-exit-fin",
            terminal_status=pc.Status.PARTIAL,
            reason_code="partial_gaps",
        ),
        guard_facts=pc.GuardFacts(current_owner_epoch=owner1.owner_epoch, local_save_succeeded=True, has_required_gaps=True),
    )
    assert isinstance(r4, pc.CommandReceipt) and st.status == pc.Status.PARTIAL
    ref1 = _ref(st)
    owner1.close()

    # D3 via explicit phase_rerun.
    owner2, rec_d3 = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_d03_1",
        new_scan_dir=base / "scan_d03_2",
        target_url=target,
        checks=["xss"],
        intent=pc.StartIntent(
            command_id="cmd-d3-rerun",
            kind=pc.StartIntentKind.PHASE_RERUN,
            execution=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.DISCOVER),
            source=ref1,
            rerun_phase=pc.Phase.DISCOVER,
            config=MappingProxyType({}),
        ),
    )
    assert owner2 is not None and isinstance(rec_d3, pc.CommandReceipt)
    # Round-trip from disk and validate canonical phase history!
    loaded_cp = cp.load_checkpoint(base / "scan_d03_2")
    assert loaded_cp is not None and loaded_cp.execution is not None
    restored_state = execution_state_from_dict(loaded_cp.execution)
    summary = pc.validate_phase_history(restored_state)
    assert isinstance(summary, pc.PhaseHistorySummary)
    assert summary.provenance == pc.HistoryProvenance.CANONICAL
    assert len(summary.visits_by_phase[pc.Phase.DISCOVER]) == 3  # D1, D2, D3
    assert len(summary.visits_by_phase[pc.Phase.EXPLORE]) == 1   # E1
    assert len(summary.visits_by_phase[pc.Phase.FINALIZE]) == 1  # Finalize
    owner2.close()


def test_legacy_agent_state_pointer_fails_closed_and_no_secrets_in_metadata(tmp_path: Path, monkeypatch):
    base = tmp_path / "output"
    secret_env = "WSCAN_TV_PHASE_SECRET_99"
    secret_val = "SuperSecretPhaseValue_XYZ789"
    monkeypatch.setenv(secret_env, secret_val)

    tv_cfg = {
        "defaults": {"hint.address": "123 Example St"},
        "profiles": [],
        "rules": [
            {
                "id": "rule-env-pass",
                "enabled": True,
                "match": {"field": {"mode": "exact", "value": "password"}},
                "value": {"generator": "env", "name": secret_env},
            }
        ],
    }
    tv_runtime = ValueRuntime(tv_cfg)
    tv_runtime.register_secrets()

    with output_masks.scope(output_masks.config_urls(targets=[f"http://user:{secret_val}@127.0.0.1:9000/app"])), url_scope.secret_scope():
        url_scope.register_secret_values([("test_value", secret_val)])
        owner, _ = PhaseRunOwner.start_new(
            output_base=base,
            scan_dir=base / "scan_agent_sec",
            target_url="http://127.0.0.1:9000/app",
            checks=["xss"],
            intent=_start_intent("cmd-agent-sec"),
            mode=pc.Mode.AGENT,
            lineage_id="lin-agent-sec",
            test_value_runtime=tv_runtime,
            adapter_state={
                "agent": {
                    "consumed_steps": 3,
                    "password": secret_val,
                    "note": f"saw {secret_val}",
                }
            },
        )
        assert owner is not None
        rec_p_ag, _ = owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-agent-pause",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        assert isinstance(rec_p_ag, pc.CommandReceipt)
        owner.close()

    # Verify zero secret leakage in checkpoint.json, head pointer, and legacy agent_state.json pointer.
    for path in (
        base / "scan_agent_sec" / "checkpoint.json",
        base / "scan_agent_sec" / "agent_state.json",
        base / LINEAGE_CONTROL_DIRNAME / "lin-agent-sec.head.json",
    ):
        raw_text = path.read_text(encoding="utf-8")
        assert secret_val not in raw_text, f"secret leaked into {path.name}"

    # Verify agent_state.json pointer has schema_version=2 and legacy AgentHarness refuses to resume it.
    ptr = json.loads((base / "scan_agent_sec" / "agent_state.json").read_text(encoding="utf-8"))
    assert ptr["schema_version"] == LEGACY_AGENT_POINTER_SCHEMA_VERSION
    assert ptr["delegated_to"] == cp.CHECKPOINT_FILENAME

    spec = agent_harness.AgentRunSpec(
        target_url="http://127.0.0.1:9000/app",
        mode="agent",
        provider="claude",
        model="test",
        checks=("xss",),
        max_steps=10,
        target_urls=("http://127.0.0.1:9000/app",),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
    )
    with pytest.raises(ValueError, match="unsupported agent checkpoint schema"):
        agent_harness.AgentHarness(base / "scan_agent_sec", spec, resume=True)

    # Verify frozen V1 test_values snapshot survives continuation without late saved-settings reload.
    cp_before = cp.load_checkpoint(base / "scan_agent_sec")
    assert cp_before is not None and cp_before.test_values is not None
    seed_before = cp_before.test_values.get("seed")
    owner2, rec2 = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_agent_sec",
        new_scan_dir=base / "scan_agent_sec_cont",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=pc.StartIntent(
            command_id="cmd-agent-cont",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=_ref(owner.execution_state),
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
        mode=pc.Mode.AGENT,
    )
    assert owner2 is not None and isinstance(rec2, pc.CommandReceipt)
    cp_after = cp.load_checkpoint(base / "scan_agent_sec_cont")
    assert cp_after is not None and cp_after.test_values is not None
    assert cp_after.test_values.get("seed") == seed_before
    owner2.close()


def test_r1_non_posix_lock_backend_fails_closed_across_processes_and_msvcrt_contract(tmp_path: Path, monkeypatch):
    import errno as _errno
    from types import SimpleNamespace
    import wscan.phase_runtime as pr

    base = tmp_path / "output"
    base.mkdir(parents=True, exist_ok=True)

    # 1. Multiprocess fail-closed test: when both fcntl and msvcrt are unavailable,
    # neither process can acquire a writer lease or commit lock (no silent unlock fallback!).
    probe_code = (
        "from pathlib import Path; import wscan.phase_runtime as pr\n"
        "pr.fcntl = None; pr.msvcrt = None\n"
        f"base = Path({str(base)!r})\n"
        "results = []\n"
        "for name, fn in [\n"
        "    ('lease', lambda: pr._ActiveWriterLease(base, 'lin-no-os-lock', 1).acquire()),\n"
        "    ('commit', lambda: pr._lineage_commit_lock(base, 'lin-no-os-lock').__enter__()),\n"
        "    ('check', lambda: pr._ActiveWriterLease.is_locked_elsewhere(base, 'lin-no-os-lock')),\n"
        "]:\n"
        "    try:\n"
        "        r = fn()\n"
        "        results.append(f'{name}:UNEXPECTED:{r}')\n"
        "    except pr.PhaseStorageError as exc:\n"
        "        results.append(f'{name}:FAIL_CLOSED:{exc}')\n"
        "print('|'.join(results))\n"
    )
    out_p1 = subprocess.check_output([sys.executable, "-c", probe_code], text=True).strip()
    out_p2 = subprocess.check_output([sys.executable, "-c", probe_code], text=True).strip()
    for out in (out_p1, out_p2):
        assert "lease:FAIL_CLOSED:interprocess_lock_unsupported" in out
        assert "commit:FAIL_CLOSED:interprocess_lock_unsupported" in out
        assert "check:FAIL_CLOSED:interprocess_lock_unsupported" in out

    # 2. Windows msvcrt backend contract (LK_NBLCK / LK_LOCK / LK_UNLCK + EACCES contention).
    held_inodes: set[tuple[int, int]] = set()
    calls: list[tuple[int, int]] = []

    class _FakeMsvcrt:
        LK_UNLCK = 0
        LK_LOCK = 1
        LK_NBLCK = 2

        @staticmethod
        def locking(fd: int, mode: int, nbytes: int) -> None:
            st = os.fstat(fd)
            key = (st.st_dev, st.st_ino)
            calls.append((mode, nbytes))
            if mode == _FakeMsvcrt.LK_UNLCK:
                held_inodes.discard(key)
                return
            if key in held_inodes:
                raise OSError(_errno.EACCES, "Permission denied")
            held_inodes.add(key)

    monkeypatch.setattr(pr, "fcntl", None)
    monkeypatch.setattr(pr, "msvcrt", _FakeMsvcrt)

    lease1 = pr._ActiveWriterLease(base, "lin-win-1", 1)
    assert lease1.acquire() is True
    assert pr._ActiveWriterLease.is_locked_elsewhere(base, "lin-win-1", allow_epoch=2) is True
    # Simulate another process (bypass local in-process cache) contending on the same inode via msvcrt.
    saved_local = dict(pr._ActiveWriterLease._local_leases)
    pr._ActiveWriterLease._local_leases.clear()
    try:
        lease2 = pr._ActiveWriterLease(base, "lin-win-1", 2)
        assert lease2.acquire() is False
        assert pr._ActiveWriterLease.is_locked_elsewhere(base, "lin-win-1") is True
    finally:
        pr._ActiveWriterLease._local_leases.update(saved_local)
    lease1.release()
    assert pr._ActiveWriterLease.is_locked_elsewhere(base, "lin-win-1") is False
    assert any(mode == _FakeMsvcrt.LK_NBLCK and n == 1 for mode, n in calls)
    assert any(mode == _FakeMsvcrt.LK_UNLCK and n == 1 for mode, n in calls)


def test_r2_concurrent_continuation_revalidates_eligibility_under_lock_deterministic_barrier(tmp_path: Path):
    import threading

    base = tmp_path / "output"
    target = "http://127.0.0.1:9000/app"

    # Prepare paused source A with budget used = 40.
    owner_a, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_r2_A",
        target_url=target,
        checks=["xss"],
        intent=_start_intent("cmd-r2-start"),
        lineage_id="lin-r2",
        budget_limits={"target_requests": 100, "active_seconds": 3600, "work_steps": 100},
    )
    assert owner_a is not None
    owner_a.execution_state = owner_a.execution_state.__class__(
        **{
            **{f: getattr(owner_a.execution_state, f) for f in owner_a.execution_state.__dataclass_fields__},
            "budget_ref": pc.BudgetSnapshot(
                limits=MappingProxyType({"target_requests": 100, "active_seconds": 3600, "work_steps": 100}),
                used=MappingProxyType({"target_requests": 40, "active_seconds": 40, "work_steps": 10}),
                reserved=MappingProxyType({"target_requests": 0, "active_seconds": 0, "work_steps": 0}),
                exhausted_dimensions=(),
                as_of_revision=owner_a.revision,
            ),
        }
    )
    owner_a.sync_checkpoint_fields()
    rec_pa, _ = owner_a.apply_command(
        pc.ControlCommand(
            command_id="cmd-r2-pause-a",
            identity=owner_a.identity,
            expected_revision=owner_a.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec_pa, pc.CommandReceipt)
    ref_a = _ref(owner_a.execution_state)
    owner_a.close()

    # Deterministic two-thread barrier:
    # T1 passes preliminary source read on A(40) and pauses BEFORE acquiring _lineage_commit_lock.
    # T2 advances lineage from A(40) -> B(80), pauses, and releases writer lease.
    # T1 resumes and MUST revalidate under lock -> REJECTED stale_executable_source (no C committed, no budget regression!).
    t1_ready = threading.Event()
    t2_done = threading.Event()
    t1_result: dict[str, object] = {}

    def t1_hook(stage: str) -> None:
        if stage == "before_continuation_lock":
            t1_ready.set()
            assert t2_done.wait(timeout=10), "barrier timeout waiting for T2"

    def run_t1() -> None:
        o, r = PhaseRunOwner.open_continuation(
            output_base=base,
            source_dir=base / "scan_r2_A",
            new_scan_dir=base / "scan_r2_C_stale",
            target_url=target,
            checks=["xss"],
            intent=pc.StartIntent(
                command_id="cmd-r2-t1-resume",
                kind=pc.StartIntentKind.CHECKPOINT_RESUME,
                execution=_spec(),
                source=ref_a,
                rerun_phase=None,
                config=MappingProxyType({}),
            ),
            fault_hook=t1_hook,
        )
        t1_result["owner"] = o
        t1_result["receipt"] = r

    t1 = threading.Thread(target=run_t1)
    t1.start()
    assert t1_ready.wait(timeout=10), "barrier timeout waiting for T1"

    # T2 commits B with budget 80 and pauses.
    owner_b, rec_b = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_r2_A",
        new_scan_dir=base / "scan_r2_B",
        target_url=target,
        checks=["xss"],
        intent=pc.StartIntent(
            command_id="cmd-r2-t2-resume",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=ref_a,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
    )
    assert owner_b is not None and isinstance(rec_b, pc.CommandReceipt)
    owner_b.execution_state = owner_b.execution_state.__class__(
        **{
            **{f: getattr(owner_b.execution_state, f) for f in owner_b.execution_state.__dataclass_fields__},
            "budget_ref": pc.BudgetSnapshot(
                limits=MappingProxyType({"target_requests": 100, "active_seconds": 3600, "work_steps": 100}),
                used=MappingProxyType({"target_requests": 80, "active_seconds": 80, "work_steps": 20}),
                reserved=MappingProxyType({"target_requests": 0, "active_seconds": 0, "work_steps": 0}),
                exhausted_dimensions=(),
                as_of_revision=owner_b.revision,
            ),
        }
    )
    owner_b.sync_checkpoint_fields()
    rec_pb, _ = owner_b.apply_command(
        pc.ControlCommand(
            command_id="cmd-r2-pause-b",
            identity=owner_b.identity,
            expected_revision=owner_b.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rec_pb, pc.CommandReceipt)
    ref_b80 = _ref(owner_b.execution_state)
    owner_b.close()

    t2_done.set()
    t1.join(timeout=10)
    assert not t1.is_alive()

    assert t1_result["owner"] is None
    assert isinstance(t1_result["receipt"], pc.Rejection)
    assert t1_result["receipt"].reason_code == "stale_executable_source"
    assert not (base / "scan_r2_C_stale" / "checkpoint.json").exists()
    head_after = reconcile_lineage_head(base, "lin-r2")
    assert head_after.reconciled is True and head_after.head_state is not None
    assert head_after.head_state.identity.scan_id == "scan_r2_B"
    assert head_after.head_state.budget_ref.used["target_requests"] == 80

    # Now verify explicit PHASE_RERUN from the verified ancestor B interleaved with
    # a concurrent head advance inherits locked latest head B2(95), not older evidence.
    t3_ready = threading.Event()
    t4_done = threading.Event()
    t3_result: dict[str, object] = {}

    def t3_hook(stage: str) -> None:
        if stage == "before_continuation_lock":
            t3_ready.set()
            assert t4_done.wait(timeout=10), "barrier timeout waiting for T4"

    def run_t3() -> None:
        o, r = PhaseRunOwner.open_continuation(
            output_base=base,
            source_dir=base / "scan_r2_B",
            new_scan_dir=base / "scan_r2_D_rerun",
            target_url=target,
            checks=["xss"],
            intent=pc.StartIntent(
                command_id="cmd-r2-t3-rerun",
                kind=pc.StartIntentKind.PHASE_RERUN,
                execution=_spec(start_phase=pc.Phase.DISCOVER, end_phase=pc.Phase.DISCOVER),
                source=ref_b80,
                rerun_phase=pc.Phase.DISCOVER,
                config=MappingProxyType({}),
            ),
            fault_hook=t3_hook,
        )
        t3_result["owner"] = o
        t3_result["receipt"] = r

    t3 = threading.Thread(target=run_t3)
    t3.start()
    assert t3_ready.wait(timeout=10)

    # T4 advances B -> B2 with budget 95 before T3 acquires the lock.
    owner_b2, _ = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_r2_B",
        new_scan_dir=base / "scan_r2_B2",
        target_url=target,
        checks=["xss"],
        intent=pc.StartIntent(
            command_id="cmd-r2-t4-resume",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=ref_b80,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
    )
    assert owner_b2 is not None
    owner_b2.execution_state = owner_b2.execution_state.__class__(
        **{
            **{f: getattr(owner_b2.execution_state, f) for f in owner_b2.execution_state.__dataclass_fields__},
            "budget_ref": pc.BudgetSnapshot(
                limits=MappingProxyType({"target_requests": 100, "active_seconds": 3600, "work_steps": 100}),
                used=MappingProxyType({"target_requests": 95, "active_seconds": 95, "work_steps": 25}),
                reserved=MappingProxyType({"target_requests": 0, "active_seconds": 0, "work_steps": 0}),
                exhausted_dimensions=(),
                as_of_revision=owner_b2.revision,
            ),
        }
    )
    owner_b2.sync_checkpoint_fields()
    owner_b2.apply_command(
        pc.ControlCommand(
            command_id="cmd-r2-pause-b2",
            identity=owner_b2.identity,
            expected_revision=owner_b2.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    ref_b2_95 = _ref(owner_b2.execution_state)
    owner_b2.close()

    t4_done.set()
    t3.join(timeout=10)
    assert not t3.is_alive()

    rerun_owner = t3_result["owner"]
    assert isinstance(rerun_owner, PhaseRunOwner)
    assert isinstance(t3_result["receipt"], pc.CommandReceipt)
    assert rerun_owner.execution_state.inherited_head == ref_b2_95
    assert rerun_owner.execution_state.previous_commit == ref_b2_95
    assert rerun_owner.execution_state.budget_ref.used["target_requests"] == 95
    rerun_owner.close()


def test_apply_command_retry_syncs_fence_rejects_disk_regression_and_preserves_identity_mismatch(tmp_path: Path):
    """apply_command syncs fence on higher disk revision, rejects disk regression, and maps identity_mismatch."""
    from dataclasses import replace as dc_replace
    from wscan.intervention import ScanController
    from wscan.phase_runtime import _lineage_head_path

    base = tmp_path / "output"
    target = "http://127.0.0.1:9000/app"
    fault_armed = {"stage": ""}

    def hook(stage: str) -> None:
        if fault_armed["stage"] and stage == fault_armed["stage"]:
            raise _SimulatedCrash(f"fault at {stage}")

    ctrl = ScanController()
    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_cmd_sync",
        target_url=target,
        checks=["xss"],
        intent=_start_intent("cmd-sync-start"),
        lineage_id="lin-cmd-sync",
        fault_hook=hook,
        controller=ctrl,
    )
    assert owner is not None

    # 1. after_snapshot_before_pointer + reconcile -> retry apply_command syncs state AND installs controller fence.
    pause_cmd = pc.ControlCommand(
        command_id="cmd-sync-pause",
        identity=owner.identity,
        expected_revision=1,
        kind=pc.ControlCommandKind.PAUSE,
    )
    fault_armed["stage"] = "after_snapshot_before_pointer"
    with pytest.raises(_SimulatedCrash):
        owner.apply_command(pause_cmd)
    fault_armed["stage"] = ""
    assert owner.revision == 1
    assert ctrl.phase_fenced() is False

    rec_head = reconcile_lineage_head(base, "lin-cmd-sync")
    assert rec_head.reconciled is True and rec_head.head_state is not None and rec_head.head_state.revision == 2

    retry_rec, retry_state = owner.apply_command(pause_cmd)
    assert isinstance(retry_rec, pc.CommandReceipt)
    assert retry_rec.applied_revision == 2
    assert retry_state.revision == 2
    assert ctrl.phase_fenced() is True

    # 2. If in-memory revision is ahead of disk revision, apply_command rejects fail-closed without rollback.
    head_path = _lineage_head_path(base, "lin-cmd-sync")
    head_bytes = head_path.read_bytes()
    cp_bytes = cp.checkpoint_path(owner.scan_dir).read_bytes()
    owner.execution_state = dc_replace(owner.execution_state, revision=5, admission_closed=False)
    ctrl.clear_phase_fence()
    reg_rej, reg_state = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-sync-regression",
            identity=owner.identity,
            expected_revision=5,
            kind=pc.ControlCommandKind.RESUME,
        )
    )
    assert isinstance(reg_rej, pc.Rejection)
    assert reg_rej.reason_code == "lineage_head_unreconciled"
    assert reg_state.revision == 5
    assert reg_state.admission_closed is True
    assert ctrl.phase_fenced() is True
    assert head_path.read_bytes() == head_bytes
    assert cp.checkpoint_path(owner.scan_dir).read_bytes() == cp_bytes

    # 3. settle_action on !head_ok records UNKNOWN in both _unknown_work_ids and execution_state.work_refs.
    owner.execution_state = dc_replace(rec_head.head_state, status=pc.Status.RUNNING, admission_closed=False)
    owner._persistence_failed = False
    w_ref = owner.make_work_ref("work-settle-mismatch")
    owner._in_flight_actions[w_ref.logical_id] = w_ref
    assert owner.settle_action(w_ref.logical_id, outcome=pc.WorkState.COMPLETE) is False
    assert w_ref.logical_id in owner._unknown_work_ids
    assert w_ref.logical_id not in owner._completed_work_ids
    w_map = {w.logical_id: w.state for w in owner.execution_state.work_refs}
    assert w_map[w_ref.logical_id] == pc.WorkState.UNKNOWN
    assert owner.execution_state.admission_closed is True
    assert head_path.read_bytes() == head_bytes
    assert cp.checkpoint_path(owner.scan_dir).read_bytes() == cp_bytes

    # 4. Stale owner_epoch on apply_command maps to identity_mismatch (not lineage_head_unreconciled).
    ref_a = _ref(rec_head.head_state)
    owner.close()
    owner_b, rec_b = PhaseRunOwner.open_continuation(
        output_base=base,
        source_dir=base / "scan_cmd_sync",
        new_scan_dir=base / "scan_cmd_sync_b",
        target_url=target,
        checks=["xss"],
        intent=pc.StartIntent(
            command_id="cmd-sync-cont-b",
            kind=pc.StartIntentKind.CHECKPOINT_RESUME,
            execution=_spec(),
            source=ref_a,
            rerun_phase=None,
            config=MappingProxyType({}),
        ),
    )
    assert owner_b is not None and isinstance(rec_b, pc.CommandReceipt)
    stale_rej, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-stale-epoch-apply",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.RESUME,
        )
    )
    assert isinstance(stale_rej, pc.Rejection)
    assert stale_rej.reason_code == "identity_mismatch"
    owner_b.close()


def test_concurrent_admit_action_and_apply_command_no_lock_order_deadlock(tmp_path: Path, monkeypatch):
    """Deterministic concurrent barrier test proving _dispatch_lock -> _lineage_commit_lock has no AB-BA deadlock."""
    import contextlib
    import threading
    import wscan.phase_runtime as pr

    base = tmp_path / "output"
    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_lock_order",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=_start_intent("cmd-lock-order-start"),
        lineage_id="lin-lock-order",
    )
    assert owner is not None

    # Track per-thread _dispatch_lock depth to verify strict lock order across every PhaseRunOwner method.
    dispatch_depth = threading.local()
    orig_dispatch = owner._dispatch_lock
    admit_entered_dispatch = threading.Event()
    order_violations: list[str] = []

    class _TrackedDispatchLock:
        def __enter__(self):
            orig_dispatch.acquire()
            depth = getattr(dispatch_depth, "n", 0) + 1
            dispatch_depth.n = depth
            if threading.current_thread().name == "t-admit":
                admit_entered_dispatch.set()
            return self

        def __exit__(self, exc_type, exc, tb):
            dispatch_depth.n = max(0, getattr(dispatch_depth, "n", 1) - 1)
            orig_dispatch.release()
            return False

    owner._dispatch_lock = _TrackedDispatchLock()  # type: ignore[assignment]

    orig_commit_lock = pr._lineage_commit_lock

    @contextlib.contextmanager
    def _instrumented_commit_lock(output_base_arg: Path, lineage_id_arg: str):
        if getattr(dispatch_depth, "n", 0) <= 0:
            order_violations.append(threading.current_thread().name)
        with orig_commit_lock(output_base_arg, lineage_id_arg):
            if threading.current_thread().name == "t-apply":
                # Under the old AB-BA lock order, waiting here while holding the commit lock
                # guarantees t-admit holds _dispatch_lock -> permanent deadlock when apply calls in_flight_count.
                admit_entered_dispatch.wait(timeout=0.05)
            yield

    monkeypatch.setattr(pr, "_lineage_commit_lock", _instrumented_commit_lock)

    start_barrier = threading.Barrier(2)
    results: dict[str, object] = {}
    errors: list[BaseException] = []

    def _run_admit() -> None:
        try:
            start_barrier.wait(timeout=5)
            results["admit"] = owner.admit_action(
                owner.make_work_ref("work-concurrent-1"),
                persist_intent=False,
            )
        except BaseException as exc:  # pragma: no cover - surfaced by assertion below
            errors.append(exc)

    def _run_apply() -> None:
        try:
            start_barrier.wait(timeout=5)
            results["apply"] = owner.apply_command(
                pc.ControlCommand(
                    command_id="cmd-concurrent-pause",
                    identity=owner.identity,
                    expected_revision=1,
                    kind=pc.ControlCommandKind.PAUSE,
                )
            )
        except BaseException as exc:  # pragma: no cover - surfaced by assertion below
            errors.append(exc)

    t_admit = threading.Thread(target=_run_admit, name="t-admit", daemon=True)
    t_apply = threading.Thread(target=_run_apply, name="t-apply", daemon=True)
    t_admit.start()
    t_apply.start()
    t_admit.join(timeout=5)
    t_apply.join(timeout=5)

    assert not t_admit.is_alive(), "admit_action thread deadlocked"
    assert not t_apply.is_alive(), "apply_command thread deadlocked"
    assert errors == []
    assert isinstance(results.get("admit"), pc.ActionDecision)
    apply_res = results.get("apply")
    assert isinstance(apply_res, tuple) and isinstance(apply_res[0], pc.CommandReceipt)
    assert apply_res[1].revision == 2

    # Also verify persist_adapter_state, sync_checkpoint_fields, admit_cdp_fetch_request, and settle_action
    # all satisfy the same _dispatch_lock -> _lineage_commit_lock order.
    assert owner.persist_adapter_state("agent", {"step": 1}) is True
    assert owner.sync_checkpoint_fields() is True
    owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-concurrent-resume",
            identity=owner.identity,
            expected_revision=2,
            kind=pc.ControlCommandKind.RESUME,
        )
    )
    cdp_dec, cdp_lid = owner.admit_cdp_fetch_request("req-order", "http://127.0.0.1:9000/app")
    assert cdp_dec.allowed is True
    owner.release_cdp_fetch_request(cdp_lid)
    w_order = owner.make_work_ref("work-order-settle")
    assert owner.admit_action(w_order, persist_intent=True).allowed is True
    assert owner.settle_action(w_order.logical_id, outcome=pc.WorkState.COMPLETE) is True
    assert order_violations == []
    owner.close()


def test_reconcile_lineage_head_rejects_nonpositive_revision_bad_epoch_status_and_symlink(tmp_path: Path):
    """reconcile_lineage_head fails closed without overwriting .head.json on corrupt rev/epoch/status/symlink."""
    from wscan.phase_runtime import _lineage_head_path

    base = tmp_path / "output"
    owner, _ = PhaseRunOwner.start_new(
        output_base=base,
        scan_dir=base / "scan_reconcile_neg",
        target_url="http://127.0.0.1:9000/app",
        checks=["xss"],
        intent=_start_intent("cmd-rec-neg-start"),
        lineage_id="lin-rec-neg",
    )
    assert owner is not None
    owner.close()

    head_path = _lineage_head_path(base, "lin-rec-neg")
    valid_bytes = head_path.read_bytes()
    valid_ptr = json.loads(valid_bytes.decode("utf-8"))

    # 1. Non-positive or boolean pointer revision with bad digest MUST NOT overwrite .head.json.
    for bad_rev in (0, -1, False, True):
        corrupt = dict(valid_ptr)
        corrupt["revision"] = bad_rev
        corrupt["digest"] = "0" * 64
        head_path.write_text(json.dumps(corrupt), encoding="utf-8")
        before = head_path.read_bytes()
        res = reconcile_lineage_head(base, "lin-rec-neg")
        assert res.reconciled is False
        assert res.unreconciled_reason == "corrupt_head_pointer"
        assert head_path.read_bytes() == before

    # 2. owner_epoch mismatch (e.g. 999) and invalid owner_epoch (0, True) MUST fail closed.
    mismatch_epoch = dict(valid_ptr)
    mismatch_epoch["owner_epoch"] = 999
    head_path.write_text(json.dumps(mismatch_epoch), encoding="utf-8")
    before = head_path.read_bytes()
    res_ep = reconcile_lineage_head(base, "lin-rec-neg")
    assert res_ep.reconciled is False
    assert res_ep.unreconciled_reason == "head_identity_mismatch"
    assert head_path.read_bytes() == before

    for bad_epoch in (0, -2, True, "1"):
        corrupt_ep = dict(valid_ptr)
        corrupt_ep["owner_epoch"] = bad_epoch
        head_path.write_text(json.dumps(corrupt_ep), encoding="utf-8")
        before = head_path.read_bytes()
        res_bad_ep = reconcile_lineage_head(base, "lin-rec-neg")
        assert res_bad_ep.reconciled is False
        assert res_bad_ep.unreconciled_reason == "corrupt_head_pointer"
        assert head_path.read_bytes() == before

    # 3. phase_visit_id and status mismatch when revision has not advanced MUST fail closed.
    bad_visit = dict(valid_ptr)
    bad_visit["phase_visit_id"] = "visit-tampered"
    head_path.write_text(json.dumps(bad_visit), encoding="utf-8")
    before = head_path.read_bytes()
    res_visit = reconcile_lineage_head(base, "lin-rec-neg")
    assert res_visit.reconciled is False
    assert res_visit.unreconciled_reason == "head_identity_mismatch"
    assert head_path.read_bytes() == before

    bad_status = dict(valid_ptr)
    bad_status["status"] = "paused"
    head_path.write_text(json.dumps(bad_status), encoding="utf-8")
    before = head_path.read_bytes()
    res_status = reconcile_lineage_head(base, "lin-rec-neg")
    assert res_status.reconciled is False
    assert res_status.unreconciled_reason == "head_identity_mismatch"
    assert head_path.read_bytes() == before

    # 4. Symlink checkpoint_relpath MUST fail closed before resolve() without overwriting .head.json.
    symlink_dir = base / "scan_reconcile_symlink"
    symlink_dir.symlink_to(base / "scan_reconcile_neg")
    sym_ptr = dict(valid_ptr)
    sym_ptr["checkpoint_relpath"] = symlink_dir.name
    head_path.write_text(json.dumps(sym_ptr), encoding="utf-8")
    before = head_path.read_bytes()
    res_sym = reconcile_lineage_head(base, "lin-rec-neg")
    assert res_sym.reconciled is False
    assert res_sym.unreconciled_reason == "corrupt_head_pointer"
    assert head_path.read_bytes() == before

    # Restore valid pointer and verify positive control still reconciles cleanly.
    head_path.write_bytes(valid_bytes)
    res_ok = reconcile_lineage_head(base, "lin-rec-neg")
    assert res_ok.reconciled is True


def test_reconciled_lineage_head_default_receipt_index_immutable_and_factory():
    """ReconciledLineageHead uses default_factory for immutable empty receipt_index (Python 3.11+ safe)."""
    from dataclasses import MISSING, fields as dc_fields
    from wscan.phase_runtime import ReconciledLineageHead

    receipt_field = next(f for f in dc_fields(ReconciledLineageHead) if f.name == "receipt_index")
    assert receipt_field.default is MISSING
    assert receipt_field.default_factory is not MISSING

    head_a = ReconciledLineageHead(lineage_id="lin-default-a", reconciled=False)
    head_b = ReconciledLineageHead(lineage_id="lin-default-b", reconciled=False)
    assert isinstance(head_a.receipt_index, MappingProxyType)
    assert isinstance(head_b.receipt_index, MappingProxyType)
    assert dict(head_a.receipt_index) == {}
    assert head_a.receipt_index is not head_b.receipt_index
    with pytest.raises(TypeError):
        head_a.receipt_index["cmd-1"] = None  # type: ignore[index]
