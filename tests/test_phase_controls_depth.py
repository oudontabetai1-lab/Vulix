"""ContinueWithDepthCommand の純粋 reducer・PhaseRunOwner 実行時 guard テスト（無通信・tmp_path のみ）。"""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest

from wscan import checkpoint as cp, phase_contract as pc
from wscan.intervention import ScanController
from wscan.phase_runtime import PhaseRunOwner, SEND_FACTS

URL = "http://127.0.0.1:9000/app"


def _spec(
    depth: pc.Depth = pc.Depth.QUICK,
    *,
    discover_action: pc.BoundaryAction = pc.BoundaryAction.AUTO,
) -> pc.ExecutionSpec:
    boundaries = tuple(
        pc.BoundaryRule(
            after=p,
            action=discover_action if p == pc.Phase.DISCOVER else pc.BoundaryAction.AUTO,
        )
        for p in pc.SUPPORTED_BOUNDARY_PHASES
    )
    return pc.ExecutionSpec(
        schema_version=1,
        depth=depth,
        start_phase=pc.Phase.PREPARE,
        end_phase=pc.Phase.FINALIZE,
        boundaries=boundaries,
    )


def _finite_bounds() -> dict[str, int | float]:
    return {
        "target_requests": 20,
        "active_seconds": 120.0,
        "work_steps": 15,
        "concurrency": 2,
    }


def _allow(*_):
    return dict.fromkeys(SEND_FACTS, True)


def _owner(
    tmp_path: Path,
    *,
    depth: pc.Depth = pc.Depth.QUICK,
    budget_limits: dict[str, int | float] | None = None,
    discover_action: pc.BoundaryAction = pc.BoundaryAction.AUTO,
    recording_only: bool = False,
    name: str = "scan",
) -> PhaseRunOwner:
    intent = pc.StartIntent(
        command_id=f"start-{name}",
        kind=pc.StartIntentKind.START,
        execution=_spec(depth, discover_action=discover_action),
        source=None,
        rerun_phase=None,
        config={},
    )
    caps = None
    if budget_limits is not None and depth in (pc.Depth.QUICK, pc.Depth.ADAPTIVE):
        caps = pc.SpecCapabilities(
            depth_bounds=pc.DepthBounds(
                target_requests=int(budget_limits["target_requests"]),
                active_seconds=float(budget_limits["active_seconds"]),
                work_steps=int(budget_limits["work_steps"]),
                concurrency=int(budget_limits["concurrency"]),
            )
        )
    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path,
        scan_dir=tmp_path / name,
        target_url=URL,
        checks=["xss", "security_headers"],
        intent=intent,
        budget_limits=budget_limits,
        capabilities=caps,
        recording_only=recording_only,
    )
    assert owner is not None, receipt
    if not recording_only:
        owner.fact_provider = _allow
        owner.attach_controller(ScanController())
        owner.advance_phase(pc.Phase.DISCOVER)
    return owner


def _pause(owner: PhaseRunOwner, cmd_id: str = "cmd-pause") -> None:
    receipt, _ = owner.apply_command(
        pc.ControlCommand(
            command_id=cmd_id,
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert not isinstance(receipt, pc.Rejection), receipt


@pytest.mark.parametrize(
    ("start_depth", "target_depth"),
    [
        (pc.Depth.QUICK, pc.Depth.ADAPTIVE),
        (pc.Depth.QUICK, pc.Depth.FULL),
        (pc.Depth.ADAPTIVE, pc.Depth.FULL),
    ],
)
def test_continue_with_depth_allows_strict_escalation_and_persists(
    tmp_path: Path,
    start_depth: pc.Depth,
    target_depth: pc.Depth,
):
    limits = _finite_bounds()
    owner = _owner(tmp_path, depth=start_depth, budget_limits=limits)
    _pause(owner)
    assert owner.execution_state.status == pc.Status.PAUSED
    before_rev = owner.revision
    before_plan_rev = owner.execution_state.plan_revision
    before_spec = owner.execution_state.spec
    before_limits = dict(owner.execution_state.budget_ref.limits)

    cmd = pc.ContinueWithDepthCommand(
        command_id="cmd-depth-up",
        identity=owner.identity,
        expected_revision=before_rev,
        expected_plan_revision=before_plan_rev,
        phase_visit_id=owner.execution_state.phase_visit_id,
        target_depth=target_depth,
    )
    receipt, next_state = owner.apply_command(cmd)
    assert isinstance(receipt, pc.CommandReceipt), receipt
    assert receipt.state == pc.ReceiptState.APPLIED
    assert next_state.spec.depth == target_depth
    assert next_state.spec.boundaries == before_spec.boundaries
    assert next_state.spec.start_phase == before_spec.start_phase
    assert next_state.spec.end_phase == before_spec.end_phase
    assert next_state.revision == before_rev + 1
    assert next_state.plan_revision == before_plan_rev + 1
    assert next_state.status == pc.Status.RUNNING
    assert next_state.admission_closed is False
    assert dict(next_state.budget_ref.limits) == before_limits
    assert next_state.coverage.requested_depth == target_depth
    assert next_state.coverage.plan_revision == before_plan_rev + 1

    # 重複送信は stale revision 前に既存 receipt を返し、二重増分しない。
    replay_receipt, replay_state = owner.apply_command(cmd)
    assert replay_receipt == receipt
    assert replay_state.revision == before_rev + 1
    assert replay_state.plan_revision == before_plan_rev + 1

    # 同 ID・別 target_depth は command_id_conflict。
    conflict_cmd = replace(
        cmd,
        target_depth=pc.Depth.FULL if target_depth == pc.Depth.ADAPTIVE else pc.Depth.ADAPTIVE,
    )
    conflict, _ = owner.apply_command(conflict_cmd)
    assert isinstance(conflict, pc.Rejection)
    assert conflict.reason_code == "command_id_conflict"

    # checkpoint へ永続化されている。
    saved = cp.load_checkpoint(tmp_path / "scan").execution
    assert saved["spec"]["depth"] == target_depth.value
    assert saved["plan_revision"] == before_plan_rev + 1


@pytest.mark.parametrize(
    ("start_depth", "target_depth"),
    [
        (pc.Depth.FULL, pc.Depth.FULL),
        (pc.Depth.FULL, pc.Depth.ADAPTIVE),
        (pc.Depth.FULL, pc.Depth.QUICK),
        (pc.Depth.ADAPTIVE, pc.Depth.ADAPTIVE),
        (pc.Depth.ADAPTIVE, pc.Depth.QUICK),
        (pc.Depth.QUICK, pc.Depth.QUICK),
    ],
)
def test_continue_with_depth_rejects_downgrade_or_same_depth(
    tmp_path: Path,
    start_depth: pc.Depth,
    target_depth: pc.Depth,
):
    owner = _owner(tmp_path, depth=start_depth, budget_limits=_finite_bounds())
    _pause(owner)
    before_rev = owner.revision
    before_plan_rev = owner.execution_state.plan_revision

    rej, state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-bad-dir",
            identity=owner.identity,
            expected_revision=before_rev,
            expected_plan_revision=before_plan_rev,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=target_depth,
        )
    )
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "invalid_transition"
    assert state.spec.depth == start_depth
    assert state.revision == before_rev
    assert state.plan_revision == before_plan_rev


def test_continue_with_depth_rejects_running_and_in_flight_actions(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    assert owner.execution_state.status == pc.Status.RUNNING

    # running 中は拒否。
    rej_running, _ = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-while-running",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej_running, pc.Rejection)
    assert rej_running.reason_code == "invalid_transition"

    # in-flight 中に pause しても stopping かつ in-flight=1 なので拒否。
    ticket = owner.reserve_send(URL, "GET")
    owner.dispatch_send(ticket)
    assert owner.in_flight_count == 1
    _pause(owner, "cmd-pause-inflight")
    assert owner.execution_state.status == pc.Status.STOPPING

    rej_stopping, _ = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-while-stopping",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej_stopping, pc.Rejection)
    assert rej_stopping.reason_code == "invalid_transition"

    # settle して in-flight=0 & PAUSED に戻した後、もし in-flight 登録が残っていれば
    # guard_facts で in_flight_actions=0 を偽装しても runtime guard が invalid_transition で拒否する。
    owner.settle_send(ticket)
    assert owner.in_flight_count == 0
    assert owner.execution_state.status == pc.Status.PAUSED
    owner._in_flight_actions["stale-in-flight"] = owner.make_work_ref("stale-in-flight")
    try:
        forged_facts = pc.GuardFacts(
            current_owner_epoch=owner.owner_epoch,
            in_flight_actions=0,
        )
        rej_forged, _ = owner.apply_command(
            pc.ContinueWithDepthCommand(
                command_id="cmd-forged-zero",
                identity=owner.identity,
                expected_revision=owner.revision,
                expected_plan_revision=owner.execution_state.plan_revision,
                phase_visit_id=owner.execution_state.phase_visit_id,
                target_depth=pc.Depth.FULL,
            ),
            guard_facts=forged_facts,
        )
        assert isinstance(rej_forged, pc.Rejection)
        assert rej_forged.reason_code == "invalid_transition"
        assert rej_forged.details.get("in_flight_actions") == 1
    finally:
        owner._in_flight_actions.pop("stale-in-flight", None)

    assert owner.in_flight_count == 0
    receipt, next_state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-after-drain",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(receipt, pc.CommandReceipt), receipt
    assert next_state.spec.depth == pc.Depth.FULL


@pytest.mark.parametrize(
    "extra_key,extra_val",
    [
        ("execution_limits", {"target_requests": 999}),
        ("limits", {"target_requests": 999}),
        ("budget", {"target_requests": 999}),
        ("scope", ["http://127.0.0.1:9000/other"]),
        ("checks", ["sqli"]),
        ("boundaries", []),
    ],
)
def test_continue_with_depth_rejects_limit_or_scope_expansion_fields(
    tmp_path: Path,
    extra_key: str,
    extra_val,
):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    _pause(owner)
    payload = {
        "kind": "continue_with_depth",
        "command_id": f"cmd-extra-{extra_key}",
        "identity": {
            "scan_id": owner.identity.scan_id,
            "run_id": owner.identity.run_id,
            "lineage_id": owner.identity.lineage_id,
            "owner_epoch": owner.identity.owner_epoch,
        },
        "expected_revision": owner.revision,
        "expected_plan_revision": owner.execution_state.plan_revision,
        "phase_visit_id": owner.execution_state.phase_visit_id,
        "target_depth": "full",
        extra_key: extra_val,
    }
    rej, state = owner.apply_command(payload)
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "invalid_command"
    assert state.spec.depth == pc.Depth.QUICK
    assert state.budget_ref.limits["target_requests"] == 20


def test_continue_with_depth_cannot_bypass_unresolved_confirmation(tmp_path: Path):
    owner = _owner(
        tmp_path,
        depth=pc.Depth.QUICK,
        budget_limits=_finite_bounds(),
        discover_action=pc.BoundaryAction.CONFIRM,
    )
    # Discover 出口の CONFIRM 境界へ到達させ、WAITING_FOR_HUMAN + PENDING confirmation を作る。
    owner.advance_phase(pc.Phase.EXPLORE)
    assert owner.execution_state.status == pc.Status.WAITING_FOR_HUMAN
    assert owner.execution_state.pending_confirmation is not None
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING

    rej, state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-bypass-confirm",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "approval_required"
    assert state.spec.depth == pc.Depth.QUICK
    assert state.status == pc.Status.WAITING_FOR_HUMAN
    assert state.admission_closed is True


def test_continue_with_depth_rejects_missing_bounds_for_adaptive_and_uncovered_approval(tmp_path: Path):
    # 有限上限が欠けた状態での quick -> adaptive は invalid_spec。
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    _pause(owner)
    rej_bounds, _ = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-no-bounds",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.ADAPTIVE,
        ),
        guard_facts=pc.GuardFacts(
            current_owner_epoch=owner.owner_epoch,
            in_flight_actions=0,
            depth_bounds_finite_positive=False,
        ),
    )
    assert isinstance(rej_bounds, pc.Rejection)
    assert rej_bounds.reason_code == "invalid_spec"

    # 既存承認が新深度を覆わないときは approval_required。
    owner2 = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds(), name="scan2")
    _pause(owner2)
    uncovered = pc.GuardFacts(
        current_owner_epoch=owner2.owner_epoch,
        in_flight_actions=0,
        explicit_approval_covers=False,
    )
    rej_cov, _ = owner2.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-uncovered",
            identity=owner2.identity,
            expected_revision=owner2.revision,
            expected_plan_revision=owner2.execution_state.plan_revision,
            phase_visit_id=owner2.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        ),
        guard_facts=uncovered,
    )
    assert isinstance(rej_cov, pc.Rejection)
    assert rej_cov.reason_code == "approval_required"


def test_continue_with_depth_does_not_resend_completed_work(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    w_done = owner.make_work_ref("work-seed-1")
    obs_facts = pc.GuardFacts(
        current_owner_epoch=owner.owner_epoch,
        side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY,
    )
    dec1 = owner.admit_action(w_done, guard_facts=obs_facts, persist_intent=True)
    assert dec1.allowed is True
    owner.settle_action("work-seed-1", outcome=pc.WorkState.COMPLETE, reason_code="observed")
    assert owner.in_flight_count == 0

    _pause(owner)
    receipt, next_state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-expand-full",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(receipt, pc.CommandReceipt), receipt
    assert next_state.spec.depth == pc.Depth.FULL

    # 既完了 work は明示 reject_completed=True で再送 0。
    sent_count = 0
    retry_done = owner.admit_action(owner.make_work_ref("work-seed-1"), persist_intent=True, reject_completed=True)
    if retry_done.allowed:
        sent_count += 1
    assert retry_done.allowed is False
    assert retry_done.reason_code == "work_already_completed"
    assert sent_count == 0

    # 新たに eligible になった未完了 work だけ進める。
    new_dec = owner.admit_action(owner.make_work_ref("work-full-2"), persist_intent=True)
    assert new_dec.allowed is True
    owner.settle_action("work-full-2", outcome=pc.WorkState.COMPLETE, reason_code="completed")


def test_continue_with_depth_rejects_stale_plan_revision_and_recording_only(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    _pause(owner)
    rej_plan, _ = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-stale-plan",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision + 1,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej_plan, pc.Rejection)
    assert rej_plan.reason_code == "stale_revision"

    rec_owner = _owner(tmp_path, depth=pc.Depth.FULL, recording_only=True, name="rec")
    rej_rec, _ = rec_owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-rec",
            identity=rec_owner.identity,
            expected_revision=rec_owner.revision,
            expected_plan_revision=rec_owner.execution_state.plan_revision,
            phase_visit_id=rec_owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej_rec, pc.Rejection)
    assert rej_rec.reason_code == "recording_only_commands_unsupported"


def test_continue_with_depth_rejects_control_command_wrapper_and_dict_valid(tmp_path: Path):
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds())
    _pause(owner)
    # ControlCommand で CONTINUE_WITH_DEPTH を直接包むのは拒否。
    bad_wrap = pc.ControlCommand(
        command_id="cmd-bad-wrap",
        identity=owner.identity,
        expected_revision=owner.revision,
        kind=pc.ControlCommandKind.CONTINUE_WITH_DEPTH,
    )
    rej, _ = owner.apply_command(bad_wrap)
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "invalid_command"

    # 正規 dict 形式は ContinueWithDepthCommand として受理される。
    receipt, next_state = owner.apply_command(
        {
            "kind": "continue_with_depth",
            "command_id": "cmd-dict-ok",
            "identity": {
                "scan_id": owner.identity.scan_id,
                "run_id": owner.identity.run_id,
                "lineage_id": owner.identity.lineage_id,
                "owner_epoch": owner.identity.owner_epoch,
            },
            "expected_revision": owner.revision,
            "expected_plan_revision": owner.execution_state.plan_revision,
            "phase_visit_id": owner.execution_state.phase_visit_id,
            "target_depth": "adaptive",
        }
    )
    assert isinstance(receipt, pc.CommandReceipt), receipt
    assert next_state.spec.depth == pc.Depth.ADAPTIVE


def test_guard_facts_override_cannot_bypass_missing_depth_bounds(tmp_path: Path):
    """guard_facts を渡しても実行時の有限上限欠落を迂回できない。"""
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds(), name="rf6")
    _pause(owner)
    # limits を空にして有限上限欠落状態を作る（永続化も整合させる）。
    empty_budget = replace(owner.execution_state.budget_ref, limits=MappingProxyType({}))
    owner.execution_state = replace(owner.execution_state, budget_ref=empty_budget)
    owner._commit_counts()

    forged = pc.GuardFacts(current_owner_epoch=owner.owner_epoch, in_flight_actions=0)
    rej, state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-rf6-bypass",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.ADAPTIVE,
        ),
        guard_facts=forged,
    )
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "invalid_spec"
    assert state.spec.depth == pc.Depth.QUICK


def test_continue_with_depth_rejected_in_finalize_phase(tmp_path: Path):
    """Phase.FINALIZE では PAUSED でも ContinueWithDepthCommand を拒否する。"""
    owner = _owner(tmp_path, depth=pc.Depth.QUICK, budget_limits=_finite_bounds(), name="rf7")
    owner.advance_phase(pc.Phase.FINALIZE)
    assert owner.execution_state.phase == pc.Phase.FINALIZE
    _pause(owner, "cmd-rf7-pause")
    assert owner.execution_state.status == pc.Status.PAUSED

    rej, state = owner.apply_command(
        pc.ContinueWithDepthCommand(
            command_id="cmd-rf7-finalize",
            identity=owner.identity,
            expected_revision=owner.revision,
            expected_plan_revision=owner.execution_state.plan_revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            target_depth=pc.Depth.FULL,
        )
    )
    assert isinstance(rej, pc.Rejection)
    assert rej.reason_code == "invalid_transition"
    assert state.spec.depth == pc.Depth.QUICK


def test_scanner_attack_verify_and_baseline_repeat_work_while_explicit_reject_completed_blocks(tmp_path: Path):
    """既定の admit_action は既存 scanner の attack→verify / baseline 反復を通し、明示指定のみ既完了を拒否する。"""
    import asyncio
    from wscan.engine import ScanEngine
    from wscan.injection_point import InjectionPoint
    from wscan.scanners.base import BaseScanner

    owner = _owner(tmp_path, depth=pc.Depth.FULL, name="rf8")
    owner.advance_phase(pc.Phase.EXPLORE)
    engine = ScanEngine(url=URL, checks=["xss"], llm_provider="none", phase_owner=owner, output_dir=str(tmp_path / "rf8"))

    class _DummyScanner(BaseScanner):
        CHECK_TYPE = "xss"

        async def scan_field(self, *_a, **_kw):
            return []

    scanner = _DummyScanner(engine)
    ip = InjectionPoint(location="query", url=URL, parameter_id="q")
    sent_calls: list[str] = []

    async def _send():
        sent_calls.append("ok")
        return ("body", {"request": {"method": "GET", "url": URL}, "response": {"status": 200}})

    async def _run():
        await scanner._send_probe(ip, _send, role="attack", wave="standard", payload_fingerprint="fp-same")
        await scanner._send_probe(ip, _send, role="verify", wave="standard", payload_fingerprint="fp-same")
        await scanner._send_probe(ip, _send, role="baseline", wave="standard", payload_fingerprint="fp-base")
        await scanner._send_probe(ip, _send, role="baseline", wave="standard", payload_fingerprint="fp-base")

    asyncio.run(_run())
    assert len(sent_calls) == 4

    # 明示 reject_completed=True では既完了 logical_id を拒否する。
    w_done = owner.make_work_ref("work-explicit-done")
    assert owner.admit_action(w_done, persist_intent=True).allowed is True
    owner.settle_action("work-explicit-done", outcome=pc.WorkState.COMPLETE, reason_code="done")
    assert owner.admit_action(owner.make_work_ref("work-explicit-done"), persist_intent=True, reject_completed=True).reason_code == "work_already_completed"
    # 結果不明 (UNKNOWN) は reject_completed の指定に関わらず常に拒否する。
    w_unk = owner.make_work_ref("work-unknown")
    assert owner.admit_action(w_unk, persist_intent=True).allowed is True
    owner.settle_action("work-unknown", outcome=pc.WorkState.UNKNOWN, reason_code="interrupted")
    assert owner.admit_action(owner.make_work_ref("work-unknown"), persist_intent=True).reason_code == "unknown_outcome_blocks_auto_replay"
