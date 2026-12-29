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
    url: str = URL,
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
        target_url=url,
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


@pytest.mark.parametrize("trial", range(3))
def test_api_cancel_holds_wire_slot_until_rpc_finishes(tmp_path, trial):
    import asyncio
    from wscan import phase_gate

    async def run():
        owner = _owner(tmp_path, budget_limits={**_finite_bounds(), "concurrency": 1})
        started, finish = asyncio.Event(), asyncio.Event()

        async def rpc(*args, **kwargs):
            started.set()
            await finish.wait()
            return "response"

        scanner = _direct_scanner(owner, rpc)
        task = asyncio.create_task(scanner._get(URL))
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, .2)
        assert owner.in_flight_count == 1
        assert owner.execution_state.budget_ref.used["concurrency"] == 1
        finish.set()
        await phase_gate.drain_api_requests(owner)
        assert owner.in_flight_count == 0
        assert owner.execution_state.budget_ref.used["target_requests"] == 1
        assert owner.execution_state.budget_ref.reserved["concurrency"] == 0
        owner.close()

    asyncio.run(run())


def _direct_scanner(owner, get):
    from types import SimpleNamespace
    from wscan.scanners.base import BaseScanner

    class Scanner(BaseScanner):
        async def scan_field(self, *args, **kwargs):
            return []

    scanner = Scanner.__new__(Scanner)
    scanner.engine = SimpleNamespace(
        phase_owner=owner, controller=ScanController(), timeout=1,
        browser=SimpleNamespace(_context=SimpleNamespace(request=SimpleNamespace(get=get))),
        request_logger=None, proxy="", wave_errors=[])
    scanner._record_probe_evidence = lambda **kw: ""
    scanner._record_probe_status = lambda response: None
    return scanner


@pytest.mark.parametrize("depth,expected", [(pc.Depth.QUICK, 1), (pc.Depth.ADAPTIVE, 1), (pc.Depth.FULL, 2)])
def test_finite_depth_does_not_follow_redirect(tmp_path, depth, expected):
    import asyncio
    from types import SimpleNamespace

    owner = _owner(tmp_path, depth=depth, budget_limits=_finite_bounds())
    calls = []

    async def text():
        return ""

    async def dispose():
        pass

    async def get(url, **kw):
        calls.append(url)
        return SimpleNamespace(status=302 if len(calls) == 1 else 200,
                               headers={"location": "/next"}, url=url, text=text, dispose=dispose)

    scanner = _direct_scanner(owner, get)
    asyncio.run(scanner._get(URL))
    assert len(calls) == expected
    owner.close()


@pytest.mark.parametrize("depth", [pc.Depth.QUICK, pc.Depth.ADAPTIVE])
def test_finite_local_cache_miss_is_unobserved_and_fragment_uses_capture(tmp_path, depth):
    import asyncio
    from types import SimpleNamespace

    owner = _owner(tmp_path, depth=depth, budget_limits=_finite_bounds())
    calls = []

    async def get(url, **kw):
        calls.append(url)
        raise RuntimeError("unexpected GET")

    scanner = _direct_scanner(owner, get)
    scanner.engine.browser.network = SimpleNamespace(pairs=[])

    async def run():
        assert await scanner._raw_document_cached(URL) is None
        scanner.engine.browser.network.pairs.append({
            "request": {"url": URL, "method": "GET", "resource_type": "document",
                        "_req_id": "one", "_capture_sequence": 1},
            "response": {"url": URL, "status": 200, "headers": {}, "body": "ok", "_req_id": "one"}})
        scanner.engine._page_obs_raw_cache.clear()
        assert (await scanner._raw_document_cached(URL + "#part"))["body"] == "ok"
        assert await scanner._raw_document_cached(URL + "?other=1") is None

    asyncio.run(run())
    assert calls == []
    owner.close()


def _read_engine(tmp_path, owner):
    from wscan.engine import ScanEngine
    from wscan.phase_depth import ApprovedRead, ReadPlan
    owner._read_plan = ReadPlan((ApprovedRead(URL, pc.SideEffectClass.OBSERVATION_ONLY),),
                               (ApprovedRead(URL + "/extra", pc.SideEffectClass.OBSERVATION_ONLY),))
    return ScanEngine(url=URL, checks=["security_headers", "xss"], llm_provider="none", phase_owner=owner,
                      output_dir=str(owner.scan_dir), enable_component_intel=False, enable_tls_scan=False,
                      enable_ai_analysis=False, enable_waf_detection=False)


@pytest.mark.parametrize("state", [pc.WorkState.COMPLETE, pc.WorkState.UNKNOWN])
def test_seed_dispatch_does_not_replay_completed_or_unknown(tmp_path, state):
    import asyncio
    from wscan import phase_depth
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    lid = phase_depth.seed_id(URL)
    assert owner.evaluate_transport_fence(logical_id=lid, side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY).allowed
    owner.settle_action(lid, outcome=state)
    assert asyncio.run(phase_depth.observe_seed(engine, URL + "#fragment")) is None
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    assert cp.load_checkpoint(owner.scan_dir).execution["work_refs"][0]["state"] == state.value
    owner.close()


@pytest.mark.parametrize("depth,expected", [(pc.Depth.QUICK, [URL]), (pc.Depth.ADAPTIVE, [URL, URL + "/extra"])])
@pytest.mark.parametrize("healthy", [False, True])
def test_bounded_dispatch_reuses_detector_without_payloads(tmp_path, monkeypatch, depth, expected, healthy):
    import asyncio
    from types import SimpleNamespace
    from wscan import phase_depth, phase_gate
    from wscan.scanners.base import BaseScanner
    owner = _owner(tmp_path, depth=depth, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    calls = []

    async def get(self, url):
        from wscan.scanners.security_headers import _HEADER_CHECKS
        calls.append(url)
        headers = {"content-type": "text/html"}
        if healthy:
            headers.update({h[0]: "max-age=31536000" for h in _HEADER_CHECKS})
        return SimpleNamespace(status_code=200, headers=headers, text="",
                               url=url, body_unavailable=False, probe_binding=None)

    monkeypatch.setattr(BaseScanner, "_get", get)
    assert phase_gate.unsupported_reasons(engine, owner) == []
    assert asyncio.run(phase_depth.run(engine)) is True
    expected = [URL] if healthy else expected
    assert calls == expected
    assert bool(engine.all_findings) is not healthy  # 既存の header detector の結果だけ。
    assert not any(w.strategy_id.startswith("probe:") for w in owner.execution_state.work_refs)
    assert all(w.state == pc.WorkState.COMPLETE for w in owner.execution_state.work_refs)
    assert asyncio.run(phase_depth.run(engine)) is True
    assert calls == expected
    owner.close()


def test_same_driver_honors_continue_and_does_not_replay_seed(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from wscan import phase_depth
    from wscan.scanners.base import BaseScanner
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    calls = []

    async def get(self, url):
        calls.append(url)
        return SimpleNamespace(status_code=200, headers={}, text="", url=url,
                               body_unavailable=False, probe_binding=None)

    monkeypatch.setattr(BaseScanner, "_get", get)
    checkpoint = engine.controller.checkpoint

    async def resume_with_depth():
        if len(calls) == 1 and owner.execution_state.spec.depth == pc.Depth.QUICK:
            _pause(owner)
            receipt, _ = owner.apply_command(pc.ContinueWithDepthCommand(
                command_id="deepen", identity=owner.identity, expected_revision=owner.revision,
                expected_plan_revision=owner.execution_state.plan_revision,
                phase_visit_id=owner.execution_state.phase_visit_id, target_depth=pc.Depth.ADAPTIVE))
            assert isinstance(receipt, pc.CommandReceipt)
        await checkpoint()

    monkeypatch.setattr(engine.controller, "checkpoint", resume_with_depth)
    assert asyncio.run(phase_depth.run(engine)) is True
    assert calls == [URL, URL + "/extra"]
    _pause(owner, "pause-full")
    receipt, _ = owner.apply_command(pc.ContinueWithDepthCommand(
        command_id="deepen-full", identity=owner.identity, expected_revision=owner.revision,
        expected_plan_revision=owner.execution_state.plan_revision,
        phase_visit_id=owner.execution_state.phase_visit_id, target_depth=pc.Depth.FULL))
    assert isinstance(receipt, pc.CommandReceipt)
    assert asyncio.run(phase_depth.run(engine)) is False
    assert calls == [URL, URL + "/extra"]
    owner.close()


def test_read_approval_and_budget_required_before_prepare(tmp_path):
    from wscan import phase_depth, phase_gate
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    owner._read_plan = phase_depth.ReadPlan((phase_depth.ApprovedRead(URL, pc.SideEffectClass.UNKNOWN),))
    with pytest.raises(phase_gate.PhaseUnsupported):
        phase_gate.prepare(engine)
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    owner.close()


def test_recording_checkpoint_omits_approval_and_unknown_gap_names(tmp_path):
    from wscan.phase_runtime import normalize_gap_ref, reconcile_coverage_inputs
    owner = _owner(tmp_path, depth=pc.Depth.FULL, recording_only=True)
    assert "plan_review_approval" not in cp.load_checkpoint(owner.scan_dir).execution
    assert normalize_gap_ref("unknown_plan:apparently_safe") == "coverage_gap"
    _, _, _, gaps = reconcile_coverage_inputs(
        {"checks": {"apparently_safe": {}}}, selected_checks=[], existing_work_refs=(),
        phase_visit_id="visit", frontier=pc.FrontierState.OPEN,
        extra_gaps=["evidence_incomplete:apparently_safe"])
    assert gaps == ("coverage_gap",)
    owner.close()


def test_last_logical_action_settlement_finishes_pause(tmp_path):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    assert owner.evaluate_transport_fence(logical_id="outer-read", side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY).allowed
    _pause(owner)
    assert owner.execution_state.status == pc.Status.STOPPING
    owner.settle_action("outer-read", outcome=pc.WorkState.COMPLETE)
    assert owner.execution_state.status == pc.Status.PAUSED
    owner.close()


@pytest.mark.parametrize("scenario", ["success", "bounded_finished", "active_writer", "corrupt", "policy_changed", "plan_changed", "phase_artifact_missing"])
def test_bounded_continuation_uses_canonical_ingress(tmp_path, scenario):
    import asyncio
    from wscan import phase_depth, phase_gate
    from wscan.engine import ScanEngine
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    phase_gate.prepare(engine)
    lid = phase_depth.seed_id(URL)
    assert owner.evaluate_transport_fence(logical_id=lid, side_effect_class=pc.SideEffectClass.OBSERVATION_ONLY).allowed
    owner.settle_action(lid, outcome=pc.WorkState.COMPLETE, reason_code="read_headers_gap")
    if scenario == "phase_artifact_missing":
        owner.advance_phase(pc.Phase.EXPLORE)
        assert owner.execution_state.phase == pc.Phase.EXPLORE
    if scenario == "bounded_finished":
        owner.finish_execution("done")
        assert owner.execution_state.status == pc.Status.PARTIAL
    else:
        _pause(owner)
    state = owner.execution_state
    intent = pc.StartIntent(command_id="resume-read", kind=pc.StartIntentKind.CHECKPOINT_RESUME,
                            execution=state.spec, rerun_phase=None,
                            source=pc.SourceRef(scan_id=owner.identity.scan_id, run_id=owner.identity.run_id,
                                                revision=owner.revision, phase_visit_id=state.phase_visit_id), config={})
    if scenario != "active_writer":
        owner.close()
    dest = ScanEngine(url=URL, checks=engine.checks, llm_provider="none", output_dir=str(tmp_path / "resumed"),
                      resume_dir=str(owner.scan_dir), enable_component_intel=False, enable_tls_scan=False,
                      enable_ai_analysis=False, enable_waf_detection=False)
    plan = owner._read_plan
    if scenario == "corrupt":
        (owner.scan_dir / "checkpoint.json").write_text("broken")
    if scenario == "policy_changed":
        dest.exclude_urls.add(URL + "/extra")
    if scenario == "plan_changed":
        plan = phase_depth.ReadPlan(plan.quick)
    if scenario in ("success", "bounded_finished"):
        receipt = phase_depth.open_continuation(dest, intent, plan)
        assert isinstance(receipt, pc.CommandReceipt)
        assert dest.phase_owner.owner_epoch == owner.owner_epoch + 1
        phase_gate.prepare(dest)
        dest._init_checkpoint()
        assert asyncio.run(phase_depth.observe_seed(dest, URL)) is None
        assert dest.phase_owner.execution_state.budget_ref.used["target_requests"] == 0
        assert dest.phase_owner.execution_state.source is not None
        dest.phase_owner.close()
    else:
        with pytest.raises(phase_gate.PhaseUnsupported):
            phase_depth.open_continuation(dest, intent, plan)
        with pytest.raises(phase_gate.PhaseUnsupported):
            phase_gate.prepare(dest)
        assert dest.phase_owner is None
    owner.close()


def test_read_send_facts_reject_unapproved_url_method_and_plan_change(tmp_path):
    from wscan import phase_depth, phase_gate
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    phase_gate.prepare(engine)
    assert phase_gate.send_facts(engine, owner, URL)["explicit_approval_covers"]
    assert phase_gate.send_facts(engine, owner, "", "", "")["explicit_approval_covers"]
    for url, method, resource in [(URL + "/extra", "GET", ""), (URL, "POST", ""), (URL, "GET", "Document")]:
        assert not phase_gate.send_facts(engine, owner, url, method, resource)["explicit_approval_covers"]
    owner._read_plan = phase_depth.ReadPlan(owner._read_plan.quick)
    assert not phase_gate.send_facts(engine, owner, URL)["explicit_approval_covers"]
    owner.close()


def test_binding_new_owner_cancels_previous_disconnect_grace(tmp_path):
    import asyncio
    from wscan.monitor import MonitorServer

    async def run():
        monitor = MonitorServer(port=0)
        task = asyncio.create_task(asyncio.sleep(30))
        monitor._disconnect_grace_task = task
        monitor.bind_phase_owner(None)
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()
        assert monitor._disconnect_grace_task is None

    asyncio.run(run())


def test_preauth_discover_boundary_precedes_any_inspection(tmp_path):
    import asyncio
    from types import SimpleNamespace
    from wscan.intervention import AbortScan
    owner = _owner(tmp_path, depth=pc.Depth.FULL, discover_action=pc.BoundaryAction.STOP)
    engine = _read_engine(tmp_path, owner)
    engine.login_url = URL
    calls = []

    async def navigate(*args, **kwargs):
        calls.append("capture")
        return True

    async def content():
        return "<form><input name='username'></form>"

    async def forms():
        return [{"action": URL, "method": "post", "fields": [{"name": "username"}]}]

    async def params():
        return []

    async def attack(*args, **kwargs):
        calls.append("inspect")

    engine._browser = SimpleNamespace(navigate=navigate, page=SimpleNamespace(url=URL, content=content),
                                      find_forms=forms, get_url_params=params)
    engine._attack_one_page = attack
    with pytest.raises(AbortScan):
        asyncio.run(engine._scan_login_form_preauth())
    assert calls == ["capture"]
    assert owner.execution_state.phase == pc.Phase.FINALIZE
    owner.close()


@pytest.mark.parametrize("timeout", [0, float("inf"), float("nan"), -1])
def test_authority_node_timeout_is_always_positive_and_finite(tmp_path, timeout):
    import asyncio
    import math
    from wscan import phase_gate
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    timeouts = []

    async def send(value):
        timeouts.append(value)

    asyncio.run(phase_gate.api_request(owner, URL, send, timeout=timeout))
    assert len(timeouts) == 1 and math.isfinite(timeouts[0]) and 0 < timeouts[0] <= 30000
    owner.close()


import asyncio
from types import SimpleNamespace
from wscan import phase_depth, phase_gate
from wscan.intervention import AbortScan

def test_definitely_unsent_seed_remains_retryable(tmp_path):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    calls = []

    async def get(url):
        calls.append(url)
        return SimpleNamespace(status_code=200, headers={}, text="", url=url,
                               body_unavailable=False, probe_binding=None)

    engine.scanners["security_headers"]._get = get
    original = phase_gate.begin_step

    def pause_before_send(engine):
        raise AbortScan("stopped before the first transport call")

    phase_gate.begin_step = pause_before_send
    try:
        with pytest.raises(AbortScan):
            asyncio.run(phase_depth.observe_seed(engine, URL))
    finally:
        phase_gate.begin_step = original
    assert calls == []
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    asyncio.run(phase_depth.observe_seed(engine, URL))
    actual = {"calls_after_retry": calls,
              "seed_states": [(w.logical_id, w.state.value) for w in owner.execution_state.work_refs]}
    owner.close()
    assert calls == [URL], actual


def test_rejected_continuation_preserves_existing_engine(tmp_path):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    phase_gate.prepare(engine)
    with pytest.raises(phase_gate.PhaseUnsupported, match="continuation_invalid"):
        phase_depth.open_continuation(engine, None, owner._read_plan)
    try:
        phase_gate.prepare(engine)
    finally:
        owner.close()


def test_full_preserves_explicit_timeout_over_30_seconds(tmp_path):
    from tests.test_phase_controls_depth import _direct_scanner
    owner = _owner(tmp_path, depth=pc.Depth.FULL, budget_limits=_finite_bounds())
    seen = []

    async def get(url, **kwargs):
        seen.append(kwargs["timeout"])
        async def text():
            return "ok"
        async def dispose():
            pass
        return SimpleNamespace(status=200, headers={}, url=url, text=text, dispose=dispose)

    scanner = _direct_scanner(owner, get)
    scanner.engine.timeout = 45
    asyncio.run(scanner._get(URL))
    owner.close()
    assert seen == [45000], seen


def test_remaining_active_time_is_recomputed_after_slot_wait(tmp_path):
    owner = _owner(tmp_path, budget_limits={**_finite_bounds(), "active_seconds": 10})
    seen = []
    reserve = owner.reserve_send_async

    async def wait_then_reserve(*args):
        budget = owner.execution_state.budget_ref
        owner.execution_state = replace(owner.execution_state,
                                        budget_ref=replace(budget, used={**budget.used, "active_seconds": 9.99}))
        return await reserve(*args)

    async def send(timeout):
        seen.append(timeout)

    owner.reserve_send_async = wait_then_reserve
    asyncio.run(phase_gate.api_request(owner, URL, send, timeout=30))
    owner.close()
    assert seen and seen[0] <= 10.1, seen


def test_cancel_before_rpc_starts_blocks_the_send(tmp_path):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    sends = []

    async def send(timeout):
        sends.append(owner.execution_state.status.value)

    async def run():
        task = asyncio.create_task(phase_gate.api_request(owner, URL, send))
        def cancel():
            receipt, _ = owner.apply_command(pc.ControlCommand(
                command_id="cancel-before-rpc", identity=owner.identity,
                expected_revision=owner.revision, kind=pc.ControlCommandKind.CANCEL))
            assert isinstance(receipt, pc.CommandReceipt)
        asyncio.get_running_loop().call_soon(cancel)
        await asyncio.gather(task, return_exceptions=True)
        await phase_gate.drain_api_requests(owner)

    asyncio.run(run())
    owner.close()
    assert sends == [], sends


@pytest.mark.parametrize("trial", range(3))
def test_caller_cancel_before_rpc_refunds_unsent_ticket(tmp_path, trial):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    sends = []
    async def send(timeout):
        sends.append(timeout)
    async def run():
        task = asyncio.create_task(phase_gate.api_request(owner, URL, send))
        asyncio.get_running_loop().call_soon(task.cancel)
        await asyncio.gather(task, return_exceptions=True)
        await phase_gate.drain_api_requests(owner)
    asyncio.run(run())
    assert sends == []
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
    assert owner.in_flight_count == 0
    owner.close()


@pytest.mark.parametrize("trial", range(3))
@pytest.mark.parametrize("scenario", ["handled", "pending", "handled_then_new"])
def test_request_cancellation_distinguishes_history_and_pending(tmp_path, trial, scenario):
    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    sends, settlements = [], []
    settle = owner.settle_send
    def count_settlement(ticket):
        settlements.append(ticket.ticket_id)
        settle(ticket)
    owner.settle_send = count_settlement

    async def send(timeout):
        sends.append(timeout)

    async def caller():
        task = asyncio.current_task()
        task.cancel()
        if scenario != "pending":
            try:
                await asyncio.sleep(0)
            except asyncio.CancelledError:
                pass
            assert task.cancelling() == 1
        if scenario == "handled_then_new":
            reserve = owner.reserve_send_async
            async def reserve_then_cancel(*args):
                ticket = await reserve(*args)
                asyncio.get_running_loop().call_soon(task.cancel)
                return ticket
            owner.reserve_send_async = reserve_then_cancel
        try:
            await phase_gate.api_request(owner, URL, send)
        except asyncio.CancelledError:
            assert scenario != "handled"
        finally:
            await phase_gate.drain_api_requests(owner)

    asyncio.run(caller())
    assert len(sends) == (1 if scenario == "handled" else 0)
    assert len(settlements) == (0 if scenario == "pending" else 1)
    assert owner.execution_state.budget_ref.used["target_requests"] == len(sends)
    assert owner.execution_state.budget_ref.reserved["target_requests"] == 0
    assert owner.execution_state.budget_ref.reserved["concurrency"] == 0
    assert owner.in_flight_count == 0
    owner.close()


@pytest.mark.parametrize("recording", [False, True])
def test_non_authority_api_request_adds_no_scheduling_point(tmp_path, recording):
    owner = _owner(tmp_path, depth=pc.Depth.FULL, recording_only=True) if recording else None
    events = []
    async def send(timeout):
        events.append("send")
    async def run():
        asyncio.get_running_loop().call_soon(events.append, "tick")
        await phase_gate.api_request(owner, URL, send)
        assert events == ["send"]
    asyncio.run(run())
    if owner is not None:
        owner.close()


def test_drain_yields_to_pending_done_callbacks():
    from types import SimpleNamespace

    class Bounded(set):
        passes = 0

        def __iter__(self):
            # 退行は event loop を塞ぎ timeout が効かないので、走査回数で打ち切る。
            self.passes += 1
            assert self.passes <= 10, "drain never yields to done callbacks"
            return super().__iter__()

    async def run():
        tasks = Bounded()
        task = asyncio.create_task(asyncio.sleep(0))
        tasks.add(task)
        task.add_done_callback(tasks.discard)
        while not task.done():
            await asyncio.sleep(0)
        assert len(tasks) == 1
        await phase_gate.drain_api_requests(SimpleNamespace(_api_requests=tasks))
        assert len(tasks) == 0

    asyncio.run(run())


def test_pending_cancel_at_api_request_leaves_seed_planned(tmp_path):
    from types import SimpleNamespace
    from wscan import phase_depth

    owner = _owner(tmp_path, budget_limits=_finite_bounds())
    engine = _read_engine(tmp_path, owner)
    calls, reservations = [], []
    reserve = owner.reserve_send_async

    async def count_reservation(*args):
        reservations.append(args)
        return await reserve(*args)

    owner.reserve_send_async = count_reservation

    async def get(url, **kwargs):
        calls.append(url)
        return SimpleNamespace(status=200, headers={}, url=url,
                               text=_body, body=_body, dispose=_dispose)

    async def _body():
        return b""

    async def _dispose():
        pass

    engine.browser._context = SimpleNamespace(request=SimpleNamespace(get=get))

    async def cancelled_run():
        asyncio.current_task().cancel()  # 要求済み・未配達
        await phase_depth.observe_seed(engine, URL)

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancelled_run())
    assert (calls, reservations) == ([], [])
    assert [(w.state, w.reason_code) for w in owner.execution_state.work_refs] == [
        (pc.WorkState.PLANNED, "read_not_sent")]

    assert asyncio.run(phase_depth.observe_seed(engine, URL)) is not None
    assert calls == [URL] and len(reservations) == 1
    owner.close()
