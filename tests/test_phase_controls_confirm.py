"""確認待ちの置き換え（fail-open timeout 廃止・切断/EOF 不承認・旧画面拒否）テスト。"""
from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from wscan import phase_contract as pc, phase_gate
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan, ScanController
from wscan.monitor import MonitorServer
from wscan.phase_runtime import PhaseRunOwner, SEND_FACTS

URL = "http://127.0.0.1:9000/app"


def _spec(
    *,
    discover_action: pc.BoundaryAction = pc.BoundaryAction.AUTO,
    plan_review_required: bool = False,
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
        depth=pc.Depth.FULL,
        start_phase=pc.Phase.PREPARE,
        end_phase=pc.Phase.FINALIZE,
        boundaries=boundaries,
        plan_review_required=plan_review_required,
    )


def _allow(*_):
    return dict.fromkeys(SEND_FACTS, True)


def _owner(
    tmp_path: Path,
    *,
    discover_action: pc.BoundaryAction = pc.BoundaryAction.AUTO,
    plan_review_required: bool = False,
    recording_only: bool = False,
    to_phase: pc.Phase = pc.Phase.DISCOVER,
    name: str = "scan",
) -> PhaseRunOwner:
    intent = pc.StartIntent(
        command_id=f"start-{name}",
        kind=pc.StartIntentKind.START,
        execution=_spec(
            discover_action=discover_action,
            plan_review_required=plan_review_required,
        ),
        source=None,
        rerun_phase=None,
        config={},
    )
    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path,
        scan_dir=tmp_path / name,
        target_url=URL,
        checks=["xss"],
        intent=intent,
        recording_only=recording_only,
    )
    assert owner is not None, receipt
    if not recording_only:
        owner.fact_provider = _allow
        owner.attach_controller(ScanController())
        if to_phase in (pc.Phase.DISCOVER, pc.Phase.EXPLORE):
            owner.advance_phase(pc.Phase.DISCOVER)
        if to_phase == pc.Phase.EXPLORE:
            owner.advance_phase(pc.Phase.EXPLORE)
    return owner


def _attempt_send(owner: PhaseRunOwner) -> int:
    sent = 0

    def handler(_req):
        nonlocal sent
        sent += 1
        return httpx.Response(200)

    engine = SimpleNamespace(phase_owner=owner)
    with httpx.Client(
        **phase_gate.client_kwargs(engine, {"transport": httpx.MockTransport(handler)})
    ) as client:
        with pytest.raises(AbortScan):
            client.get(URL)
    return sent


def test_default_false_has_no_stop_and_legacy_ws_works_without_authority(tmp_path: Path):
    """既定（authority なし・interactive=False）は無停止かつ旧経路不変。"""
    monitor = MonitorServer(port=0)
    rec_owner = _owner(tmp_path, recording_only=True, name="rec")
    monitor.bind_phase_owner(rec_owner)

    # 非 authority では旧 WS plan_confirm / crawl_review が従来どおり受理される。
    rej_plan = monitor._handle_client_message(json.dumps({"action": "plan_confirm", "edits": {"u": {}}}))
    assert rej_plan is None
    assert monitor.plan_confirm_event.is_set() is True

    rej_crawl = monitor._handle_client_message(json.dumps({"action": "crawl_review", "command": "continue"}))
    assert rej_crawl is None
    assert monitor.crawl_review_event.is_set() is True

    # interactive_plan=False では _phase_plan が wait_for_plan_confirm を呼ばずに通過する。
    engine = ScanEngine(
        url=URL,
        checks=["xss"],
        monitor=monitor,
        llm_provider="none",
        interactive_plan=False,
        interactive_crawl_review=False,
        output_dir=str(tmp_path / "out"),
    )
    called = []

    async def _fail_if_called(*_a, **_kw):
        called.append(1)
        return {}

    monitor.wait_for_plan_confirm = _fail_if_called  # type: ignore[method-assign]
    plans = asyncio.run(engine._phase_plan([]))
    assert plans == {}
    assert called == []


def test_non_authority_plan_confirm_with_null_edits_continues(tmp_path: Path):
    """回帰: 権限なし検査で旧 plan_confirm の edits=null（None）を受けても中止せず続行する。"""
    from wscan.engine import CrawledPage

    page = CrawledPage(
        url=URL,
        depth=0,
        forms=[{"action": URL, "method": "post", "inputs": [{"name": "q", "type": "text"}]}],
        url_params=[],
        html="<form><input name='q'></form>",
    )
    for use_planner in (False, True):
        monitor = MonitorServer(port=0)
        engine = ScanEngine(
            url=URL,
            checks=["xss"],
            monitor=monitor,
            llm_provider="none",
            use_planner=use_planner,
            interactive_plan=True,
            output_dir=str(tmp_path / f"legacy-null-{int(use_planner)}"),
        )

        async def _run():
            async def _send_null_edits():
                await asyncio.sleep(0.02)
                rej = monitor._handle_client_message(
                    json.dumps({"action": "plan_confirm", "edits": None})
                )
                assert rej is None

            sender = asyncio.create_task(_send_null_edits())
            plans = await engine._phase_plan([page])
            await sender
            return plans

        plans = asyncio.run(_run())
        assert URL in plans
        assert monitor.confirmed_plan_edits is None


def test_authority_crawl_review_timeout_is_disapproval_with_zero_sends(tmp_path: Path):
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER)
    monitor = MonitorServer(port=0)
    monitor.bind_phase_owner(owner)

    result = asyncio.run(monitor.wait_for_crawl_review(timeout=0.04))
    assert result["command"] == "cancel"
    assert result["approved"] is False
    assert result["reason_code"] == "approval_expired"
    assert owner.execution_state.status == pc.Status.WAITING_FOR_HUMAN
    assert owner.execution_state.admission_closed is True
    assert owner.execution_state.pending_confirmation is not None
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert _attempt_send(owner) == 0


def test_authority_plan_confirm_timeout_is_disapproval_with_zero_sends(tmp_path: Path):
    owner = _owner(tmp_path, plan_review_required=True, to_phase=pc.Phase.EXPLORE)
    monitor = MonitorServer(port=0)
    monitor.bind_phase_owner(owner)

    result = asyncio.run(monitor.wait_for_plan_confirm(timeout=0.04))
    assert result is None
    assert owner.execution_state.status == pc.Status.WAITING_FOR_HUMAN
    assert owner.execution_state.admission_closed is True
    assert owner.execution_state.pending_confirmation is not None
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert _attempt_send(owner) == 0


def test_authority_disconnect_invalidates_pending_confirmation_immediately(tmp_path: Path):
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER)
    monitor = MonitorServer(port=0)
    monitor._disconnect_grace_seconds = 0.0
    monitor.bind_phase_owner(owner)

    async def _run():
        waiter = asyncio.create_task(monitor.wait_for_crawl_review(timeout=60.0))
        await asyncio.sleep(0.02)
        monitor.notify_operator_disconnected()
        return await waiter

    result = asyncio.run(_run())
    assert result["command"] == "cancel"
    assert result["approved"] is False
    assert result["reason_code"] == "approval_expired"
    assert owner.execution_state.pending_confirmation is not None
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert owner.fence_active() is True
    assert _attempt_send(owner) == 0


def test_authority_cli_eof_disapproves_crawl_and_plan_with_zero_sends(tmp_path: Path):
    def _raise_eof(_prompt: str) -> str:
        raise EOFError("stdin closed")

    # Discover (interactive_crawl_review)
    owner1 = _owner(tmp_path, to_phase=pc.Phase.DISCOVER, name="cli1")
    engine1 = ScanEngine(
        url=URL,
        checks=["xss"],
        monitor=None,
        llm_provider="none",
        interactive_crawl_review=True,
        phase_owner=owner1,
        output_dir=str(tmp_path / "cli1"),
    )
    ok1 = asyncio.run(engine1._await_authority_cli_confirmation(kind="crawl_review", input_fn=_raise_eof))
    assert ok1 is False
    assert owner1.execution_state.pending_confirmation is not None
    assert owner1.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert owner1.fence_active() is True
    assert _attempt_send(owner1) == 0

    # Explore (interactive_plan)
    owner2 = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="cli2")
    engine2 = ScanEngine(
        url=URL,
        checks=["xss"],
        monitor=None,
        llm_provider="none",
        interactive_plan=True,
        phase_owner=owner2,
        output_dir=str(tmp_path / "cli2"),
    )
    ok2 = asyncio.run(engine2._await_authority_cli_confirmation(kind="plan_review", input_fn=_raise_eof))
    assert ok2 is False
    assert owner2.execution_state.pending_confirmation is not None
    assert owner2.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert owner2.fence_active() is True
    assert _attempt_send(owner2) == 0


def test_authority_rejects_legacy_ws_without_identity_and_sends_zero(tmp_path: Path):
    """旧画面の identity 無し plan_confirm / crawl_review は authority で拒否・0送信。"""
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER)
    monitor = MonitorServer(port=0)
    monitor.bind_phase_owner(owner)

    conf = owner.open_boundary_confirmation(pc.Phase.EXPLORE)
    assert isinstance(conf, pc.ConfirmationRecord)
    assert owner.execution_state.admission_closed is True

    rej_crawl = monitor._handle_client_message(
        json.dumps({"action": "crawl_review", "command": "continue"})
    )
    assert rej_crawl is not None and "crawl_review" in rej_crawl
    assert monitor.crawl_review_event.is_set() is False
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
    assert owner.execution_state.admission_closed is True

    rej_plan = monitor._handle_client_message(
        json.dumps({"action": "plan_confirm", "edits": {}})
    )
    assert rej_plan is not None and "plan_confirm" in rej_plan
    assert monitor.plan_confirm_event.is_set() is False
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
    assert _attempt_send(owner) == 0


def test_confirmation_ttl_capped_by_600s_and_grant_session_remaining(tmp_path: Path):
    owner = _owner(tmp_path, to_phase=pc.Phase.DISCOVER, name="ttl1")
    conf = owner.open_boundary_confirmation(
        pc.Phase.EXPLORE,
        grant_remaining_seconds=45.0,
        session_remaining_seconds=120.0,
    )
    assert isinstance(conf, pc.ConfirmationRecord)
    ttl = conf.expires_at_utc - conf.created_at_utc
    assert 44.0 <= ttl <= 45.5
    assert conf.monotonic_deadline is not None

    # 既定でも 600s を超えない。
    owner2 = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="ttl2")
    conf2 = owner2.open_plan_confirmation(
        grant_remaining_seconds=3600.0,
        session_remaining_seconds=1800.0,
    )
    assert isinstance(conf2, pc.ConfirmationRecord)
    assert conf2.expires_at_utc - conf2.created_at_utc <= pc.DEFAULT_CONFIRMATION_TIMEOUT_SECONDS + 0.1


def test_authority_typed_confirm_boundary_approves_and_resumes(tmp_path: Path):
    # Discover -> Explore の型付き確認承認
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="ok1")
    monitor = MonitorServer(port=0)
    monitor.bind_phase_owner(owner)

    async def _approve_discover():
        waiter = asyncio.create_task(monitor.wait_for_crawl_review(timeout=10.0))
        await asyncio.sleep(0.02)
        pending = owner.execution_state.pending_confirmation
        assert pending is not None
        facts = replace(
            owner._default_guard_facts(),
            decided_by="op-1",
            next_visit_id="visit-explore-1",
            exit_transition_id="tr-exit-1",
            enter_transition_id="tr-enter-1",
        )
        res, _ = owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-confirm-disc",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
                phase_visit_id=owner.execution_state.phase_visit_id,
                confirmation_id=pending.confirmation_id,
            ),
            guard_facts=facts,
        )
        assert isinstance(res, pc.CommandReceipt), res
        return await waiter

    res_disc = asyncio.run(_approve_discover())
    assert res_disc["approved"] is True
    assert res_disc["command"] == "continue"
    assert owner.execution_state.phase == pc.Phase.EXPLORE
    assert owner.execution_state.status == pc.Status.RUNNING
    assert owner.execution_state.admission_closed is False

    # Explore 送信前プラン確認の型付き承認
    owner2 = _owner(tmp_path, plan_review_required=True, to_phase=pc.Phase.EXPLORE, name="ok2")
    monitor2 = MonitorServer(port=0)
    monitor2.bind_phase_owner(owner2)

    async def _approve_plan():
        waiter = asyncio.create_task(monitor2.wait_for_plan_confirm(timeout=10.0))
        await asyncio.sleep(0.02)
        pending = owner2.execution_state.pending_confirmation
        assert pending is not None
        facts = replace(owner2._default_guard_facts(), decided_by="op-1")
        res, _ = owner2.apply_command(
            pc.ControlCommand(
                command_id="cmd-confirm-plan",
                identity=owner2.identity,
                expected_revision=owner2.revision,
                kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
                phase_visit_id=owner2.execution_state.phase_visit_id,
                confirmation_id=pending.confirmation_id,
            ),
            guard_facts=facts,
        )
        assert isinstance(res, pc.CommandReceipt), res
        return await waiter

    edits = asyncio.run(_approve_plan())
    assert edits == {}
    assert owner2.execution_state.is_plan_review_approved() is True
    assert owner2.execution_state.status == pc.Status.RUNNING
    assert owner2.execution_state.admission_closed is False


def test_open_plan_confirmation_uses_reducer_and_enforces_state_head_and_faults(tmp_path: Path):
    """計画確認開始は reducer 経由で revision/receipt/head/状態/保存失敗を守る。"""
    # 1) 終端 (CANCELED) からは開けない。
    o_term = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="rf1-term")
    o_term.finish_execution("aborted")
    assert o_term.execution_state.status == pc.Status.CANCELED
    rej_term = o_term.open_plan_confirmation()
    assert isinstance(rej_term, pc.Rejection)
    assert o_term.execution_state.status == pc.Status.CANCELED

    # 2) EXPIRED 済みの計画確認・出口確認は新しい PENDING で上書きできない。
    o_exp = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="rf1-exp")
    rev0 = o_exp.revision
    conf = o_exp.open_plan_confirmation()
    assert isinstance(conf, pc.ConfirmationRecord)
    assert o_exp.revision == rev0 + 1
    assert any(t.outcome == pc.TransitionOutcome.WAITING and t.boundary_decision_ref == conf.confirmation_id
               for t in o_exp.execution_state.phase_transitions)
    o_exp.expire_pending_confirmation(force_timeout=True)
    assert o_exp.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    rej_reopen = o_exp.open_plan_confirmation()
    assert isinstance(rej_reopen, pc.Rejection)
    assert o_exp.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED

    o_bexp = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="rf1-bexp")
    bconf = o_bexp.open_boundary_confirmation(pc.Phase.EXPLORE)
    assert isinstance(bconf, pc.ConfirmationRecord)
    o_bexp.expire_pending_confirmation(force_timeout=True)
    rej_breopen = o_bexp.open_boundary_confirmation(pc.Phase.EXPLORE)
    assert isinstance(rej_breopen, pc.Rejection)
    assert o_bexp.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED

    # 3) stale head epoch は clobber しない。
    o_stale = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="rf1-stale")
    head_path = tmp_path / ".phase_lineages" / f"{o_stale.lineage_id}.head.json"
    ptr = json.loads(head_path.read_text(encoding="utf-8"))
    ptr["owner_epoch"] = 99
    head_path.write_text(json.dumps(ptr), encoding="utf-8")
    rej_stale = o_stale.open_plan_confirmation()
    assert isinstance(rej_stale, pc.Rejection)
    assert json.loads(head_path.read_text(encoding="utf-8"))["owner_epoch"] == 99

    # 4) 保存失敗は fail-closed にし、以降の _apply_command も _persistence_failed で拒否する。
    o_fault = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="rf1-fault")
    o_fault.fault_hook = lambda stage: (_ for _ in ()).throw(OSError("disk full")) if stage == "before_snapshot" else None
    rej_fault = o_fault.open_plan_confirmation()
    assert isinstance(rej_fault, pc.Rejection)
    assert o_fault._persistence_failed is True
    assert o_fault.execution_state.admission_closed is True
    o_fault.fault_hook = None
    rej_after, _ = o_fault.apply_command(
        pc.ControlCommand(
            command_id="cmd-after-persist-fail",
            identity=o_fault.identity,
            expected_revision=o_fault.revision,
            kind=pc.ControlCommandKind.PAUSE,
        )
    )
    assert isinstance(rej_after, pc.Rejection)
    assert rej_after.reason_code == "persistence_failed"


def test_plan_approval_bound_to_visit_plan_revision_and_depth(tmp_path: Path):
    """計画承認は (phase_visit_id, plan_revision, depth) に束縛し永続状態から判定する。"""
    from wscan import checkpoint as cp
    from wscan.phase_runtime import execution_state_from_dict

    limits = {"target_requests": 20, "active_seconds": 120.0, "work_steps": 20, "concurrency": 2}
    caps = pc.SpecCapabilities(
        depth_bounds=pc.DepthBounds(target_requests=20, active_seconds=120.0, work_steps=20, concurrency=2)
    )
    intent = pc.StartIntent(
        command_id="start-rf2",
        kind=pc.StartIntentKind.START,
        execution=pc.ExecutionSpec(
            schema_version=1,
            depth=pc.Depth.QUICK,
            start_phase=pc.Phase.PREPARE,
            end_phase=pc.Phase.FINALIZE,
            boundaries=tuple(pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO) for p in pc.SUPPORTED_BOUNDARY_PHASES),
            plan_review_required=True,
        ),
        source=None,
        rerun_phase=None,
        config={},
    )
    owner, _ = PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "rf2", target_url=URL, checks=["xss"],
        intent=intent, budget_limits=limits, capabilities=caps,
    )
    assert owner is not None
    owner.fact_provider = _allow
    owner.attach_controller(ScanController())
    owner.advance_phase(pc.Phase.DISCOVER)
    owner.advance_phase(pc.Phase.EXPLORE)

    engine = ScanEngine(url=URL, checks=["xss"], llm_provider="none", phase_owner=owner, output_dir=str(tmp_path / "rf2"))
    assert phase_gate.send_facts(engine, owner)["plan_review_completed"] is False

    conf = owner.open_plan_confirmation()
    assert isinstance(conf, pc.ConfirmationRecord)
    facts = replace(owner._default_guard_facts(), decided_by="op-1")
    res, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-rf2-approve",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id=owner.execution_state.phase_visit_id,
            confirmation_id=conf.confirmation_id,
        ),
        guard_facts=facts,
    )
    assert isinstance(res, pc.CommandReceipt), res
    assert phase_gate.send_facts(engine, owner)["plan_review_completed"] is True

    # 永続 checkpoint からの復元後も承認済み状態が保持される。
    reloaded = execution_state_from_dict(cp.load_checkpoint(tmp_path / "rf2").execution)
    assert reloaded.is_plan_review_approved() is True

    # PAUSE → ContinueWithDepthCommand(FULL) で depth と plan_revision が変わると無効化される。
    owner.apply_command(pc.ControlCommand(
        command_id="cmd-rf2-pause", identity=owner.identity,
        expected_revision=owner.revision, kind=pc.ControlCommandKind.PAUSE,
    ))
    up_res, _ = owner.apply_command(pc.ContinueWithDepthCommand(
        command_id="cmd-rf2-up", identity=owner.identity,
        expected_revision=owner.revision, expected_plan_revision=owner.execution_state.plan_revision,
        phase_visit_id=owner.execution_state.phase_visit_id, target_depth=pc.Depth.FULL,
    ))
    assert isinstance(up_res, pc.CommandReceipt), up_res
    assert phase_gate.send_facts(engine, owner)["plan_review_completed"] is False

    # 再承認後に Explore を再訪（DISCOVER → EXPLORE）すると新 phase_visit_id になり無効化される。
    conf2 = owner.open_plan_confirmation()
    assert isinstance(conf2, pc.ConfirmationRecord)
    res2, _ = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-rf2-approve2", identity=owner.identity, expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id=owner.execution_state.phase_visit_id, confirmation_id=conf2.confirmation_id,
        ),
        guard_facts=replace(owner._default_guard_facts(), decided_by="op-1"),
    )
    assert isinstance(res2, pc.CommandReceipt), res2
    assert phase_gate.send_facts(engine, owner)["plan_review_completed"] is True

    owner.advance_phase(pc.Phase.DISCOVER)
    owner.advance_phase(pc.Phase.EXPLORE)
    assert phase_gate.send_facts(engine, owner)["plan_review_completed"] is False


def test_cli_confirmation_timeout_exits_promptly_and_ignores_late_input(tmp_path: Path):
    """CLI 確認の timeout 後にプロセス終了がハングせず、遅延入力も承認に使わない。"""
    import subprocess
    import sys
    import threading

    # 1) 実サブプロセスで開いた stdin パイプ（無入力・非 EOF）の timeout 後即終了を確認。
    code = f"""
import asyncio
from pathlib import Path
from wscan import phase_contract as pc
from wscan.engine import ScanEngine
from wscan.intervention import ScanController
from wscan.phase_runtime import PhaseRunOwner, SEND_FACTS

tmp = Path({str(tmp_path / 'rf3-sub')!r})
spec = pc.ExecutionSpec(1, pc.Depth.FULL, pc.Phase.PREPARE, pc.Phase.FINALIZE,
                        tuple(pc.BoundaryRule(p, pc.BoundaryAction.AUTO) for p in pc.SUPPORTED_BOUNDARY_PHASES))
intent = pc.StartIntent('start-sub', pc.StartIntentKind.START, spec, None, None, {{}})
owner, _ = PhaseRunOwner.start_new(output_base=tmp, scan_dir=tmp / 'scan', target_url={URL!r}, checks=['xss'], intent=intent)
owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
owner.attach_controller(ScanController())
owner.advance_phase(pc.Phase.DISCOVER)
owner.advance_phase(pc.Phase.EXPLORE)
eng = ScanEngine(url={URL!r}, checks=['xss'], monitor=None, llm_provider='none', phase_owner=owner, output_dir=str(tmp / 'scan'))
ok = asyncio.run(eng._await_authority_cli_confirmation(kind='plan_review', timeout=0.05))
print('OK=' + str(ok) + ' DEC=' + owner.execution_state.pending_confirmation.decision.value)
"""
    proc = subprocess.Popen(
        [sys.executable, "-c", code],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        # stdin を閉じずに（非 EOF のまま）プロセスが timeout 後に終了することを検証する。
        proc.wait(timeout=2.0)
        stdout = proc.stdout.read() if proc.stdout else ""
        stderr = proc.stderr.read() if proc.stderr else ""
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        pytest.fail("CLI confirmation timeout hung process exit")
    finally:
        if proc.stdin:
            proc.stdin.close()
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()
    assert proc.returncode == 0, stderr
    assert "OK=False DEC=expired" in stdout

    # 2) 期限後に届いた 'y' 入力は承認に使われない。
    owner = _owner(tmp_path, to_phase=pc.Phase.EXPLORE, name="rf3-late")
    eng = ScanEngine(url=URL, checks=["xss"], monitor=None, llm_provider="none", phase_owner=owner, output_dir=str(tmp_path / "rf3-late"))
    release = threading.Event()

    def _late_yes(_prompt: str) -> str:
        release.wait(timeout=1.0)
        return "y"

    ok = asyncio.run(eng._await_authority_cli_confirmation(kind="plan_review", timeout=0.05, input_fn=_late_yes))
    release.set()
    assert ok is False
    assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert owner.execution_state.admission_closed is True


def test_disconnect_grace_cancels_on_reconnect_and_expires_after_grace(tmp_path: Path):
    """単一タブ再読み込みの瞬間切断は猶予内に再接続すれば失効せず、猶予超過で失効する。"""
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="grace-rec")
    monitor = MonitorServer(port=0)
    assert monitor._disconnect_grace_seconds == 10.0
    monitor._disconnect_grace_seconds = 0.15
    monitor.bind_phase_owner(owner)

    async def _reload_then_approve():
        waiter = asyncio.create_task(monitor.wait_for_crawl_review(timeout=10.0))
        await asyncio.sleep(0.02)
        monitor.notify_operator_disconnected()
        await asyncio.sleep(0.04)
        # 猶予中はまだ PENDING のまま、かつ送信は 0（admission_closed=True）。
        assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
        assert owner.execution_state.admission_closed is True
        # 再接続で猶予タイマを取消。
        monitor.notify_operator_connected()
        await asyncio.sleep(0.18)
        assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
        # 型付き承認で通過する。
        pending = owner.execution_state.pending_confirmation
        facts = replace(
            owner._default_guard_facts(),
            decided_by="op-1",
            next_visit_id="visit-rf4-exp",
            exit_transition_id="tr-rf4-exit",
            enter_transition_id="tr-rf4-enter",
        )
        owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-rf4-ok", identity=owner.identity, expected_revision=owner.revision,
                kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
                phase_visit_id=owner.execution_state.phase_visit_id, confirmation_id=pending.confirmation_id,
            ),
            guard_facts=facts,
        )
        return await waiter

    res = asyncio.run(_reload_then_approve())
    assert res["approved"] is True
    assert monitor._disconnect_grace_task is None or monitor._disconnect_grace_task.done()

    # 再接続しなければ猶予経過後に失効する。
    owner2 = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="rf4-exp")
    monitor2 = MonitorServer(port=0)
    monitor2._disconnect_grace_seconds = 0.05
    monitor2.bind_phase_owner(owner2)

    async def _disconnect_no_reconnect():
        waiter = asyncio.create_task(monitor2.wait_for_crawl_review(timeout=10.0))
        await asyncio.sleep(0.02)
        monitor2.notify_operator_disconnected()
        return await waiter

    res2 = asyncio.run(_disconnect_no_reconnect())
    assert res2["approved"] is False
    assert res2["reason_code"] == "approval_expired"
    assert owner2.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.EXPIRED
    assert monitor2._disconnect_grace_task is None or monitor2._disconnect_grace_task.done()

    # 検査終了（terminal status）およびサーバ停止（shutdown handler）で猶予 task が確実に片付く。
    owner3 = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="grace-clean")
    monitor3 = MonitorServer(port=0)
    monitor3._disconnect_grace_seconds = 10.0
    monitor3.bind_phase_owner(owner3)
    owner3.open_boundary_confirmation(pc.Phase.EXPLORE)

    async def _check_cleanup():
        monitor3.notify_operator_disconnected()
        task = monitor3._disconnect_grace_task
        assert task is not None and not task.done()
        monitor3._transition_scan_status("done")
        await asyncio.sleep(0)
        assert task.cancelled() or task.done()
        assert monitor3._disconnect_grace_task is None

        # shutdown handler も登録されており猶予 task を片付ける。
        monitor3.notify_operator_disconnected()
        task2 = monitor3._disconnect_grace_task
        assert task2 is not None and not task2.done()
        for handler in monitor3.app.router.on_shutdown:
            if handler == monitor3.cancel_disconnect_grace:
                handler()
        await asyncio.sleep(0)
        assert task2.cancelled() or task2.done()

    asyncio.run(_check_cleanup())


def test_discover_to_explore_confirm_approval_creates_surface_model_artifact(tmp_path: Path):
    """Discover→Explore 確認承認で SURFACE_MODEL が生成され Explore 送信が通る。"""
    owner = _owner(tmp_path, discover_action=pc.BoundaryAction.CONFIRM, to_phase=pc.Phase.DISCOVER, name="rf5")
    engine = ScanEngine(url=URL, checks=["xss"], llm_provider="none", phase_owner=owner, output_dir=str(tmp_path / "rf5"))
    phase_gate.prepare(engine)

    conf = owner.open_boundary_confirmation(pc.Phase.EXPLORE)
    assert isinstance(conf, pc.ConfirmationRecord)
    facts = replace(
        owner._default_guard_facts(),
        decided_by="op-1",
        next_visit_id="visit-rf5-exp",
        exit_transition_id="tr-rf5-exit",
        enter_transition_id="tr-rf5-enter",
    )
    res, st = owner.apply_command(
        pc.ControlCommand(
            command_id="cmd-rf5-confirm",
            identity=owner.identity,
            expected_revision=owner.revision,
            kind=pc.ControlCommandKind.CONFIRM_BOUNDARY,
            phase_visit_id=owner.execution_state.phase_visit_id,
            confirmation_id=conf.confirmation_id,
        ),
        guard_facts=facts,
    )
    assert isinstance(res, pc.CommandReceipt), res
    assert st.phase == pc.Phase.EXPLORE
    assert any(a.kind == pc.ArtifactKind.SURFACE_MODEL and a.validity == pc.ArtifactValidity.READY for a in st.artifact_refs)

    # 承認後の Explore で送信予約が artifact_stale で落ちずに通る。
    owner.advance_phase(pc.Phase.EXPLORE)
    ticket = owner.reserve_send(URL, "GET")
    owner.settle_send(ticket)
