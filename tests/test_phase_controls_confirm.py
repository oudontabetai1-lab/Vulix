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
    assert owner2.plan_review_completed is True
    assert owner2.execution_state.status == pc.Status.RUNNING
    assert owner2.execution_state.admission_closed is False
