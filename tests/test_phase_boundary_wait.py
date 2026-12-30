"""driver の区切りで永続確認を待つ。browser・対象への通信は使わない。"""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading
import time
from unittest.mock import AsyncMock

import pytest

from wscan import phase_contract as pc, phase_runtime as runtime
from wscan.engine import ScanEngine
from wscan.intervention import AbortScan
from wscan.monitor import MonitorServer
from tests.test_phase_controls_confirm import _attempt_send
from tests.test_phase_controls_api import client, live, server, post, command  # noqa: F401


def owner_for(tmp_path, after, depth="full", action="confirm", end="finalize"):
    bounds = pc.DepthBounds(target_requests=20, active_seconds=30, work_steps=20, concurrency=1)
    spec = pc.ExecutionSpec(
        schema_version=1, depth=pc.Depth(depth), start_phase=pc.Phase.PREPARE,
        end_phase=pc.Phase(end), boundaries=tuple(
            pc.BoundaryRule(after=p, action=pc.BoundaryAction(action if p.value == after else "auto"))
            for p in pc.SUPPORTED_BOUNDARY_PHASES))
    intent = pc.StartIntent(command_id="start", kind=pc.StartIntentKind.START,
                            execution=spec, source=None, rerun_phase=None, config={})
    owner, result = runtime.PhaseRunOwner.start_new(
        output_base=tmp_path, scan_dir=tmp_path / "scan", intent=intent,
        target_url="http://127.0.0.1:9/", checks=["security_headers"],
        capabilities=pc.SpecCapabilities(depth_bounds=bounds),
        budget_limits={"target_requests": 20, "active_seconds": 30, "work_steps": 20, "concurrency": 1})
    assert owner is not None, result
    owner.fact_provider = lambda *_: dict.fromkeys(runtime.SEND_FACTS, True)
    return owner


CASES = [("full", p.value) for p in pc.SUPPORTED_BOUNDARY_PHASES] + [
    (depth, phase) for depth in ("quick", "adaptive") for phase in ("prepare", "discover")]


@pytest.mark.parametrize("depth,after", CASES)
@pytest.mark.parametrize("decision", ["approve", "refuse", "expire", "disconnect"])
def test_driver_waits_without_sends(tmp_path, depth, after, decision):
    owner = owner_for(tmp_path, after, depth)
    monitor = MonitorServer(port=0)
    engine = ScanEngine(url="http://127.0.0.1:9/", checks=["security_headers"],
                        llm_provider="none", monitor=monitor, output_dir=str(tmp_path / "scan"))
    engine._bind_phase_owner(owner)
    monitor.bind_phase_owner(owner)
    phases = list(pc.PHASE_ORDER)
    index = phases.index(pc.Phase(after))
    for phase in phases[1:index + 1]:
        owner.advance_phase(phase)
    target = (pc.Phase.FINALIZE if depth != "full" and after == "discover" else phases[index + 1])

    async def run():
        task = asyncio.create_task(engine._record_phase(target.value))
        try:
            for _ in range(100):
                await asyncio.sleep(0.001)
                if owner.execution_state.pending_confirmation is not None and monitor._phase_disconnect_event:
                    break
                if task.done():
                    await task
                    pytest.fail("driver returned before asking")
            pending = owner.execution_state.pending_confirmation
            assert pending and pending.decision == pc.ConfirmationDecision.PENDING
            assert not task.done()
            assert _attempt_send(owner) == 0
            if decision == "expire":
                owner.expire_pending_confirmation(force_timeout=True)
            elif decision == "disconnect":
                monitor._phase_disconnect_event.set()
            else:
                result, _ = owner.apply_operator_command(pc.ControlCommand(
                    command_id="answer", identity=owner.identity, expected_revision=owner.revision,
                    kind=(pc.ControlCommandKind.CONFIRM_BOUNDARY if decision == "approve"
                          else pc.ControlCommandKind.REFUSE_BOUNDARY),
                    phase_visit_id=pending.phase_visit_id, confirmation_id=pending.confirmation_id),
                    principal="operator")
                assert not isinstance(result, pc.Rejection), result
            if decision == "approve":
                await asyncio.wait_for(task, 1)
                assert owner.execution_state.phase == target
            else:
                if target == pc.Phase.FINALIZE:
                    await asyncio.wait_for(task, 1)
                else:
                    with pytest.raises(AbortScan):
                        await asyncio.wait_for(task, 1)
                assert _attempt_send(owner) == 0
                assert owner.fence_active()
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    try:
        asyncio.run(run())
    finally:
        monitor.cancel_disconnect_grace()
        owner.close()


@pytest.mark.parametrize("depth,after", CASES)
def test_stop_applies_including_finalize(tmp_path, depth, after):
    owner = owner_for(tmp_path, after, depth, action="stop")
    try:
        phases = list(pc.PHASE_ORDER)
        index = phases.index(pc.Phase(after))
        for phase in phases[1:index + 1]:
            owner.advance_phase(phase)
        target = pc.Phase.FINALIZE if depth != "full" and after == "discover" else phases[index + 1]
        owner.advance_phase(target)
        assert owner.execution_state.phase == pc.Phase.FINALIZE
        assert owner.execution_state.reason_code == "planned_boundary_stop"
        assert _attempt_send(owner) == 0
        owner.finish_execution("done")
        assert owner.execution_state.status == pc.Status.PARTIAL
        assert owner.execution_state.reason_code == "planned_boundary_stop"
    finally:
        owner.close()


@pytest.mark.parametrize("kind", ["pause", "stop_at_safe_boundary", "cancel"])
def test_reducing_commands_accept_the_displayed_revision_once(server, live, kind):
    body = command(live, kind)
    live.advance_phase(pc.Phase.DISCOVER)
    active, stop = threading.Event(), threading.Event()

    def traffic():
        count = 0
        while not stop.is_set():
            try:
                live.begin_step()
                ticket = live.reserve_send("http://127.0.0.1/")
                live.dispatch_send(ticket)
                live.settle_send(ticket)
                with live._dispatch_lock:
                    if live.execution_state.status == pc.Status.RUNNING:
                        live.advance_phase(pc.Phase.EXPLORE if live.execution_state.phase == pc.Phase.DISCOVER
                                           else pc.Phase.DISCOVER)
            except runtime.PhaseFenceBlocked:
                break
            count += 1
            if count >= 6:
                active.set()
            time.sleep(0.001)

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(traffic)
        try:
            assert active.wait(3)
            assert not future.done()
            result = post(server, body)  # revision が進み続ける状態で 1 回だけ送る。
        finally:
            stop.set()
            future.result(timeout=3)
    assert result.status_code == 200, result.text
    assert result.json()["receipt"]["admitted_revision"] > body["expected_revision"] + 5
    saved = (live.scan_dir / "checkpoint.json").read_bytes()
    assert post(server, body).json()["receipt"] == result.json()["receipt"]
    assert (live.scan_dir / "checkpoint.json").read_bytes() == saved
    live._unit_open = False  # 区切り停止は、既に開始した単位の後で送信を止める。
    assert _attempt_send(live) == 0


@pytest.mark.parametrize("kind", ["pause", "stop_at_safe_boundary", "cancel"])
def test_reducing_commands_keep_identity_and_future_revision_checks(server, live, kind):
    body = command(live, kind)
    bad_owner = {**body, "identity": {**body["identity"], "owner_epoch": live.owner_epoch + 1}}
    assert post(server, bad_owner).json()["reason_code"] == "identity_mismatch"
    future = {**body, "expected_revision": live.revision + 1}
    assert post(server, future).json()["reason_code"] == "stale_revision"


def test_deeply_nested_checkpoint_matches_other_corruption(server, tmp_path):
    directory = tmp_path / "broken"
    directory.mkdir()
    checkpoint = directory / "checkpoint.json"
    observed = []
    for content in ("{", '{"nested":' + '[' * 200000 + '0' + ']' * 200000 + '}'):
        checkpoint.write_text(content)
        observed.append([client(server).get(f"/api/v1/scans/broken/{suffix}").json()
                         for suffix in ("execution", "resume")])
    assert observed[0] == observed[1]
    assert not observed[1][1]["resumable"]


def test_no_monitor_refuses_confirmation_before_launch(tmp_path, monkeypatch):
    owner = owner_for(tmp_path, "prepare")
    engine = ScanEngine(url="http://127.0.0.1:9/", checks=["security_headers"], llm_provider="none",
                        output_dir=str(tmp_path / "scan"))
    engine._bind_phase_owner(owner)
    launch = AsyncMock()
    monkeypatch.setattr(engine._browser, "init", launch)
    try:
        from wscan.phase_gate import PhaseUnsupported
        with pytest.raises(PhaseUnsupported, match="confirm_boundary_unsupported"):
            asyncio.run(engine._run())
        launch.assert_not_awaited()
    finally:
        owner.close()


def test_empty_manual_plan_still_asks(tmp_path):
    owner = owner_for(tmp_path, "prepare", action="auto")
    owner.advance_phase(pc.Phase.DISCOVER)
    owner.advance_phase(pc.Phase.EXPLORE)
    monitor = MonitorServer(port=0)
    engine = ScanEngine(url="http://127.0.0.1:9/", checks=["security_headers"], llm_provider="none",
                        output_dir=str(tmp_path / "scan"), monitor=monitor,
                        interactive_plan=True, use_planner=False)
    engine._bind_phase_owner(owner)
    engine._confirm_plan_review = AsyncMock()
    try:
        assert asyncio.run(engine._phase_plan([])) == {}
        engine._confirm_plan_review.assert_awaited_once_with({})
    finally:
        owner.close()


@pytest.mark.parametrize("action", ["stop", "confirm"])
def test_direct_clean_finalize_honors_boundary(tmp_path, action):
    owner = owner_for(tmp_path, "validate", action=action)
    try:
        for phase in (pc.Phase.DISCOVER, pc.Phase.EXPLORE, pc.Phase.VALIDATE):
            owner.advance_phase(phase)
        cmd = pc.CloseToFinalizeCommand(command_id="close", identity=owner.identity,
            expected_revision=owner.revision, phase_visit_id=owner.execution_state.phase_visit_id,
            next_visit_id="next", exit_transition_id="exit", enter_transition_id="enter",
            exit_outcome=pc.PhaseVisitOutcome.COMPLETED, reason_code="driver_phase_exited")
        result, _ = owner.apply_command(cmd)
        assert not isinstance(result, pc.Rejection), result
        if action == "stop":
            assert owner.execution_state.reason_code == "planned_boundary_stop"
        else:
            assert owner.execution_state.pending_confirmation.decision == pc.ConfirmationDecision.PENDING
        before = owner.revision
        assert not isinstance(owner.apply_command(cmd)[0], pc.Rejection)
        assert owner.revision == before
        assert _attempt_send(owner) == 0
    finally:
        owner.close()


@pytest.mark.parametrize("depth,after", CASES)
def test_live_boundary_confirm_is_honored(tmp_path, depth, after):
    owner = owner_for(tmp_path, after, depth, action="auto")
    phases = list(pc.PHASE_ORDER)
    index = phases.index(pc.Phase(after))
    for phase in phases[1:index + 1]:
        owner.advance_phase(phase)
    command = pc.BoundaryPlanUpdate(
        command_id="change", identity=owner.identity, expected_revision=owner.revision,
        phase_visit_id=owner.execution_state.phase_visit_id,
        kind=pc.BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
        boundary_action=pc.BoundaryAction.CONFIRM, expected_plan_revision=owner.execution_state.plan_revision)
    try:
        result, _ = owner.apply_operator_command(command, principal="operator")
        assert not isinstance(result, pc.Rejection), result
        target = pc.Phase.FINALIZE if depth != "full" and after == "discover" else phases[index + 1]
        owner.advance_phase(target)
        pending = owner.execution_state.pending_confirmation
        assert pending and pending.decision == pc.ConfirmationDecision.PENDING
        assert _attempt_send(owner) == 0
    finally:
        owner.close()


def test_live_unwaitable_boundary_is_refused(tmp_path):
    owner = owner_for(tmp_path, "prepare", action="auto")
    try:
        owner.advance_phase(pc.Phase.FINALIZE)
        result, _ = owner.apply_operator_command(pc.BoundaryPlanUpdate(
            command_id="change", identity=owner.identity, expected_revision=owner.revision,
            phase_visit_id=owner.execution_state.phase_visit_id,
            kind=pc.BoundaryPlanUpdateKind.FINISH_CURRENT_PHASE_THEN_BOUNDARY,
            boundary_action=pc.BoundaryAction.CONFIRM, expected_plan_revision=owner.execution_state.plan_revision),
            principal="operator")
        assert result.reason_code == "confirm_boundary_unsupported"
    finally:
        owner.close()


@pytest.mark.parametrize("after", ["prepare", "discover", "explore", "validate"])
def test_selected_end_still_requires_confirmation(tmp_path, after):
    owner = owner_for(tmp_path, after, end=after)
    try:
        phases = list(pc.PHASE_ORDER)
        index = phases.index(pc.Phase(after))
        for phase in phases[1:index + 1]:
            owner.advance_phase(phase)
        owner.advance_phase(phases[index + 1])
        pending = owner.execution_state.pending_confirmation
        assert pending and pending.to_phase == pc.Phase.FINALIZE
        assert _attempt_send(owner) == 0
    finally:
        owner.close()


def test_second_discovery_visit_asks_again(tmp_path):
    owner = owner_for(tmp_path, "discover")
    monitor = MonitorServer(port=0)
    engine = ScanEngine(url="http://127.0.0.1:9/", checks=["security_headers"],
                        llm_provider="none", monitor=monitor, output_dir=str(tmp_path / "scan"))
    engine._bind_phase_owner(owner)
    monitor.bind_phase_owner(owner)

    async def run():
        asked = []
        for _ in range(2):
            await engine._record_phase("discover")
            task = asyncio.create_task(engine._record_phase("explore"))
            try:
                for _ in range(100):
                    await asyncio.sleep(0.001)
                    pending = owner.execution_state.pending_confirmation
                    if pending:
                        break
                assert pending and not task.done()
                asked.append(pending.confirmation_id)
                assert _attempt_send(owner) == 0
                result, _ = owner.apply_operator_command(pc.ControlCommand(
                    command_id=f"approve-{len(asked)}", identity=owner.identity, expected_revision=owner.revision,
                    phase_visit_id=pending.phase_visit_id, confirmation_id=pending.confirmation_id,
                    kind=pc.ControlCommandKind.CONFIRM_BOUNDARY), principal="operator")
                assert not isinstance(result, pc.Rejection), result
                await asyncio.wait_for(task, 1)
            finally:
                if not task.done():
                    task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        assert len(set(asked)) == 2
        assert sum(v.phase == pc.Phase.DISCOVER for v in owner.execution_state.phase_visits) == 2

    try:
        asyncio.run(run())
    finally:
        owner.close()


def test_pause_received_after_approval_is_still_a_pause(tmp_path):
    owner = owner_for(tmp_path, "prepare")
    monitor = MonitorServer(port=0)
    engine = ScanEngine(url="http://127.0.0.1:9/", checks=["security_headers"],
                        llm_provider="none", monitor=monitor, output_dir=str(tmp_path / "scan"))
    engine._bind_phase_owner(owner)
    paused = asyncio.Event()

    async def approve_then_pause(owner, pending, **_):
        owner.apply_operator_command(pc.ControlCommand(
            command_id="approve", identity=owner.identity, expected_revision=owner.revision,
            phase_visit_id=pending.phase_visit_id, confirmation_id=pending.confirmation_id,
            kind=pc.ControlCommandKind.CONFIRM_BOUNDARY), principal="operator")
        owner.apply_operator_command(pc.ControlCommand(
            command_id="pause", identity=owner.identity, expected_revision=owner.revision,
            kind=pc.ControlCommandKind.PAUSE), principal="operator")
        paused.set()
        return True, "boundary_approved", pending.confirmation_id

    monitor._wait_authority_confirmation = approve_then_pause

    async def run():
        task = asyncio.create_task(engine._record_phase("discover"))
        try:
            await asyncio.wait_for(paused.wait(), 1)
            await asyncio.sleep(0.01)
            assert not task.done()
            assert _attempt_send(owner) == 0
            owner.apply_operator_command(pc.ControlCommand(
                command_id="resume", identity=owner.identity, expected_revision=owner.revision,
                kind=pc.ControlCommandKind.RESUME), principal="operator")
            await asyncio.wait_for(task, 1)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    try:
        asyncio.run(run())
    finally:
        owner.close()
