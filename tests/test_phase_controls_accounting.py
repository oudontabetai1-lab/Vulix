"""LLM 接続上限（input_limit / 種類別 retry_limits）とフェーズ送信予算・pause fence の統合テスト。"""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from wscan import (
    checkpoint as cp,
    llm_budget,
    llm_client,
    llm_gate,
    llm_settings,
    phase_contract as pc,
)
from wscan.intervention import ScanController
from wscan.llm_profiles import SavedLLM
from wscan.payload_gen import PayloadGenerator
from wscan.phase_runtime import PhaseRunOwner, SEND_FACTS

TARGET_URL = "http://127.0.0.1:9000/app"


def _owner(tmp_path: Path, *, name: str = "scan") -> PhaseRunOwner:
    spec = pc.ExecutionSpec(
        schema_version=1,
        depth=pc.Depth.FULL,
        start_phase=pc.Phase.PREPARE,
        end_phase=pc.Phase.FINALIZE,
        boundaries=tuple(
            pc.BoundaryRule(after=p, action=pc.BoundaryAction.AUTO)
            for p in pc.SUPPORTED_BOUNDARY_PHASES
        ),
    )
    intent = pc.StartIntent(
        command_id=f"start-{name}",
        kind=pc.StartIntentKind.START,
        execution=spec,
        source=None,
        rerun_phase=None,
        config={},
    )
    owner, receipt = PhaseRunOwner.start_new(
        output_base=tmp_path,
        scan_dir=tmp_path / name,
        target_url=TARGET_URL,
        checks=["xss"],
        intent=intent,
    )
    assert owner is not None, receipt
    owner.fact_provider = lambda *_: dict.fromkeys(SEND_FACTS, True)
    owner.attach_controller(ScanController())
    owner.advance_phase(pc.Phase.DISCOVER)
    return owner


def _generator(**over) -> PayloadGenerator:
    conn = llm_settings.build_saved_connection(
        {
            "id": "demo",
            "provider": "openai_compatible",
            "base_url": "http://127.0.0.1:18112/v1",
            "model": "demo",
            "allow_private": True,
            "auth": {"type": "none"},
            **over,
        }
    )
    return PayloadGenerator(
        saved_llm=SavedLLM({"connections": [conn]}, False, {}, False, "demo")
    )


def _wire_budget(owner: PhaseRunOwner, pg: PayloadGenerator, budget: llm_budget.ScanBudget) -> llm_budget.ScanBudgetState:
    state = llm_budget.ScanBudgetState(budget)

    def _on_change() -> bool:
        owner.checkpoint_state.llm_usage = state.snapshot()
        return owner.sync_checkpoint_fields(owner.checkpoint_state)

    state.on_change = _on_change
    state.on_blocked = owner.record_llm_budget_exhausted
    pg.scan_budget_state = state
    return state


def test_retry_limits_pause_during_backoff_stops_with_zero_retries(tmp_path: Path, monkeypatch):
    """retry_limits 有効時の backoff 中に pause → 再試行 0 件で停止。"""
    owner = _owner(tmp_path, name="backoff-pause")
    pg = _generator(max_retries=0, retry_limits={"server_error": 3})
    budget_state = _wire_budget(owner, pg, llm_budget.ScanBudget(tokens=5000))
    reserve_changes: list[int] = []
    orig_on_change = budget_state.on_change

    def _track_change():
        reserve_changes.append(1)
        return orig_on_change()

    budget_state.on_change = _track_change
    sent: list[httpx.Request] = []
    sleeps: list[float] = []
    recorded_retries: list[int] = []
    orig_record_llm = llm_client.record_llm_call

    def _spy_record_llm(*args, **kwargs):
        recorded_retries.append(int(kwargs.get("retries", -1)))
        return orig_record_llm(*args, **kwargs)

    monkeypatch.setattr(llm_client, "record_llm_call", _spy_record_llm)

    async def _reply(self, request):
        sent.append(request)
        return httpx.Response(503, json={}, headers={"Retry-After": "0"})

    async def _sleep_and_pause(delay: float):
        sleeps.append(delay)
        res, _ = owner.apply_command(
            pc.ControlCommand(
                command_id="cmd-pause-backoff",
                identity=owner.identity,
                expected_revision=owner.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        assert isinstance(res, pc.CommandReceipt), res

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _reply)
    monkeypatch.setattr(llm_client.asyncio, "sleep", _sleep_and_pause)

    token = llm_gate.phase_fence.set(owner.fence_active)
    try:
        text, status = asyncio.run(
            llm_client.complete_text(pg, "public text", return_status=True)
        )
    finally:
        llm_gate.phase_fence.reset(token)

    assert text is None
    assert status == "denied"
    assert len(sent) == 1  # 初回 1 件のみ、backoff 後の再試行は 0 件
    assert len(sleeps) == 1
    assert recorded_retries == [0]  # backoff 直後の早期停止により retries=0 のまま終了
    assert len(reserve_changes) == 2  # 初回の予約+精算の 2 回のみ（再試行の予約 0 回）
    assert owner.execution_state.status == pc.Status.PAUSED
    assert owner.execution_state.budget_ref.used["target_requests"] == 0

    # run_stream_attempts でも同様に backoff 中の pause で再試行 0 件。
    owner2 = _owner(tmp_path, name="backoff-pause-stream")
    pg2 = _generator(max_retries=0, retry_limits={"server_error": 3})
    stream_attempts: list[int] = []
    stream_owner = SimpleNamespace()

    async def _sleep_and_pause_stream(_delay: float):
        res, _ = owner2.apply_command(
            pc.ControlCommand(
                command_id="cmd-pause-stream",
                identity=owner2.identity,
                expected_revision=owner2.revision,
                kind=pc.ControlCommandKind.PAUSE,
            )
        )
        assert isinstance(res, pc.CommandReceipt), res

    async def _invoke(*_args):
        stream_attempts.append(1)
        stream_owner._last_call_bad_status = 503
        stream_owner._last_call_received_body = False
        stream_owner._last_call_retry_after = 0

    monkeypatch.setattr(llm_client.asyncio, "sleep", _sleep_and_pause_stream)
    token2 = llm_gate.phase_fence.set(owner2.fence_active)
    try:
        _, bound, attempts_done, _, _, _ = asyncio.run(
            llm_client.run_stream_attempts(
                pg2,
                stream_owner,
                "public text",
                purpose="test",
                role="planner",
                max_tokens=16,
                invoke=_invoke,
            )
        )
    finally:
        llm_gate.phase_fence.reset(token2)

    assert len(stream_attempts) == 1
    assert attempts_done == 0
    assert bound is not None and bound.denied == "phase_fenced"


def test_input_limit_exceeded_consumes_zero_llm_and_zero_target(tmp_path: Path, monkeypatch):
    """input_limit 超過 → LLM/target とも 0 消費。"""
    owner = _owner(tmp_path, name="input-limit")
    pg = _generator(max_retries=3, retry_limits={"server_error": 3}, input_limit=2)
    budget_state = _wire_budget(owner, pg, llm_budget.ScanBudget(tokens=500, cost_usd=1.0))
    sent: list[httpx.Request] = []

    async def _reply(self, request):
        sent.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _reply)

    token = llm_gate.phase_fence.set(owner.fence_active)
    try:
        text, status = asyncio.run(
            llm_client.complete_text(pg, "123456789", return_status=True)
        )
    finally:
        llm_gate.phase_fence.reset(token)

    assert text is None
    assert status == "context_exceeded"
    assert sent == []
    snap = budget_state.snapshot()
    assert snap["requests"] == 0
    assert snap["input_tokens"] == 0
    assert snap["output_tokens"] == 0
    assert snap["cost_usd"] == 0.0
    assert snap["pending"]["requests"] == 0
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    assert owner.execution_state.budget_ref.exhausted_dimensions == ()


def test_category_retries_stop_at_scan_budget_and_record_exhaustion_in_phase_runtime(
    tmp_path: Path, monkeypatch
):
    """種類別再試行が scan_budget 上限で停止 → phase_runtime に枯渇理由が残る。"""
    owner = _owner(tmp_path, name="scan-budget")
    pg = _generator(max_retries=0, retry_limits={"server_error": 5, "rate_limit": 5})
    # 1 回目（prompt + max_tokens=20）は入るが、2 回目（再試行）は scan_budget を超える上限。
    one_call_tokens = llm_budget.estimate_input_tokens("hello world") + 20
    budget_state = _wire_budget(owner, pg, llm_budget.ScanBudget(tokens=one_call_tokens + 1))
    sent: list[httpx.Request] = []

    async def _reply(self, request):
        sent.append(request)
        return httpx.Response(503, json={}, headers={"Retry-After": "0"})

    async def _no_sleep(_delay: float):
        return None

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _reply)
    monkeypatch.setattr(llm_client.asyncio, "sleep", _no_sleep)

    token = llm_gate.phase_fence.set(owner.fence_active)
    try:
        text, status = asyncio.run(
            llm_client.complete_text(pg, "hello world", max_tokens=20, return_status=True)
        )
    finally:
        llm_gate.phase_fence.reset(token)

    assert text is None
    assert status == "budget"
    # 初回 1 件の後は scan_budget 上限で即停止（種類別 retry_limits=5 を消化しない）。
    assert len(sent) == 1
    assert budget_state.snapshot()["requests"] == 1
    # LLM 消費は target_requests に二重計上されない。
    assert owner.execution_state.budget_ref.used["target_requests"] == 0
    # phase_runtime に枯渇理由・枯渇次元・coverage gap が永続化されている。
    assert owner.execution_state.reason_code == "budget_exhausted"
    assert "llm_tokens" in owner.execution_state.budget_ref.exhausted_dimensions
    assert "llm_budget:scan_budget" in owner.execution_state.coverage.gap_refs

    saved = cp.load_checkpoint(tmp_path / "scan-budget").execution
    assert saved["reason_code"] == "budget_exhausted"
    assert "llm_tokens" in saved["budget_ref"]["exhausted_dimensions"]
    assert "llm_budget:scan_budget" in saved["coverage"]["gap_refs"]

    # 終端化しても「LLM 分析完了 / Full 充足」へ誤昇格しない。
    owner.finish_execution("done")
    assert owner.execution_state.status == pc.Status.PARTIAL
