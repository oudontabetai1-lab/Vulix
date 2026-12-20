"""探索 WorkItem の実行。認証・通信・LLM クライアントは所有しない。"""
from __future__ import annotations

import asyncio
from typing import Any, Mapping

from .browser_session import begin_action, end_action
from .exploration_planner import (
    ObservationState,
    plan_and_checkpoint,
    replan_and_checkpoint,
)
from .llm_exploration_adapter import ExplorationAdapterDenied
from .llm_jobs import BoundedJobQueue, JobState
from .passive_observation import build_observation_envelope, compact_envelope_for_audit_log
from .permission_boundary import ExecutionProfile, exploration_worker_denial
from .session_guard import looks_logged_out


def observation_worker(event_kind: str) -> str:
    """証跡を一つの専門責務にだけ割り当てる（純粋）。"""
    kind = str(event_kind or "").strip().lower()
    if kind == "http_exchange":
        return "traffic"
    if kind == "session_state":
        return "session"
    return "browser"


def denial_to_observation_state(reason: str) -> ObservationState:
    """境界拒否理由を Planner の ObservationState へ対応付ける（純粋）。"""
    code = str(reason or "").strip().lower()
    if code == "budget_exhausted":
        return ObservationState.BUDGET_EXHAUSTED
    if code in {"out_of_scope", "excluded_url"}:
        return ObservationState.OUT_OF_SCOPE
    return ObservationState.UNAVAILABLE


class ExplorationWorkers:
    """既存 Planner/Queue/境界を接続する探索専用バックエンド。

    adapter は人間が選択・検証した隔離済み Context と、その全送信を保護する
    同一 PermissionBoundary を持つこと。Scanner や auto_login は呼び出さない。
    一つの Context は常に直列実行し、別 Context 間の上限は共有 Budget が持つ。
    """

    def __init__(
        self,
        *,
        harness,
        adapter,
        session,
        boundary,
        logger,
        selected_session_id: str = "",
        authenticated: bool = False,
        capacity: int = 32,
        observation_pipeline: Any = None,
        logged_in_marker: str = "",
    ):
        self.harness = harness
        self.adapter = adapter
        self.session = session
        self.boundary = boundary
        self.logger = logger
        self.selected_session_id = selected_session_id
        self.authenticated = authenticated
        self.observation_pipeline = observation_pipeline
        self.logged_in_marker = str(logged_in_marker or "")
        self.queue = BoundedJobQueue(capacity)
        self.items: dict[str, Any] = {}
        self._seen = set(harness.state.exploration_plan.get("observation_keys", []))
        self._running = False
        self._stalled_count = 0
        self._failed_count = 0
        self._cancelled_count = 0
        self._denied_count = 0
        self._deduplicated_count = 0
        self._last_error_reason = ""

    def _audit(self, status: str, reason: str = "", *, item_id: str = "", details=None):
        self.harness.record_dispatch_event(
            event_type="exploration_worker",
            tool_name="exploration",
            work_id=item_id,
            status=status,
            reason=reason,
            correlation_id=self.session.active_action_id or item_id,
            details={
                "session_id": self.session.session_id,
                "actor": "agent",
                **(details or {}),
            },
        )

    def _log_scope_block(self, destination: str, reason: str, *, action: str = "navigate") -> None:
        log_block = getattr(self.logger, "log_scope_block", None)
        if callable(log_block):
            log_block(
                destination=destination,
                reason=reason,
                source_action=action,
                actor="agent",
                transport="exploration_worker",
                correlation_id=self.session.active_action_id,
            )

    def _denial(self) -> str:
        reason = exploration_worker_denial(
            state=self.session.state,
            actor=self.session.actor,
            mode=self.session.mode,
            selected=bool(self.selected_session_id) and self.selected_session_id == self.session.session_id,
            authenticated=self.authenticated,
            busy=bool(self.session.operation_owner),
        )
        if reason:
            return reason
        if self.boundary.profile != ExecutionProfile.EXPLORATION_ONLY:
            return "exploration_profile_required"
        if self.session.permission_boundary is not self.boundary:
            return "adapter_boundary_required"
        if getattr(self.adapter, "browser_session", None) is not self.session:
            return "adapter_session_mismatch"
        plan = self.harness.state.exploration_plan
        if plan.get("status") in {"paused", "stopped"}:
            return "exploration_paused"
        return ""

    def status_snapshot(self) -> dict[str, Any]:
        """Worker の失敗・取消・キュー滞留・共有予算の非秘匿スナップショットを返す。"""
        counts = {state.value: 0 for state in JobState}
        for job in self.queue._jobs.values():
            counts[job.state.value] = counts.get(job.state.value, 0) + 1
        active = counts[JobState.QUEUED.value] + counts[JobState.RUNNING.value]
        return {
            "session_id": self.session.session_id,
            "session_state": self.session.state,
            "operation_owner": self.session.operation_owner,
            "authenticated": self.authenticated,
            "capacity": self.queue.capacity,
            "queued_count": counts[JobState.QUEUED.value],
            "running_count": counts[JobState.RUNNING.value],
            "succeeded_count": counts[JobState.SUCCEEDED.value],
            "failed_count": self._failed_count,
            "cancelled_count": self._cancelled_count,
            "stalled_count": self._stalled_count,
            "denied_count": self._denied_count,
            "deduplicated_count": self._deduplicated_count,
            "queue_full": active >= self.queue.capacity,
            "last_error_reason": self._last_error_reason,
            "budget": self.boundary.budget.snapshot(),
        }

    def plan(self, goal: str, targets, *, method: str, planner=None):
        if method != "llm_browser_agent":
            self._denied_count += 1
            self._audit("denied", "method_not_llm_browser_agent")
            return ()
        denial = self._denial()
        if denial:
            self._denied_count += 1
            self._audit("denied", denial)
            return ()
        prev_confs = list(self.harness.state.exploration_plan.get("human_confirmations", []))
        prev_conf_keys = {tuple(sorted((str(k), str(v)) for k, v in c.items())) for c in prev_confs if isinstance(c, Mapping)}
        # Planner が受け取るのは既存の非秘匿な目標と許可対象のみ。
        items = plan_and_checkpoint(
            self.harness,
            goal,
            targets,
            method,
            planner,
            scope_policy=self.session.scope_policy,
        )
        new_confs = self.harness.state.exploration_plan.get("human_confirmations", [])
        for conf in new_confs:
            if not isinstance(conf, Mapping):
                continue
            key = tuple(sorted((str(k), str(v)) for k, v in conf.items()))
            if key in prev_conf_keys:
                continue
            reason = str(conf.get("reason") or "human_confirmation_required")
            self._denied_count += 1
            self._audit(
                "denied",
                reason,
                details={
                    "operation": str(conf.get("operation") or ""),
                    "target": str(conf.get("target") or ""),
                },
            )
            if reason in {"out_of_scope", "excluded_url"}:
                self._log_scope_block(str(conf.get("target") or ""), reason, action="plan")
        constraints = getattr(self.adapter, "constraints", None)
        if constraints and not self.harness.state.exploration_plan.get("adapter_constraints"):
            plan = dict(self.harness.state.exploration_plan)
            plan["adapter_constraints"] = list(constraints)
            self.harness.save_exploration_plan(plan)
        for item in items:
            if item.status != "planned":
                continue
            result = self.queue.enqueue("browser", item.item_id, method, item.priority)
            if result.accepted:
                self.items[item.item_id] = item
                self._audit("queued", result.reason or "", item_id=item.item_id)
            else:
                self._stalled_count += 1
                self._audit(
                    "stalled",
                    result.reason or "capacity_exceeded",
                    item_id=item.item_id,
                    details={"capacity": self.queue.capacity},
                )
        return items

    def cancel(self, job_id: str):
        result = self.queue.cancel(job_id)
        if result.accepted:
            self._cancelled_count += 1
        else:
            self._denied_count += 1
        self._audit("cancelled" if result.accepted else "denied", result.reason or "")
        return result

    async def handoff(self, reason: str = "human_handoff"):
        # await より前に拒否状態にする。再開には人間による再検証が必要。
        self.authenticated = False
        self.session.state = "handed_off"
        self.harness.set_exploration_status("paused", reason=reason)
        self._audit("paused", reason)
        await self.adapter.handoff("human")

    def _receive(self, item, raw: Mapping) -> bool:
        # 本文・header・cookie を正本やモデルにコピーしない。
        event = {
            key: raw[key]
            for key in ("url", "status", "method", "event_kind", "capture_id")
            if key in raw
        }
        if "url" in event:
            event["url"] = self.harness._redact_runtime(str(event["url"]))
        event.update(
            source="browser",
            actor="agent",
            session_id=self.session.session_id,
            action_id=self.session.active_action_id,
        )
        envelope = build_observation_envelope(
            event,
            scope_policy=self.session.scope_policy,
            session_id=self.session.session_id,
            capture_bodies=False,
        )
        key = envelope["dedup_key"]
        if key in self._seen:
            self._deduplicated_count += 1
            self._audit("deduplicated", item_id=item.item_id)
            return False
        if not envelope["scope"]["allowed"]:
            self._denied_count += 1
            self._log_scope_block(str(event.get("url") or ""), "out_of_scope", action="observe")
            self._audit("denied", "out_of_scope", item_id=item.item_id)
            raise ExplorationAdapterDenied("out_of_scope")
        if not self.logger.log_observation(envelope):
            raise RuntimeError("observation_not_persisted")
        if self.observation_pipeline is not None and callable(getattr(self.observation_pipeline, "ingest", None)):
            self.observation_pipeline.ingest(dict(event))
        self._seen.add(key)
        metadata = compact_envelope_for_audit_log(envelope)
        worker_name = observation_worker(event.get("event_kind", "http_exchange"))
        plan = dict(self.harness.state.exploration_plan)
        observations = dict(plan.get("worker_observations", {}))
        refs = list(observations.get(item.item_id, []))
        refs.append({
            "capture_id": metadata["capture_id"],
            "dedup_key": key,
            "session_id": self.session.session_id,
            "action_id": metadata["action_id"],
            "actor": "agent",
            "worker": worker_name,
            "event_kind": metadata["event_kind"],
        })
        observations[item.item_id] = refs
        plan.update(worker_observations=observations, observation_keys=sorted(self._seen))
        self.harness.save_exploration_plan(plan)
        self._audit(
            "observed",
            item_id=item.item_id,
            details={
                "worker": worker_name,
                "observation": metadata,
            },
        )
        return True

    async def run(self):
        denial = self._denial()
        if self._running:
            denial = "context_busy"
        if denial:
            self._denied_count += 1
            self._audit("denied", denial)
            return
        if not self.boundary.budget.acquire_worker():
            self._stalled_count += 1
            self._audit("stalled", "concurrency_limit")
            return
        self._running = True
        self.session.operation_owner = "exploration"
        try:
            while self.session.state == "active":
                if self.harness.state.exploration_plan.get("status") in {"paused", "stopped"}:
                    self._audit("paused", "exploration_paused")
                    return
                job = self.queue.dequeue()
                if job is None:
                    return
                item = self.items[job.subject_id]
                self._audit("running", item_id=item.item_id)
                try:
                    if self.harness.remaining_steps <= 0:
                        self._denied_count += 1
                        self._last_error_reason = "budget_exhausted"
                        self._audit("denied", "budget_exhausted", item_id=item.item_id)
                        replan_and_checkpoint(
                            self.harness,
                            {item.item_id: ObservationState.BUDGET_EXHAUSTED},
                            reason="budget_exhausted",
                        )
                        self.queue.finish(job.id, succeeded=False)
                        return
                    # モデルの実行要求を信用せず、再度境界で判定する。
                    # Adapter 自身が step 予算を消費する場合は二重消費しない。
                    adapter_consumes = bool(getattr(self.adapter, "consumes_step_budget", False))
                    decision = self.boundary.check_tool_call(
                        "navigate",
                        {"url": item.target},
                        actor="llm",
                        correlation_id=item.item_id,
                        consume_budget=not adapter_consumes,
                    )
                    if decision.denied:
                        reason_code = decision.reason_code
                        self._denied_count += 1
                        self._last_error_reason = reason_code
                        self._audit("denied", reason_code, item_id=item.item_id)
                        if reason_code in {"out_of_scope", "excluded_url"}:
                            self._log_scope_block(item.target, reason_code, action="navigate")
                        replan_and_checkpoint(
                            self.harness,
                            {item.item_id: denial_to_observation_state(reason_code)},
                            reason=reason_code,
                        )
                        self.queue.finish(job.id, succeeded=False)
                        continue
                    begin_action(self.session, "navigate", item.target)
                    await self.adapter.navigate(item.target)
                    self.harness.record_step(
                        episode_id="exploration",
                        local_step=self.harness.state.consumed_steps + 1,
                        url=item.target,
                        proposed_actions=("navigate",),
                        executed_actions=("navigate",),
                        work_id=item.item_id,
                        correlation_id=self.session.active_action_id,
                    )
                    if self.session.state != "active":
                        self.queue.finish(job.id, succeeded=False)
                        return
                    raw = await self.adapter.observe()
                    if self.session.state != "active":
                        self.queue.finish(job.id, succeeded=False)
                        return
                    if looks_logged_out(
                        status=raw.get("status"),
                        final_url=raw.get("url", ""),
                        body=raw.get("body", ""),
                        login_url=str(getattr(self.session.scope_policy, "login_url", "") or ""),
                        logged_in_marker=self.logged_in_marker,
                    ):
                        self.queue.finish(job.id, succeeded=False)
                        await self.handoff("session_expired")
                        return
                    for event in raw.get("events", []):
                        self._receive(item, event)
                    self._receive(item, raw)
                    self._receive(
                        item,
                        {
                            "url": raw.get("url", item.target),
                            "event_kind": "session_state",
                            "capture_id": self.session.active_action_id,
                        },
                    )
                    replan_and_checkpoint(
                        self.harness,
                        {item.item_id: ObservationState.OBSERVED},
                        reason="worker_observation",
                    )
                    self.queue.finish(job.id, succeeded=True)
                except asyncio.CancelledError:
                    self.queue.finish(job.id, succeeded=False)
                    self._cancelled_count += 1
                    self._last_error_reason = "cancelled"
                    self._audit("cancelled", "cancelled", item_id=item.item_id)
                    self.session.state = "paused"
                    self.harness.set_exploration_status("paused", reason="cancelled")
                    replan_and_checkpoint(
                        self.harness,
                        {item.item_id: ObservationState.UNAVAILABLE},
                        reason="cancelled",
                    )
                    await self.adapter.pause()
                    raise
                except ExplorationAdapterDenied as exc:
                    self.queue.finish(job.id, succeeded=False)
                    if exc.reason == "session_expired" or getattr(self.adapter, "expired", False):
                        await self.handoff("session_expired")
                        return
                    self._denied_count += 1
                    self._last_error_reason = exc.reason
                    self._audit("denied", exc.reason, item_id=item.item_id)
                    if exc.reason in {"out_of_scope", "excluded_url"}:
                        self._log_scope_block(item.target, exc.reason, action="navigate")
                    replan_and_checkpoint(
                        self.harness,
                        {item.item_id: denial_to_observation_state(exc.reason)},
                        reason=exc.reason,
                    )
                except Exception as exc:
                    self.queue.finish(job.id, succeeded=False)
                    if getattr(self.adapter, "expired", False):
                        await self.handoff("session_expired")
                        return
                    # 例外メッセージは資格情報を含みうる。
                    err_name = type(exc).__name__
                    self._failed_count += 1
                    self._last_error_reason = err_name
                    self._audit("failed", err_name, item_id=item.item_id)
                    replan_and_checkpoint(
                        self.harness,
                        {item.item_id: ObservationState.UNAVAILABLE},
                        reason="worker_failed",
                    )
                finally:
                    end_action(self.session)
        finally:
            self.session.operation_owner = ""
            self._running = False
            self.boundary.budget.release_worker()
