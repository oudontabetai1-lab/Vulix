"""Pure in-memory bounded job queue primitives; no provider or I/O integration."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, replace
from enum import Enum, IntEnum
from itertools import count
from typing import Any, Iterable, Mapping, Optional


class JobKind(str, Enum):
    """非同期 LLM 分析ジョブの標準種別。"""

    PAGE_SUMMARY = "page_summary"
    PAGE_ANALYSIS = "page_analysis"
    PASSIVE_ALERT_EXPLANATION = "passive_alert_explanation"
    MANUAL_QUESTION = "manual_question"


class JobPriority(IntEnum):
    """ジョブ種別の既定優先度。手動質問は常にバックグラウンドより優先される。"""

    BACKGROUND_LOW = 10
    BACKGROUND_NORMAL = 20
    BACKGROUND_HIGH = 30
    MANUAL = 100


class JobState(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    DEFERRED = "deferred"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    OMITTED = "omitted"


ACTIVE_STATES: frozenset[JobState] = frozenset({
    JobState.QUEUED,
    JobState.RUNNING,
    JobState.DEFERRED,
})

TERMINAL_STATES: frozenset[JobState] = frozenset({
    JobState.SUCCEEDED,
    JobState.FAILED,
    JobState.CANCELLED,
    JobState.OMITTED,
})

VALID_STATE_TRANSITIONS: Mapping[JobState, frozenset[JobState]] = {
    JobState.QUEUED: frozenset({
        JobState.RUNNING,
        JobState.DEFERRED,
        JobState.CANCELLED,
        JobState.OMITTED,
    }),
    JobState.RUNNING: frozenset({
        JobState.SUCCEEDED,
        JobState.FAILED,
        JobState.DEFERRED,
        JobState.CANCELLED,
        JobState.OMITTED,
    }),
    JobState.DEFERRED: frozenset({
        JobState.QUEUED,
        JobState.CANCELLED,
        JobState.OMITTED,
    }),
    JobState.SUCCEEDED: frozenset(),
    JobState.FAILED: frozenset(),
    JobState.CANCELLED: frozenset(),
    JobState.OMITTED: frozenset(),
}

_MANUAL_KINDS: frozenset[str] = frozenset({
    JobKind.MANUAL_QUESTION.value,
})

_DEFAULT_KIND_PRIORITIES: Mapping[str, int] = {
    JobKind.PAGE_SUMMARY.value: int(JobPriority.BACKGROUND_NORMAL),
    JobKind.PAGE_ANALYSIS.value: int(JobPriority.BACKGROUND_NORMAL),
    JobKind.PASSIVE_ALERT_EXPLANATION.value: int(JobPriority.BACKGROUND_HIGH),
    JobKind.MANUAL_QUESTION.value: int(JobPriority.MANUAL),
}

_DEFAULT_KIND_ROLES: Mapping[str, str] = {
    JobKind.PAGE_SUMMARY.value: "page_analysis",
    JobKind.PAGE_ANALYSIS.value: "page_analysis",
    JobKind.PASSIVE_ALERT_EXPLANATION.value: "passive_alert",
    JobKind.MANUAL_QUESTION.value: "manual_question",
}


def normalize_job_kind(kind: str | JobKind) -> str:
    """ジョブ種別を正規化した文字列で返す（純粋）。"""
    if isinstance(kind, JobKind):
        return kind.value
    return str(kind or "").strip()


def is_manual_kind(kind: str | JobKind) -> bool:
    """手動質問などの対話ジョブ種別か判定する（純粋）。"""
    return normalize_job_kind(kind) in _MANUAL_KINDS


def default_priority_for_kind(kind: str | JobKind) -> int:
    """ジョブ種別に応じた既定優先度を返す（純粋）。"""
    return _DEFAULT_KIND_PRIORITIES.get(normalize_job_kind(kind), 0)


def default_role_for_kind(kind: str | JobKind) -> str:
    """ジョブ種別に応じた LLM 役割名を返す（純粋）。"""
    return _DEFAULT_KIND_ROLES.get(normalize_job_kind(kind), "triage")


def dedup_key(kind: str | JobKind, subject_id: str, subject_version: str) -> tuple[str, str, str]:
    """重複排除に使う (種別, 対象ID, 対象版) タプルを返す（純粋）。"""
    return (normalize_job_kind(kind), str(subject_id), str(subject_version))


def can_transition(current: JobState, target: JobState) -> bool:
    """ジョブ状態遷移が許可されているか判定する（純粋）。"""
    return target in VALID_STATE_TRANSITIONS.get(current, frozenset())


@dataclass(frozen=True)
class Job:
    id: str
    kind: str
    subject_id: str
    subject_version: str
    priority: int
    state: JobState = JobState.QUEUED
    result_id: Optional[str] = None
    cancelable: bool = True
    retryable: bool = False
    reason: Optional[str] = None
    background: bool = True
    attempt: int = 0
    max_attempts: int = 1
    role: str = ""
    model: str = ""


def effective_priority_key(job: Job, sequence: int) -> tuple[int, int, int]:
    """実行順序の比較キーを返す（純粋）。

    手動ジョブ（background=False）は priority 値に関わらず常にバックグラウンドより先、
    同一帯域では priority 降順、同順位は投入順（FIFO）。
    """
    tier = 0 if not job.background else 1
    return (tier, -job.priority, sequence)


def select_next_job(
    jobs: Iterable[Job],
    order: Mapping[str, int],
    *,
    background_paused: bool = False,
    allow_background: bool = True,
) -> Optional[Job]:
    """次に実行すべき QUEUED ジョブを純粋に選ぶ。"""
    candidates = [
        job
        for job in jobs
        if job.state is JobState.QUEUED
        and (not job.background or (allow_background and not background_paused))
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda item: effective_priority_key(item, order.get(item.id, 0)))


def select_evictable_background_job(
    jobs: Iterable[Job],
    order: Mapping[str, int],
) -> Optional[Job]:
    """手動ジョブのために退避可能な最低優先度の待機中バックグラウンドジョブを選ぶ（純粋）。"""
    candidates = [
        job
        for job in jobs
        if job.background and job.state in (JobState.QUEUED, JobState.DEFERRED)
    ]
    if not candidates:
        return None
    # 最も優先度が低く、投入が新しい（最後尾の）待機バックグラウンドジョブを優先的に退避する
    return min(
        candidates,
        key=lambda item: (
            0 if item.state is JobState.DEFERRED else 1,
            item.priority,
            -order.get(item.id, 0),
        ),
    )


def job_to_dict(job: Job) -> dict[str, Any]:
    """ジョブの非秘匿メタデータを辞書化する（純粋）。"""
    return {
        "id": job.id,
        "kind": job.kind,
        "subject_id": job.subject_id,
        "subject_version": job.subject_version,
        "priority": job.priority,
        "state": job.state.value,
        "result_id": job.result_id,
        "cancelable": job.cancelable,
        "retryable": job.retryable,
        "reason": job.reason,
        "background": job.background,
        "attempt": job.attempt,
        "max_attempts": job.max_attempts,
        "role": job.role,
        "model": job.model,
    }


def queue_snapshot(queue: "BoundedJobQueue") -> dict[str, Any]:
    """キュー状態の読み取り専用スナップショットを返す（純粋）。"""
    counts = {state.value: 0 for state in JobState}
    running_manual = 0
    running_background = 0
    queued_manual = 0
    queued_background = 0
    ordered_jobs = sorted(
        queue._jobs.values(),
        key=lambda item: queue._order.get(item.id, 0),
    )
    for job in ordered_jobs:
        counts[job.state.value] = counts.get(job.state.value, 0) + 1
        if job.state is JobState.RUNNING:
            if job.background:
                running_background += 1
            else:
                running_manual += 1
        elif job.state is JobState.QUEUED:
            if job.background:
                queued_background += 1
            else:
                queued_manual += 1
    active_count = sum(counts[state.value] for state in ACTIVE_STATES)
    return {
        "capacity": queue.capacity,
        "history_limit": queue.history_limit,
        "active_count": active_count,
        "counts": counts,
        "running_manual": running_manual,
        "running_background": running_background,
        "queued_manual": queued_manual,
        "queued_background": queued_background,
        "jobs": [job_to_dict(job) for job in ordered_jobs],
    }


@dataclass(frozen=True)
class QueueResult:
    accepted: bool
    job_id: Optional[str] = None
    reason: Optional[str] = None
    deduplicated: bool = False
    evicted_job_id: Optional[str] = None


class BoundedJobQueue:
    """Stable priority queue with explicit bounded-capacity and state results."""

    def __init__(self, capacity: int, history_limit: Optional[int] = None):
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        if history_limit is None:
            history_limit = capacity
        elif isinstance(history_limit, bool) or not isinstance(history_limit, int) or history_limit < 0:
            raise ValueError("history_limit must be a non-negative integer")
        self.capacity = capacity
        self.history_limit = history_limit
        self._jobs: dict[str, Job] = {}
        self._order: dict[str, int] = {}
        self._terminal_order: deque[str] = deque()
        self._sequence = count()
        self._ids = count(1)

    def _record_terminal(self, job_id: str) -> None:
        # 終了済みジョブの保持上限を超えた分を古い順に破棄する
        self._terminal_order.append(job_id)
        while len(self._terminal_order) > self.history_limit:
            evicted_id = self._terminal_order.popleft()
            self._jobs.pop(evicted_id, None)
            self._order.pop(evicted_id, None)

    def _active_duplicate(self, job: Job, *, exclude_id: Optional[str] = None) -> Optional[Job]:
        target_key = dedup_key(job.kind, job.subject_id, job.subject_version)
        for existing in self._jobs.values():
            if exclude_id is not None and existing.id == exclude_id:
                continue
            if (
                dedup_key(existing.kind, existing.subject_id, existing.subject_version) == target_key
                and existing.state in ACTIVE_STATES
            ):
                return existing
        return None

    def _active_count(self) -> int:
        return sum(job.state in ACTIVE_STATES for job in self._jobs.values())

    def enqueue(
        self,
        kind: str | JobKind,
        subject_id: str,
        subject_version: str,
        priority: Optional[int] = None,
        *,
        background: Optional[bool] = None,
        role: str = "",
        max_attempts: int = 1,
        cancelable: bool = True,
        preempt_background_on_full: bool = False,
    ) -> QueueResult:
        norm_kind = normalize_job_kind(kind)
        resolved_priority = (
            default_priority_for_kind(norm_kind) if priority is None else int(priority)
        )
        is_bg = (not is_manual_kind(norm_kind)) if background is None else bool(background)
        resolved_role = role or default_role_for_kind(norm_kind)
        candidate = Job(
            "",
            norm_kind,
            subject_id,
            subject_version,
            resolved_priority,
            cancelable=bool(cancelable),
            background=is_bg,
            max_attempts=max(1, int(max_attempts)),
            role=resolved_role,
        )
        duplicate = self._active_duplicate(candidate)
        if duplicate:
            return QueueResult(True, duplicate.id, deduplicated=True)
        evicted_id: Optional[str] = None
        if self._active_count() >= self.capacity:
            # 手動質問など優先実行が必要なジョブは、待機中バックグラウンドを 1 件だけ退避して枠を確保できる
            if preempt_background_on_full and not is_bg:
                victim = select_evictable_background_job(self._jobs.values(), self._order)
                if victim is not None:
                    self._jobs[victim.id] = replace(
                        victim,
                        state=JobState.OMITTED,
                        cancelable=False,
                        retryable=False,
                        reason="preempted_by_manual",
                    )
                    self._record_terminal(victim.id)
                    evicted_id = victim.id
            if self._active_count() >= self.capacity:
                return QueueResult(False, reason="capacity_exceeded")
        job_id = f"job-{next(self._ids)}"
        job = replace(candidate, id=job_id)
        self._jobs[job_id] = job
        self._order[job_id] = next(self._sequence)
        return QueueResult(True, job_id, evicted_job_id=evicted_id)

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def list_jobs(self, *, state: Optional[JobState] = None) -> list[Job]:
        ordered = sorted(self._jobs.values(), key=lambda item: self._order.get(item.id, 0))
        if state is None:
            return ordered
        return [job for job in ordered if job.state is state]

    def dequeue(
        self,
        *,
        background_paused: bool = False,
        allow_background: bool = True,
    ) -> Optional[Job]:
        job = select_next_job(
            self._jobs.values(),
            self._order,
            background_paused=background_paused,
            allow_background=allow_background,
        )
        if job is None:
            return None
        updated = replace(
            job,
            state=JobState.RUNNING,
            cancelable=False,
            attempt=job.attempt + 1,
        )
        self._jobs[job.id] = updated
        return updated

    def cancel(
        self,
        job_id: str,
        *,
        allow_running: bool = False,
        reason: Optional[str] = None,
    ) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is JobState.QUEUED:
            if not job.cancelable:
                return QueueResult(False, job_id, "cancellation_forbidden")
        elif job.state is JobState.DEFERRED:
            if not job.cancelable:
                return QueueResult(False, job_id, "cancellation_forbidden")
        elif job.state is JobState.RUNNING and allow_running:
            pass
        else:
            return QueueResult(False, job_id, "not_queued")
        self._jobs[job_id] = replace(
            job,
            state=JobState.CANCELLED,
            cancelable=False,
            retryable=False,
            reason=reason or job.reason,
        )
        self._record_terminal(job_id)
        return QueueResult(True, job_id)

    def defer(
        self,
        job_id: str,
        *,
        reason: str,
        retryable: bool = True,
        result_id: Optional[str] = None,
        model: Optional[str] = None,
    ) -> QueueResult:
        """実行中または待機中のジョブを理由付きで保留状態（DEFERRED）へ移す。"""
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if not can_transition(job.state, JobState.DEFERRED):
            return QueueResult(False, job_id, "invalid_transition")
        self._jobs[job_id] = replace(
            job,
            state=JobState.DEFERRED,
            cancelable=True,
            retryable=bool(retryable),
            reason=str(reason or "deferred"),
            result_id=result_id if result_id is not None else job.result_id,
            model=model if model is not None else job.model,
        )
        return QueueResult(True, job_id)

    def requeue(self, job_id: str, *, priority: Optional[int] = None) -> QueueResult:
        """保留中（DEFERRED）かつ再試行可能なジョブを待機状態（QUEUED）へ戻す。"""
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is not JobState.DEFERRED or not job.retryable:
            return QueueResult(False, job_id, "requeue_forbidden")
        self._jobs[job_id] = replace(
            job,
            state=JobState.QUEUED,
            priority=job.priority if priority is None else int(priority),
            cancelable=True,
            retryable=False,
            reason=None,
        )
        self._order[job_id] = next(self._sequence)
        return QueueResult(True, job_id)

    def omit(
        self,
        job_id: str,
        *,
        reason: str,
        result_id: Optional[str] = None,
        model: Optional[str] = None,
    ) -> QueueResult:
        """ジョブを理由付きで省略（OMITTED・終了状態）にする。"""
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if not can_transition(job.state, JobState.OMITTED):
            return QueueResult(False, job_id, "invalid_transition")
        self._jobs[job_id] = replace(
            job,
            state=JobState.OMITTED,
            cancelable=False,
            retryable=False,
            reason=str(reason or "omitted"),
            result_id=result_id if result_id is not None else job.result_id,
            model=model if model is not None else job.model,
        )
        self._record_terminal(job_id)
        return QueueResult(True, job_id)

    def finish(
        self,
        job_id: str,
        *,
        succeeded: bool,
        result_id: Optional[str] = None,
        retryable: bool = False,
        reason: Optional[str] = None,
        model: Optional[str] = None,
    ) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is not JobState.RUNNING:
            return QueueResult(False, job_id, "not_running")
        if succeeded and retryable:
            return QueueResult(False, job_id, "retryable_on_success")
        state = JobState.SUCCEEDED if succeeded else JobState.FAILED
        self._jobs[job_id] = replace(
            job,
            state=state,
            result_id=result_id,
            retryable=False if succeeded else retryable,
            reason=None if succeeded else (reason or job.reason),
            model=model if model is not None else job.model,
        )
        self._record_terminal(job_id)
        return QueueResult(True, job_id)

    def retry(self, job_id: str) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is JobState.DEFERRED and job.retryable:
            return self.requeue(job_id)
        if job.state is not JobState.FAILED or not job.retryable:
            return QueueResult(False, job_id, "retry_forbidden")
        duplicate = self._active_duplicate(job)
        if duplicate:
            self._jobs[job_id] = replace(job, retryable=False)
            return QueueResult(True, duplicate.id, deduplicated=True)
        if self._active_count() >= self.capacity:
            return QueueResult(False, reason="capacity_exceeded")
        new_id = f"job-{next(self._ids)}"
        retried = replace(
            job,
            id=new_id,
            state=JobState.QUEUED,
            result_id=None,
            retryable=False,
            cancelable=True,
            reason=None,
            attempt=0,
        )
        self._jobs[job_id] = replace(job, retryable=False)
        self._jobs[new_id] = retried
        self._order[new_id] = next(self._sequence)
        return QueueResult(True, new_id)

    def snapshot(self) -> dict[str, Any]:
        """現在のキュー状態を非秘匿のスナップショット辞書で返す。"""
        return queue_snapshot(self)
