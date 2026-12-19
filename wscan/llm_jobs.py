"""Pure in-memory bounded job queue primitives; no provider or I/O integration."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from itertools import count
from typing import Optional


class JobState(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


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


@dataclass(frozen=True)
class QueueResult:
    accepted: bool
    job_id: Optional[str] = None
    reason: Optional[str] = None
    deduplicated: bool = False


class BoundedJobQueue:
    """Stable priority queue with explicit bounded-capacity and state results."""

    def __init__(self, capacity: int):
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        self.capacity = capacity
        self._jobs: dict[str, Job] = {}
        self._order: dict[str, int] = {}
        self._sequence = count()
        self._ids = count(1)

    def _active_duplicate(self, job: Job) -> Optional[Job]:
        for existing in self._jobs.values():
            if (existing.kind, existing.subject_id, existing.subject_version) == (
                job.kind, job.subject_id, job.subject_version
            ) and existing.state in (JobState.QUEUED, JobState.RUNNING):
                return existing
        return None

    def _active_count(self) -> int:
        return sum(job.state in (JobState.QUEUED, JobState.RUNNING) for job in self._jobs.values())

    def enqueue(self, kind: str, subject_id: str, subject_version: str, priority: int) -> QueueResult:
        candidate = Job("", kind, subject_id, subject_version, priority)
        duplicate = self._active_duplicate(candidate)
        if duplicate:
            return QueueResult(True, duplicate.id, deduplicated=True)
        if self._active_count() >= self.capacity:
            return QueueResult(False, reason="capacity_exceeded")
        job_id = f"job-{next(self._ids)}"
        job = replace(candidate, id=job_id)
        self._jobs[job_id] = job
        self._order[job_id] = next(self._sequence)
        return QueueResult(True, job_id)

    def get(self, job_id: str) -> Optional[Job]:
        return self._jobs.get(job_id)

    def dequeue(self) -> Optional[Job]:
        queued = (job for job in self._jobs.values() if job.state is JobState.QUEUED)
        job = min(queued, key=lambda item: (-item.priority, self._order[item.id]), default=None)
        if job is None:
            return None
        updated = replace(job, state=JobState.RUNNING, cancelable=False)
        self._jobs[job.id] = updated
        return updated

    def cancel(self, job_id: str) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is not JobState.QUEUED:
            return QueueResult(False, job_id, "not_queued")
        if not job.cancelable:
            return QueueResult(False, job_id, "cancellation_forbidden")
        self._jobs[job_id] = replace(job, state=JobState.CANCELLED, cancelable=False)
        return QueueResult(True, job_id)

    def finish(self, job_id: str, *, result_id: Optional[str] = None, retryable: bool = False) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is not JobState.RUNNING:
            return QueueResult(False, job_id, "not_running")
        state = JobState.FAILED if retryable else JobState.SUCCEEDED
        self._jobs[job_id] = replace(job, state=state, result_id=result_id, retryable=retryable)
        return QueueResult(True, job_id)

    def retry(self, job_id: str) -> QueueResult:
        job = self._jobs.get(job_id)
        if job is None:
            return QueueResult(False, reason="not_found")
        if job.state is not JobState.FAILED or not job.retryable:
            return QueueResult(False, job_id, "retry_forbidden")
        duplicate = self._active_duplicate(job)
        if duplicate:
            return QueueResult(True, duplicate.id, deduplicated=True)
        if self._active_count() >= self.capacity:
            return QueueResult(False, reason="capacity_exceeded")
        new_id = f"job-{next(self._ids)}"
        retried = replace(job, id=new_id, state=JobState.QUEUED, result_id=None, retryable=False, cancelable=True)
        self._jobs[new_id] = retried
        self._order[new_id] = next(self._sequence)
        return QueueResult(True, new_id)
