import pytest

from wscan.llm_jobs import BoundedJobQueue, JobState


def test_empty_and_invalid_capacity():
    assert BoundedJobQueue(1).dequeue() is None
    for capacity in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            BoundedJobQueue(capacity)


def test_dedup_and_capacity_rejection_preserve_existing_jobs():
    queue = BoundedJobQueue(1)
    first = queue.enqueue("summary", "page-1", "v1", 1)
    duplicate = queue.enqueue("summary", "page-1", "v1", 9)
    rejected = queue.enqueue("summary", "page-2", "v1", 1)
    assert duplicate.deduplicated and duplicate.job_id == first.job_id
    assert not rejected.accepted and rejected.reason == "capacity_exceeded"
    assert queue.get(first.job_id).state is JobState.QUEUED


def test_priority_then_fifo_order():
    queue = BoundedJobQueue(4)
    low = queue.enqueue("a", "1", "v1", 1)
    high1 = queue.enqueue("a", "2", "v1", 5)
    high2 = queue.enqueue("a", "3", "v1", 5)
    assert [queue.dequeue().id for _ in range(3)] == [high1.job_id, high2.job_id, low.job_id]


def test_cancel_only_queued_and_explicit_invalid_results():
    queue = BoundedJobQueue(2)
    queued = queue.enqueue("a", "1", "v1", 0)
    assert queue.cancel(queued.job_id).accepted
    assert queue.get(queued.job_id).state is JobState.CANCELLED
    assert queue.cancel(queued.job_id).reason == "not_queued"
    assert queue.cancel("missing").reason == "not_found"
    running = queue.enqueue("a", "2", "v1", 0)
    queue.dequeue()
    assert queue.cancel(running.job_id).reason == "not_queued"


def test_retry_only_failed_retryable_and_reapplies_capacity_dedup():
    queue = BoundedJobQueue(2)
    original = queue.enqueue("a", "1", "v1", 0)
    assert queue.retry(original.job_id).reason == "retry_forbidden"
    queue.dequeue()
    queue.finish(original.job_id, retryable=True)
    retry = queue.retry(original.job_id)
    assert retry.accepted and retry.job_id != original.job_id
    assert queue.enqueue("a", "1", "v1", 0).job_id == retry.job_id
    assert queue.retry(retry.job_id).reason == "retry_forbidden"


def test_non_retryable_failure_is_not_retryable_and_success_is_terminal():
    queue = BoundedJobQueue(2)
    failed = queue.enqueue("a", "1", "v1", 0)
    queue.dequeue()
    queue.finish(failed.job_id, retryable=False)
    assert queue.get(failed.job_id).state is JobState.SUCCEEDED
    assert queue.retry(failed.job_id).reason == "retry_forbidden"
    assert queue.finish("missing").reason == "not_found"
    assert queue.finish(failed.job_id).reason == "not_running"


def test_retry_capacity_rejects_without_losing_failed_job():
    queue = BoundedJobQueue(1)
    original = queue.enqueue("a", "1", "v1", 0)
    queue.dequeue()
    queue.finish(original.job_id, retryable=True)
    # Fill remaining capacity with a different queued job, then retry is refused.
    other = queue.enqueue("b", "2", "v1", 0)
    result = queue.retry(original.job_id)
    assert not result.accepted and result.reason == "capacity_exceeded"
    assert queue.get(original.job_id).state is JobState.FAILED
    assert queue.get(other.job_id).state is JobState.QUEUED
