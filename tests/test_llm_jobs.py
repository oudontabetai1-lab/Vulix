import pytest

from wscan.llm_jobs import BoundedJobQueue, JobState


def test_empty_and_invalid_capacity():
    assert BoundedJobQueue(1).dequeue() is None
    for capacity in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            BoundedJobQueue(capacity)
    for history_limit in (-1, True, 1.5):
        with pytest.raises(ValueError):
            BoundedJobQueue(1, history_limit=history_limit)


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
    queue.finish(original.job_id, succeeded=False, retryable=True)
    retry = queue.retry(original.job_id)
    assert retry.accepted and retry.job_id != original.job_id
    assert not queue.get(original.job_id).retryable
    assert queue.enqueue("a", "1", "v1", 0).job_id == retry.job_id
    assert queue.retry(retry.job_id).reason == "retry_forbidden"
    # 置き換えジョブ完了後も元のジョブを再 retry できない
    queue.dequeue()
    assert queue.finish(retry.job_id, succeeded=True, result_id="res-1").accepted
    second_retry = queue.retry(original.job_id)
    assert not second_retry.accepted and second_retry.reason == "retry_forbidden"


def test_non_retryable_failure_is_not_retryable_and_success_is_terminal():
    queue = BoundedJobQueue(2)
    failed = queue.enqueue("a", "1", "v1", 0)
    queue.dequeue()
    assert queue.finish(failed.job_id, succeeded=False, retryable=False).accepted
    assert queue.get(failed.job_id).state is JobState.FAILED
    assert not queue.get(failed.job_id).retryable
    assert queue.retry(failed.job_id).reason == "retry_forbidden"
    assert queue.finish("missing", succeeded=True).reason == "not_found"
    assert queue.finish(failed.job_id, succeeded=True).reason == "not_running"

    ok = queue.enqueue("a", "2", "v1", 0)
    queue.dequeue()
    invalid = queue.finish(ok.job_id, succeeded=True, retryable=True)
    assert not invalid.accepted and invalid.reason == "retryable_on_success"
    assert queue.get(ok.job_id).state is JobState.RUNNING
    assert queue.finish(ok.job_id, succeeded=True, result_id="res-ok").accepted
    assert queue.get(ok.job_id).state is JobState.SUCCEEDED
    assert queue.get(ok.job_id).result_id == "res-ok"
    assert queue.retry(ok.job_id).reason == "retry_forbidden"


def test_retry_capacity_rejects_without_losing_failed_job():
    queue = BoundedJobQueue(1)
    original = queue.enqueue("a", "1", "v1", 0)
    queue.dequeue()
    queue.finish(original.job_id, succeeded=False, retryable=True)
    # Fill remaining capacity with a different queued job, then retry is refused.
    other = queue.enqueue("b", "2", "v1", 0)
    result = queue.retry(original.job_id)
    assert not result.accepted and result.reason == "capacity_exceeded"
    assert queue.get(original.job_id).state is JobState.FAILED
    assert queue.get(original.job_id).retryable
    assert queue.get(other.job_id).state is JobState.QUEUED


def test_history_limit_evicts_oldest_terminal_jobs_and_preserves_active_jobs():
    queue = BoundedJobQueue(capacity=3, history_limit=2)
    running = queue.enqueue("keep", "run", "v1", 10)
    assert queue.dequeue().id == running.job_id
    queued = queue.enqueue("keep", "queue", "v1", 1)

    # 3 件を終了状態にすると最も古い終了ジョブだけ削除される
    t1 = queue.enqueue("t", "1", "v1", 5)
    assert queue.cancel(t1.job_id).accepted
    t2 = queue.enqueue("t", "2", "v1", 5)
    assert queue.dequeue().id == t2.job_id
    assert queue.finish(t2.job_id, succeeded=True).accepted
    t3 = queue.enqueue("t", "3", "v1", 5)
    assert queue.dequeue().id == t3.job_id
    assert queue.finish(t3.job_id, succeeded=False, retryable=False).accepted

    assert queue.get(t1.job_id) is None
    assert queue.get(t2.job_id).state is JobState.SUCCEEDED
    assert queue.get(t3.job_id).state is JobState.FAILED
    assert queue.get(running.job_id).state is JobState.RUNNING
    assert queue.get(queued.job_id).state is JobState.QUEUED
    assert len(queue._jobs) == 4
    assert len(queue._order) == 4
