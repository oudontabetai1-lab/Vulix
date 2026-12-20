import pytest

from wscan.llm_jobs import (
    BoundedJobQueue,
    Job,
    JobKind,
    JobPriority,
    JobState,
    can_transition,
    dedup_key,
    default_priority_for_kind,
    default_role_for_kind,
    is_manual_kind,
    queue_snapshot,
    select_next_job,
)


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


def test_job_kinds_priorities_dedup_and_state_transitions():
    assert is_manual_kind(JobKind.MANUAL_QUESTION) is True
    assert is_manual_kind(JobKind.PAGE_SUMMARY) is False
    assert is_manual_kind(JobKind.PASSIVE_ALERT_EXPLANATION) is False
    assert default_priority_for_kind(JobKind.MANUAL_QUESTION) == int(JobPriority.MANUAL)
    assert default_priority_for_kind(JobKind.PASSIVE_ALERT_EXPLANATION) > default_priority_for_kind(JobKind.PAGE_SUMMARY)
    assert default_role_for_kind(JobKind.PAGE_SUMMARY) == "page_analysis"
    assert default_role_for_kind(JobKind.PASSIVE_ALERT_EXPLANATION) == "passive_alert"
    assert default_role_for_kind(JobKind.MANUAL_QUESTION) == "manual_question"
    assert dedup_key(JobKind.PAGE_SUMMARY, "p1", "v1") == ("page_summary", "p1", "v1")

    assert can_transition(JobState.QUEUED, JobState.RUNNING) is True
    assert can_transition(JobState.QUEUED, JobState.DEFERRED) is True
    assert can_transition(JobState.QUEUED, JobState.OMITTED) is True
    assert can_transition(JobState.RUNNING, JobState.DEFERRED) is True
    assert can_transition(JobState.RUNNING, JobState.OMITTED) is True
    assert can_transition(JobState.DEFERRED, JobState.QUEUED) is True
    assert can_transition(JobState.DEFERRED, JobState.CANCELLED) is True
    assert can_transition(JobState.DEFERRED, JobState.OMITTED) is True
    assert can_transition(JobState.SUCCEEDED, JobState.RUNNING) is False
    assert can_transition(JobState.OMITTED, JobState.QUEUED) is False


def test_manual_priority_preempts_background_and_respects_background_pause():
    queue = BoundedJobQueue(capacity=2, history_limit=4)
    bg1 = queue.enqueue(JobKind.PAGE_SUMMARY, "page-1", "v1", 999)
    bg2 = queue.enqueue(JobKind.PASSIVE_ALERT_EXPLANATION, "alert-1", "v1", 999)
    assert bg1.accepted and bg2.accepted

    # 満杯のバックグラウンドキューでも手動質問は 1 件退避して受理され、最優先で取り出される
    manual = queue.enqueue(
        JobKind.MANUAL_QUESTION,
        "q-1",
        "v1",
        1,
        preempt_background_on_full=True,
    )
    assert manual.accepted is True
    assert manual.evicted_job_id is not None
    assert queue.get(manual.evicted_job_id).state is JobState.OMITTED
    assert queue.get(manual.evicted_job_id).reason == "preempted_by_manual"

    picked = queue.dequeue(background_paused=True)
    assert picked is not None and picked.id == manual.job_id
    # バックグラウンド保留中は残りのバックグラウンドジョブを取り出さない
    assert queue.dequeue(background_paused=True) is None
    assert queue.dequeue(background_paused=False) is not None


def test_defer_requeue_omit_running_cancel_and_snapshot():
    queue = BoundedJobQueue(capacity=3, history_limit=5)
    j1 = queue.enqueue(JobKind.PAGE_SUMMARY, "p1", "v1")
    running = queue.dequeue()
    assert running is not None and running.id == j1.job_id

    # 保留中は重複排除対象となり、requeue / retry で待機に戻せる
    assert queue.defer(j1.job_id, reason="rate_limit_exceeded", retryable=True).accepted
    assert queue.get(j1.job_id).state is JobState.DEFERRED
    dup = queue.enqueue(JobKind.PAGE_SUMMARY, "p1", "v1")
    assert dup.deduplicated and dup.job_id == j1.job_id

    assert queue.retry(j1.job_id).accepted
    assert queue.get(j1.job_id).state is JobState.QUEUED

    # 実行中キャンセル（allow_running=True）と省略（omit）
    running_again = queue.dequeue()
    assert running_again is not None and running_again.id == j1.job_id
    assert queue.cancel(j1.job_id, allow_running=True, reason="stopped").accepted
    assert queue.get(j1.job_id).state is JobState.CANCELLED

    j2 = queue.enqueue(JobKind.PASSIVE_ALERT_EXPLANATION, "a1", "v1")
    assert queue.omit(j2.job_id, reason="cost_budget_exceeded").accepted
    assert queue.get(j2.job_id).state is JobState.OMITTED

    snap = queue_snapshot(queue)
    assert snap["capacity"] == 3
    assert snap["active_count"] == 0
    assert snap["counts"]["cancelled"] == 1
    assert snap["counts"]["omitted"] == 1
    assert len(snap["jobs"]) == 2

    # select_next_job 純粋関数の境界確認
    jobs = [
        Job("b1", "page_summary", "p1", "v1", priority=50, background=True),
        Job("m1", "manual_question", "q1", "v1", priority=0, background=False),
    ]
    assert select_next_job(jobs, {"b1": 0, "m1": 1}).id == "m1"
    assert select_next_job([jobs[0]], {"b1": 0}, background_paused=True) is None
