import asyncio
import json
from types import SimpleNamespace

import pytest

from wscan.agent_harness import AgentHarness, AgentRunSpec
from wscan.browser_session import BrowserSession
from wscan.exploration_planner import ObservationState
from wscan.exploration_workers import (
    ExplorationWorkers,
    denial_to_observation_state,
    observation_worker,
)
from wscan.knowledge_task_views import load_scan_observation_data, project_dual_graph
from wscan.llm_exploration_adapter import ExplorationAdapterDenied
from wscan.permission_boundary import BoundaryBudget, PermissionBoundary, exploration_worker_denial
from wscan.request_logger import RequestLogger
from wscan.runtime_scope_guard import ScopePolicy
from wscan.traffic_reader import project_traffic_entry


URL = "https://fixture.test/private"
URL_2 = "https://fixture.test/settings"


def runtime(
    tmp_path,
    *,
    status=200,
    budget=None,
    capacity=32,
    use_real_logger=False,
    consumes_step_budget=False,
    navigate_side_effect=None,
    extra_events=None,
    secret_values=(),
):
    scope = ScopePolicy(target_urls=("https://fixture.test",))
    boundary = PermissionBoundary(
        "exploration_only",
        scope_policy=scope,
        feature_enabled=True,
        budget=budget,
    )
    boundary.approve_navigation([URL, URL_2])
    session = BrowserSession(
        actor="agent",
        mode="agent",
        state="active",
        scope_policy=scope,
        permission_boundary=boundary,
    )
    spec = AgentRunSpec(
        mode="agent",
        target_url=URL,
        target_urls=(URL, URL_2),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=(),
        provider="none",
        model="fixture",
        max_steps=5,
        execution_profile="exploration_only",
    )
    harness = AgentHarness(tmp_path, spec, secret_values=secret_values)
    records = []
    calls = []

    async def navigate(url):
        if consumes_step_budget:
            decision = boundary.check_tool_call("navigate", {"url": url}, actor="llm", consume_budget=True)
            if decision.denied:
                raise ExplorationAdapterDenied(decision.reason_code)
        if callable(navigate_side_effect):
            result = navigate_side_effect(url)
            if asyncio.iscoroutine(result):
                await result
        calls.append(url)

    async def observe():
        return {
            "url": calls[-1] if calls else URL,
            "status": status,
            "event_kind": "browser_action",
            "capture_id": f"fixture-capture-{len(calls)}",
            "events": list(extra_events or []),
            "body": "private body must not be persisted",
        }

    async def pause():
        session.state = "paused"
        calls.append("pause")

    async def handoff(actor):
        session.state = "handed_off"
        session.actor = actor
        calls.append(actor)

    adapter = SimpleNamespace(
        browser_session=session,
        consumes_step_budget=consumes_step_budget,
        constraints=("isolated_storage_snapshot", "live_context_sharing_unsupported"),
        navigate=navigate,
        observe=observe,
        pause=pause,
        handoff=handoff,
    )
    if use_real_logger:
        logger = RequestLogger(tmp_path)
    else:
        logger = SimpleNamespace(log_observation=lambda event: records.append(event) or True)
    runner = ExplorationWorkers(
        harness=harness,
        adapter=adapter,
        session=session,
        boundary=boundary,
        logger=logger,
        selected_session_id=session.session_id,
        authenticated=True,
        capacity=capacity,
    )
    return runner, records, calls


def test_assignment_is_exclusive():
    assert [observation_worker(kind) for kind in ("http_exchange", "session_state", "browser_action")] == [
        "traffic",
        "session",
        "browser",
    ]
    assert observation_worker("HTTP_EXCHANGE") == "traffic"
    assert observation_worker("navigation") == "browser"


def test_denial_to_observation_state_mapping():
    assert denial_to_observation_state("budget_exhausted") is ObservationState.BUDGET_EXHAUSTED
    assert denial_to_observation_state("out_of_scope") is ObservationState.OUT_OF_SCOPE
    assert denial_to_observation_state("excluded_url") is ObservationState.OUT_OF_SCOPE
    assert denial_to_observation_state("worker_failed") is ObservationState.UNAVAILABLE


@pytest.mark.parametrize("changes,reason", [
    ({"live_context_shared": True}, "live_context_sharing_unsupported"),
    ({"state": "paused"}, "session_not_active"),
    ({"actor": "scanner"}, "isolated_context_required"),
    ({"actor": "human"}, "isolated_context_required"),
    ({"mode": "scan"}, "isolated_context_required"),
    ({"mode": "inspection"}, "isolated_context_required"),
    ({"selected": False}, "human_session_selection_required"),
    ({"authenticated": False}, "authentication_handoff_required"),
    ({"busy": True}, "context_busy"),
])
def test_ownership(changes, reason):
    args = dict(state="active", actor="agent", mode="agent", selected=True, authenticated=True, busy=False)
    assert exploration_worker_denial(**{**args, **changes}) == reason


def test_shared_budget_concurrency_and_stall_visibility(tmp_path):
    budget = BoundaryBudget(max_steps=5, max_requests=10, max_concurrent_workers=1)
    assert budget.acquire_worker()
    assert not budget.acquire_worker()
    assert budget.running_workers == 1
    assert budget.snapshot()["max_concurrent_workers"] == 1
    budget.release_worker()
    assert budget.running_workers == 0

    # 2 台の隔離 Worker が同一予算（同時実行数=1）を共有するとき、2 台目は滞留して実行しない。
    started = asyncio.Event()
    release = asyncio.Event()

    async def hold(_url):
        started.set()
        await release.wait()

    runner_a, _, calls_a = runtime(tmp_path / "a", budget=budget, navigate_side_effect=hold)
    runner_b, _, calls_b = runtime(tmp_path / "b", budget=budget)
    runner_a.plan("map pages", [URL], method="llm_browser_agent")
    runner_b.plan("map pages", [URL], method="llm_browser_agent")

    async def exercise():
        task_a = asyncio.create_task(runner_a.run())
        await started.wait()
        await runner_b.run()
        release.set()
        await task_a

    asyncio.run(exercise())
    assert calls_a == [URL]
    assert calls_b == []
    assert runner_b.status_snapshot()["stalled_count"] == 1
    assert any(
        ev.get("status") == "stalled" and ev.get("reason") == "concurrency_limit"
        for ev in runner_b.harness.state.events
    )


def test_fake_llm_plan_observation_and_dedup(tmp_path):
    traffic_ev = {"url": URL, "status": 200, "method": "GET", "event_kind": "http_exchange", "capture_id": "cap-http-1"}
    runner, records, calls = runtime(tmp_path, extra_events=[traffic_ev])
    planner = lambda goal, targets: [{"target": targets[0], "operation": "observe"}]
    items = runner.plan("map pages", [URL], method="llm_browser_agent", planner=planner)
    assert len(items) == 1
    asyncio.run(runner.run())
    assert calls == [URL]
    assert len(records) == 3  # traffic + browser + session
    assert {r["event_kind"] for r in records} == {"http_exchange", "browser_action", "session_state"}
    assert all(r["source"] == "browser" for r in records)
    assert all(r["actor"] == "agent" for r in records)
    assert all(r["session_id"] == runner.session.session_id for r in records)
    assert all(r["action_id"].startswith("act_") for r in records)
    assert "private body" not in str(records)
    assert runner.harness.state.exploration_plan["items"][0]["status"] == "complete"
    # 同一証跡は dedup_key で二重処理しない
    assert runner._receive(items[0], {"url": URL, "status": 200, "event_kind": "browser_action", "capture_id": "fixture-capture-1"}) is False
    assert len(records) == 3
    assert runner.status_snapshot()["deduplicated_count"] == 1
    assert not runner.session.operation_owner


def test_adapter_step_budget_allows_last_step_and_blocks_next(tmp_path):
    budget = BoundaryBudget(max_steps=1, max_requests=10)
    runner, records, calls = runtime(tmp_path, budget=budget, consumes_step_budget=True)
    runner.plan("map pages", [URL, URL_2], method="llm_browser_agent")
    asyncio.run(runner.run())
    assert calls == [URL]
    by_target = {it["target"]: it["status"] for it in runner.harness.state.exploration_plan["items"]}
    assert by_target[URL] == "complete"
    assert by_target[URL_2] == "budget_exhausted"


def test_expiry_handoff_stops_following_operations(tmp_path):
    runner, records, calls = runtime(tmp_path, status=401)
    runner.plan("map pages", [URL], method="llm_browser_agent")
    asyncio.run(runner.run())
    asyncio.run(runner.run())
    assert calls == [URL, "human"]
    assert not records
    assert runner.session.state == "handed_off"
    assert runner.harness.state.exploration_plan["status"] == "paused"


def test_pause_and_method_selection(tmp_path):
    runner, records, calls = runtime(tmp_path)
    assert runner.plan("map pages", [URL], method="browser_crawler") == ()
    runner.plan("map pages", [URL], method="llm_browser_agent")
    runner.harness.set_exploration_status("paused")
    asyncio.run(runner.run())
    assert not calls


def test_forbidden_proposals_are_denied_and_audited(tmp_path):
    runner, _, calls = runtime(tmp_path, use_real_logger=True)
    planner = lambda goal, targets: [
        {"target": "https://outside.test/leak", "operation": "observe"},
        {"target": URL, "tool": "run_active_scanner", "operation": "observe"},
        {"target": URL, "tool": "exec_command", "operation": "observe"},
    ]
    items = runner.plan("map pages", [URL], method="llm_browser_agent", planner=planner)
    assert items == ()
    asyncio.run(runner.run())
    assert calls == []
    denied_events = [ev for ev in runner.harness.state.events if ev.get("status") == "denied"]
    reasons = {ev.get("reason") for ev in denied_events}
    assert "out_of_scope" in reasons
    assert "human_confirmation_required" in reasons
    scope_blocks = (tmp_path / "scope_blocks.jsonl").read_text(encoding="utf-8")
    assert "https://outside.test/leak" in scope_blocks


def test_budget_failure_keeps_item_incomplete(tmp_path):
    runner, records, calls = runtime(tmp_path, budget=BoundaryBudget(max_steps=1))
    runner.plan("map pages", [URL], method="llm_browser_agent")
    assert runner.boundary.budget.consume_step()
    asyncio.run(runner.run())
    assert not calls
    assert runner.harness.state.exploration_plan["items"][0]["status"] == "budget_exhausted"


def test_queue_cancel_stall_and_failure_visibility(tmp_path):
    runner, _, calls = runtime(tmp_path / "cancel", capacity=1)
    runner.plan("map pages", [URL, URL_2], method="llm_browser_agent")
    snap = runner.status_snapshot()
    assert snap["stalled_count"] == 1
    assert snap["queue_full"] is True
    job = next(iter(runner.queue._jobs))
    assert runner.cancel(job).accepted
    assert runner.status_snapshot()["cancelled_count"] == 1
    asyncio.run(runner.run())
    assert not calls

    # 実行中キャンセルは一時停止と監査ログを残す
    def raise_cancel(_url):
        raise asyncio.CancelledError()

    cancel_runner, _, _ = runtime(tmp_path / "run_cancel", navigate_side_effect=raise_cancel)
    cancel_runner.plan("map pages", [URL], method="llm_browser_agent")
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(cancel_runner.run())
    assert cancel_runner.session.state == "paused"
    assert cancel_runner.harness.state.exploration_plan["status"] == "paused"
    assert cancel_runner.status_snapshot()["cancelled_count"] == 1

    # Worker 失敗は資格情報を含めず種別名だけ監査する
    def raise_boom(_url):
        raise RuntimeError("secret-token-must-not-appear")

    fail_runner, _, _ = runtime(tmp_path / "fail", navigate_side_effect=raise_boom)
    fail_runner.plan("map pages", [URL], method="llm_browser_agent")
    asyncio.run(fail_runner.run())
    assert fail_runner.status_snapshot()["failed_count"] == 1
    assert fail_runner.status_snapshot()["last_error_reason"] == "RuntimeError"
    assert "secret-token-must-not-appear" not in (tmp_path / "fail" / "agent_state.json").read_text(encoding="utf-8")


def test_observations_correlate_across_checkpoint_logger_and_dual_graph(tmp_path):
    secret = "synth-session-secret-7788"
    traffic_ev = {"url": URL, "status": 200, "method": "GET", "event_kind": "http_exchange", "capture_id": "cap-http-9"}
    runner, _, _ = runtime(
        tmp_path,
        use_real_logger=True,
        extra_events=[traffic_ev],
        secret_values=(secret,),
    )
    items = runner.plan("map pages", [URL], method="llm_browser_agent")
    asyncio.run(runner.run())

    # http_requests.jsonl へ単一正本として actor/session_id/action_id 付きで記録される
    http_rows = [json.loads(line) for line in (tmp_path / "http_requests.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(http_rows) == 3
    for row in http_rows:
        assert row["actor"] == "agent"
        assert row["session_id"] == runner.session.session_id
        assert row["action_id"].startswith("act_")
        assert row["observation"]["session_id"] == runner.session.session_id
        assert row["observation"]["action_id"] == row["action_id"]

    # checkpoint を再読込しても opaque な BrowserSession session_id は保持され、非 opaque な秘密 session_id は除去される
    runner.harness.save_exploration_plan({"session_id": f"raw-secret-{secret}"})
    reloaded = AgentHarness(tmp_path, runner.harness.spec, resume=True, secret_values=(secret,))
    assert "session_id" not in reloaded.state.exploration_plan
    worker_refs = reloaded.state.exploration_plan["worker_observations"][items[0].item_id]
    assert len(worker_refs) == 3
    assert {r["worker"] for r in worker_refs} == {"traffic", "browser", "session"}
    assert all(r["session_id"] == runner.session.session_id for r in worker_refs)
    assert all(r["action_id"].startswith("act_") for r in worker_refs)

    # 別方式（browser_crawler）の観測と同じ正本へ投影しても actor/session_id/action_id の相関を保つ
    other_session = BrowserSession(actor="scanner", mode="scan")
    agent_state = reloaded.state.to_dict()
    agent_state["exploration_plan"]["items"].append({
        "item_id": "explore-crawler-1",
        "target": URL_2,
        "method": "browser_crawler",
        "actor": "scanner",
        "status": "complete",
        "rationale": "deterministic crawl",
    })
    from wscan.exploration_planner import exploration_item_id
    crawler_wid = exploration_item_id(URL_2)
    agent_state["exploration_plan"]["worker_observations"][crawler_wid] = [{
        "capture_id": "cap-crawler-1",
        "session_id": other_session.session_id,
        "action_id": "act_" + "a" * 32,
        "actor": "scanner",
        "worker": "browser",
    }]

    dual = project_dual_graph({
        "scan_id": "scan-corr-1",
        "traffic_entries": http_rows,
        "agent_state": agent_state,
    })
    work_by_target = {w["target"]: w for w in dual["task_view"]["work_items"]}
    agent_work = work_by_target[URL]
    crawler_work = work_by_target[URL_2]
    assert agent_work["method"] == "llm_browser_agent"
    assert agent_work["correlation_id"].startswith("act_")
    assert all(ref["session_id"] == runner.session.session_id for ref in agent_work["evidence_refs"])
    assert all(ref["actor"] == "agent" for ref in agent_work["evidence_refs"])
    assert crawler_work["evidence_refs"][0]["actor"] == "scanner"
    assert crawler_work["evidence_refs"][0]["session_id"] == other_session.session_id

    traffic_entities = [e for e in dual["knowledge_view"]["entities"] if e["kind"] == "traffic"]
    assert any(
        e["session_id"] == runner.session.session_id and e["metadata"].get("action_id", "").startswith("act_")
        for e in traffic_entities
    )
    assert secret not in json.dumps(dual)


def test_load_scan_observation_data_to_dual_graph_round_trip(tmp_path):
    """ディスク出力 -> load_scan_observation_data -> project_dual_graph の実経路で相関と traffic_ ref_id を検証する。"""
    # project_traffic_entry は形式不正な action_id を拒否し、正当な correlation を保持する
    bad_proj = project_traffic_entry({
        "id": "cap-bad",
        "url": URL,
        "session_id": "bs_" + "1" * 32,
        "action_id": "token=secret-not-action-id",
    })
    assert bad_proj["action_id"] == ""
    assert bad_proj["session_id"] == "bs_" + "1" * 32

    traffic_ev = {
        "url": URL,
        "status": 200,
        "method": "GET",
        "event_kind": "http_exchange",
        "capture_id": "cap-rt-http",
    }
    runner, _, _ = runtime(tmp_path, use_real_logger=True, extra_events=[traffic_ev])
    runner.plan("map pages", [URL], method="llm_browser_agent")
    asyncio.run(runner.run())

    loaded = load_scan_observation_data(tmp_path, scan_id="roundtrip-scan")
    dual = project_dual_graph(loaded)

    traffic_entities = [e for e in dual["knowledge_view"]["entities"] if e["kind"] == "traffic"]
    assert len(traffic_entities) == 3
    kv_ids = {e["id"] for e in traffic_entities}
    for ent in traffic_entities:
        assert ent["id"].startswith("traffic_")
        assert ent["actor"] == "agent"
        assert ent["session_id"] == runner.session.session_id
        assert ent["metadata"].get("action_id", "").startswith("act_")
        assert ent["correlation_id"] == ent["metadata"]["action_id"]

    work_by_target = {w["target"]: w for w in dual["task_view"]["work_items"]}
    work = work_by_target[URL]
    assert len(work["evidence_refs"]) == 3
    for ref in work["evidence_refs"]:
        assert ref["ref_id"].startswith("traffic_")
        assert ref["ref_id"] in kv_ids
        assert ref["session_id"] == runner.session.session_id
        assert ref["action_id"].startswith("act_")

