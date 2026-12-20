import json

import wscan.permission_boundary as permission_boundary
from wscan.agent_harness import AgentHarness, AgentRunSpec, AgentRunState
from wscan.exploration_planner import (
    ExplorationWorkItem,
    ObservationState,
    PlannerTransientError,
    _merge_confirmations,
    build_plan,
    classify_observation,
    exploration_item_id,
    plan_and_checkpoint,
    plan_with_llm,
    replan,
    replan_and_checkpoint,
)
from wscan.knowledge_task_views import project_task_view
from wscan.permission_boundary import EXPLORATION_METHODS, configured_exploration_method
from wscan.runtime_scope_guard import ScopePolicy


def _run_spec(target: str = "https://allowed.test", max_steps: int = 5) -> AgentRunSpec:
    return AgentRunSpec(
        mode="agent",
        target_url=target,
        target_urls=(target,),
        access_urls=(),
        exclude_urls=(),
        exclude_fields=(),
        checks=(),
        provider="none",
        model="fixture",
        max_steps=max_steps,
    )


def test_plan_deduplicates_targets_rejects_unknown_method_and_ids_are_order_independent():
    plan = build_plan("map pages", ["https://example.test/a", "https://example.test/a"], "manual_observation")
    assert len(plan) == 1
    assert plan[0].method == "manual_observation"
    assert plan[0].item_id == exploration_item_id("https://example.test/a")
    assert build_plan("map", ["https://example.test"], "unknown") == ()

    order_a = build_plan("map", ["https://example.test/a", "https://example.test/b"], "http_crawler")
    order_b = build_plan("map", ["https://example.test/b", "https://example.test/a"], "http_crawler")
    ids_a = {item.target: item.item_id for item in order_a}
    ids_b = {item.target: item.item_id for item in order_b}
    assert ids_a == ids_b
    assert ids_a["https://example.test/a"] == exploration_item_id("https://example.test/a")


def test_observation_states_keep_unknown_distinct_and_replan_only_observed_as_done():
    assert classify_observation() == ObservationState.UNOBSERVED
    assert classify_observation(available=False) == ObservationState.UNAVAILABLE
    assert classify_observation(in_scope=False) == ObservationState.OUT_OF_SCOPE
    assert classify_observation(budget_remaining=0) == ObservationState.BUDGET_EXHAUSTED
    item_id = exploration_item_id("https://example.test")
    item = ExplorationWorkItem(item_id, "https://example.test", "manual_observation", 1, "seed", "read")
    assert replan([item], {item_id: ObservationState.UNAVAILABLE}, budget_remaining=1)[0].status == "incomplete"
    assert replan([item], {item_id: ObservationState.OUT_OF_SCOPE}, budget_remaining=1)[0].status == "blocked"
    assert replan([item], {item_id: ObservationState.OBSERVED}, budget_remaining=1)[0].status == "complete"

    done_item = ExplorationWorkItem(item_id, "https://example.test", "manual_observation", 1, "seed", "read", status="complete")
    after = replan([done_item], {item_id: ObservationState.UNAVAILABLE}, budget_remaining=0, reason="retry")
    assert after[0] == done_item


def test_budget_exhaustion_does_not_silently_drop_work():
    item_id = exploration_item_id("https://example.test")
    item = ExplorationWorkItem(item_id, "https://example.test", "manual_observation", 1, "seed", "read")
    updated = replan([item], {}, budget_remaining=0)
    assert updated[0].status == "budget_exhausted"


def test_llm_exceptions_and_empty_responses_preserve_existing_or_fallback_without_silent_empty(tmp_path):
    scope = ScopePolicy(target_urls=("https://example.test",))
    done_item = ExplorationWorkItem(
        exploration_item_id("https://example.test/done"),
        "https://example.test/done",
        "http_crawler",
        1,
        "done",
        "read",
        status="complete",
    )

    # 既存計画があるときの非一時例外・空応答は既存計画を保持し、build_plan で置換しない
    kept_err = plan_with_llm(
        "map",
        ["https://example.test/new"],
        "http_crawler",
        lambda *_: (_ for _ in ()).throw(RuntimeError("offline")),
        scope_policy=scope,
        existing=(done_item,),
    )
    assert kept_err == (done_item,)

    kept_empty = plan_with_llm(
        "map",
        ["https://example.test/new"],
        "http_crawler",
        lambda *_: [],
        scope_policy=scope,
        existing=(done_item,),
    )
    assert kept_empty == (done_item,)

    # 初回（既存計画が空）で LLM が例外を出した場合は検証済み build_plan へフォールバックする
    confs_err: list[dict] = []
    fallback_err = plan_with_llm(
        "map",
        ["https://outside.test/x", "https://example.test/delete", "https://example.test/new"],
        "http_crawler",
        lambda *_: (_ for _ in ()).throw(RuntimeError("offline")),
        scope_policy=scope,
        existing=(),
        human_confirmations=confs_err,
    )
    assert len(fallback_err) == 1
    assert fallback_err[0].target == "https://example.test/new"
    assert fallback_err[0].method == "http_crawler"
    assert any(c["target"] == "https://outside.test/x" and c["reason"] == "out_of_scope" for c in confs_err)
    assert any(c["target"] == "https://example.test/delete" for c in confs_err)

    # 初回で LLM が空応答を返した場合も検証済み build_plan へフォールバックする
    fallback_empty = plan_with_llm(
        "map",
        ["https://example.test/new"],
        "llm_browser_agent",
        lambda *_: [],
        scope_policy=scope,
        existing=(),
    )
    assert len(fallback_empty) == 1
    assert fallback_empty[0].target == "https://example.test/new"

    # フォールバック先の build_plan も空になる場合は、理由付き incomplete 項目を1件残す（黙って空にしない）
    confs_none: list[dict] = []
    incomplete_err = plan_with_llm(
        "map",
        ["https://outside.test/x"],
        "llm_browser_agent",
        lambda *_: (_ for _ in ()).throw(RuntimeError("offline")),
        scope_policy=scope,
        existing=(),
        human_confirmations=confs_none,
    )
    assert len(incomplete_err) == 1
    assert incomplete_err[0].status == "incomplete"
    assert "RuntimeError" in incomplete_err[0].rationale
    assert any(c["target"] == "https://outside.test/x" for c in confs_none)

    incomplete_empty = plan_with_llm(
        "map",
        ["https://outside.test/x"],
        "llm_browser_agent",
        lambda *_: [],
        scope_policy=scope,
        existing=(),
    )
    assert len(incomplete_empty) == 1
    assert incomplete_empty[0].status == "incomplete"
    assert incomplete_empty[0].rationale

    # 初回 plan_and_checkpoint 経由でも LLM 例外・空応答で黙って空計画を保存しない
    harness = AgentHarness(tmp_path, _run_spec("https://example.test", max_steps=5))
    saved_items = plan_and_checkpoint(
        harness,
        "map pages",
        ["https://example.test/a"],
        "llm_browser_agent",
        planner=lambda *_: [],
        scope_policy=scope,
    )
    assert len(saved_items) == 1
    assert saved_items[0].target == "https://example.test/a"
    assert len(harness.state.exploration_plan["items"]) == 1

    # 一時障害でも既存計画があれば保持、空のときは incomplete を返す
    transient_kept = plan_with_llm(
        "map",
        ["https://example.test/new"],
        "http_crawler",
        lambda *_: (_ for _ in ()).throw(PlannerTransientError()),
        scope_policy=scope,
        existing=(done_item,),
    )
    assert transient_kept == (done_item,)

    transient = plan_with_llm(
        "map",
        ["https://example.test/new"],
        "http_crawler",
        lambda *_: (_ for _ in ()).throw(PlannerTransientError()),
        scope_policy=scope,
    )
    assert len(transient) == 1
    assert transient[0].status == "incomplete"


def test_method_config_is_backward_compatible_fails_closed_and_exported():
    assert configured_exploration_method({}) == ""
    assert configured_exploration_method({"exploration_method": "bad"}) == ""
    assert configured_exploration_method({"exploration_method": "browser_crawler"}) == "browser_crawler"
    assert build_plan("map", ["https://example.test"], configured_exploration_method({})) == ()
    assert "EXPLORATION_METHODS" in permission_boundary.__all__
    assert "configured_exploration_method" in permission_boundary.__all__
    assert "http_crawler" in EXPLORATION_METHODS


def test_llm_proposals_reject_unselected_method_scanner_bad_priority_and_out_of_scope():
    confirmations: list[dict] = []
    scope = ScopePolicy(target_urls=("https://allowed.test",))
    proposed = [
        {"item_id": "ok", "target": "https://allowed.test/a", "operation": "observe", "priority": 2},
        {"item_id": "wrong_method", "target": "https://allowed.test/b", "method": "llm_browser_agent", "operation": "observe"},
        {"item_id": "scanner_cap", "target": "https://allowed.test/b", "capability": "schedule_scanner"},
        {"item_id": "scanner_tool", "target": "https://allowed.test/b", "tool": "schedule_scanner", "action": "schedule_scanner"},
        {"item_id": "bad_prio_str", "target": "https://allowed.test/b", "priority": "high"},
        {"item_id": "bad_prio_bool", "target": "https://allowed.test/b", "priority": True},
        {"item_id": "outside", "target": "https://outside.test/", "operation": "observe"},
        {"item_id": "danger_post", "target": "https://allowed.test/delete", "operation": "submit", "http_method": "POST"},
        {"item_id": "danger_get", "target": "https://allowed.test/logout", "operation": "observe", "http_method": "GET"},
        {"item_id": "escalate", "target": "https://allowed.test/b", "expand_scope": True},
    ]
    plan = plan_with_llm(
        "map",
        ["https://allowed.test/a", "https://allowed.test/b", "https://allowed.test/delete", "https://allowed.test/logout"],
        "http_crawler",
        lambda *_: proposed,
        scope_policy=scope,
        human_confirmations=confirmations,
    )
    assert len(plan) == 1
    assert plan[0].target == "https://allowed.test/a"
    assert plan[0].item_id == exploration_item_id("https://allowed.test/a")
    assert plan[0].method == "http_crawler"
    reasons = {c["reason"] for c in confirmations}
    operations = {c["operation"] for c in confirmations}
    assert "unselected_exploration_method" in reasons
    assert "invalid_priority" in reasons
    assert "out_of_scope" in reasons
    assert "permission_escalation_forbidden" in reasons
    assert "human_confirmation_required" in reasons
    assert "submit" in operations
    assert "schedule_scanner" in operations


def test_allowlist_normalizes_root_trailing_slash_and_allows_exploration_actions():
    scope = ScopePolicy(target_urls=("https://allowed.test",))
    confirmations: list[dict] = []
    proposed = [
        {"target": "https://allowed.test/", "operation": "navigate", "capability": "go_to_url"},
        {"target": "https://allowed.test/a", "operation": "extract", "capability": "extract_content"},
        {"target": "https://allowed.test/a", "operation": "click", "capability": "observe"},
        {"target": "https://allowed.test/b", "operation": "go_to_url", "capability": "observe"},
    ]
    plan = plan_with_llm(
        "map",
        ["https://allowed.test", "https://allowed.test/a"],
        "llm_browser_agent",
        lambda *_: proposed,
        scope_policy=scope,
        human_confirmations=confirmations,
    )
    by_target = {item.target: item for item in plan}
    assert "https://allowed.test/" in by_target
    assert by_target["https://allowed.test/"].capability == "go_to_url"
    assert "https://allowed.test/a" in by_target
    assert by_target["https://allowed.test/a"].capability == "extract_content"
    assert "https://allowed.test/b" not in by_target
    assert any(c["operation"] == "click" and c["reason"] == "human_confirmation_required" for c in confirmations)
    assert any(c["target"] == "https://allowed.test/b" and c["reason"] == "out_of_scope" for c in confirmations)


def test_all_rejected_llm_proposals_keep_existing_and_never_fallback_to_build_plan():
    scope = ScopePolicy(target_urls=("https://allowed.test",))
    confirmations: list[dict] = []
    # 全提案が拒否された場合、build_plan で /delete を WorkItem 化しない
    rejected_only = plan_with_llm(
        "map",
        ["https://allowed.test/delete"],
        "http_crawler",
        lambda *_: [{"target": "https://allowed.test/delete", "operation": "submit", "http_method": "POST"}],
        scope_policy=scope,
        human_confirmations=confirmations,
    )
    assert rejected_only == ()
    assert any(c["target"] == "https://allowed.test/delete" and c["operation"] == "submit" for c in confirmations)

    done_item = ExplorationWorkItem(
        exploration_item_id("https://allowed.test/done"),
        "https://allowed.test/done",
        "http_crawler",
        1,
        "done",
        "read",
        status="complete",
    )
    kept = plan_with_llm(
        "map",
        ["https://allowed.test/delete"],
        "http_crawler",
        lambda *_: [{"target": "https://allowed.test/delete", "operation": "submit", "http_method": "POST"}],
        scope_policy=scope,
        existing=(done_item,),
        human_confirmations=confirmations,
    )
    assert kept == (done_item,)


def test_plan_and_replan_checkpoint_share_item_id_and_enforce_scope_destructive_word_boundary(tmp_path):
    scope = ScopePolicy(target_urls=("https://allowed.test",))
    harness = AgentHarness(tmp_path, _run_spec("https://allowed.test", max_steps=5))

    # "latest" の部分一致 "test" で誤検知しないこと、かつ決定論経路でも scope と looks_destructive を検証すること
    items = plan_and_checkpoint(
        harness,
        "map latest articles",
        ["https://outside.test/x", "https://allowed.test/delete", "https://allowed.test/articles"],
        "http_crawler",
        scope_policy=scope,
    )
    assert len(items) == 1
    assert items[0].target == "https://allowed.test/articles"
    assert items[0].item_id == exploration_item_id("https://allowed.test/articles")
    assert harness.state.exploration_plan["items"][0]["item_id"] == items[0].item_id
    confs = harness.state.exploration_plan["human_confirmations"]
    assert any(c["target"] == "https://outside.test/x" and c["reason"] == "out_of_scope" for c in confs)
    assert any(c["target"] == "https://allowed.test/delete" and c["reason"] == "human_confirmation_required" for c in confs)

    # plan_and_checkpoint が返した item_id をそのまま replan_and_checkpoint に渡して OBSERVED -> complete になる
    updated = replan_and_checkpoint(harness, {items[0].item_id: ObservationState.OBSERVED}, reason="observed")
    assert len(updated) == 1
    assert updated[0].status == "complete"
    assert harness.state.exploration_plan["items"][0]["status"] == "complete"


def test_save_exploration_plan_merges_and_protects_completed_items(tmp_path):
    harness = AgentHarness(tmp_path, _run_spec("https://allowed.test", max_steps=5))
    harness.save_exploration_plan({
        "items": [{"item_id": "legacy-a", "target": "https://allowed.test/a", "status": "complete", "method": "http_crawler"}],
    })
    # 別項目 b だけを保存しても完了済み a は消えない
    harness.save_exploration_plan({
        "items": [{"item_id": "legacy-b", "target": "https://allowed.test/b", "status": "planned", "method": "http_crawler"}],
    })
    by_target = {item["target"]: item["status"] for item in harness.state.exploration_plan["items"]}
    assert by_target == {"https://allowed.test/a": "complete", "https://allowed.test/b": "planned"}

    # 完了済み a を planned で上書きしようとしても巻き戻らない
    harness.save_exploration_plan({
        "items": [{"item_id": "legacy-a", "target": "https://allowed.test/a", "status": "planned", "method": "http_crawler"}],
    })
    by_target = {item["target"]: item["status"] for item in harness.state.exploration_plan["items"]}
    assert by_target["https://allowed.test/a"] == "complete"

    # 空の items を保存しても既存項目は消えない
    harness.save_exploration_plan({"items": []})
    by_target = {item["target"]: item["status"] for item in harness.state.exploration_plan["items"]}
    assert by_target == {"https://allowed.test/a": "complete", "https://allowed.test/b": "planned"}

    # 確認語を含む目標でも既存の完了済み項目は保持される
    returned = plan_and_checkpoint(harness, "delete user record", ["https://allowed.test/a"], "http_crawler")
    assert any(item.target == "https://allowed.test/a" and item.status == "complete" for item in returned)
    assert any(c["operation"] == "delete user record" for c in harness.state.exploration_plan["human_confirmations"])


def test_state_changing_goal_is_checkpointed_as_deduplicated_confirmation(tmp_path):
    run_spec = _run_spec("http://fixture.test", max_steps=5)
    harness = AgentHarness(tmp_path, run_spec)
    items = plan_and_checkpoint(
        harness,
        "delete user record",
        ["http://fixture.test/?token=synth-tok-9f8e7d"],
        "manual_observation",
    )
    assert items == ()
    assert len(harness.state.exploration_plan["human_confirmations"]) == 1
    assert "synth-tok-9f8e7d" not in str(harness.state.exploration_plan)
    plan_and_checkpoint(harness, "delete user record", ["http://fixture.test/"], "manual_observation")
    assert len(harness.state.exploration_plan["human_confirmations"]) == 1

    resumed = AgentHarness(tmp_path, run_spec, resume=True)
    replan_and_checkpoint(resumed, {}, reason="resume")
    assert len(resumed.state.exploration_plan["human_confirmations"]) == 1


def test_stop_exploration_maintains_stopped_state_and_syncs_budget_on_resume(tmp_path):
    run_spec = _run_spec("https://allowed.test", max_steps=5)
    harness = AgentHarness(tmp_path, run_spec)
    harness.record_step(
        episode_id="e1",
        local_step=2,
        url="https://allowed.test/",
        proposed_actions=[],
        executed_actions=[],
    )
    harness.stop_exploration("human_stop")
    assert harness.should_stop is True
    assert harness.state.exploration_plan["status"] == "stopped"
    assert harness.state.exploration_plan["remaining_budget"] == 3

    # checkpoint 側の remaining_budget が古い値でも resume 時に remaining_steps から同期される
    state_file = tmp_path / "agent_state.json"
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    raw["exploration_plan"]["remaining_budget"] = 999
    state_file.write_text(json.dumps(raw), encoding="utf-8")

    resumed = AgentHarness(tmp_path, run_spec, resume=True)
    assert resumed.state.exploration_plan["status"] == "stopped"
    assert resumed.state.stop_reason == "human_stop"
    assert resumed.should_stop is True
    assert resumed.state.exploration_plan["remaining_budget"] == resumed.remaining_steps == 3


def test_checkpoint_redacts_secrets_strips_sensitive_keys_and_handles_legacy_or_corrupt(tmp_path):
    run_spec = _run_spec("https://allowed.test", max_steps=5)
    runtime_secret = "synth-runtime-7a8b9c"
    bearer_secret = "synth-bearer-3d4e5f"
    pwd_secret = "synth-pwd-1a2b3c"
    cookie_secret = "synth-cookie-6f7a8b"
    query_secret = "synth-query-2c3d4e"

    harness = AgentHarness(tmp_path, run_spec, secret_values=[runtime_secret])
    harness.save_exploration_plan({
        "items": [
            {
                "item_id": "x",
                "target": f"https://allowed.test/a?token={query_secret}",
                "method": "http_crawler",
                "status": "planned",
                "rationale": f"goal with {runtime_secret} and Bearer {bearer_secret}",
                "cookie": f"sid={cookie_secret}",
            }
        ],
        "password": pwd_secret,
        "nested": {"authorization": f"Bearer {bearer_secret}", "cookie": cookie_secret, "safe_note": "ok"},
        "human_confirmations": [
            {"target": f"Bearer {bearer_secret}", "operation": f"op {runtime_secret}", "reason": "human_confirmation_required"}
        ],
    })
    harness.stop_exploration(f"stopped with Bearer {bearer_secret} and {runtime_secret}")

    persisted_text = (tmp_path / "agent_state.json").read_text(encoding="utf-8")
    for leaked in (runtime_secret, bearer_secret, pwd_secret, cookie_secret, query_secret):
        assert leaked not in persisted_text

    saved_plan = harness.state.exploration_plan
    assert "password" not in saved_plan
    assert "authorization" not in saved_plan["nested"]
    assert "cookie" not in saved_plan["nested"]
    assert saved_plan["nested"]["safe_note"] == "ok"
    assert "cookie" not in saved_plan["items"][0]

    merged_conf = _merge_confirmations([], [{"target": f"Bearer {bearer_secret}", "operation": "submit"}])
    assert bearer_secret not in json.dumps(merged_conf)
    assert merged_conf[0]["target"] == "Bearer <redacted>"

    # 旧 checkpoint（exploration_plan キー無し）と破損 checkpoint（非 dict / 壊れた子要素）の互換
    legacy = AgentRunState.from_dict({"schema_version": 1, "run_id": "r-legacy", "spec_hash": "h1"})
    assert legacy.exploration_plan == {}

    for bad_plan in ("corrupted", 123, ["bad"], True, None):
        corrupt = AgentRunState.from_dict({
            "schema_version": 1,
            "run_id": "r-corrupt",
            "spec_hash": "h1",
            "exploration_plan": bad_plan,
        })
        assert corrupt.exploration_plan == {}

    partial_corrupt = AgentRunState.from_dict({
        "schema_version": 1,
        "run_id": "r-partial",
        "spec_hash": "h1",
        "exploration_plan": {
            "items": "not-a-list",
            "human_confirmations": 42,
            "status": "invalid_status",
            "password": pwd_secret,
        },
    })
    assert partial_corrupt.exploration_plan["items"] == []
    assert partial_corrupt.exploration_plan["human_confirmations"] == []
    assert "status" not in partial_corrupt.exploration_plan
    assert "password" not in partial_corrupt.exploration_plan


def test_task_view_projection_shares_stable_id_on_reorder_and_redacts():
    secret_tok = "synth-tv-tok-8e9f0a"
    item_a = {
        "item_id": "legacy-1",
        "target": f"https://allowed.test/a?token={secret_tok}",
        "method": "http_crawler",
        "actor": f"planner Bearer {secret_tok}",
        "rationale": f"reason Bearer {secret_tok}",
        "status": "complete",
    }
    item_b = {
        "item_id": "legacy-2",
        "target": "https://allowed.test/b",
        "method": "browser_crawler",
        "actor": "llm_planner",
        "rationale": "read page",
        "status": "planned",
    }
    tv1 = project_task_view({"agent_state": {"exploration_plan": {"items": [item_a, item_b]}}})
    tv2 = project_task_view({"agent_state": {"exploration_plan": {"items": [item_b, item_a]}}})

    map1 = {w["target"]: w for w in tv1["work_items"]}
    map2 = {w["target"]: w for w in tv2["work_items"]}
    assert set(map1.keys()) == set(map2.keys())
    for target in map1:
        assert map1[target]["work_id"] == map2[target]["work_id"]
        assert map1[target]["work_id"] == exploration_item_id(target)

    projected_a = map1["https://allowed.test/a?token=<redacted>"]
    projected_b = map1["https://allowed.test/b"]
    assert projected_a["provenance"] == "observed"
    assert projected_a["method"] == "http_crawler"
    assert projected_b["provenance"] == "inferred"
    assert projected_b["method"] == "browser_crawler"
    assert secret_tok not in json.dumps(tv1)
