from wscan.exploration_planner import (
    ExplorationWorkItem, ObservationState, PlannerTransientError, build_plan, classify_observation,
    plan_and_checkpoint, plan_with_llm, replan, replan_and_checkpoint,
)
from wscan.permission_boundary import configured_exploration_method
from wscan.runtime_scope_guard import ScopePolicy


def test_plan_deduplicates_targets_and_rejects_unknown_method():
    plan = build_plan("map pages", ["https://example.test", "https://example.test"], "manual_observation")
    assert len(plan) == 1
    assert plan[0].method == "manual_observation"
    assert build_plan("map", ["https://example.test"], "unknown") == ()


def test_observation_states_keep_unknown_distinct_and_replan_only_observed_as_done():
    assert classify_observation() == ObservationState.UNOBSERVED
    assert classify_observation(available=False) == ObservationState.UNAVAILABLE
    assert classify_observation(in_scope=False) == ObservationState.OUT_OF_SCOPE
    assert classify_observation(budget_remaining=0) == ObservationState.BUDGET_EXHAUSTED
    item = ExplorationWorkItem("a", "https://example.test", "manual_observation", 1, "seed", "read")
    updated = replan([item], {"a": ObservationState.UNAVAILABLE}, budget_remaining=1)
    assert updated[0].status == "incomplete"


def test_budget_exhaustion_does_not_silently_drop_work():
    item = ExplorationWorkItem("a", "https://example.test", "manual_observation", 1, "seed", "read")
    updated = replan([item], {}, budget_remaining=0)
    assert updated[0].status == "budget_exhausted"


def test_duplicate_work_and_llm_failure_fall_back_to_rule_plan():
    plan = plan_with_llm("map", ["https://example.test", "https://example.test"], "http_crawler",
                         lambda *_: (_ for _ in ()).throw(RuntimeError("offline")))
    assert len(plan) == 1
    assert plan[0].method == "http_crawler"
    transient = plan_with_llm("map", ["https://example.test"], "http_crawler",
                              lambda *_: (_ for _ in ()).throw(PlannerTransientError()))
    assert transient[0].status == "incomplete"


def test_method_config_is_backward_compatible_and_fails_closed():
    assert configured_exploration_method({}) == ""
    assert configured_exploration_method({"exploration_method": "bad"}) == ""
    assert configured_exploration_method({"exploration_method": "browser_crawler"}) == "browser_crawler"
    assert build_plan("map", ["https://example.test"], configured_exploration_method({})) == ()


def test_llm_proposals_are_scope_checked_and_mutations_become_confirmations():
    confirmations = []
    scope = ScopePolicy(target_urls=("https://allowed.test",))
    proposed = [
        {"item_id": "ok", "target": "https://allowed.test/a", "operation": "observe"},
        {"item_id": "outside", "target": "https://outside.test/", "operation": "observe"},
        {"item_id": "danger", "target": "https://allowed.test/delete", "operation": "submit", "http_method": "POST"},
    ]
    plan = plan_with_llm("map", ["https://allowed.test/a"], "llm_browser_agent",
                         lambda *_: proposed, scope_policy=scope, human_confirmations=confirmations)
    # planner entry point validates and rejects out-of-scope URL, while edit ops do not become work.
    assert len(plan) == 1 and plan[0].item_id.startswith("explore-")
    assert confirmations[0]["operation"] == "submit"


def test_state_changing_goal_is_checkpointed_as_deduplicated_confirmation(tmp_path):
    from wscan.agent_harness import AgentHarness, AgentRunSpec

    run_spec = AgentRunSpec(mode="agent", target_url="http://fixture.test", target_urls=("http://fixture.test",),
                            access_urls=(), exclude_urls=(), exclude_fields=(), checks=(), provider="none",
                            model="fixture", max_steps=5)
    harness = AgentHarness(tmp_path, run_spec)
    items = plan_and_checkpoint(harness, "delete user record", ["http://fixture.test/?token=secret-value"],
                                "manual_observation")
    assert items == ()
    assert len(harness.state.exploration_plan["human_confirmations"]) == 1
    assert "secret-value" not in str(harness.state.exploration_plan)
    plan_and_checkpoint(harness, "delete user record", ["http://fixture.test/"], "manual_observation")
    assert len(harness.state.exploration_plan["human_confirmations"]) == 1

    resumed = AgentHarness(tmp_path, run_spec, resume=True)
    replan_and_checkpoint(resumed, {}, reason="resume")
    assert len(resumed.state.exploration_plan["human_confirmations"]) == 1
