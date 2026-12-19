from wscan.exploration_planner import (
    ExplorationWorkItem, ObservationState, PlannerTransientError, build_plan, classify_observation, plan_with_llm, replan,
)
from wscan.permission_boundary import configured_exploration_method


def test_plan_deduplicates_targets_and_rejects_unknown_method():
    plan = build_plan("map pages", ["https://example.test", "https://example.test"])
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
    assert updated[0].status == "planned"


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
    assert configured_exploration_method({}) == "manual_observation"
    assert configured_exploration_method({"exploration_method": "bad"}) == "manual_observation"
    assert configured_exploration_method({"exploration_method": "browser_crawler"}) == "browser_crawler"
