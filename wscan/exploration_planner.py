"""探索専用の計画変換と観測反映（ネットワーク実行は行わない）。"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any, Iterable, Mapping


class ObservationState(str, Enum):
    OBSERVED = "observed"
    UNOBSERVED = "unobserved"
    UNAVAILABLE = "unavailable"
    OUT_OF_SCOPE = "out_of_scope"
    BUDGET_EXHAUSTED = "budget_exhausted"


class PlannerTransientError(Exception):
    """再試行可能な Planner 障害。計画を完了扱いにしない。"""


@dataclass(frozen=True)
class ExplorationWorkItem:
    item_id: str
    target: str
    method: str
    priority: int
    rationale: str
    completion_condition: str
    status: str = "planned"
    actor: str = "planner"


def build_plan(goal: str, allowed_targets: Iterable[str], method: str = "manual_observation") -> tuple[ExplorationWorkItem, ...]:
    """目標と許可対象から、安全な観測作業だけを決定論的に生成する。"""
    if method not in {"http_crawler", "deterministic_browser_crawler", "llm_browser_agent", "manual_observation"}:
        return ()
    targets = tuple(dict.fromkeys(allowed_targets))
    if not targets:
        return (ExplorationWorkItem("explore-pending", "", method, 1,
                                    f"人間の探索目標: {goal}; 許可対象が未指定", "許可対象の指定", "incomplete"),)
    return tuple(
        ExplorationWorkItem(f"explore-{i}", str(target), method, len(targets)-i,
                            f"人間の探索目標: {goal}", "対象の読取観測を記録する")
        for i, target in enumerate(targets, 1)
    )


def plan_with_llm(goal: str, allowed_targets: Iterable[str], method: str, planner: Any = None) -> tuple[ExplorationWorkItem, ...]:
    """LLM は提案に限り、失敗や空応答時は決定論計画へ戻す。"""
    targets = tuple(allowed_targets)
    try:
        proposed = planner(goal, targets) if callable(planner) else None
        if proposed:
            return tuple(proposed)
    except PlannerTransientError:
        return (ExplorationWorkItem("explore-pending", "", method, 1,
                                    "LLM Planner 一時障害", "Planner の再試行", "incomplete"),)
    except Exception:
        pass
    return build_plan(goal, targets, method)


def classify_observation(*, observed: bool = False, available: bool = True, in_scope: bool = True, budget_remaining: int = 1) -> ObservationState:
    if budget_remaining <= 0:
        return ObservationState.BUDGET_EXHAUSTED
    if not in_scope:
        return ObservationState.OUT_OF_SCOPE
    if not available:
        return ObservationState.UNAVAILABLE
    return ObservationState.OBSERVED if observed else ObservationState.UNOBSERVED


def replan(items: Iterable[ExplorationWorkItem], outcomes: Mapping[str, ObservationState], *, budget_remaining: int, reason: str = "adapter observation") -> tuple[ExplorationWorkItem, ...]:
    """実観測だけを完了扱いにし、未完了項目は予算内で保持する。"""
    result = []
    for item in items:
        state = outcomes.get(item.item_id)
        status = "complete" if state == ObservationState.OBSERVED else item.status
        if budget_remaining <= 0 and status != "complete":
            status = ObservationState.BUDGET_EXHAUSTED.value
        result.append(ExplorationWorkItem(**{**asdict(item), "status": status,
                                            "rationale": f"{item.rationale}; 再計画: {reason}"}))
    return tuple(result)
