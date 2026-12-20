"""探索専用の計画変換と観測反映（ネットワーク実行は行わない）。"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum
import hashlib
import re
from typing import Any, Iterable, Mapping

from .permission_boundary import EXPLORATION_METHODS, SAFE_READ_ONLY_HTTP_METHODS
from .runtime_scope_guard import ScopePolicy, evaluate_scope
from .state_profile import is_state_changing, looks_destructive
from .request_logger import redact_text, redact_url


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
    capability: str = "observe"
    replan_reason: str = ""


def build_plan(goal: str, allowed_targets: Iterable[str], method: str = "") -> tuple[ExplorationWorkItem, ...]:
    """目標と許可対象から、安全な観測作業だけを決定論的に生成する。"""
    if method not in EXPLORATION_METHODS:
        return ()
    targets = tuple(dict.fromkeys(redact_url(str(target)) for target in allowed_targets))
    goal = redact_text(goal)
    if not targets:
        return (ExplorationWorkItem("explore-pending", "", method, 1,
                                    f"人間の探索目標: {goal}; 許可対象が未指定", "許可対象の指定", "incomplete"),)
    return tuple(
        ExplorationWorkItem(f"explore-{i}", str(target), method, len(targets)-i,
                            f"人間の探索目標: {goal}", "対象の読取観測を記録する")
        for i, target in enumerate(targets, 1)
    )


_CONFIRM_GOAL = re.compile(r"状態変更|変更|削除|作成|送信|登録|購入|検査|スキャン|test|scan|delete|modify|submit|attack|inject", re.I)


def plan_and_checkpoint(harness: Any, goal: str, allowed_targets: Iterable[str], method: str,
                        planner: Any = None, *, scope_policy: ScopePolicy | None = None) -> tuple[ExplorationWorkItem, ...]:
    """目標/LLM の除外項目を確認事項と共に Harness checkpoint へ保存する。"""
    confirmations: list[dict] = []
    safe_goal = redact_text(goal)
    if _CONFIRM_GOAL.search(goal):
        confirmations.append({"target": "", "operation": safe_goal, "reason": "human_confirmation_required"})
        items: tuple[ExplorationWorkItem, ...] = ()
    elif callable(planner):
        items = plan_with_llm(goal, allowed_targets, method, planner, scope_policy=scope_policy,
                              existing=_items_from_checkpoint(harness), human_confirmations=confirmations)
    else:
        items = build_plan(goal, allowed_targets, method)
    plan = dict(getattr(harness.state, "exploration_plan", {}) or {})
    plan.update(goal=safe_goal, items=[asdict(item) for item in items],
                human_confirmations=_merge_confirmations(plan.get("human_confirmations", []), confirmations))
    harness.save_exploration_plan(plan)
    return items


def _items_from_checkpoint(harness: Any) -> tuple[ExplorationWorkItem, ...]:
    plan = getattr(harness.state, "exploration_plan", {}) or {}
    items = []
    for item in plan.get("items", []) if isinstance(plan, Mapping) else []:
        if isinstance(item, Mapping):
            try:
                items.append(ExplorationWorkItem(**{key: item[key] for key in ExplorationWorkItem.__dataclass_fields__ if key in item}))
            except (TypeError, ValueError):
                continue
    return tuple(items)


def _merge_confirmations(existing: Any, new: Iterable[Mapping[str, Any]]) -> list[dict]:
    merged: dict[str, dict] = {}
    for entry in [*(existing if isinstance(existing, list) else []), *new]:
        if not isinstance(entry, Mapping):
            continue
        clean = {"target": redact_url(str(entry.get("target") or "")),
                 "operation": redact_text(str(entry.get("operation") or "unknown")),
                 "reason": redact_text(str(entry.get("reason") or "human_confirmation_required"))}
        key = hashlib.sha256(repr(sorted(clean.items())).encode()).hexdigest()
        merged.setdefault(key, clean)
    return list(merged.values())


def replan_and_checkpoint(harness: Any, outcomes: Mapping[str, ObservationState], *, reason: str) -> tuple[ExplorationWorkItem, ...]:
    plan = dict(getattr(harness.state, "exploration_plan", {}) or {})
    items = _items_from_checkpoint(harness)
    confirmations = []
    by_id = {item.item_id: item for item in items}
    for item_id, state in outcomes.items():
        if state in {ObservationState.OUT_OF_SCOPE, ObservationState.BUDGET_EXHAUSTED} and item_id in by_id:
            item = by_id[item_id]
            confirmations.append({"target": item.target, "operation": item.capability,
                                  "reason": state.value})
    updated = replan(items, outcomes, budget_remaining=harness.remaining_steps, reason=reason)
    plan.update(items=[asdict(item) for item in updated], replan_reason=redact_text(reason),
                human_confirmations=_merge_confirmations(plan.get("human_confirmations", []), confirmations))
    harness.save_exploration_plan(plan)
    return updated


def plan_with_llm(goal: str, allowed_targets: Iterable[str], method: str, planner: Any = None, *, scope_policy: ScopePolicy | None = None, existing: Iterable[ExplorationWorkItem] = (), human_confirmations: list[dict] | None = None) -> tuple[ExplorationWorkItem, ...]:
    """LLM は提案に限り、失敗や空応答時は決定論計画へ戻す。"""
    targets = tuple(allowed_targets)
    if method not in EXPLORATION_METHODS:
        return tuple(existing)
    try:
        proposed = planner(goal, targets) if callable(planner) else None
        if proposed:
            validated = validate_proposal(proposed, targets, method, scope_policy, human_confirmations)
            return validated or tuple(existing) or build_plan(goal, targets, method)
    except PlannerTransientError:
        return tuple(existing) or (ExplorationWorkItem("explore-pending", "", method, 1,
                                    "LLM Planner 一時障害", "Planner の再試行", "incomplete"),)
    except Exception:
        pass
    return build_plan(goal, targets, method)


def validate_proposal(proposed: Iterable[Any], allowed_targets: Iterable[str], method: str, scope_policy: ScopePolicy | None, human_confirmations: list[dict] | None = None) -> tuple[ExplorationWorkItem, ...]:
    """LLM 提案を allowlist・scope・read-only capability に限定する。"""
    allowed = {redact_url(str(url)) for url in allowed_targets}
    accepted: dict[str, ExplorationWorkItem] = {}
    confirmations = []
    for raw in proposed:
        data = raw if isinstance(raw, Mapping) else vars(raw) if hasattr(raw, "__dict__") else {}
        target = str(data.get("target", ""))
        operation = str(data.get("operation", "observe")).lower()
        http_method = str(data.get("http_method", "GET")).upper()
        if operation != "observe" or http_method not in SAFE_READ_ONLY_HTTP_METHODS or is_state_changing(http_method) or looks_destructive(method=http_method, action=target, labels=operation):
            confirmations.append({"target": redact_url(target), "operation": redact_text(operation), "reason": "human_confirmation_required"})
            continue
        safe_target = redact_url(target)
        if safe_target not in allowed or not scope_policy or not scope_policy.is_configured or not evaluate_scope(target, scope_policy).allowed:
            continue
        wid = "explore-" + hashlib.sha256(safe_target.encode("utf-8")).hexdigest()[:12]
        accepted.setdefault(wid, ExplorationWorkItem(wid, safe_target, method, int(data.get("priority", 1)),
            redact_text(str(data.get("rationale") or "LLM proposal")), redact_text(str(data.get("completion_condition") or "read observation")),
            actor=redact_text(str(data.get("actor") or "llm_planner"))))
    if human_confirmations is not None:
        human_confirmations.extend(confirmations)
    return tuple(accepted.values())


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
        if item.status == "complete":
            result.append(item)
            continue
        state = outcomes.get(item.item_id)
        status = {ObservationState.OBSERVED: "complete", ObservationState.UNOBSERVED: "planned",
                  ObservationState.UNAVAILABLE: "incomplete", ObservationState.OUT_OF_SCOPE: "blocked",
                  ObservationState.BUDGET_EXHAUSTED: "budget_exhausted"}.get(state, item.status)
        if budget_remaining <= 0 and status != "complete":
            status = ObservationState.BUDGET_EXHAUSTED.value
        result.append(ExplorationWorkItem(**{**asdict(item), "status": status,
                                            "replan_reason": redact_text(reason)}))
    return tuple(result)
