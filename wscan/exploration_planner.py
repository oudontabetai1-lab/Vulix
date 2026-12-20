"""探索専用の計画変換と観測反映（ネットワーク実行は行わない）。"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import hashlib
import re
from typing import Any, Iterable, Mapping

from .permission_boundary import (
    ACTIVE_SCANNER_TOOLS,
    ARBITRARY_COMMAND_TOOLS,
    ARBITRARY_REQUEST_ARG_KEYS,
    ARBITRARY_REQUEST_TOOLS,
    EXPLORATION_METHODS,
    EXPLORATION_MUTATING_OR_UNKNOWN_ACTIONS,
    EXPLORATION_ONLY_ALLOWED_ACTIONS,
    PERMISSION_ESCALATION_ACTIONS,
    PERMISSION_ESCALATION_ARG_KEYS,
    SAFE_READ_ONLY_HTTP_METHODS,
    navigation_key,
)
from .request_logger import redact_text, redact_url
from .runtime_scope_guard import ScopePolicy, evaluate_scope
from .state_profile import is_state_changing, looks_destructive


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


_FORBIDDEN_PROPOSAL_ACTIONS: frozenset[str] = (
    ACTIVE_SCANNER_TOOLS
    | ARBITRARY_COMMAND_TOOLS
    | ARBITRARY_REQUEST_TOOLS
    | PERMISSION_ESCALATION_ACTIONS
    | EXPLORATION_MUTATING_OR_UNKNOWN_ACTIONS
)
_ALLOWED_PROPOSAL_ACTIONS: frozenset[str] = (
    (EXPLORATION_ONLY_ALLOWED_ACTIONS | {"observe"}) - _FORBIDDEN_PROPOSAL_ACTIONS
)
_TAMPER_ARG_KEYS: frozenset[str] = ARBITRARY_REQUEST_ARG_KEYS - {"method", "http_method"}


def _is_allowed_exploration_action(name: str) -> bool:
    return bool(name) and name not in _FORBIDDEN_PROPOSAL_ACTIONS and name in _ALLOWED_PROPOSAL_ACTIONS


def _allowlist_key(target: Any) -> str:
    safe = sanitize_exploration_target(target)
    if not safe:
        return ""
    return navigation_key(safe) or safe


def _incomplete_fallback(method: str, reason: str, completion: str) -> tuple[ExplorationWorkItem, ...]:
    return (
        ExplorationWorkItem(
            exploration_item_id("", fallback_key="pending"),
            "",
            method,
            1,
            _sanitize_text(reason),
            _sanitize_text(completion),
            "incomplete",
        ),
    )

_CONFIRM_GOAL = re.compile(
    r"状態変更|変更|削除|作成|送信|登録|購入|検査|スキャン|"
    r"\b(?:test|tests|testing|scan|scans|scanning|delete|deletes|deleting|"
    r"modify|modifies|modifying|submit|submits|submitting|"
    r"attack|attacks|attacking|inject|injects|injecting)\b",
    re.I,
)


def sanitize_exploration_target(target: Any) -> str:
    """URL/非URLの双方から秘密値を除去して正規化する（純粋）。"""
    raw = str(target or "").strip()
    if not raw:
        return ""
    return redact_text(redact_url(raw))


def exploration_item_id(target: Any, *, fallback_key: str = "") -> str:
    """探索 WorkItem の決定論的な正規 ID を生成する（index 非依存・単一の正典）。"""
    safe_target = sanitize_exploration_target(target)
    if safe_target:
        seed = safe_target
    else:
        safe_fallback = redact_text(redact_url(str(fallback_key or "pending").strip())) or "pending"
        seed = f"empty:{safe_fallback}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"explore-{digest}"


def _sanitize_text(value: Any) -> str:
    return redact_text(redact_url(str(value or "")))


def _work_item_from_dict(item: Mapping[str, Any]) -> ExplorationWorkItem | None:
    target = sanitize_exploration_target(item.get("target"))
    raw_id = str(item.get("item_id") or "").strip()
    if not target and not raw_id:
        return None
    item_id = exploration_item_id(target, fallback_key=raw_id)
    raw_priority = item.get("priority", 0)
    priority = raw_priority if isinstance(raw_priority, int) and not isinstance(raw_priority, bool) else 0
    return ExplorationWorkItem(
        item_id=item_id,
        target=target,
        method=_sanitize_text(item.get("method")),
        priority=priority,
        rationale=_sanitize_text(item.get("rationale")),
        completion_condition=_sanitize_text(item.get("completion_condition")),
        status=str(item.get("status") or "planned"),
        actor=_sanitize_text(item.get("actor") or "planner"),
        capability=_sanitize_text(item.get("capability") or "observe"),
        replan_reason=_sanitize_text(item.get("replan_reason")),
    )


def _merge_work_items(
    existing: Iterable[ExplorationWorkItem],
    incoming: Iterable[ExplorationWorkItem],
) -> tuple[ExplorationWorkItem, ...]:
    """既存項目を保持しつつ新規項目をマージする。完了済み項目は不変とする。"""
    merged: dict[str, ExplorationWorkItem] = {}
    for item in existing:
        key = exploration_item_id(item.target, fallback_key=item.item_id)
        normalized = ExplorationWorkItem(**{**asdict(item), "item_id": key, "target": sanitize_exploration_target(item.target)})
        if key not in merged or merged[key].status != "complete":
            merged[key] = normalized
    for item in incoming:
        key = exploration_item_id(item.target, fallback_key=item.item_id)
        normalized = ExplorationWorkItem(**{**asdict(item), "item_id": key, "target": sanitize_exploration_target(item.target)})
        if key in merged and merged[key].status == "complete":
            continue
        if key not in merged or normalized.status == "complete":
            merged[key] = normalized
    return tuple(merged.values())


def _scope_policy_from_harness(harness: Any) -> ScopePolicy | None:
    spec = getattr(harness, "spec", None)
    if spec is None:
        return None
    target_urls = tuple(getattr(spec, "target_urls", ()) or ())
    if not target_urls and getattr(spec, "target_url", ""):
        target_urls = (str(spec.target_url),)
    access_urls = tuple(getattr(spec, "access_urls", ()) or ())
    exclude_urls = tuple(getattr(spec, "exclude_urls", ()) or ())
    if not target_urls and not access_urls:
        return None
    return ScopePolicy(
        target_urls=target_urls,
        access_urls=access_urls,
        exclude_urls=exclude_urls,
    )


def build_plan(
    goal: str,
    allowed_targets: Iterable[str],
    method: str = "",
    *,
    scope_policy: ScopePolicy | None = None,
    human_confirmations: list[dict] | None = None,
) -> tuple[ExplorationWorkItem, ...]:
    """目標と許可対象から、安全な観測作業だけを決定論的に生成する。"""
    if method not in EXPLORATION_METHODS:
        return ()
    dedup_targets: dict[str, str] = {}
    for raw in allowed_targets:
        text = str(raw or "").strip()
        if not text:
            continue
        dedup_targets.setdefault(sanitize_exploration_target(text), text)
    raw_targets = tuple(dedup_targets.values())
    safe_goal = _sanitize_text(goal)
    if not raw_targets:
        return (
            ExplorationWorkItem(
                exploration_item_id("", fallback_key="pending"),
                "",
                method,
                1,
                f"人間の探索目標: {safe_goal}; 許可対象が未指定",
                "許可対象の指定",
                "incomplete",
            ),
        )
    candidates = [
        {
            "target": target,
            "method": method,
            "operation": "observe",
            "capability": "observe",
            "http_method": "GET",
            "priority": len(raw_targets) - idx,
            "rationale": f"人間の探索目標: {safe_goal}",
            "completion_condition": "対象の読取観測を記録する",
            "actor": "planner",
        }
        for idx, target in enumerate(raw_targets, 1)
    ]
    return validate_proposal(
        candidates,
        raw_targets,
        method,
        scope_policy=scope_policy,
        human_confirmations=human_confirmations,
        require_scope_policy=scope_policy is not None,
    )


def plan_and_checkpoint(
    harness: Any,
    goal: str,
    allowed_targets: Iterable[str],
    method: str,
    planner: Any = None,
    *,
    scope_policy: ScopePolicy | None = None,
) -> tuple[ExplorationWorkItem, ...]:
    """目標/LLM の除外項目を確認事項と共に Harness checkpoint へ保存し、正規化済み items を返す。"""
    confirmations: list[dict] = []
    safe_goal = _sanitize_text(goal)
    effective_scope = scope_policy if scope_policy is not None else _scope_policy_from_harness(harness)
    existing_items = _items_from_checkpoint(harness)
    if _CONFIRM_GOAL.search(str(goal or "")):
        confirmations.append({
            "target": "",
            "operation": safe_goal,
            "reason": "human_confirmation_required",
        })
        items: tuple[ExplorationWorkItem, ...] = ()
    elif callable(planner):
        items = plan_with_llm(
            goal,
            allowed_targets,
            method,
            planner,
            scope_policy=effective_scope,
            existing=existing_items,
            human_confirmations=confirmations,
        )
    else:
        items = build_plan(
            goal,
            allowed_targets,
            method,
            scope_policy=effective_scope,
            human_confirmations=confirmations,
        )
    raw_plan = getattr(harness.state, "exploration_plan", {})
    plan = dict(raw_plan) if isinstance(raw_plan, Mapping) else {}
    plan.update(
        goal=safe_goal,
        items=[asdict(item) for item in items],
        human_confirmations=_merge_confirmations(plan.get("human_confirmations", []), confirmations),
    )
    harness.save_exploration_plan(plan)
    return _items_from_checkpoint(harness)


def _items_from_checkpoint(harness: Any) -> tuple[ExplorationWorkItem, ...]:
    plan = getattr(harness.state, "exploration_plan", {}) or {}
    items: list[ExplorationWorkItem] = []
    for raw in plan.get("items", []) if isinstance(plan, Mapping) else []:
        if isinstance(raw, Mapping):
            parsed = _work_item_from_dict(raw)
            if parsed is not None:
                items.append(parsed)
    return tuple(items)


def _merge_confirmations(existing: Any, new: Iterable[Mapping[str, Any]]) -> list[dict]:
    merged: dict[str, dict] = {}
    for entry in [*(existing if isinstance(existing, list) else []), *new]:
        if not isinstance(entry, Mapping):
            continue
        clean = {
            "target": sanitize_exploration_target(entry.get("target")),
            "operation": _sanitize_text(entry.get("operation") or "unknown"),
            "reason": _sanitize_text(entry.get("reason") or "human_confirmation_required"),
        }
        key = hashlib.sha256(repr(sorted(clean.items())).encode("utf-8")).hexdigest()
        merged.setdefault(key, clean)
    return list(merged.values())


def replan_and_checkpoint(
    harness: Any,
    outcomes: Mapping[str, ObservationState],
    *,
    reason: str,
) -> tuple[ExplorationWorkItem, ...]:
    raw_plan = getattr(harness.state, "exploration_plan", {})
    plan = dict(raw_plan) if isinstance(raw_plan, Mapping) else {}
    items = _items_from_checkpoint(harness)
    confirmations: list[dict] = []
    by_id = {item.item_id: item for item in items}
    for item_id, state in outcomes.items():
        if state in {ObservationState.OUT_OF_SCOPE, ObservationState.BUDGET_EXHAUSTED} and item_id in by_id:
            item = by_id[item_id]
            confirmations.append({
                "target": item.target,
                "operation": item.capability,
                "reason": state.value,
            })
    updated = replan(items, outcomes, budget_remaining=harness.remaining_steps, reason=reason)
    plan.update(
        items=[asdict(item) for item in updated],
        replan_reason=_sanitize_text(reason),
        human_confirmations=_merge_confirmations(plan.get("human_confirmations", []), confirmations),
    )
    harness.save_exploration_plan(plan)
    return _items_from_checkpoint(harness)


def plan_with_llm(
    goal: str,
    allowed_targets: Iterable[str],
    method: str,
    planner: Any = None,
    *,
    scope_policy: ScopePolicy | None = None,
    existing: Iterable[ExplorationWorkItem] = (),
    human_confirmations: list[dict] | None = None,
) -> tuple[ExplorationWorkItem, ...]:
    """LLM は提案に限り、障害・空応答時は既存計画を保持（初回は検証済み build_plan へフォールバックし黙って空にしない）。"""
    targets = tuple(allowed_targets)
    existing_items = tuple(existing)
    if method not in EXPLORATION_METHODS:
        return existing_items
    if not callable(planner):
        deterministic = build_plan(
            goal,
            targets,
            method,
            scope_policy=scope_policy,
            human_confirmations=human_confirmations,
        )
        return _merge_work_items(existing_items, deterministic)
    try:
        proposed = planner(goal, targets)
        if proposed is None or isinstance(proposed, (str, bytes, Mapping)) or not isinstance(proposed, Iterable):
            proposed_list: list[Any] = []
        else:
            proposed_list = list(proposed)
    except PlannerTransientError:
        return existing_items or _incomplete_fallback(method, "LLM Planner 一時障害", "Planner の再試行")
    except Exception as exc:
        if existing_items:
            return existing_items
        fallback = build_plan(
            goal,
            targets,
            method,
            scope_policy=scope_policy,
            human_confirmations=human_confirmations,
        )
        return fallback or _incomplete_fallback(
            method,
            f"LLM Planner 障害 ({type(exc).__name__}): 有効な決定論フォールバックなし",
            "Planner の再試行または対象設定の確認",
        )
    if not proposed_list:
        if existing_items:
            return existing_items
        fallback = build_plan(
            goal,
            targets,
            method,
            scope_policy=scope_policy,
            human_confirmations=human_confirmations,
        )
        return fallback or _incomplete_fallback(
            method,
            "LLM Planner 空応答: 有効な決定論フォールバックなし",
            "Planner の再試行または対象設定の確認",
        )
    validated = validate_proposal(
        proposed_list,
        targets,
        method,
        scope_policy=scope_policy,
        human_confirmations=human_confirmations,
        require_scope_policy=True,
    )
    if not validated:
        return existing_items
    return _merge_work_items(existing_items, validated)


def validate_proposal(
    proposed: Iterable[Any],
    allowed_targets: Iterable[str],
    method: str,
    scope_policy: ScopePolicy | None = None,
    human_confirmations: list[dict] | None = None,
    *,
    require_scope_policy: bool = True,
) -> tuple[ExplorationWorkItem, ...]:
    """LLM 提案と決定論計画の双方を許可方式・ScopePolicy・read-only/capability・破壊性・型で検証する。"""
    if method not in EXPLORATION_METHODS:
        return ()
    allowed = {
        _allowlist_key(url)
        for url in allowed_targets
        if str(url or "").strip()
    }
    accepted: dict[str, ExplorationWorkItem] = {}
    confirmations: list[dict] = []

    for raw in proposed:
        if isinstance(raw, Mapping):
            data: Mapping[str, Any] = raw
        elif hasattr(raw, "__dict__"):
            data = vars(raw)
        else:
            confirmations.append({
                "target": "",
                "operation": "invalid_proposal",
                "reason": "human_confirmation_required",
            })
            continue

        raw_target = data.get("target")
        target = str(raw_target or "").strip()
        safe_target = sanitize_exploration_target(target)
        operation = str(data.get("operation") or "observe").strip().lower()
        capability = str(data.get("capability") or "observe").strip().lower()
        action_name = str(data.get("action") or "").strip().lower()
        tool_name = str(data.get("tool") or data.get("tool_name") or "").strip().lower()
        raw_http_method = data.get("http_method")
        http_method = "GET" if raw_http_method in (None, "") else str(raw_http_method).strip().upper()
        raw_item_method = data.get("method")
        item_method = method if raw_item_method in (None, "") else str(raw_item_method).strip()

        def _reject(op_label: str, reason_code: str) -> None:
            confirmations.append({
                "target": safe_target,
                "operation": _sanitize_text(op_label or "unknown"),
                "reason": _sanitize_text(reason_code or "human_confirmation_required"),
            })

        # 1. 選択された探索方式以外は拒否する
        if item_method not in EXPLORATION_METHODS or item_method != method:
            _reject(item_method or "method", "unselected_exploration_method")
            continue

        # 2. 権限拡大・任意リクエスト改変キーを拒否する
        escalation_hit = ""
        tamper_hit = ""
        for orig_k, orig_v in data.items():
            nk = str(orig_k).strip().lower().replace("-", "_")
            if nk in PERMISSION_ESCALATION_ARG_KEYS and orig_v not in (None, "", False, 0, {}, []):
                escalation_hit = nk
                break
            if nk in _TAMPER_ARG_KEYS and orig_v not in (None, "", False, {}, []):
                tamper_hit = nk
        if escalation_hit:
            _reject(escalation_hit, "permission_escalation_forbidden")
            continue
        if tamper_hit:
            _reject(tamper_hit, "arbitrary_request_forbidden")
            continue

        # 3. read-only HTTP method のみ許可する
        if http_method not in SAFE_READ_ONLY_HTTP_METHODS or is_state_changing(http_method):
            _reject(operation if operation != "observe" else http_method, "human_confirmation_required")
            continue

        # 4. 探索専用 operation / capability / action / tool のみ許可する
        if (
            not _is_allowed_exploration_action(operation)
            or not _is_allowed_exploration_action(capability)
            or (action_name and not _is_allowed_exploration_action(action_name))
            or (tool_name and not _is_allowed_exploration_action(tool_name))
        ):
            offending = next(
                (val for val in (tool_name, action_name, capability, operation) if val and not _is_allowed_exploration_action(val)),
                operation,
            )
            _reject(offending, "human_confirmation_required")
            continue

        # 5. GET であっても破壊的エンドポイント・操作名は確認事項へ分離する
        labels = " ".join(val for val in (operation, capability, action_name, tool_name) if val)
        if (
            looks_destructive(method=http_method, action=target, labels=labels)
            or looks_destructive(method="POST", action=target, labels=labels)
        ):
            _reject(operation, "human_confirmation_required")
            continue

        # 6. priority は厳密な int のみ許可する（bool / 非 int を拒否し例外を出さない）
        raw_priority = data.get("priority", 1)
        if raw_priority is None:
            priority = 1
        elif isinstance(raw_priority, bool) or not isinstance(raw_priority, int):
            _reject(operation, "invalid_priority")
            continue
        else:
            priority = raw_priority

        # 7. ScopePolicy と許可対象 allowlist を検証する
        if not safe_target:
            _reject(operation, "out_of_scope")
            continue
        if scope_policy is not None:
            if not scope_policy.is_configured:
                _reject(operation, "unconfigured_scope")
                continue
            if not evaluate_scope(target, scope_policy).allowed:
                _reject(operation, "out_of_scope")
                continue
        elif require_scope_policy:
            _reject(operation, "unconfigured_scope")
            continue
        if _allowlist_key(safe_target) not in allowed:
            _reject(operation, "out_of_scope")
            continue

        wid = exploration_item_id(safe_target)
        accepted.setdefault(
            wid,
            ExplorationWorkItem(
                wid,
                safe_target,
                method,
                priority,
                _sanitize_text(data.get("rationale") or "LLM proposal"),
                _sanitize_text(data.get("completion_condition") or "read observation"),
                actor=_sanitize_text(data.get("actor") or "llm_planner"),
                capability=capability,
            ),
        )

    if human_confirmations is not None:
        human_confirmations[:] = _merge_confirmations(human_confirmations, confirmations)
    return tuple(accepted.values())


def classify_observation(
    *,
    observed: bool = False,
    available: bool = True,
    in_scope: bool = True,
    budget_remaining: int = 1,
) -> ObservationState:
    if budget_remaining <= 0:
        return ObservationState.BUDGET_EXHAUSTED
    if not in_scope:
        return ObservationState.OUT_OF_SCOPE
    if not available:
        return ObservationState.UNAVAILABLE
    return ObservationState.OBSERVED if observed else ObservationState.UNOBSERVED


def replan(
    items: Iterable[ExplorationWorkItem],
    outcomes: Mapping[str, ObservationState],
    *,
    budget_remaining: int,
    reason: str = "adapter observation",
) -> tuple[ExplorationWorkItem, ...]:
    """実観測だけを完了扱いにし、未完了項目は予算内で保持する。"""
    result = []
    safe_reason = _sanitize_text(reason)
    for item in items:
        if item.status == "complete":
            result.append(item)
            continue
        state = outcomes.get(item.item_id)
        status = {
            ObservationState.OBSERVED: "complete",
            ObservationState.UNOBSERVED: "planned",
            ObservationState.UNAVAILABLE: "incomplete",
            ObservationState.OUT_OF_SCOPE: "blocked",
            ObservationState.BUDGET_EXHAUSTED: "budget_exhausted",
        }.get(state, item.status)
        if budget_remaining <= 0 and status != "complete":
            status = ObservationState.BUDGET_EXHAUSTED.value
        result.append(
            ExplorationWorkItem(
                **{
                    **asdict(item),
                    "status": status,
                    "replan_reason": safe_reason,
                }
            )
        )
    return tuple(result)
