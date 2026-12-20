"""既存 Knowledge / Task の表示用集計。探索件数を検査率に変換しない。"""
from collections import Counter
from collections.abc import Mapping

from .request_logger import redact_text


def classify_work_status(status):
    """Planner と Task の状態を表示用の六分類にする（純粋）。"""
    return {
        "planned": "waiting", "pending": "waiting", "queued": "waiting",
        "running": "running", "in_progress": "running",
        "blocked": "held", "incomplete": "held", "budget_exhausted": "held", "paused": "held",
        "cancelled": "cancelled", "canceled": "cancelled", "out_of_scope": "cancelled",
        "complete": "complete", "completed": "complete", "done": "complete",
        "failed": "failed", "unavailable": "failed", "error": "failed",
    }.get(str(status), "unknown")


def project_exploration_summary(data, knowledge, tasks):
    """集計は同じ snapshot から導出し、欠落値は不明のまま返す。"""
    state = data.get("agent_state") or {}
    plan = state.get("exploration_plan") or {}
    if not isinstance(plan, Mapping):
        plan = {}
    items = [w for w in tasks["work_items"] if w.get("source") == "exploration_planner"]
    return {
        "candidate_count": len(items),
        "by_status": dict(Counter(classify_work_status(w["status"]) for w in items)),
        "denominator": "unknown", "population": "changing",
        "truncated": bool(data.get("observation_truncated") or tasks.get("truncated") or knowledge.get("truncated")),
        "remaining_budget": plan.get("remaining_budget"),
        "replan_reason": redact_text(str(plan.get("replan_reason") or "")),
        "updated_at": plan.get("updated_at"),
        "revision": plan.get("revision"),
        "checkpoint_generation": state.get("checkpoint_generation"),
        "inspection_by_status": dict(Counter(e["inspection_status"] for e in knowledge["entities"] if e["kind"] == "test_surface_ref")),
    }
