"""LLM 非依存の許可済み探索アダプタ共通契約と純粋判定。"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from .permission_boundary import SAFE_READ_ONLY_HTTP_METHODS


@dataclass(frozen=True)
class DiscoveryCandidate:
    """探索候補。provenance は推定と実観測を区別する。"""
    url: str
    provenance: tuple[str, ...] = ()
    observed: bool = False
    state_key: str = ""
    excluded_reason: str = ""


@dataclass(frozen=True)
class AdapterEvent:
    """HTTP/Browser adapter が planner と観測パイプラインに渡すイベント。"""
    kind: str
    url: str
    method: str = "GET"
    adapter: str = "http_crawler"
    session_id: str = ""
    actor: str = "crawler"
    state_key: str = ""
    evidence: Mapping[str, Any] = field(default_factory=dict)
    status_code: int | None = None
    error: str = ""


def _canonical_url(value: str) -> str:
    p = urlsplit(str(value or "").strip())
    if p.scheme.lower() not in {"http", "https"} or not p.hostname:
        return ""
    netloc = p.netloc.lower()
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def merge_candidates(*sources: Iterable[Mapping[str, Any]]) -> tuple[DiscoveryCandidate, ...]:
    """候補をURL/state単位に統合し、すべての証跡出自を保存する。"""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for rows in sources:
        for row in rows:
            url = _canonical_url(str(row.get("url") or row.get("target") or ""))
            if not url:
                continue
            state = str(row.get("state_key") or "")
            slot = merged.setdefault((url, state), {"provenance": set(), "observed": False, "reason": ""})
            source = str(row.get("provenance") or row.get("source") or "unknown")
            slot["provenance"].update(x for x in source.split(",") if x)
            slot["observed"] = slot["observed"] or bool(row.get("observed"))
            slot["reason"] = slot["reason"] or str(row.get("excluded_reason") or "")
    return tuple(DiscoveryCandidate(url, tuple(sorted(v["provenance"])), v["observed"], state, v["reason"])
                 for (url, state), v in sorted(merged.items()))


def exclusion_reason(*, explicitly_approved: bool, in_scope: bool, method: str, operation: str,
                     cancelled: bool = False) -> str:
    """送信可能性を判定する純粋関数。既定は deny。"""
    if cancelled: return "cancelled"
    if not explicitly_approved: return "not_explicitly_approved"
    if not in_scope: return "out_of_scope"
    if str(method or "").upper() not in SAFE_READ_ONLY_HTTP_METHODS: return "unsafe_or_unknown_method"
    if str(operation or "").lower() not in {"navigate", "fetch", "observe"}: return "unsafe_or_unknown_operation"
    return ""


def stop_reason(*, cancelled: bool = False, budget_remaining: int = 1, failures: int = 0,
                failure_limit: int = 3, status_code: int | None = None, rate_limited: bool = False) -> str:
    if cancelled: return "cancelled"
    if budget_remaining <= 0: return "budget_exhausted"
    if status_code == 429 or rate_limited: return "http_429"
    if failure_limit >= 0 and failures >= failure_limit: return "failure_limit"
    return ""


def page_state_key(url: str, state: Mapping[str, Any] | str = "") -> str:
    """同じ URL の異なる SPA 状態を識別する安定キー。"""
    canonical = _canonical_url(url)
    material = str(state) if isinstance(state, str) else repr(sorted(state.items()))
    return hashlib.sha256((canonical + "\0" + material).encode()).hexdigest()[:16]

