"""LLM 非依存の許可済み探索アダプタ共通契約と純粋判定。"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit
import asyncio
import httpx

from .permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from .exploration_planner import ObservationState, classify_observation, replan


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


@dataclass
class CrawlState:
    """再開可能な軽量状態。資格情報やレスポンス本文を保存しない。"""
    pending: list[str] = field(default_factory=list)
    visited: set[str] = field(default_factory=set)
    stopped_reason: str = ""
    failures: int = 0

    def checkpoint(self) -> dict[str, Any]:
        return {"pending": list(self.pending), "visited": sorted(self.visited),
                "stopped_reason": self.stopped_reason, "failures": self.failures}

    @classmethod
    def restore(cls, value: Mapping[str, Any]) -> "CrawlState":
        return cls([str(x) for x in value.get("pending", []) if _canonical_url(str(x))],
                   {str(x) for x in value.get("visited", []) if _canonical_url(str(x))},
                   str(value.get("stopped_reason") or ""), max(0, int(value.get("failures", 0))))


class HttpCrawlerAdapter:
    """明示承認と permission callback を毎送信直前に検査する HTTP 読取 Adapter。"""
    def __init__(self, *, client: httpx.AsyncClient, approved: bool, in_scope, permission,
                 pipeline=None, session_id: str = "", max_requests: int = 20, failure_limit: int = 3,
                 boundary=None, request_logger=None):
        self.client, self.approved, self.in_scope, self.permission = client, approved, in_scope, permission
        self.pipeline, self.session_id = pipeline, session_id
        self.max_requests, self.failure_limit = max_requests, failure_limit
        self.boundary, self.request_logger = boundary, request_logger
        self.state = CrawlState()
        self._sent = 0

    async def run(self, urls: Iterable[str], *, state: CrawlState | None = None) -> tuple[AdapterEvent, ...]:
        state = state or self.state
        if not state.pending:
            state.pending.extend(_canonical_url(x) for x in urls if _canonical_url(x))
        events = []
        while state.pending:
            reason = stop_reason(budget_remaining=self.max_requests - self._sent, failures=state.failures,
                                 failure_limit=self.failure_limit)
            if reason:
                state.stopped_reason = reason
                break
            url = state.pending.pop(0)
            if url in state.visited:
                continue
            denied = exclusion_reason(explicitly_approved=self.approved, in_scope=bool(self.in_scope(url)),
                                      method="GET", operation="fetch")
            boundary = getattr(self, "boundary", None)
            decision = boundary.check_network_request(url, method="GET", actor="crawler", consume_budget=True) if boundary else None
            if denied or (decision is not None and not decision.allowed) or not self.permission(url, "GET"):
                events.append(AdapterEvent("excluded", url, adapter="http_crawler", session_id=self.session_id,
                                           error=denied or "permission_boundary_denied"))
                state.visited.add(url)
                continue
            self._sent += 1
            if self.request_logger is not None:
                hook = getattr(self.request_logger, "log_httpx_submission", None)
                if callable(hook):
                    request = httpx.Request("GET", url)
                    result = hook(request)
                    if asyncio.iscoroutine(result):
                        await result
            try:
                response = await self.client.get(url)
                max_req_remaining = max(0, self.max_requests - 1)
                state.visited.add(url)
                event = AdapterEvent("http_exchange", url, adapter="http_crawler", session_id=self.session_id,
                                     status_code=response.status_code,
                                     evidence={"content_type": response.headers.get("content-type", ""),
                                               "request_count_remaining": max_req_remaining})
                events.append(event)
                if self.pipeline is not None:
                    self.pipeline.ingest({"source": "httpx", "event_kind": "http_exchange", "url": url,
                                          "method": "GET", "status": response.status_code,
                                          "session_id": self.session_id, "actor": "crawler",
                                          "exploration_method": "http_crawler", "evidence_provenance": "observed"})
                if response.status_code == 429:
                    state.stopped_reason = "http_429"
                    break
            except asyncio.CancelledError:
                state.pending.insert(0, url)
                state.stopped_reason = "cancelled"
                raise
            except Exception as exc:
                state.failures += 1
                state.visited.add(url)
                events.append(AdapterEvent("failed", url, adapter="http_crawler", session_id=self.session_id,
                                           error=type(exc).__name__))
        return tuple(events)


class BrowserCrawlerAdapter:
    """BrowserManager を使う決定論的 read-only navigation。ページの既発生通信は再送しない。"""
    def __init__(self, *, browser, approved: bool, in_scope, permission, pipeline=None, session_id: str = "",
                 boundary=None, request_logger=None, max_requests: int = 20, failure_limit: int = 3):
        self.browser, self.approved, self.in_scope, self.permission = browser, approved, in_scope, permission
        self.pipeline, self.session_id = pipeline, session_id
        self.state = CrawlState()
        self.boundary, self.request_logger = boundary, request_logger
        self.max_requests, self.failure_limit, self._sent = max_requests, failure_limit, 0

    async def run(self, urls: Iterable[str], *, state: CrawlState | None = None) -> tuple[AdapterEvent, ...]:
        state = state or self.state
        if not state.pending:
            state.pending.extend(_canonical_url(x) for x in urls if _canonical_url(x))
        events = []
        while state.pending:
            reason = stop_reason(budget_remaining=self.max_requests - self._sent,
                                 failures=state.failures, failure_limit=self.failure_limit)
            if reason:
                state.stopped_reason = reason
                break
            url = state.pending.pop(0)
            if url in state.visited: continue
            denied = exclusion_reason(explicitly_approved=self.approved, in_scope=bool(self.in_scope(url)),
                                      method="GET", operation="navigate")
            decision = self.boundary.check_network_request(url, method="GET", actor="crawler", consume_budget=True) if self.boundary else None
            if denied or (decision is not None and not decision.allowed) or not self.permission(url, "GET"):
                events.append(AdapterEvent("excluded", url, adapter="browser_crawler", session_id=self.session_id,
                                           error=denied or "permission_boundary_denied"))
                state.visited.add(url)
                continue
            self._sent += 1
            if self.request_logger is not None:
                hook = getattr(self.request_logger, "log_browser_submission", None)
                if callable(hook):
                    hook({"url": url, "method": "GET", "_session_id": self.session_id,
                          "_actor": "crawler", "_exploration_method": "browser_crawler"})
            try:
                ok = await self.browser.navigate(url, retries=0)
                state.visited.add(url)
                content = await self.browser.page.content() if ok else ""
                title = await self.browser.page.title() if ok else ""
                state_key = page_state_key(url, {"title": title, "dom": hashlib.sha256(content.encode()).hexdigest()})
                event = AdapterEvent("page" if ok else "failed", url, adapter="browser_crawler",
                                     session_id=self.session_id, state_key=state_key,
                                     error="" if ok else str(getattr(self.browser, "last_navigation_error", "navigation_failed")))
                events.append(event)
                if self.pipeline is not None and ok:
                    self.pipeline.ingest({"source": "browser", "event_kind": "browser_action", "url": url,
                                          "method": "GET", "session_id": self.session_id,
                                          "actor": "crawler", "exploration_method": "browser_crawler",
                                          "state_key": state_key, "evidence_provenance": "observed"})
            except Exception as exc:
                state.failures += 1
                state.visited.add(url)
                events.append(AdapterEvent("failed", url, adapter="browser_crawler", session_id=self.session_id,
                                           error=type(exc).__name__))
        return tuple(events)


def apply_adapter_events(items, events: Iterable[AdapterEvent], *, budget_remaining: int):
    """Adapter の結果を既存 planner の再計画契約へ渡す。"""
    outcomes = {}
    by_url = {_canonical_url(event.url): event for event in events if event.adapter}
    for item in items:
        event = by_url.get(_canonical_url(item.target))
        if event is None:
            continue
        outcome = classify_observation(observed=event.kind in {"page", "http_exchange"},
                                      available=event.kind != "failed",
                                      in_scope=event.kind != "excluded", budget_remaining=budget_remaining)
        outcomes[item.item_id] = outcome
    return replan(items, outcomes, budget_remaining=budget_remaining, reason="crawler adapter event")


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

