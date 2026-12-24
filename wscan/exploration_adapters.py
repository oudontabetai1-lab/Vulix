"""LLM 非依存の許可済み探索アダプタ共通契約と純粋判定。"""
from __future__ import annotations

from . import output_masks
from dataclasses import dataclass, field
import hashlib
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit, urljoin
import asyncio
import httpx
import json
from xml.etree import ElementTree

from .permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from .exploration_planner import ObservationState, replan
from .request_logger import redact_text
from .url_scope import redact_url, same_origin
from .browser_session import begin_action, end_action
from .session_guard import looks_logged_out
from .llm_exploration_adapter import extract_http_links
from .browser import is_signout_url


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

    def __post_init__(self):
        object.__setattr__(self, "url", redact_url(self.url))
        object.__setattr__(self, "error", output_masks.clip(redact_text(redact_url(self.error)), 256))
        object.__setattr__(self, "state_key", output_masks.clip(redact_text(redact_url(self.state_key)), 256))
        object.__setattr__(self, "evidence", _safe_value(self.evidence))


@dataclass
class CrawlState:
    """再開可能な軽量状態。資格情報やレスポンス本文を保存しない。"""
    pending: list[str] = field(default_factory=list)
    visited: set[str] = field(default_factory=set)
    stopped_reason: str = ""
    failures: int = 0
    excluded: set[str] = field(default_factory=set)

    def __post_init__(self):
        self.pending = [_canonical_url(x) for x in self.pending if _canonical_url(x)]
        self.visited = {_canonical_url(x) for x in self.visited if _canonical_url(x)}
        self.excluded = {_canonical_url(x) for x in self.excluded if _canonical_url(x)}
        self.stopped_reason = output_masks.clip(redact_text(redact_url(self.stopped_reason)), 256)

    def checkpoint(self) -> dict[str, Any]:
        return {"pending": [redact_url(x) for x in self.pending], "visited": sorted(redact_url(x) for x in self.visited),
                "stopped_reason": self.stopped_reason, "failures": self.failures,
                "excluded": sorted(redact_url(x) for x in self.excluded)}

    @classmethod
    def restore(cls, value: Mapping[str, Any]) -> "CrawlState":
        return cls([_canonical_url(str(x)) for x in value.get("pending", []) if _canonical_url(str(x))],
                   {_canonical_url(str(x)) for x in value.get("visited", []) if _canonical_url(str(x))},
                   str(value.get("stopped_reason") or ""), max(0, int(value.get("failures", 0))),
                   {_canonical_url(str(x)) for x in value.get("excluded", []) if _canonical_url(str(x))})


def _safe_value(value):
    if isinstance(value, Mapping):
        return {str(k): _safe_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_value(v) for v in value]
    return output_masks.clip(redact_text(redact_url(value)), 4096) if isinstance(value, str) else value


class _Stopped(Exception):
    pass


class HttpCrawlerAdapter:
    """予算の正本は boundary。各 hop の検査後だけ送信する。"""
    adapter = "http_crawler"

    def __init__(self, *, client=None, approved: bool, in_scope, permission,
                 pipeline=None, session_id="", boundary=None, request_logger=None,
                 failure_limit=3, browser_session=None, selected_session_id="", authenticated=False):
        self.client, self.approved = client, approved
        self.in_scope, self.permission = in_scope, permission
        self.pipeline, self.boundary, self.request_logger = pipeline, boundary, request_logger
        self.browser_session = browser_session
        self.selected_session_id = selected_session_id
        self.authenticated = authenticated
        self.session_id = browser_session.session_id if browser_session else session_id
        self.failure_limit = failure_limit
        self.state = CrawlState()
        self.candidates = ()
        self.events = []

    def _emit(self, kind, url, **kwargs):
        event = AdapterEvent(kind, url, adapter=self.adapter, session_id=self.session_id,
                             actor=getattr(self.browser_session, "actor", "scanner"), **kwargs)
        self.events.append(event)
        if self.pipeline is not None:
            self.pipeline.ingest({"source": "browser" if self.adapter == "browser_crawler" else "httpx",
                "event_kind": "browser_action" if kind == "page" else kind,
                "url": event.url, "method": event.method, "status": event.status_code,
                "session_id": event.session_id, "actor": event.actor, "state_key": event.state_key,
                "exploration_method": self.adapter, "evidence_provenance": "observed" if kind in {"page", "http_exchange"} else kind,
                "exploration_status": kind, "exploration_error": event.error,
                "action_id": getattr(self.browser_session, "active_action_id", ""),
                **dict(event.evidence)})
        return event

    def _deny(self, url, reason):
        self._emit("excluded", url, error=reason)
        if self.request_logger is not None:
            self.request_logger.log_scope_block(destination=redact_url(url), reason=reason,
                actor="scanner", transport=self.adapter,
                correlation_id=getattr(self.browser_session, "active_action_id", ""))

    def unexplored_candidates(self):
        """送信せずに残候補を列挙する。除外結果も保持する。"""
        return tuple(row for row in self.candidates if row.url not in self.state.visited)

    def _session_reason(self):
        session = self.browser_session
        if session is None:
            return "session_required" if self.adapter == "browser_crawler" else ""
        if session.state != "active":
            return "session_not_active"
        if self.selected_session_id != session.session_id:
            return "human_session_selection_required"
        if not self.authenticated:
            return "authenticated_session_required"
        if session.permission_boundary is not self.boundary:
            return "session_boundary_mismatch"
        if session.operation_owner != self.adapter:
            return "session_owner_mismatch"
        return ""

    def _guard(self, url, method="GET", body="", *, headers=None, origin="", consume=True):
        reason = self.state.stopped_reason or exclusion_reason(explicitly_approved=self.approved, in_scope=bool(self.in_scope(url)),
                                  method=method, operation="fetch")
        reason = reason or ("request_body_forbidden" if body else "")
        reason = reason or ("cross_origin_redirect" if origin and not same_origin(origin, url) else "")
        reason = reason or ("signout_url_forbidden" if is_signout_url(url) else "")
        reason = reason or ("sensitive_url_requires_reselection" if redact_url(url) != url or
                            any(marker in url.lower() for marker in ("<redacted>", "%3credacted%3e")) else "")
        reason = reason or self._session_reason()
        if not reason and (self.boundary is None or self.boundary.profile_name != "exploration_only"):
            reason = "exploration_profile_required"
        if not reason:
            decision = self.boundary.check_launch()
            reason = decision.reason_code if decision.denied else ""
        if not reason and not self.permission(url, method):
            reason = "permission_denied"
        if not reason:
            decision = self.boundary.check_network_request(url, method=method, body=body, headers=headers, actor="scanner",
                correlation_id=getattr(self.browser_session, "active_action_id", ""), consume_budget=consume)
            reason = decision.reason_code if decision.denied else ""
        if reason:
            self._deny(url, reason)
            if reason == "budget_exhausted":
                self.state.stopped_reason = reason
            raise _Stopped(reason)

    def _expired(self, url, status, body):
        policy = self.boundary.scope_policy
        if looks_logged_out(status=status, final_url=url, body=body,
                            login_url=getattr(policy, "login_url", "")):
            self.state.stopped_reason = "session_expired"
            if self.browser_session:
                self.browser_session.state = "handed_off"
                self.browser_session.actor = "human"
            self._emit("handoff", url, error="human_reauthentication_required")
            raise _Stopped("session_expired")

    def _discover(self, url, body):
        found = discover_candidates(pages=[{"url": url, "body": body, "source": self.adapter}])
        self.candidates = merge_candidates([vars(x) for x in self.candidates], [vars(x) for x in found])
        for candidate in found:
            if (candidate.url not in self.state.visited and candidate.url not in self.state.pending
                    and candidate.url not in self.state.excluded):
                self.state.pending.append(candidate.url)

    def _manually_observed(self, url):
        if self.pipeline is None:
            return False
        offset = 0
        while True:
            events = self.pipeline.list_envelopes(limit=500, offset=offset)
            for event in events:
                http = event.get("http") or {}
                if event.get("source") != "manual_browser" or _canonical_url(http.get("url", "")) != url:
                    continue
                status = http.get("status")
                successful = isinstance(status, int) and 200 <= status < 300
                kind = event.get("event_kind")
                if (kind == "navigation" or
                        (kind == "http_exchange" and http.get("method", "").upper() == "GET"
                         and (status is None or successful)) or
                        (kind == "browser_action" and (http.get("dom_preview") or successful))):
                    return True
            if len(events) < 500:
                return False
            offset += len(events)

    async def _exchange(self, url):
        original = url
        for hop in range(6):
            request = self.client.build_request("GET", url)
            self._guard(url, headers=request.headers, origin=original if hop else "", consume=False)
            await self.boundary.budget.pace_request()
            self._guard(url, headers=request.headers, origin=original if hop else "")
            if self.request_logger:
                await self.request_logger.log_httpx_submission(request)
            # Auth flow による境界外の追加送信を許さない。選択済みヘッダ/Cookie のみ使う。
            response = await self.client.send(request, follow_redirects=False, auth=None)
            self._emit("http_exchange", url, status_code=response.status_code,
                       evidence={"content_type": response.headers.get("content-type", ""),
                                 "request_count_remaining": self.boundary.budget.remaining_requests})
            self._expired(url, response.status_code, response.text)
            if response.status_code == 429:
                self.state.stopped_reason = "http_429"
                raise _Stopped("http_429")
            if 300 <= response.status_code < 400:
                if hop == 5 or not response.headers.get("location"):
                    self._deny(url, "redirect_limit_or_location")
                    raise _Stopped("redirect_limit_or_location")
                url = urljoin(url, response.headers["location"])
                continue
            if response.status_code >= 400:
                raise RuntimeError("http_failure")
            self.state.visited.add(url)
            self._discover(url, response.text)
            return

    async def run(self, urls: Iterable[str], *, state=None, observed=()):
        self.state = state if state is not None else self.state
        self.events = []
        self.state.stopped_reason = ""
        self.state.visited.update(_canonical_url(row["url"]) for row in observed
                                  if row.get("observed") and row.get("url"))
        for url in urls:
            safe = _canonical_url(url)
            if (safe and safe not in self.state.visited and safe not in self.state.pending
                    and safe not in self.state.excluded):
                if redact_url(str(url)) != str(url):
                    self._deny(str(url), "sensitive_url_requires_reselection")
                    self.state.excluded.add(safe)
                else:
                    self.state.pending.append(safe)
        budget = self.boundary.budget if self.boundary else None
        if budget is None or not budget.acquire_worker():
            self.state.stopped_reason = "boundary_required" if budget is None else "worker_limit"
            for url in self.state.pending:
                self._deny(url, self.state.stopped_reason)
            return tuple(self.events)
        session = self.browser_session
        owns_session = False
        try:
            if session:
                if session.operation_owner or session.active_action_id:
                    raise _Stopped("context_busy")
                session.operation_owner = self.adapter
                owns_session = True
            await self._prepare()
            while self.state.pending:
                reason = stop_reason(budget_remaining=budget.remaining_requests,
                    failures=self.state.failures, failure_limit=self.failure_limit)
                if reason:
                    self.state.stopped_reason = reason
                    break
                url = self.state.pending[0]
                if self._manually_observed(url):
                    self.state.visited.add(url)
                if url in self.state.visited or url in self.state.excluded:
                    self.state.pending.pop(0)
                    continue
                try:
                    self._guard(url, consume=False)
                    if not budget.consume_step():
                        self.state.stopped_reason = "budget_exhausted"
                        raise _Stopped("budget_exhausted")
                    await self._exchange(url)
                except asyncio.CancelledError:
                    self.state.stopped_reason = "cancelled"
                    self._emit("stopped", url, error="cancelled")
                    raise
                except _Stopped as exc:
                    if self.state.stopped_reason:
                        break
                    self.state.excluded.add(url)
                    self.state.pending.pop(0)
                    continue
                except Exception as exc:
                    self.state.failures += 1
                    self._emit("failed", url, error=type(exc).__name__)
                    self.state.stopped_reason = stop_reason(failures=self.state.failures, failure_limit=self.failure_limit) or "request_failed"
                    break
                self.state.pending.pop(0)
                self.state.visited.add(url)
        except _Stopped as exc:
            self.state.stopped_reason = str(exc)
            self._emit("stopped", self.state.pending[0] if self.state.pending else "", error=str(exc))
        except asyncio.CancelledError:
            self.state.stopped_reason = "cancelled"
            raise
        finally:
            try:
                if self.state.stopped_reason:
                    for pending_url in self.state.pending:
                        self._emit("unobserved", pending_url, error=self.state.stopped_reason)
                if not session or owns_session:
                    await self._finish()
            finally:
                if owns_session:
                    self.browser_session.operation_owner = ""
                budget.release_worker()
        return tuple(self.events)

    async def _prepare(self):
        pass

    async def _finish(self):
        pass


class BrowserCrawlerAdapter(HttpCrawlerAdapter):
    """選択済み session の隔離 context で、JS の送信も毎回検査する。"""
    adapter = "browser_crawler"

    def __init__(self, *, browser, **kwargs):
        kwargs.setdefault("browser_session", browser.browser_session)
        super().__init__(**kwargs)
        self.browser = browser
        self.context = None
        self._route_failure = ""
        self._transport_failure = ""

    async def _prepare(self):
        session = self.browser_session
        if session is not self.browser.browser_session:
            raise _Stopped("session_context_mismatch")
        reason = self._session_reason()
        if reason:
            raise _Stopped(reason)
        self._old_page = self.browser.page
        # service worker は既存 context では無効化できないため隔離する。
        storage = await self._old_page.context.storage_state()
        self.context = await self.browser._browser.new_context(
            **{**self.browser._context_options(), "storage_state": storage,
               "service_workers": "block", "accept_downloads": False})
        if not callable(getattr(self.context, "route_web_socket", None)):
            raise _Stopped("websocket_guard_unavailable")
        async def deny_socket(socket):
            self._deny(socket.url, "websocket_unsupported")
            await socket.close()
        await self.context.route_web_socket("**/*", deny_socket)
        await self.context.route("**/*", self._route)
        self.browser.page = await self.context.new_page()
        self.browser.page.on("request", self.browser.network.on_request)
        self.browser.page.on("response", self.browser.network.on_response)
        begin_action(session, "explore")

    async def _finish(self):
        if self.context:
            await self.context.close()
            self.context = None
            self.browser.page = self._old_page
        if self.browser_session:
            end_action(self.browser_session)

    async def _route(self, route):
        request = route.request
        url, original = request.url, request.url
        is_document = request.resource_type == "document"
        try:
            for hop in range(6):
                self._guard(url, request.method, request.post_data or "", headers=request.headers, origin=original if hop else "", consume=False)
                await self.boundary.budget.pace_request()
                self._guard(url, request.method, request.post_data or "", headers=request.headers, origin=original if hop else "")
                if self.request_logger:
                    self.request_logger.log_browser_submission({"url": redact_url(url), "method": request.method,
                        "action_id": self.browser_session.active_action_id, "session_id": self.session_id})
                response = await route.fetch(url=url, max_redirects=0)
                status = response.status
                body = await response.text() if request.resource_type == "document" and not 300 <= status < 400 else ""
                self._emit("http_exchange", url, method=request.method, status_code=status)
                self._expired(url, status, body)
                if status == 429:
                    self.state.stopped_reason = "http_429"
                    raise _Stopped("http_429")
                if 300 <= status < 400:
                    if hop == 5 or not response.headers.get("location"):
                        self._deny(url, "redirect_limit_or_location")
                        raise _Stopped("redirect_limit_or_location")
                    url = urljoin(url, response.headers["location"])
                    continue
                self._session_reason_or_raise()
                if request.resource_type == "document":
                    self._document_url = url
                await route.fulfill(response=response)
                return
        except _Stopped as exc:
            if is_document:
                self._route_failure = str(exc)
            if not self.events or self.events[-1].kind != "excluded" or self.events[-1].error != str(exc):
                self._deny(url, str(exc))
            await route.abort()
        except Exception:
            if is_document:
                self._transport_failure = "request_guard_failed"
            else:
                self._emit("failed", url, error="request_guard_failed")
            await route.abort()

    def _session_reason_or_raise(self):
        reason = self._session_reason()
        if reason:
            raise _Stopped(reason)

    async def _snapshot(self, url, transition=""):
        content = await self.browser.page.content()
        self._expired(url, getattr(self.browser, "last_navigation_status", None), content)
        key = page_state_key(url, hashlib.sha256(content.encode()).hexdigest())
        traffic = [{"url": redact_url(p.get("request", {}).get("url", "")),
                    "method": p.get("request", {}).get("method", "GET")} for p in self.browser.network.pairs]
        self._emit("page", url, state_key=key, evidence={"transition": transition,
            "dom_snapshot": content, "traffic": traffic})
        self._discover(url, content)

    async def _exchange(self, url):
        self._guard(url, consume=False)
        self._document_url = url
        self._route_failure = ""
        self._transport_failure = ""
        begin_action(self.browser_session, "navigate", url)
        try:
            ok = await self.browser.navigate(url, retries=0)
            if self.state.stopped_reason:
                raise _Stopped(self.state.stopped_reason)
            if self._transport_failure:
                raise RuntimeError(self._transport_failure)
            if not ok:
                status = getattr(self.browser, "last_navigation_status", None)
                if status == 429:
                    self.state.stopped_reason = "http_429"
                    raise _Stopped("http_429")
                if status is not None and status >= 400:
                    raise RuntimeError("navigation_failed")
                if self._route_failure:
                    # abort のエラーページが次の goto を中断しないよう破棄する。
                    old_page = self.browser.page
                    self.browser.page = await self.context.new_page()
                    self.browser.page.on("request", self.browser.network.on_request)
                    self.browser.page.on("response", self.browser.network.on_response)
                    await old_page.close()
                    raise _Stopped(self._route_failure)
                raise RuntimeError("navigation_failed")
            begin_action(self.browser_session, "observe", url)
            await self.browser.settle_spa()
            effective_url = self._document_url
            await self._snapshot(effective_url)
            # 意味が明示された非 submit の UI だけを探索し、任意 button は押さない。
            controls = self.browser.page.locator('button[type="button"][role="tab"],button[type="button"][aria-haspopup="dialog"],button[type="button"][aria-haspopup="menu"]')
            for index in range(min(await controls.count(), 12)):
                if self.state.stopped_reason:
                    raise _Stopped(self.state.stopped_reason)
                self._session_reason_or_raise()
                self._guard(url, consume=False)
                control = controls.nth(index)
                if not await control.is_visible():
                    continue
                if not self.boundary.budget.consume_step():
                    self.state.stopped_reason = "budget_exhausted"
                    raise _Stopped("budget_exhausted")
                await control.click(timeout=1000)
                await self.browser.settle_spa()
                await self._snapshot(effective_url, f"control:{index}")
                await self.browser.page.keyboard.press("Escape")
        finally:
            end_action(self.browser_session)

def apply_adapter_events(items, events: Iterable[AdapterEvent], *, budget_remaining: int):
    """Adapter の結果を既存 planner の再計画契約へ渡す。"""
    outcomes = {}
    grouped = {}
    for event in events:
        grouped.setdefault((_canonical_url(event.url), event.adapter), []).append(event)
    for item in items:
        matches = grouped.get((_canonical_url(item.target), item.method), [])
        if not matches:
            continue
        observed = not any(e.kind in {"failed", "handoff", "unobserved"} for e in matches) and any(
            e.kind == "page" or (e.adapter == "http_crawler" and e.kind == "http_exchange" and
                                  e.status_code is not None and 200 <= e.status_code < 300)
            for e in matches)
        if observed:
            outcome = ObservationState.OBSERVED
        elif any(e.error == "budget_exhausted" for e in matches):
            outcome = ObservationState.BUDGET_EXHAUSTED
        elif any(e.error == "out_of_scope" for e in matches):
            outcome = ObservationState.OUT_OF_SCOPE
        else:
            outcome = ObservationState.UNAVAILABLE
        outcomes[item.item_id] = outcome
    return replan(items, outcomes, budget_remaining=budget_remaining, reason="crawler adapter event")


def _canonical_url(value: str) -> str:
    try:
        p = urlsplit(redact_url(str(value or "").strip()))
    except ValueError:
        return ""
    if p.scheme.lower() not in {"http", "https"} or not p.hostname:
        return ""
    netloc = p.netloc.rsplit("@", 1)[-1].lower()
    return urlunsplit((p.scheme.lower(), netloc, p.path or "/", p.query, ""))


def merge_candidates(*sources: Iterable[Mapping[str, Any]]) -> tuple[DiscoveryCandidate, ...]:
    """候補をURL/state単位に統合し、すべての証跡出自を保存する。"""
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for rows in sources:
        for row in rows:
            url = _canonical_url(str(row.get("url") or row.get("target") or ""))
            if not url:
                continue
            state = output_masks.clip(redact_text(redact_url(str(row.get("state_key") or ""))), 256)
            slot = merged.setdefault((url, state), {"provenance": set(), "observed": False, "reason": ""})
            source = row.get("provenance") or row.get("source") or "unknown"
            values = source if isinstance(source, (tuple, list)) else str(source).split(",")
            slot["provenance"].update(redact_text(str(x)) for x in values if x)
            slot["observed"] = slot["observed"] or bool(row.get("observed"))
            slot["reason"] = slot["reason"] or output_masks.clip(redact_text(str(row.get("excluded_reason") or "")), 256)
    return tuple(DiscoveryCandidate(url, tuple(sorted(v["provenance"])), v["observed"], state, v["reason"])
                 for (url, state), v in sorted(merged.items()))


def discover_candidates(*, pages=(), sitemaps=(), api_specs=(), registered=(), observed=()):
    """既に取得した資料だけから候補を抽出する。通信や権限付与はしない。"""
    rows = list(registered)
    for page in pages:
        for url in extract_http_links(page.get("body", ""), page["url"]):
            rows.append({"url": url, "source": page.get("source", "page_link"), "observed": False})
    for document in sitemaps:
        try:
            root = ElementTree.fromstring(document.get("body", ""))
            rows.extend({"url": urljoin(document["url"], node.text or ""), "source": "sitemap"}
                        for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "loc")
        except ElementTree.ParseError:
            continue
    for document in api_specs:
        try:
            spec = document.get("spec") or json.loads(document.get("body", "{}"))
            base = urljoin(document["url"], (spec.get("servers") or [{"url": "/"}])[0]["url"])
            rows.extend({"url": urljoin(base.rstrip("/") + "/", path.lstrip("/")), "source": "api_spec"}
                        for path, methods in spec.get("paths", {}).items() if "get" in methods)
        except (ValueError, TypeError, KeyError, AttributeError):
            continue
    seen = {(_canonical_url(row.get("url", "")), row.get("state_key", "")) for row in observed}
    return tuple(row for row in merge_candidates(rows) if not row.observed and (row.url, row.state_key) not in seen)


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

