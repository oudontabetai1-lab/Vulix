"""LLM 探索専用の隔離 Playwright Adapter。Crawler とは独立した実行面。"""
from __future__ import annotations

from html.parser import HTMLParser
import json
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urljoin, urlsplit

from .browser import BrowserManager, _goto_with_error_page, is_signout_url, prepare_cloned_storage_state
from .browser_session import BrowserSession, new_id
from .permission_boundary import ExecutionProfile
from .session_guard import looks_logged_out


class ExplorationAdapterDenied(PermissionError):
    """パスや認証値を含まない表示用の拒否コード。"""

    def __init__(self, reason: str) -> None:
        self.reason = str(reason or "exploration_denied")
        super().__init__(self.reason)


def validate_adapter_launch(
    *,
    boundary: Any,
    storage_state: str,
    live_context: Any = None,
) -> str:
    """隔離探索 Adapter の起動可否を判定する（純粋）。許可なら空文字。"""
    if live_context is not None:
        return "live_context_sharing_unsupported"
    if boundary is None or boundary.profile != ExecutionProfile.EXPLORATION_ONLY:
        return "exploration_profile_required"
    launch = boundary.check_launch()
    if launch.denied:
        return launch.reason_code or "exploration_profile_required"
    if not str(storage_state or "").strip():
        return "human_session_selection_required"
    return ""


def parse_isolated_storage_state(storage_state: str) -> dict[str, Any]:
    """人間が選択した storage_state を検証し、複製用の正規化 dict を返す。

    ファイルパスや生 JSON の一部を例外本文に含めない。
    """
    if not str(storage_state or "").strip():
        raise ExplorationAdapterDenied("human_session_selection_required")
    try:
        raw = json.loads(Path(storage_state).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        raise ExplorationAdapterDenied("invalid_storage_state") from None
    state = prepare_cloned_storage_state(raw)
    has_auth_entries = bool(
        state
        and (
            state["cookies"]
            or any(origin.get("localStorage") for origin in state["origins"])
        )
    )
    if not has_auth_entries:
        raise ExplorationAdapterDenied("authenticated_storage_state_required")
    return state


def resolve_redirect_target(current_url: str, location: str) -> str:
    """3xx の Location ヘッダを現在 URL 基準で解決する（純粋）。"""
    loc = str(location or "").strip()
    if not loc:
        return ""
    return urljoin(str(current_url or ""), loc)


def _response_header(headers: Any, name: str) -> str:
    """応答ヘッダから大小無視で値を取得する（純粋）。"""
    if not isinstance(headers, Mapping):
        return ""
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target and value is not None:
            return str(value).strip()
    return ""


class _AnchorLinkParser(HTMLParser):
    """HTML から <a href> の http/https リンクだけを安全に抽出する（外部依存なし）。"""

    def __init__(self, base_url: str, *, limit: int = 200) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = str(base_url or "")
        self._limit = max(0, int(limit))
        self.links: dict[str, None] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a" or len(self.links) >= self._limit:
            return
        for key, value in attrs:
            if str(key).lower() != "href" or value is None:
                continue
            try:
                resolved = urljoin(self._base_url, str(value))
                if urlsplit(resolved).scheme in {"http", "https"}:
                    self.links[resolved] = None
            except ValueError:
                pass
            break


def extract_http_links(body: str, base_url: str, *, limit: int = 200) -> list[str]:
    """HTML 本文から http/https リンクだけを相対解決・重複除去して抽出する（純粋）。"""
    parser = _AnchorLinkParser(base_url, limit=limit)
    try:
        parser.feed(str(body or ""))
        parser.close()
    except Exception:
        pass
    return list(parser.links)


class LLMExplorationAdapter:
    consumes_step_budget = True
    MAX_REDIRECT_HOPS = 5
    constraints = (
        "isolated_storage_snapshot",
        "live_context_sharing_unsupported",
        "javascript_disabled",
        "service_workers_disabled",
        "websocket_unsupported",
        "navigation_only",
        "human_reauthentication_required",
    )
    unsupported_capabilities: dict[str, str] = {
        "live_context_sharing": "live_context_sharing_unsupported",
        "javascript": "javascript_disabled",
        "service_workers": "service_workers_disabled",
        "websocket": "websocket_unsupported",
        "click": "unknown_operation_safety",
        "fill": "auth_bootstrap_forbidden",
        "submit": "state_changing_operation",
        "resume": "human_reauthentication_required",
    }

    def __init__(
        self,
        manager,
        boundary,
        *,
        audit,
        may_operate=lambda: True,
        logged_in_marker: str = "",
        max_redirect_hops: int = MAX_REDIRECT_HOPS,
    ):
        self.manager = manager
        self.boundary = boundary
        self.audit = audit
        self.browser_session = BrowserSession(
            actor="agent",
            mode="agent",
            engine_capabilities=frozenset({"navigate", "observe", "pause", "handoff"}),
            scope_policy=boundary.scope_policy,
            permission_boundary=boundary,
        )
        self.context = None
        self.page = None
        self.status = None
        self.events: list[dict[str, Any]] = []
        self.links: list[str] = []
        self.expired = False
        self.may_operate = may_operate
        self.logged_in_marker = str(logged_in_marker or "")
        self.max_redirect_hops = max(0, int(max_redirect_hops))
        self._final_document_url = ""
        self._last_route_denial = ""

    def _login_url(self) -> str:
        return str(getattr(self.boundary.scope_policy, "login_url", "") or "")

    def is_active(self) -> bool:
        return self.browser_session.state == "active" and not self.expired and self.may_operate()

    @classmethod
    async def create(
        cls,
        *,
        boundary,
        storage_state: str,
        audit,
        headless: bool = True,
        proxy: str = "",
        may_operate=lambda: True,
        live_context: Any = None,
        logged_in_marker: str = "",
    ):
        denial = validate_adapter_launch(
            boundary=boundary,
            storage_state=storage_state,
            live_context=live_context,
        )
        if denial:
            audit("denied", denial)
            raise ExplorationAdapterDenied(denial)
        try:
            state = parse_isolated_storage_state(storage_state)
        except ExplorationAdapterDenied as exc:
            audit("denied", exc.reason)
            raise
        manager = BrowserManager(headless=headless, proxy=proxy)
        adapter = cls(
            manager,
            boundary,
            audit=audit,
            may_operate=may_operate,
            logged_in_marker=logged_in_marker,
        )
        try:
            await manager.init()
            await manager._context.close()
            options = manager._context_options()
            options.update(
                storage_state=state,
                service_workers="block",
                java_script_enabled=False,
                accept_downloads=False,
            )
            adapter.context = await manager._browser.new_context(**options)
            manager._context = adapter.context
            # route_web_socket が無い版は全送信を保証できないため起動しない。
            if not callable(getattr(adapter.context, "route_web_socket", None)):
                audit("denied", "websocket_guard_unavailable")
                raise ExplorationAdapterDenied("websocket_guard_unavailable")

            async def deny_websocket(socket):
                audit("denied", "websocket_unsupported")
                await socket.close()

            await adapter.context.route_web_socket("**/*", deny_websocket)
            await adapter.context.route("**/*", adapter._route)
            adapter.page = await adapter.context.new_page()
            manager.page = adapter.page
            adapter.browser_session.activate()
            audit(
                "adapter_ready",
                details={
                    "constraints": list(adapter.constraints),
                    "unsupported_capabilities": dict(adapter.unsupported_capabilities),
                },
            )
            return adapter
        except BaseException:
            await manager.close()
            raise

    async def _route(self, route):
        request = route.request
        session = self.browser_session
        current_url = str(request.url or "")
        current_method = str(request.method or "GET").upper()
        current_body = request.post_data or ""
        current_headers = getattr(request, "headers", None)
        is_document = getattr(request, "resource_type", "") == "document"

        async def _deny(reason: str, *, status: str = "denied") -> None:
            self._last_route_denial = reason
            self.audit(status, reason)
            await route.abort()

        try:
            for hop in range(self.max_redirect_hops + 1):
                if not self.is_active():
                    await _deny("session_not_active")
                    return
                decision = self.boundary.check_network_request(
                    current_url,
                    method=current_method,
                    headers=current_headers,
                    actor="llm",
                    body=current_body,
                    correlation_id=session.active_action_id,
                    consume_budget=True,
                )
                if decision.denied:
                    await _deny(decision.reason_code)
                    return
                if is_signout_url(current_url):
                    await _deny("signout_url_forbidden")
                    return
                if looks_logged_out(
                    status=None,
                    final_url=current_url,
                    body="",
                    login_url=self._login_url(),
                    logged_in_marker="",
                ):
                    self.expired = True
                    session.state = "handed_off"
                    await _deny("session_expired", status="paused")
                    return
                fetch_kwargs: dict[str, Any] = {"url": current_url, "max_redirects": 0}
                if hop > 0:
                    fetch_kwargs["method"] = current_method
                response = await route.fetch(**fetch_kwargs)
                status = int(response.status)
                is_redirect = 300 <= status < 400
                body = await response.text() if (is_document and not is_redirect) else ""
                if looks_logged_out(
                    status=status,
                    final_url=current_url,
                    body=body,
                    login_url=self._login_url(),
                    logged_in_marker=self.logged_in_marker,
                ):
                    self.expired = True
                    session.state = "handed_off"
                    await _deny("session_expired", status="paused")
                    return
                self.events.append({
                    "url": current_url,
                    "status": status,
                    "method": current_method,
                    "event_kind": "http_exchange",
                    "capture_id": new_id("capture"),
                })
                if is_redirect:
                    # 3xx 応答は絶対に fulfill せず、上限つき手動ループで hop ごとに再検証する。
                    location = _response_header(getattr(response, "headers", None), "location")
                    if not location:
                        await _deny("redirect_location_missing")
                        return
                    if hop >= self.max_redirect_hops:
                        await _deny("redirect_limit_exceeded")
                        return
                    next_url = resolve_redirect_target(current_url, location)
                    if urlsplit(next_url).scheme not in {"http", "https"}:
                        await _deny("out_of_scope")
                        return
                    current_url = next_url
                    if status in (301, 302, 303):
                        current_method = "GET"
                    current_body = ""
                    current_headers = None
                    continue
                if not self.is_active():
                    await _deny("session_not_active")
                    return
                if is_document:
                    self._final_document_url = current_url
                await route.fulfill(response=response)
                return
            await _deny("redirect_limit_exceeded")
        except Exception:
            self._last_route_denial = "request_guard_failed"
            self.audit("failed", "request_guard_failed")
            await route.abort()

    async def navigate(self, url: str):
        session = self.browser_session
        if not self.is_active():
            raise ExplorationAdapterDenied("session_not_active")
        decision = self.boundary.check_tool_call(
            "navigate",
            {"url": url},
            actor="llm",
            correlation_id=session.active_action_id,
            consume_budget=True,
        )
        if decision.denied:
            self.audit("denied", decision.reason_code)
            raise ExplorationAdapterDenied(decision.reason_code)
        self._final_document_url = ""
        self._last_route_denial = ""
        self.events.clear()
        try:
            response = await _goto_with_error_page(self.page, url, wait_until="domcontentloaded")
        except Exception:
            if self.expired:
                await self.handoff("human")
                raise ExplorationAdapterDenied("session_expired") from None
            if self._last_route_denial:
                reason = self._last_route_denial
                # abort 後の chrome-error:// 遷移が次回 goto を中断しないよう、同一隔離 context 上で新規 page へ切り替える。
                if self.context is not None and callable(getattr(self.context, "new_page", None)):
                    old_page = self.page
                    try:
                        self.page = await self.context.new_page()
                        if self.manager is not None:
                            self.manager.page = self.page
                    finally:
                        if old_page is not None and old_page is not self.page:
                            try:
                                await old_page.close()
                            except Exception:
                                pass
                raise ExplorationAdapterDenied(reason) from None
            raise
        self.status = response.status if response else None

    async def observe(self):
        if not self.is_active():
            raise ExplorationAdapterDenied("session_not_active")
        body = await self.page.content()
        effective_url = self._final_document_url or self.page.url
        if looks_logged_out(
            status=self.status,
            final_url=effective_url,
            body=body,
            login_url=self._login_url(),
            logged_in_marker=self.logged_in_marker,
        ):
            self.expired = True
            await self.handoff("human")
            raise ExplorationAdapterDenied("session_expired")
        # JS evaluate を使わず、既に取得した HTML のリンクだけを観測する。
        raw_links = extract_http_links(body, effective_url, limit=200)
        accumulated = dict.fromkeys(self.links)
        for link in raw_links:
            if not is_signout_url(link):
                accumulated[link] = None
                if len(accumulated) >= 200:
                    break
        self.links = list(accumulated)
        self.boundary.approve_navigation(self.links)
        events, self.events = self.events, []
        return {
            "url": effective_url,
            "status": self.status,
            "events": events,
            "event_kind": "browser_action",
            "capture_id": new_id("capture"),
        }

    async def pause(self):
        self.browser_session.state = "paused"

    async def handoff(self, actor):
        self.browser_session.state = "handed_off"
        self.browser_session.actor = actor

    async def resume(self, actor):
        self.audit("denied", "human_reauthentication_required")
        raise ExplorationAdapterDenied("human_reauthentication_required")

    async def click(self, selector):
        self.audit("denied", "unknown_operation_safety")
        raise ExplorationAdapterDenied("unknown_operation_safety")

    async def fill(self, selector, value):
        self.audit("denied", "auth_bootstrap_forbidden")
        raise ExplorationAdapterDenied("auth_bootstrap_forbidden")

    async def submit(self, selector):
        self.audit("denied", "state_changing_operation")
        raise ExplorationAdapterDenied("state_changing_operation")

    async def close(self):
        self.browser_session.close()
        if self.manager is not None:
            await self.manager.close()
