"""LLM 探索専用の隔離 Playwright Adapter。Crawler とは独立した実行面。"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from .browser import BrowserManager, is_signout_url, prepare_cloned_storage_state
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


class LLMExplorationAdapter:
    consumes_step_budget = True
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
        try:
            if not self.is_active():
                self.audit("denied", "session_not_active")
                await route.abort()
                return
            decision = self.boundary.check_network_request(
                request.url,
                method=request.method,
                headers=getattr(request, "headers", None),
                actor="llm",
                body=request.post_data or "",
                correlation_id=session.active_action_id,
                consume_budget=True,
            )
            if decision.denied:
                self.audit("denied", decision.reason_code)
                await route.abort()
                return
            # 自動 redirect を切り、各 hop を再び context route に通す。
            response = await route.fetch(max_redirects=0)
            body = await response.text() if request.resource_type == "document" else ""
            if looks_logged_out(
                status=response.status,
                final_url=request.url,
                body=body,
                login_url=self._login_url(),
                logged_in_marker=self.logged_in_marker,
            ):
                self.expired = True
                session.state = "handed_off"
                self.audit("paused", "session_expired")
                await route.abort()
                return
            self.events.append({
                "url": request.url,
                "status": response.status,
                "method": request.method,
                "event_kind": "http_exchange",
                "capture_id": new_id("capture"),
            })
            if not self.is_active():
                await route.abort()
                return
            await route.fulfill(response=response)
        except Exception:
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
        response = await self.page.goto(url, wait_until="domcontentloaded")
        self.status = response.status if response else None

    async def observe(self):
        if not self.is_active():
            raise ExplorationAdapterDenied("session_not_active")
        body = await self.page.content()
        if looks_logged_out(
            status=self.status,
            final_url=self.page.url,
            body=body,
            login_url=self._login_url(),
            logged_in_marker=self.logged_in_marker,
        ):
            self.expired = True
            await self.handoff("human")
            raise ExplorationAdapterDenied("session_expired")
        # JS evaluate を使わず、既に取得した HTML のリンクだけを観測する。
        raw_links = list(dict.fromkeys(
            urljoin(self.page.url, element["href"])
            for element in BeautifulSoup(body, "html.parser").select("a[href]")
            if urlsplit(urljoin(self.page.url, element["href"])).scheme in {"http", "https"}
        ))[:200]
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
            "url": self.page.url,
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
