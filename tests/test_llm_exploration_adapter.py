import asyncio
import json
from types import SimpleNamespace

import pytest

from wscan.browser_session import require_capability
from wscan.llm_exploration_adapter import (
    ExplorationAdapterDenied,
    LLMExplorationAdapter,
    parse_isolated_storage_state,
    validate_adapter_launch,
)
from wscan.permission_boundary import BoundaryBudget, PermissionBoundary
from wscan.runtime_scope_guard import ScopePolicy


def adapter_fixture(*, limit=10, max_steps=10, login_url=""):
    boundary = PermissionBoundary(
        "exploration_only",
        feature_enabled=True,
        scope_policy=ScopePolicy(target_urls=("https://fixture.test",), login_url=login_url),
        budget=BoundaryBudget(max_steps=max_steps, max_requests=limit),
    )
    audit = []
    adapter = LLMExplorationAdapter(
        None,
        boundary,
        audit=lambda *args, **kw: audit.append((args, kw)),
    )
    adapter.browser_session.activate()
    return adapter, audit


class FakeRoute:
    def __init__(self, url="https://fixture.test/private", method="GET", status=200, body="", headers=None):
        self.request = SimpleNamespace(
            url=url,
            method=method,
            headers=headers or {},
            post_data=None,
            resource_type="document",
        )
        self.status = status
        self.body = body
        self.sent = 0
        self.aborted = False
        self.fulfilled = False

    async def abort(self):
        self.aborted = True

    async def fetch(self, **kwargs):
        assert kwargs == {"max_redirects": 0}
        self.sent += 1

        async def text():
            return self.body

        return SimpleNamespace(status=self.status, text=text)

    async def fulfill(self, **kwargs):
        self.fulfilled = True


@pytest.mark.parametrize("url,method,reason", [
    ("https://outside.test/private", "GET", "out_of_scope"),
    ("https://fixture.test/private", "POST", "state_changing_operation"),
    ("https://fixture.test/delete", "GET", "state_changing_operation"),
])
def test_route_denies_before_transmission(url, method, reason):
    adapter, audit = adapter_fixture()
    route = FakeRoute(url, method)
    asyncio.run(adapter._route(route))
    assert route.sent == 0 and route.aborted
    assert reason in str(audit)


def test_route_denies_escalation_headers():
    adapter, audit = adapter_fixture()
    route = FakeRoute(headers={"override_scope": "true"})
    asyncio.run(adapter._route(route))
    assert route.sent == 0 and route.aborted
    assert "permission_escalation_forbidden" in str(audit)


def test_redirect_hops_and_request_budget():
    adapter, audit = adapter_fixture(limit=1)
    first = FakeRoute(status=302)
    asyncio.run(adapter._route(first))
    assert first.sent == 1 and first.fulfilled
    second = FakeRoute()
    asyncio.run(adapter._route(second))
    assert second.sent == 0 and second.aborted
    assert "budget_exhausted" in str(audit)


def test_expired_session_401_and_login_form_stop_subsequent_requests():
    adapter, audit = adapter_fixture()
    first = FakeRoute(status=401)
    asyncio.run(adapter._route(first))
    assert adapter.expired and adapter.browser_session.state == "handed_off"
    second = FakeRoute()
    asyncio.run(adapter._route(second))
    assert second.sent == 0
    assert not adapter.events

    # auth_detect / session_guard 経由のログイン画面戻しも失効として引き継ぐ
    adapter2, audit2 = adapter_fixture(login_url="https://fixture.test/signin")
    login_html = '<form action="/signin" method="post"><input name="user"><input type="password" name="pw"></form>'
    login_route = FakeRoute(url="https://fixture.test/signin", status=200, body=login_html)
    asyncio.run(adapter2._route(login_route))
    assert adapter2.expired and adapter2.browser_session.state == "handed_off"
    assert login_route.aborted and not login_route.fulfilled
    assert "session_expired" in str(audit2)


def test_paused_session_and_request_guard_exception_fail_closed():
    adapter, audit = adapter_fixture()
    asyncio.run(adapter.pause())
    route = FakeRoute()
    asyncio.run(adapter._route(route))
    assert route.aborted and not route.sent
    adapter.browser_session.activate()
    route.request.post_data = "arbitrary-body"
    asyncio.run(adapter._route(route))
    assert route.aborted and not route.sent


def test_navigate_consumes_step_budget_and_observe_filters_signout():
    adapter, _ = adapter_fixture(max_steps=1)
    url = "https://fixture.test/home"
    adapter.boundary.approve_navigation([url])

    class _FakePage:
        def __init__(self):
            self.url = url

        async def goto(self, target, wait_until="domcontentloaded"):
            self.url = target
            return SimpleNamespace(status=200)

        async def content(self):
            return '<a href="/docs">Docs</a><a href="/logout">Logout</a>'

    adapter.page = _FakePage()
    asyncio.run(adapter.navigate(url))
    obs = asyncio.run(adapter.observe())
    assert obs["event_kind"] == "browser_action"
    assert "https://fixture.test/docs" in adapter.links
    assert all("logout" not in link for link in adapter.links)
    with pytest.raises(ExplorationAdapterDenied, match="budget_exhausted"):
        asyncio.run(adapter.navigate("https://fixture.test/docs"))


def test_unsafe_adapter_operations_and_capabilities_are_displayable():
    adapter, audit = adapter_fixture()
    require_capability(adapter.browser_session, "navigate")
    require_capability(adapter.browser_session, "observe")
    with pytest.raises(RuntimeError):
        require_capability(adapter.browser_session, "click")
    assert adapter.unsupported_capabilities["live_context_sharing"] == "live_context_sharing_unsupported"
    for coroutine in (
        adapter.click("a"),
        adapter.fill("input", "private"),
        adapter.submit("form"),
        adapter.resume("agent"),
    ):
        with pytest.raises(ExplorationAdapterDenied):
            asyncio.run(coroutine)
    assert len(audit) == 4


def test_live_context_sharing_and_invalid_storage_fail_before_browser_launch(tmp_path):
    adapter, _ = adapter_fixture()
    assert validate_adapter_launch(boundary=adapter.boundary, storage_state="x.json", live_context=object()) == "live_context_sharing_unsupported"

    audits = []
    with pytest.raises(ExplorationAdapterDenied, match="live_context_sharing_unsupported"):
        asyncio.run(LLMExplorationAdapter.create(
            boundary=adapter.boundary,
            storage_state=str(tmp_path / "s.json"),
            live_context=object(),
            audit=lambda *args, **kw: audits.append((args, kw)),
        ))
    assert "live_context_sharing_unsupported" in str(audits)

    with pytest.raises(ExplorationAdapterDenied, match="human_session_selection_required"):
        asyncio.run(LLMExplorationAdapter.create(
            boundary=adapter.boundary,
            storage_state="",
            audit=lambda *args, **kw: None,
        ))

    # 存在しないパスや壊れた JSON の例外にファイルパスや秘密値を漏らさない
    missing_path = str(tmp_path / "secret-user-dir" / "cookies.json")
    with pytest.raises(ExplorationAdapterDenied) as exc_info:
        parse_isolated_storage_state(missing_path)
    assert exc_info.value.reason == "invalid_storage_state"
    assert "secret-user-dir" not in str(exc_info.value)

    empty_storage = tmp_path / "empty.json"
    empty_storage.write_text(json.dumps({"cookies": [], "origins": [{"origin": "https://fixture.test", "localStorage": []}]}), encoding="utf-8")
    with pytest.raises(ExplorationAdapterDenied, match="authenticated_storage_state_required"):
        parse_isolated_storage_state(str(empty_storage))
