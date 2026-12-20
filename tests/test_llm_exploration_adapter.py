import asyncio
import json
from types import SimpleNamespace

import pytest

from wscan.browser_session import require_capability
from wscan.llm_exploration_adapter import (
    ExplorationAdapterDenied,
    LLMExplorationAdapter,
    extract_http_links,
    parse_isolated_storage_state,
    resolve_redirect_target,
    validate_adapter_launch,
)
from wscan.permission_boundary import BoundaryBudget, PermissionBoundary
from wscan.runtime_scope_guard import ScopePolicy


def adapter_fixture(*, limit=10, max_steps=10, login_url="", max_redirect_hops=5):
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
        max_redirect_hops=max_redirect_hops,
    )
    adapter.browser_session.activate()
    return adapter, audit


class FakeRoute:
    """実 Playwright Route の手動 redirect ループ挙動を表すフェイク。"""

    def __init__(
        self,
        url="https://fixture.test/private",
        method="GET",
        status=200,
        body="",
        headers=None,
        response_headers=None,
        responses=None,
    ):
        self.request = SimpleNamespace(
            url=url,
            method=method,
            headers=headers or {},
            post_data=None,
            resource_type="document",
        )
        self._responses = dict(responses or {
            url: {"status": status, "headers": dict(response_headers or {}), "body": body},
        })
        self.fetched_urls: list[str] = []
        self.aborted = False
        self.fulfilled = False
        self.fulfilled_status = None

    @property
    def sent(self) -> int:
        return len(self.fetched_urls)

    async def abort(self):
        self.aborted = True

    async def fetch(self, **kwargs):
        assert kwargs.get("max_redirects") == 0
        target_url = kwargs.get("url") or self.request.url
        self.fetched_urls.append(target_url)
        spec = self._responses[target_url]
        body_text = spec.get("body", "")

        async def text():
            return body_text

        return SimpleNamespace(
            status=spec.get("status", 200),
            headers=dict(spec.get("headers") or {}),
            text=text,
        )

    async def fulfill(self, *, response):
        assert not (300 <= response.status < 400), "3xx must never be fulfilled directly"
        self.fulfilled = True
        self.fulfilled_status = response.status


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


def test_manual_redirect_in_scope_fetches_each_hop_and_fulfills_final_only():
    assert resolve_redirect_target("https://fixture.test/dir/start", "../final") == "https://fixture.test/final"
    adapter, audit = adapter_fixture(limit=5)
    route = FakeRoute(
        url="https://fixture.test/start",
        responses={
            "https://fixture.test/start": {
                "status": 302,
                "headers": {"Location": "/final"},
                "body": "",
            },
            "https://fixture.test/final": {
                "status": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<h1>Final</h1>",
            },
        },
    )
    asyncio.run(adapter._route(route))
    assert route.fetched_urls == ["https://fixture.test/start", "https://fixture.test/final"]
    assert route.fulfilled and route.fulfilled_status == 200
    assert not route.aborted
    assert adapter._final_document_url == "https://fixture.test/final"
    assert len(adapter.events) == 2
    assert adapter.boundary.budget.used_requests == 2


def test_manual_redirect_blocks_out_of_scope_before_fetching_target():
    adapter, audit = adapter_fixture(limit=5)
    route = FakeRoute(
        url="https://fixture.test/redir",
        responses={
            "https://fixture.test/redir": {
                "status": 302,
                "headers": {"Location": "https://outside.test/steal"},
            },
            "https://outside.test/steal": {"status": 200, "body": "stolen"},
        },
    )
    asyncio.run(adapter._route(route))
    assert route.fetched_urls == ["https://fixture.test/redir"]
    assert route.aborted and not route.fulfilled
    assert "out_of_scope" in str(audit)


def test_manual_redirect_enforces_budget_signout_login_expiry_and_hop_limit():
    # 1. リダイレクト途中で予算超過 -> 次 hop を取得せず abort
    adapter_budget, audit_budget = adapter_fixture(limit=1)
    route_budget = FakeRoute(
        url="https://fixture.test/start",
        responses={
            "https://fixture.test/start": {"status": 302, "headers": {"Location": "/next"}},
            "https://fixture.test/next": {"status": 200, "body": "ok"},
        },
    )
    asyncio.run(adapter_budget._route(route_budget))
    assert route_budget.fetched_urls == ["https://fixture.test/start"]
    assert route_budget.aborted and not route_budget.fulfilled
    assert "budget_exhausted" in str(audit_budget)

    # 2. サインアウト先へのリダイレクト -> 取得前に abort
    adapter_signout, audit_signout = adapter_fixture(limit=5)
    route_signout = FakeRoute(
        url="https://fixture.test/start",
        responses={
            "https://fixture.test/start": {"status": 302, "headers": {"Location": "/deauth"}},
            "https://fixture.test/deauth": {"status": 200, "body": "signed out"},
        },
    )
    asyncio.run(adapter_signout._route(route_signout))
    assert route_signout.fetched_urls == ["https://fixture.test/start"]
    assert route_signout.aborted and not route_signout.fulfilled
    assert "signout_url_forbidden" in str(audit_signout)

    # 3. ログイン画面へのリダイレクト -> 失効検知して handed_off + abort
    adapter_login, audit_login = adapter_fixture(limit=5, login_url="https://fixture.test/signin")
    login_html = '<form action="/signin" method="post"><input name="user"><input type="password" name="pw"></form>'
    route_login = FakeRoute(
        url="https://fixture.test/private",
        responses={
            "https://fixture.test/private": {"status": 302, "headers": {"Location": "/signin"}},
            "https://fixture.test/signin": {"status": 200, "body": login_html},
        },
    )
    asyncio.run(adapter_login._route(route_login))
    assert route_login.aborted and not route_login.fulfilled
    assert adapter_login.expired and adapter_login.browser_session.state == "handed_off"
    assert "session_expired" in str(audit_login)

    # 4. リダイレクト上限超過 -> abort して理由を記録
    adapter_loop, audit_loop = adapter_fixture(limit=10, max_redirect_hops=2)
    route_loop = FakeRoute(
        url="https://fixture.test/loop",
        responses={
            "https://fixture.test/loop": {"status": 302, "headers": {"Location": "/loop"}},
        },
    )
    asyncio.run(adapter_loop._route(route_loop))
    assert len(route_loop.fetched_urls) == 3  # hop 0, 1, 2
    assert route_loop.aborted and not route_loop.fulfilled
    assert "redirect_limit_exceeded" in str(audit_loop)

    # 5. Location 欠落の 302 -> abort して理由を記録
    adapter_noloc, audit_noloc = adapter_fixture(limit=5)
    route_noloc = FakeRoute(url="https://fixture.test/bad302", status=302, response_headers={})
    asyncio.run(adapter_noloc._route(route_noloc))
    assert route_noloc.aborted and not route_noloc.fulfilled
    assert "redirect_location_missing" in str(audit_noloc)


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


def test_extract_http_links_resolves_relative_filters_schemes_and_handles_malformed_html():
    html = (
        '<a href="/docs">Docs</a>'
        '<A HREF="../about?x=1&amp;y=2">About</A>'
        '<a href="/docs">Dup</a>'
        '<a href="javascript:alert(1)">JS</a>'
        '<a href="mailto:user@example.test">Mail</a>'
        '<a href="data:text/html,hi">Data</a>'
        '<a href="http://[::1">BrokenIPv6</a>'
        '<a href="https://fixture.test/ok">OK'
        '<div unclosed="attr'
    )
    links = extract_http_links(html, "https://fixture.test/dir/page")
    assert links == [
        "https://fixture.test/docs",
        "https://fixture.test/about?x=1&y=2",
        "https://fixture.test/ok",
    ]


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
