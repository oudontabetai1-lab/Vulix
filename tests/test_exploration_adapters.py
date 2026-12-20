from wscan.exploration_adapters import (
    AdapterEvent, HttpCrawlerAdapter, exclusion_reason, merge_candidates, page_state_key, stop_reason,
)
import httpx
import pytest
from wscan.permission_boundary import PermissionBoundary, BoundaryBudget
from wscan.runtime_scope_guard import ScopePolicy

def make_boundary(limit=20):
    return PermissionBoundary("exploration_only", feature_enabled=True,
        scope_policy=ScopePolicy(target_urls=("https://example.test",)),
        budget=BoundaryBudget(max_requests=limit))



def test_candidates_merge_provenance_without_merging_distinct_spa_states():
    rows = merge_candidates(
        [{"url": "https://EXAMPLE.test/a#top", "source": "sitemap", "observed": False},
         {"url": "https://example.test/a", "source": "browser", "observed": True, "state_key": "tab:one"}],
        [{"url": "https://example.test/a", "source": "api_spec", "state_key": "tab:one"}],
    )
    assert len(rows) == 2
    combined = next(row for row in rows if row.state_key == "tab:one")
    assert combined.provenance == ("api_spec", "browser")
    assert combined.observed is True
    assert next(row for row in rows if not row.state_key).provenance == ("sitemap",)


def test_exclusion_fails_closed_for_scope_method_and_mutations():
    assert exclusion_reason(explicitly_approved=False, in_scope=True, method="GET", operation="navigate") == "not_explicitly_approved"
    assert exclusion_reason(explicitly_approved=True, in_scope=False, method="GET", operation="navigate") == "out_of_scope"
    assert exclusion_reason(explicitly_approved=True, in_scope=True, method="POST", operation="fetch") == "unsafe_or_unknown_method"
    assert exclusion_reason(explicitly_approved=True, in_scope=True, method="GET", operation="click") == "unsafe_or_unknown_operation"
    assert not exclusion_reason(explicitly_approved=True, in_scope=True, method="GET", operation="navigate")


def test_stop_conditions_and_spa_state_identity_are_deterministic():
    assert stop_reason(status_code=429) == "http_429"
    assert stop_reason(failures=2, failure_limit=2) == "failure_limit"
    assert stop_reason(budget_remaining=0) == "budget_exhausted"
    assert stop_reason(cancelled=True) == "cancelled"
    assert page_state_key("https://example.test/app", {"tab": "a"}) == page_state_key("https://example.test/app", {"tab": "a"})
    assert page_state_key("https://example.test/app", {"tab": "a"}) != page_state_key("https://example.test/app", {"tab": "b"})
    assert AdapterEvent(kind="page", url="https://example.test").adapter == "http_crawler"


@pytest.mark.asyncio
async def test_http_adapter_audits_denial_and_stops_on_429_without_followup():
    calls = []
    async def handler(request):
        calls.append(request.url.path)
        return httpx.Response(429)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        adapter = HttpCrawlerAdapter(client=client, approved=True, in_scope=lambda _: True,
                                     permission=lambda _url, method: method == "GET", boundary=make_boundary(5))
        events = await adapter.run(["https://example.test/a", "https://example.test/b"])
        assert calls == ["/a"]
        assert adapter.state.stopped_reason == "http_429"
        assert events[0].status_code == 429
        assert any(e.kind == "unobserved" and e.url.endswith("/b") for e in events)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_http_adapter_never_sends_when_scope_denies():
    calls = []
    async def handler(request):
        calls.append(request.url)
        return httpx.Response(200)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        adapter = HttpCrawlerAdapter(client=client, approved=True, in_scope=lambda _: False,
                                     permission=lambda _url, _method: True, boundary=make_boundary())
        events = await adapter.run(["https://example.test/private"])
        assert not calls
        assert events[0].error == "out_of_scope"
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_http_adapter_resumes_pending_without_resending_visited_urls():
    calls = []
    async def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200)
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        saved = {"pending": ["https://example.test/b"], "visited": ["https://example.test/a"],
                 "stopped_reason": "http_429", "failures": 0}
        state = __import__("wscan.exploration_adapters", fromlist=["CrawlState"]).CrawlState.restore(saved)
        adapter = HttpCrawlerAdapter(client=client, approved=True, in_scope=lambda _: True,
                                     permission=lambda _url, _method: True, boundary=make_boundary())
        events = await adapter.run([], state=state)
        assert calls == ["/b"]
        assert [event.url for event in events] == ["https://example.test/b"]
        assert "https://example.test/a" in state.visited
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_boundary_required_denial_does_not_spend_budget_and_exhaustion_preserves_pending():
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        options = dict(client=client, approved=True, in_scope=lambda _: True, permission=lambda *args: True)
        missing = HttpCrawlerAdapter(**options)
        assert (await missing.run(["https://example.test/a"]))[0].kind == "excluded"
        boundary = make_boundary(1)
        denied = HttpCrawlerAdapter(**{**options, "approved": False}, boundary=boundary)
        await denied.run(["https://example.test/a"])
        assert boundary.budget.used_requests == 0
        adapter = HttpCrawlerAdapter(**options, boundary=boundary)
        await adapter.run(["https://example.test/a", "https://example.test/b"])
        assert adapter.state.stopped_reason == "budget_exhausted"
        assert adapter.state.pending == ["https://example.test/b"]
        assert adapter.state.visited == {"https://example.test/a"}
        assert boundary.budget.running_workers == 0


@pytest.mark.asyncio
async def test_cancellation_preserves_inflight_and_releases_worker():
    import asyncio
    async def handler(request):
        raise asyncio.CancelledError
    boundary = make_boundary()
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, in_scope=lambda _: True,
            permission=lambda *args: True, boundary=boundary)
        with pytest.raises(asyncio.CancelledError):
            await adapter.run(["https://example.test/a"])
        assert adapter.state.stopped_reason == "cancelled"
        assert adapter.state.pending == ["https://example.test/a"]
        assert not adapter.state.visited
        assert boundary.budget.running_workers == 0


def test_discovery_sources_unexplored_and_provenance():
    from wscan.exploration_adapters import discover_candidates
    rows = discover_candidates(
        pages=[{"url": "https://example.test/", "body": '<a href="/a">a</a>'}],
        sitemaps=[{"url": "https://example.test/sitemap.xml", "body": '<urlset><url><loc>https://example.test/b</loc></url></urlset>'}],
        api_specs=[{"url": "https://example.test/spec", "spec": {"paths": {"/c": {"get": {}}}}}],
        registered=[{"url": "https://example.test/a", "source": "registered"}],
        observed=[{"url": "https://example.test/b"}])
    assert {r.url for r in rows} == {"https://example.test/a", "https://example.test/c"}
    assert rows[0].provenance == ("page_link", "registered")


def test_apply_events_preserves_observation_and_distinguishes_denials():
    from wscan.exploration_adapters import apply_adapter_events
    from wscan.exploration_planner import ExplorationWorkItem
    item = ExplorationWorkItem("one", "https://example.test/a", "browser_crawler", 1, "", "")
    events = [AdapterEvent("page", item.target, adapter="browser_crawler", state_key="tab1"),
              AdapterEvent("excluded", item.target, adapter="browser_crawler", error="permission_denied")]
    assert apply_adapter_events([item], events, budget_remaining=0)[0].status == "complete"
    assert apply_adapter_events([item], events[1:], budget_remaining=1)[0].status == "incomplete"
    assert apply_adapter_events([item], [AdapterEvent("excluded", item.target, adapter="browser_crawler", error="out_of_scope")], budget_remaining=1)[0].status == "blocked"


def test_state_and_event_redaction_and_distinct_envelopes():
    from wscan.exploration_adapters import CrawlState
    from wscan.passive_observation import build_observation_envelope
    import json
    secret_url = "https://alice:private@example.test/a?token=private"
    assert "private" not in json.dumps(CrawlState(pending=[secret_url]).checkpoint())
    assert "private" not in AdapterEvent("failed", secret_url, error=secret_url).error
    raw = dict(source="browser", url="https://example.test/app", timestamp=1, event_kind="browser_action")
    a = build_observation_envelope({**raw, "state_key": "tab1"})
    b = build_observation_envelope({**raw, "state_key": "tab2"})
    assert a["dedup_key"] != b["dedup_key"]


def test_envelope_state_key_is_part_of_dedup_and_metadata_is_redacted():
    from wscan.passive_observation import build_observation_envelope
    raw = dict(source="browser", url="https://example.test/app", timestamp=1,
               event_kind="browser_action", exploration_method="browser_crawler")
    a = build_observation_envelope({**raw, "state_key": "tab1"})
    b = build_observation_envelope({**raw, "state_key": "tab2"})
    assert a["dedup_key"] != b["dedup_key"]
    secret = "Bearer fixture_private_token_123456"
    c = build_observation_envelope({**raw, "evidence_provenance": secret})
    assert "fixture_private_token" not in c["evidence_provenance"]


@pytest.mark.asyncio
async def test_denial_precedes_budget_and_empty_budget_never_visits():
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200))) as client:
        boundary = make_boundary(1)
        adapter = HttpCrawlerAdapter(client=client, approved=False, boundary=boundary,
            in_scope=lambda _: True, permission=lambda *args: True)
        await adapter.run(["https://example.test/a"])
        assert boundary.budget.used_requests == 0
        boundary.budget.consume_request()
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=boundary,
            in_scope=lambda _: True, permission=lambda *args: True)
        await adapter.run(["https://example.test/a", "https://example.test/b"])
        assert adapter.state.stopped_reason == "budget_exhausted"
        assert not adapter.state.visited
        assert len(adapter.state.pending) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [429, 500])
async def test_browser_false_navigation_preserves_url_and_stops(status):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from wscan.exploration_adapters import BrowserCrawlerAdapter
    from wscan.browser_session import BrowserSession
    boundary = make_boundary()
    session = BrowserSession(state="active", permission_boundary=boundary)
    browser = SimpleNamespace(browser_session=session, navigate=AsyncMock(return_value=False),
                              last_navigation_status=status)
    adapter = BrowserCrawlerAdapter(browser=browser, approved=True, boundary=boundary,
        selected_session_id=session.session_id, authenticated=True,
        in_scope=lambda _: True, permission=lambda *args: True, failure_limit=1)
    adapter._prepare = AsyncMock()
    adapter._finish = AsyncMock()
    await adapter.run(["https://example.test/a", "https://example.test/b"])
    assert len(adapter.state.pending) == 2
    assert not adapter.state.visited
    assert adapter.state.stopped_reason == ("http_429" if status == 429 else "failure_limit")
    assert boundary.budget.running_workers == 0


@pytest.mark.asyncio
async def test_selected_session_is_exclusive_and_manual_observation_is_not_replayed():
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from wscan.exploration_adapters import BrowserCrawlerAdapter
    from wscan.browser_session import BrowserSession
    boundary = make_boundary()
    session = BrowserSession(state="active", permission_boundary=boundary, operation_owner="human", active_action_id="inflight")
    adapter = BrowserCrawlerAdapter(browser=SimpleNamespace(browser_session=session), approved=True,
        boundary=boundary, selected_session_id=session.session_id, authenticated=True,
        in_scope=lambda _: True, permission=lambda *args: True)
    adapter._prepare = AsyncMock()
    await adapter.run(["https://example.test/a"])
    assert session.operation_owner == "human" and session.active_action_id == "inflight"
    adapter._prepare.assert_not_called()
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("replayed"))) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=boundary,
            in_scope=lambda _: True, permission=lambda *args: True)
        await adapter.run(["https://example.test/a"], observed=[{"url": "https://example.test/a", "observed": True}])
        assert not adapter.state.pending


@pytest.mark.asyncio
async def test_browser_cancellation_retains_inflight_and_clears_owned_action():
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from wscan.exploration_adapters import BrowserCrawlerAdapter
    from wscan.browser_session import BrowserSession
    boundary = make_boundary()
    session = BrowserSession(state="active", permission_boundary=boundary)
    browser = SimpleNamespace(browser_session=session, navigate=AsyncMock(side_effect=asyncio.CancelledError))
    adapter = BrowserCrawlerAdapter(browser=browser, approved=True, boundary=boundary,
        in_scope=lambda _: True, permission=lambda *args: True)
    adapter.selected_session_id, adapter.authenticated = session.session_id, True
    adapter._prepare = AsyncMock()
    adapter._finish = AsyncMock()
    with pytest.raises(asyncio.CancelledError):
        await adapter.run(["https://example.test/a"])
    assert adapter.state.stopped_reason == "cancelled"
    assert adapter.state.pending == ["https://example.test/a"]
    assert session.operation_owner == "" and session.active_action_id == ""
    assert boundary.budget.running_workers == 0


def test_enrichment_retains_all_provenance():
    from wscan.passive_observation import PassiveObservationPipeline
    a = dict(source="browser", session_id="one", actor="scanner", exploration_method="browser_crawler")
    b = dict(source="browser", session_id="one", actor="human", exploration_method="manual")
    merged = PassiveObservationPipeline._merge_enrichment(a, b)
    assert {row["actor"] for row in merged["provenance"]} == {"scanner", "human"}


@pytest.mark.asyncio
async def test_shared_request_pacing_reserves_slots_without_consuming_budget(monkeypatch):
    from unittest.mock import AsyncMock
    import wscan.permission_boundary as module
    monkeypatch.setattr(module.time, "monotonic", lambda: 100)
    sleep = AsyncMock()
    monkeypatch.setattr(module.asyncio, "sleep", sleep)
    budget = BoundaryBudget(request_interval=0.25)
    await budget.pace_request()
    await budget.pace_request()
    await budget.pace_request()
    assert [call.args[0] for call in sleep.await_args_list] == [0.25, 0.5]
    assert budget.used_requests == 0


@pytest.mark.asyncio
async def test_manual_pipeline_observation_skips_send_automatically():
    from wscan.passive_observation import PassiveObservationPipeline, ObservationConfig
    pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
        "enabled": True, "target_urls": ["https://example.test"], "sources": ["manual_browser"]}))
    pipeline.process_one({"source": "manual_browser", "event_kind": "browser_action",
        "url": "https://example.test/a", "status": 200})
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: pytest.fail("replayed"))) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=make_boundary(),
            in_scope=lambda _: True, permission=lambda *args: True, pipeline=pipeline)
        await adapter.run(["https://example.test/a"])
        assert adapter.state.visited == {"https://example.test/a"}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind,method,status,observed", [
    ("navigation", "GET", None, True),
    ("http_exchange", "GET", None, True),
    ("http_exchange", "GET", 200, True),
    ("http_exchange", "GET", 500, False),
    ("http_exchange", "POST", 200, False),
    ("browser_action", "GET", 200, True),
    ("browser_action", "GET", None, False),
])
async def test_real_manual_events_do_not_replay(kind, method, status, observed):
    from wscan.passive_observation import PassiveObservationPipeline, ObservationConfig, from_manual_crawl_event
    pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
        "enabled": True, "target_urls": ["https://example.test"], "sources": ["manual_browser"]}))
    pipeline.process_one(from_manual_crawl_event(event_kind=kind, url="https://example.test/a",
        method=method, status=status, action_type="click" if kind == "browser_action" else ""))
    calls = []
    async def handler(request):
        calls.append(request.url.path)
        return httpx.Response(200)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=make_boundary(),
            in_scope=lambda _: True, permission=lambda *args: True, pipeline=pipeline)
        await adapter.run(["https://example.test/a"])
    assert calls == ([] if observed else ["/a"])


@pytest.mark.asyncio
async def test_manual_skip_paginates_past_500_envelopes():
    from wscan.passive_observation import PassiveObservationPipeline, ObservationConfig, from_manual_crawl_event
    pipeline = PassiveObservationPipeline(ObservationConfig.from_mapping({
        "enabled": True, "target_urls": ["https://example.test"], "sources": ["manual_browser"]}))
    for index in range(501):
        pipeline.process_one(from_manual_crawl_event(event_kind="navigation",
            url=f"https://example.test/page/{index}"))
    calls = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(200))) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=make_boundary(),
            in_scope=lambda _: True, permission=lambda *args: True, pipeline=pipeline)
        await adapter.run(["https://example.test/page/500"])
    assert calls == []


@pytest.mark.asyncio
async def test_excluded_links_stay_excluded_after_discovery_and_restore():
    from wscan.exploration_adapters import CrawlState
    calls = []
    async def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/redir":
            return httpx.Response(302, headers={"location": "https://elsewhere.test/"})
        return httpx.Response(200, text='<a href="/redir">excluded</a>')
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=make_boundary(),
            in_scope=lambda u: u.startswith("https://example.test/"), permission=lambda *args: True)
        await adapter.run(["https://example.test/redir", "https://example.test/page"])
        assert calls == ["/redir", "/page"]
        restored = CrawlState.restore(adapter.state.checkpoint())
        assert restored.excluded == {"https://example.test/redir"}
        await adapter.run(["https://example.test/redir"], state=restored)
        assert calls == ["/redir", "/page"]


@pytest.mark.asyncio
async def test_redacted_word_is_a_valid_url_but_placeholders_are_denied():
    calls = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: calls.append(r.url.path) or httpx.Response(200))) as client:
        adapter = HttpCrawlerAdapter(client=client, approved=True, boundary=make_boundary(),
            in_scope=lambda _: True, permission=lambda *args: True)
        await adapter.run(["https://example.test/redacted-report", "https://example.test/<redacted>",
                           "https://example.test/%3Credacted%3E"])
    assert calls == ["/redacted-report"]
