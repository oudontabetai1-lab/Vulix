from wscan.exploration_adapters import (
    AdapterEvent, HttpCrawlerAdapter, exclusion_reason, merge_candidates, page_state_key, stop_reason,
)
import httpx
import pytest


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
                                     permission=lambda _url, method: method == "GET", max_requests=5)
        events = await adapter.run(["https://example.test/a", "https://example.test/b"])
        assert calls == ["/a"]
        assert adapter.state.stopped_reason == "http_429"
        assert len(events) == 1 and events[0].status_code == 429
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
                                     permission=lambda _url, _method: True)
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
                                     permission=lambda _url, _method: True)
        events = await adapter.run([], state=state)
        assert calls == ["/b"]
        assert [event.url for event in events] == ["https://example.test/b"]
        assert "https://example.test/a" in state.visited
    finally:
        await client.aclose()
