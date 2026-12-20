from wscan.exploration_adapters import (
    AdapterEvent, exclusion_reason, merge_candidates, page_state_key, stop_reason,
)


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
