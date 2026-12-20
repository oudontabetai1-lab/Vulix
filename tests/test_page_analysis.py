import asyncio
import json

import pytest

from wscan.llm_jobs import BoundedJobQueue
from wscan.page_analysis import (
    PageAnalysisStore,
    analyze_with_llm,
    build_analysis,
    enqueue_analysis,
    extract_page_facts,
    input_hash,
    save_analysis,
)


def _observation(title="Account", body=True):
    return {
        "capture_id": "capture-fixture-1",
        "http": {
            "url": "https://example.test/account?access_token=secret",
            "method": "GET",
            "input_points": {"search": {"name": "search"}},
            "dom_preview": (
                f'<title>{title}</title><form action="/api/profile" method="post">'
                '<input name="email"><button aria-label="Save"></button></form>'
                '<a href="/help">Help</a><a href="/api/v1/profile">API</a>'
            ) if body else None,
            "dom_truncated": False,
        },
    }


def test_extracts_linked_observed_facts_and_marks_omission():
    facts = extract_page_facts(_observation())
    assert facts["purpose"] == "Observed page: Account"
    assert facts["evidence_refs"] == ["capture-fixture-1"]
    assert facts["api_links"] == ["https://example.test/api/profile", "https://example.test/api/v1/profile"]
    assert facts["ui_elements"][0]["name"] == "email"
    assert "secret" not in facts["url"]
    omitted = extract_page_facts(_observation(body=False))
    assert "dom_or_body_incomplete" in omitted["missing_information"]


def test_fake_llm_hypothesis_cannot_change_deterministic_facts():
    observation = _observation()
    before = build_analysis([observation], subject_id="page").deterministic
    result = build_analysis([observation], subject_id="page", llm_hypotheses=["This is an admin page"], llm_status="ok")
    assert result.deterministic == before
    assert result.llm_hypotheses == [{"text": "This is an admin page", "origin": "unconfirmed"}]


def test_reanalysis_hash_dedupe_and_stale_response(tmp_path):
    first = _observation()
    store = PageAnalysisStore(tmp_path / "analysis.json")
    queue = BoundedJobQueue(4)
    one = enqueue_analysis(queue, "page", [first])
    duplicate = enqueue_analysis(queue, "page", [first])
    assert one.accepted and duplicate.deduplicated
    saved1 = save_analysis(store, [first], subject_id="page")
    changed = _observation(title="Updated account")
    assert input_hash([first]) != input_hash([changed])
    saved2 = save_analysis(store, [changed], subject_id="page", llm_hypotheses=["old guess"], llm_status="ok", response_input_hash=saved1.input_hash)
    assert saved2.version == saved1.version + 1
    assert saved2.stale is True
    assert saved2.llm_status == "stale_response"
    assert saved2.llm_hypotheses == []
    assert store.load()["page"]["version"] == 2


def test_hash_tracks_recorded_dom_changes_beyond_extracted_title():
    first = _observation()
    second = _observation()
    second["http"]["dom_preview"] += '<button id="dangerous-action">Deploy</button>'
    assert input_hash([first]) != input_hash([second])


@pytest.mark.parametrize(
    ("completion_status", "expected_status"),
    [
        ("empty", "llm_empty"),
        ("transient", "llm_transient"),
        ("unavailable", "llm_unavailable"),
        ("permanent", "llm_permanent"),
        ("blocked", "llm_blocked"),
    ],
)
def test_completion_failures_remain_visible_and_keep_deterministic_facts(monkeypatch, completion_status, expected_status):
    from wscan import llm_client

    async def fake_complete_text(*args, **kwargs):
        return None, completion_status

    monkeypatch.setattr(llm_client, "complete_text", fake_complete_text)
    observation = _observation()
    result = asyncio.run(analyze_with_llm(object(), [observation], subject_id="page"))
    assert result.llm_status == expected_status
    assert result.deterministic["pages"][0]["purpose"] == "Observed page: Account"
    assert result.llm_hypotheses == []


@pytest.mark.parametrize("response", ["not json", '{"hypothesis": "wrong"}', "null", "42"])
def test_invalid_or_non_array_llm_json_is_discarded(monkeypatch, response):
    from wscan import llm_client

    async def fake_complete_text(*args, **kwargs):
        return response, "ok"

    monkeypatch.setattr(llm_client, "complete_text", fake_complete_text)
    result = asyncio.run(analyze_with_llm(object(), [_observation()], subject_id="page"))
    assert result.llm_status == "llm_invalid_response"
    assert result.llm_hypotheses == []
    assert result.deterministic["pages"][0]["purpose"] == "Observed page: Account"


def test_fake_llm_prompt_is_untrusted_bounded_and_redacted_for_prompt_and_store(monkeypatch, tmp_path):
    from wscan import llm_client

    seen = {}
    async def fake_complete_text(_pg, prompt, **kwargs):
        seen["prompt"] = prompt
        seen["kwargs"] = kwargs
        return '["Contradiction: this is an admin page"]', "ok"

    monkeypatch.setattr(llm_client, "complete_text", fake_complete_text)
    observation = _observation()
    observation["http"]["url"] = (
        "https://example.test/account?cookie=fixture-cookie&authorization=fixture-auth"
        "&access_token=fixture-token"
    )
    observation["http"]["auth_state"] = {
        "authenticated": True,
        "Cookie": "fixture-cookie",
        "Authorization": "fixture-auth",
        "token": "fixture-token",
    }
    observation["http"]["dom_preview"] = '<title>Account</title>' + ("<p>content</p>" * 7000)
    result = asyncio.run(analyze_with_llm(object(), [observation], subject_id="page"))
    assert result.llm_status == "ok"
    assert result.llm_hypotheses[0]["origin"] == "unconfirmed"
    assert result.deterministic["pages"][0]["purpose"] == "Observed page: Account"
    assert "dom_or_body_incomplete" in result.deterministic["pages"][0]["missing_information"]
    assert len(seen["prompt"]) <= 12000 + 1000
    assert 'trust_class="untrusted"' in seen["prompt"]
    assert "fixture-cookie" not in seen["prompt"]
    assert "fixture-auth" not in seen["prompt"]
    assert "fixture-token" not in seen["prompt"]
    assert seen["kwargs"]["caller"] == "page_analysis"
    store = PageAnalysisStore(tmp_path / "analysis.json")
    save_analysis(store, [observation], subject_id="page", llm_hypotheses=["safe guess"])
    saved_text = (tmp_path / "analysis.json").read_text(encoding="utf-8")
    assert all(value not in saved_text for value in ("fixture-cookie", "fixture-auth", "fixture-token"))


def test_empty_input_and_full_queue_are_explicit():
    empty = build_analysis([], subject_id="empty")
    assert empty.deterministic == {"pages": [], "evidence_refs": []}
    queue = BoundedJobQueue(1)
    assert enqueue_analysis(queue, "first", [_observation()]).accepted
    full = enqueue_analysis(queue, "second", [_observation(title="Other")])
    assert full.accepted is False
    assert full.reason == "capacity_exceeded"
