from wscan.llm_jobs import BoundedJobQueue
from wscan.page_analysis import (
    PageAnalysisStore,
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
