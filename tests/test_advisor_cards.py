from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import pytest

from wscan.advisor_cards import (CardJournal, classify_candidate, fresh, generate_cards,
                                submit_advice, transition_card, validate_advice)
from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value

NOW = datetime.now(timezone.utc)


def observation():
    return {'scan_id': 'fixture', 'timestamp': NOW.isoformat(), 'probe_attempts': [{'attempt_id': 'capture-1', 'check': 'xss'}], 'findings': [
        {'id': 'f1', 'check_type': 'xss', 'url': 'https://fixture.test/', 'source': 'agent',
         'verification_state': 'assumed', 'evidence_refs': ['capture-1']}]}


def card():
    return next(c for c in generate_cards(observation(), now=NOW)['cards'] if c['kind'] == 'finding_review')


@pytest.mark.parametrize('refs,is_fresh,completion,excluded,missing,expected', [
    ([], True, '', False, False, 'question'),
    (['e'], False, 'COMPLETE', False, False, 'held'),
    (['e'], True, 'COMPLETE', False, False, 'completed'),
    (['e'], True, '', True, False, 'out_of_scope'),
    (['e'], True, '', False, True, 'question'),
    (['e'], True, 'PARTIAL', False, False, 'indeterminate'),
    (['e'], True, '', False, False, 'candidate'),
])
def test_classification(refs, is_fresh, completion, excluded, missing, expected):
    assert classify_candidate(evidence_refs=refs, is_fresh=is_fresh, completion=completion,
                              excluded=excluded, prerequisites_missing=missing)[0] == expected


def test_freshness_and_missing_evidence():
    assert not fresh(None, NOW)
    assert not fresh((NOW + timedelta(seconds=2)).isoformat(), NOW)
    assert not fresh((NOW - timedelta(days=2)).isoformat(), NOW)
    data = observation()
    data['findings'][0]['evidence_refs'] = []
    assert generate_cards(data, now=NOW)['cards'][0]['classification'] == 'question'


def test_no_confirmation_and_dedup():
    data = observation()
    original = deepcopy(data)
    data['findings'] *= 2
    cards = generate_cards(data, now=NOW)['cards']
    assert len(cards) == len({c['dedup_key'] for c in cards})
    c = next(c for c in cards if c['kind'] == 'finding_review')
    assert not c['review']['oracle_confirmed']
    updated = transition_card(c, 'adopt', actor='reviewer', reason='reviewed', timestamp=NOW.isoformat())
    assert not updated['review']['oracle_confirmed']
    assert updated['review_status'] == 'accepted'
    assert original['findings'][0]['verification_state'] == 'assumed'
    assert not c['history']
    assert c['scanner_settings_ref'] == '#/setup'


def test_output_allowlist():
    c = card()
    assert validate_advice({'evidence_refs': ['capture-1'], 'notes': ['counterevidence']}, c)
    for output in [
        {'evidence_refs': [], 'notes': ['scope']},
        {'evidence_refs': ['invented'], 'notes': ['scope']},
        {'evidence_refs': ['capture-1'], 'notes': ['curl https://fixture.test']},
        {'evidence_refs': ['capture-1'], 'notes': [], 'payload': 'anything'},
        {'evidence_refs': ['capture-1'], 'notes': ['confirmed']},
    ]:
        with pytest.raises(ValueError):
            validate_advice(output, c)


def test_journal_append_only_and_version(tmp_path):
    c = card()
    store = CardJournal(tmp_path / 'reviews.jsonl')
    for action in ('adopt', 'hold', 'reject', 'reanalyze'):
        c = transition_card(c, action, actor='reviewer', reason='test', timestamp=NOW.isoformat())
        store.append({'card_id': c['id'], 'event': c['history'][-1]})
    assert len(store.read()) == 4
    assert len(store.project(card())['history']) == 4
    changed = card(); changed['version'] = 'changed'
    assert store.project(changed)['review_status'] == 'open'
    with pytest.raises(ValueError):
        transition_card(c, 'confirm', actor='reviewer', reason='test', timestamp=NOW.isoformat())


def test_api_review_and_persistence(tmp_path, monkeypatch):
    directory = tmp_path / 'fixture'; directory.mkdir()
    server = MonitorServer(port=0, auth_token='fixture-token')
    monkeypatch.setattr(server, '_resolve_observation_data', lambda *a, **k: (observation(), 200))
    monkeypatch.setattr(server, '_scan_dir', lambda *a: directory)
    with TestClient(server.app) as client:
        path = '/api/v1/scans/fixture/advisor-cards'
        assert client.get(path).status_code == 401
        client.cookies.set(SESSION_COOKIE, _session_value('fixture-token'))
        c = next(c for c in client.get(path).json()['cards'] if c['kind'] == 'finding_review')
        url = path + '/' + c['id'] + '/review'
        body = {'version': c['version'], 'action': 'adopt', 'actor': 'reviewer', 'reason': 'test'}
        assert client.post(url, json={**body, 'version': 'old'}).status_code == 409
        assert client.post(url, json={**body, 'actor': ''}).status_code == 422
        assert client.post(url, json=body).json()['review_status'] == 'accepted'
        res = client.post(url, json={**body, 'action': 'reanalyze'}).json()
        assert res['llm_reason'] == 'provider_unavailable'
        persisted = next(item for item in client.get(path).json()['cards'] if item['id'] == c['id'])
        assert persisted['history']
        assert not persisted['review']['oracle_confirmed']


def test_fake_llm_and_budget(tmp_path):
    import asyncio
    from wscan.llm_runtime import LLMAnalysisRuntime, LLMRuntimeConfig
    from tests.test_llm_runtime import _make_pg

    pg = _make_pg(tmp_path)
    called = []

    async def complete(*args, **kwargs):
        called.append(True)
        return json.dumps({'evidence_refs': ['capture-1'], 'notes': ['counterevidence']}), 'ok'

    async def scenario():
        runtime = LLMAnalysisRuntime(pg, complete_fn=complete)
        c = card()
        results = []
        first = submit_advice(runtime, c, results.append)
        duplicate = submit_advice(runtime, c, results.append)
        assert duplicate.deduplicated
        await runtime.drain(timeout=3)
        record = runtime.get_job_result(first.job_id)
        assert record.status == 'succeeded'
        assert validate_advice(record.analysis, c)
        assert called == [True]
        budget = LLMAnalysisRuntime(pg, config=LLMRuntimeConfig(max_total_tokens=1), complete_fn=complete)
        deferred = submit_advice(budget, c)
        await budget.drain(timeout=3)
        assert deferred.state in {'deferred', 'omitted'} or budget.get_job_result(deferred.job_id).status != 'succeeded'
        assert called == [True]
    asyncio.run(scenario())


def test_real_observation_resolution_and_scan_level_coverage():
    data = observation()
    data['findings'][0]['evidence_refs'] = ['invented']
    assert next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')['classification'] == 'question'
    data = observation()
    data['coverage'] = {'check_coverage': {'selected': ['xss']},
                        'evidence_completion': {'checks': {'xss': {'status': 'COMPLETE'}}}}
    c = next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')
    assert c['classification'] == 'completed'
    assert c['inspection_status'] == 'scan_check_complete_target_unknown'
    assert not c['review']['oracle_confirmed']
    data['timestamp'] = (NOW - timedelta(days=2)).isoformat()
    c = next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')
    assert c['classification'] == 'held'
    with pytest.raises(ValueError):
        transition_card(c, 'adopt', actor='r', reason='test', timestamp=NOW.isoformat())


def test_persisted_loader_reads_coverage_and_scan_date(tmp_path):
    from wscan.knowledge_task_views import load_scan_observation_data
    data = observation()
    data['scan_date'] = data.pop('timestamp')
    data['coverage'] = {'check_coverage': {'selected': ['xss']}}
    (tmp_path / 'evidence.json').write_text(json.dumps(data))
    loaded = load_scan_observation_data(tmp_path)
    assert loaded['timestamp'] == NOW.isoformat()
    assert loaded['coverage'] == data['coverage']


def test_observability_degradation_prevents_completion_claim():
    data = observation()
    data['observability'] = {'total': 1, 'by_category': {'transport_error': 1}}
    c = next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')
    assert c['classification'] == 'indeterminate'
    assert c['reason'] == 'observability_degraded'


def test_api_fake_llm_cannot_promote_or_emit_payload(tmp_path, monkeypatch):
    from wscan.llm_runtime import LLMAnalysisRuntime
    from tests.test_llm_runtime import _make_pg
    directory = tmp_path / 'fixture'; directory.mkdir()
    pg = _make_pg(tmp_path / 'pg')

    async def complete(*a, **k):
        return json.dumps({'evidence_refs': ['capture-1'], 'notes': ['run a reproduction command']}), 'ok'

    server = MonitorServer(port=0, auth_token='fixture-token')
    runtime = LLMAnalysisRuntime(pg, complete_fn=complete)
    server.advisor_runtime = runtime
    server._advisor_owned_runtime = runtime
    monkeypatch.setattr(server, '_resolve_observation_data', lambda *a, **k: (observation(), 200))
    monkeypatch.setattr(server, '_scan_dir', lambda *a: directory)
    with TestClient(server.app) as client:
        client.cookies.set(SESSION_COOKIE, _session_value('fixture-token'))
        path = '/api/v1/scans/fixture/advisor-cards'
        c = next(c for c in client.get(path).json()['cards'] if c['kind'] == 'finding_review')
        response = client.post(path + '/' + c['id'] + '/review', json={
            'action': 'reanalyze', 'version': c['version'], 'actor': 'reviewer', 'reason': 'test'})
        assert response.status_code == 200
        async def drain():
            await runtime.drain(timeout=3)
        client.portal.call(drain)
        persisted = next(c for c in client.get(path).json()['cards'] if c['kind'] == 'finding_review')
        assert persisted['llm_reason'] == 'unsafe_advice'
        assert persisted.get('notes') == []
        assert not persisted['review']['oracle_confirmed']
        assert 'run a reproduction command' not in json.dumps(persisted)


def test_legacy_finding_uses_existing_oracle_without_an_id():
    data = observation()
    del data['findings'][0]['id']
    data['findings'][0].update(source='scanner', verification_state='reproduced', verified=True)
    c = next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')
    assert c['review']['oracle_confirmed']


def test_old_supporting_observation_is_not_refreshed_by_new_scan_date():
    data = observation()
    data['probe_attempts'][0]['timestamp'] = (NOW - timedelta(days=2)).isoformat()
    c = next(c for c in generate_cards(data, now=NOW)['cards'] if c['kind'] == 'finding_review')
    assert c['classification'] == 'held'
