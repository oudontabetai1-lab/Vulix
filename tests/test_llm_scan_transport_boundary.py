"""Selected LLM transport stays separate from scan target transport."""
import pytest
from wscan.llm_profiles import resolve_request_connection, RequestConnectionError


@pytest.mark.parametrize('target_tls', [False, True])
@pytest.mark.parametrize('llm_tls', [False, True])
@pytest.mark.parametrize('mode', ['scan', 'agent', 'hybrid'])
def test_only_scan_target_transport_is_exempt(target_tls, llm_tls, mode):
    saved = {'connections': [dict(id='demo', name='Demo', provider='openai_compatible',
             base_url='http://127.0.0.1:19889', model='dummy', tls_verify=llm_tls,
             auth={'type':'none'}, allow_private=True, revision=1)]}
    body = dict(llm_connection='demo', tls_verify=target_tls, headers={'X-Target':'target-value'},
                auth_user='dummy-user', auth_pass='dummy-pass', bearer='dummy-bearer',
                cookies='dummy-cookie', login_url='http://127.0.0.1:19888/login')
    result = resolve_request_connection(body, saved_raw=saved, environ={}, mode=mode, scan_request=True)
    assert result.saved_connection.tls_verify is llm_tls
    assert 'target-value' not in repr(result.saved_connection)
    with pytest.raises(RequestConnectionError):
        resolve_request_connection(body, saved_raw=saved, environ={}, mode=mode)
    for key, value in [('auth', {'type':'none'}), ('api_key','dummy'), ('allow',['GET /models']),
                       ('allow_private', True), ('provider','claude'), ('base_url','http://127.0.0.1:19888'),
                       ('send_policy','external_explicit'), ('allowed_llm_endpoints',['http://127.0.0.1:19888'])]:
        with pytest.raises(RequestConnectionError):
            resolve_request_connection({**body, key:value}, saved_raw=saved, environ={}, mode=mode, scan_request=True)


def test_probe_adapters_keep_transport_overrides_forbidden(tmp_path, monkeypatch):
    import json
    from fastapi.testclient import TestClient
    from wscan import monitor as monitor_mod
    monkeypatch.setattr(monitor_mod, 'OUTPUT_BASE', tmp_path)
    server = monitor_mod.MonitorServer(port=0)
    server.server_configured = {}
    (tmp_path / 'wscan_settings.json').write_text(json.dumps({'llm': {'connections': [dict(
        id='demo', name='Demo', provider='openai_compatible', base_url='http://127.0.0.1:19889',
        model='dummy', auth={'type':'none'}, allow_private=True, revision=1)]}}))
    with TestClient(server.app) as client:
        for operation in ('test', 'models'):
            for transport in ({'tls_verify':True}, {'tls_verify':False}, {'headers':{'X-Target':'dummy'}}):
                response = client.post('/api/v1/settings/llm/' + operation, json={'llm_connection':'demo', **transport})
                assert response.status_code == 400, response.text
