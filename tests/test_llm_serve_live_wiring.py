"""Compare dashboard payloads through real HTTP serve and engine constructors."""
import json
import re
import time
from pathlib import Path

import pytest
import yaml
from tests.ui_harness import UIHarness, REPO_ROOT


def runner(tmp_path, config, environ=None):
    entry = tmp_path / 'runner'
    entry.mkdir()
    yaml_path = tmp_path / 'settings.yaml'
    if config is not None:
        yaml_path.write_text(json.dumps(config))
    capture = tmp_path / 'captured.jsonl'
    (entry / 'main.py').write_text(
        f'import sys\nsys.path.insert(0, {str(REPO_ROOT)!r})\n'
        f'import os\nos.environ.update({environ or {}!r})\nfrom tests.llm_serve_probe import run\nrun({str(yaml_path)!r}, {str(capture)!r})\n')
    return UIHarness(repo_root=entry, seed_fixtures=False), capture


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def submit(page, config, capture, count):
    response = page.request.post(page.url.split('/app')[0] + '/api/v1/scan', data={'config': config})
    assert response.status == 200, response.text()
    deadline = time.monotonic() + 12
    while len(rows(capture)) < count and time.monotonic() < deadline:
        page.wait_for_timeout(50)
    assert len(rows(capture)) == count
    page.wait_for_timeout(250)


SHIPPED = yaml.safe_load((REPO_ROOT / 'config' / 'wscan.yaml').read_text(encoding='utf-8'))


@pytest.mark.parametrize('configured', [False, True, 'shipped'])
@pytest.mark.parametrize('environment', [False, True])
def test_legacy_payloads_match_screen_without_assignments(tmp_path, configured, environment):
    config = {'llm': {'provider': 'none', 'openai_model': 'dummy-model', 'send_policy': 'disabled'}} if configured else None
    if configured == 'shipped':
        config = SHIPPED
    harness, capture = runner(tmp_path, config, {'WSCAN_LLM_SEND_POLICY': 'disabled', 'WSCAN_LLM_BASE_URL': 'http://127.0.0.1:19893'} if environment else {})
    with harness as h:
        page = h.new_page()
        page.goto(h.server_url + '/app#/setup')
        page.locator('#cfgLlmConnection').wait_for(state='attached')
        page.wait_for_function("() => document.querySelector('#cfgLlmConnection').llmReady !== undefined")
        page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
        assert page.locator('#cfgLlmConnection').input_value() == 'legacy'
        page.locator('#cfgInputUrl').fill('http://127.0.0.1:19891/')
        for mode in ['normal', 'agent', 'hybrid']:
            before = page.evaluate("mode => { const node = document.querySelector('#cfgLlmConnection'); node.id = 'detached'; const payload = VulixSetupModule.buildScanPayload(mode, {document}); node.id = 'cfgLlmConnection'; return payload; }", mode)
            after = page.evaluate("mode => VulixSetupModule.buildScanPayload(mode, {document})", mode)
            assert after == before  # 接続の選択欄が無かったときと同じ送信内容
            assert after['llm'] == ('none' if configured is True else 'ollama')
            before['checks'] = after['checks'] = ['security_headers']
            start = len(rows(capture))
            n = 2 if mode == 'hybrid' and before.get('hybrid_llm') != 'none' else 1
            submit(page, before, capture, start+n)
            submit(page, after, capture, start+2*n)
            captured = rows(capture)[start:]
            assert captured[:n] == captured[n:]
            print(json.dumps({'config':configured, 'env':environment, 'mode':mode, 'effective':captured[:n]}, ensure_ascii=False))

        if not configured and not environment:
            page.evaluate("() => { const node = document.querySelector('#cfgLlmConnection'); node.value = 'saved'; node.dispatchEvent(new Event('change')); }")
            for mode in ['normal','agent','hybrid']:
                payload = page.evaluate("mode => VulixSetupModule.buildScanPayload(mode, {document})", mode)
                assert payload['llm'] == 'none'
                if mode == 'hybrid': assert payload['hybrid_llm'] == 'none'
            count = len(rows(capture))
            submit(page, {'url':'http://127.0.0.1:19891/', 'checks':['security_headers']}, capture, count+1)
            assert rows(capture)[-1]['provider'] == 'none'


@pytest.mark.parametrize('mode', ['normal', 'agent', 'hybrid'])
@pytest.mark.parametrize('target_tls,llm_tls', [(False, True), (True, False)])
def test_added_connection_drives_real_inference_only_to_selected_server(tmp_path, mode, target_tls, llm_tls):
    from tests.test_llm_saved_wiring import _mock_llm_server
    from playwright.sync_api import expect
    from tests.test_ui_llm_settings_live import tab
    with _mock_llm_server() as (url, hits, _), _mock_llm_server() as (target_url, other_hits, _):
        harness, capture = runner(tmp_path, {})
        with harness as h:
            page = h.new_page()
            page.goto(h.server_url + '/app#/settings')
            card = page.locator('#llmSettingsCard')
            card.get_by_role('button', name='接続を追加', exact=True).click()
            form = card.locator('.llm-connection-editor')
            for label, value in [('ID', 'demo'), ('名前', 'Local demo'), ('宛先 URL', url), ('モデル', 'saved-m1')]:
                form.get_by_label(label, exact=True).fill(value)
            form.get_by_label('プライベート宛先を許可', exact=True).check()
            form.get_by_label('TLS 証明書を検証', exact=True).set_checked(llm_tls)
            form.get_by_role('button', name='保存', exact=True).click()
            page.get_by_role('button', name='続ける', exact=True).click()
            expect(form).to_have_count(0)
            row = card.locator('article').filter(has_text='Local demo')
            row.get_by_role('button', name='接続テスト', exact=True).click()
            expect(card.locator('.ui-status').first).to_contain_text('接続テスト 完了')
            row.get_by_role('button', name='モデル一覧', exact=True).click()
            box = card.locator('.llm-model-result')
            expect(box).to_be_visible()
            box.get_by_role('button', name='接続のモデルを保存', exact=True).click()
            expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
            tab(card, 'モデルと役割')
            card.get_by_label('計画 の接続', exact=True).select_option('demo')
            with page.expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
                card.get_by_role('button', name='役割を保存', exact=True).click()
            expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
            tab(card, '上限と切り替え')
            card.get_by_label('検査全体の token 上限（空欄で上限なし）', exact=True).fill('10000')
            with page.expect_response(lambda r: r.url.endswith('/limits') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
                card.get_by_role('button', name='上限を保存', exact=True).click()
            expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
            page.goto(h.server_url + '/app#/setup')
            page.locator('#cfgLlmConnection').wait_for(state='attached')
            page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
            page.evaluate("() => { document.querySelector('#cfgLlmConnection').value = 'demo'; document.querySelector('#cfgInputUrl').value = 'http://127.0.0.1:19891/'; }")
            payload = page.evaluate("mode => VulixSetupModule.buildScanPayload(mode, {document})", mode)
            payload['checks'] = ['security_headers']
            payload['url'] = target_url + '/target'
            payload['headers'] = {'X-Target-Only': 'dummy-target-header'}
            payload['tls_verify'] = target_tls
            submit(page, payload, capture, {'normal':3, 'agent':1, 'hybrid':4}[mode])
            if mode != 'agent':
                assert rows(capture)[-1] == {'kind': 'inference', 'received': True}
                assert any(hit['path'].endswith('/chat/completions') for hit in hits)
                assert {'kind':'transport', 'target_tls':target_tls, 'llm_tls':llm_tls} in rows(capture)
            assert other_hits[-1]['headers']['x-target-only'] == 'dummy-target-header'
            assert all('x-target-only' not in hit['headers'] for hit in hits)
            saved = json.loads((h.output_dir / 'wscan_settings.json').read_text())['llm']
            assert saved['role_connections']['planner'] == 'demo'
            assert saved['budget']['tokens'] == 10000


def test_yaml_field_locks_and_broken_reference_are_visible(tmp_path):
    from playwright.sync_api import expect
    harness, _ = runner(tmp_path, {'llm': {'models': {'planner':'yaml-model'},
        'params': {'planner': {'temperature':0.4, 'max_output':128}}}})
    with harness as h:
        (h.output_dir / 'wscan_settings.json').write_text(json.dumps({'llm': {
            'role_connections': {'report':'missing'}, 'models': {}, 'roles_revision':1}}))
        page = h.new_page()
        page.goto(h.server_url + '/app#/settings')
        card = page.locator('#llmSettingsCard')
        card.get_by_role('tab', name='モデルと役割').click()
        expect(card.get_by_label('計画 のモデル', exact=True)).to_be_disabled()
        expect(card.get_by_label('計画 の temperature', exact=True)).to_be_disabled()
        expect(card.get_by_label('計画 の最大出力', exact=True)).to_be_disabled()
        expect(card.get_by_text('実効モデル: yaml-model (設定ファイル)', exact=True)).to_be_visible()
        expect(card.get_by_text('参照エラー:', exact=False)).to_be_visible()


def test_start_click_waits_for_real_assignment_lookup(tmp_path):
    harness, capture = runner(tmp_path, {})
    with harness as h:
        (h.output_dir / 'wscan_settings.json').write_text(json.dumps({'llm': {'role_connections': {'planner': 'default'}}}))
        page = h.new_page()
        submitted = []
        def sent_frame(raw):
            try:
                message = json.loads(raw)
            except (TypeError, ValueError):
                return
            if message.get('action') == 'start_scan': submitted.append(message)
        page.on('websocket', lambda websocket: websocket.on('framesent', sent_frame))
        page.on('request', lambda request: submitted.append(request.post_data_json) if request.method == 'POST' and request.url.endswith('/api/v1/scan') else None)
        def delayed(route):
            response = route.fetch()
            page.evaluate("() => { document.querySelector('#cfgInputUrl').value = 'http://127.0.0.1:19891/'; document.querySelector('#setupStartScanBtn').click(); }")
            assert not submitted
            route.fulfill(response=response)
        page.route('**/api/v1/settings/llm', delayed)
        page.goto(h.server_url + '/app#/setup')
        deadline = time.monotonic() + 10
        while not submitted and time.monotonic() < deadline:
            page.wait_for_timeout(50)
        assert submitted, page.locator('#setupSurface').inner_text()[-2500:] + str(h.get_errors(page))
        payload = submitted[0].get('config', submitted[0])
        assert 'llm' not in payload


def test_preflight_waits_for_assignment_lookup_and_marks_changed_input_stale(tmp_path):
    harness, _ = runner(tmp_path, SHIPPED)
    with harness as h:
        (h.output_dir / 'wscan_settings.json').write_text(json.dumps({'llm': {'role_connections': {'planner': 'default'}}}))
        page = h.new_page()
        submitted = []

        def preflight(route):
            submitted.append(route.request.post_data_json)
            page.locator('#cfgInputUrl').fill('http://127.0.0.1:19892/changed')
            route.fulfill(json={'verdict': 'pass', 'checks': [{'id': 'reachability_direct', 'status': 'pass'}]})

        def assignment_lookup(route):
            response = route.fetch()
            page.locator('#cfgInputUrl').fill('http://127.0.0.1:19891/')
            page.locator('#setupRunPreflightBtn').click()
            # 未完了の設定取得を待つ間は、従来の provider を送らない。
            page.evaluate('() => Promise.resolve()')
            assert submitted == []
            route.fulfill(response=response)

        page.route('**/api/v1/preflight', preflight)
        page.route('**/api/v1/settings/llm', assignment_lookup)
        page.goto(h.server_url + '/app#/setup')
        from playwright.sync_api import expect
        expect(page.locator('.setup-prelaunch-badge')).to_contain_text('設定変更あり')
        assert len(submitted) == 1
        assert submitted[0]['url'] == 'http://127.0.0.1:19891/'
        assert 'llm' not in submitted[0]
        expect(page.locator('.setup-prelaunch-badge')).not_to_have_class(re.compile('setup-verdict-pass'))


@pytest.mark.parametrize('saved,initial,providers', [
    ({'budget': {'tokens': 5000}}, 'legacy', ('ollama', 'ollama')),
    ({'disabled_roles': ['planner']}, 'legacy', ('none', 'ollama')),
    ({'on_llm_exhausted': 'stop'}, 'legacy', ('ollama', 'ollama')),
    ({'models': {'planner': 'm-x'}}, 'legacy', ('ollama', 'ollama')),
    ({'params': {'planner': {'temperature': 0.2}}}, 'legacy', ('ollama', 'ollama')),
    ({'fallback_connections': ['default']}, 'legacy', ('ollama', 'ollama')),
    ({'role_fallbacks': {'planner': []}}, 'legacy', ('ollama', 'ollama')),
    ({'disabled_roles': ['planner'], 'on_llm_exhausted': 'stop'}, 'legacy', ('none', 'ollama')),
    ({'models': {'planner': 'm-x'}, 'params': {'planner': {'temperature': 0.2}},
      'fallback_connections': ['default'], 'role_fallbacks': {'planner': []},
      'budget': {'tokens': 5000}, 'on_llm_exhausted': 'stop'}, 'legacy', ('ollama', 'ollama')),
    ({'connections': [{'id': 'demo', 'name': 'demo', 'provider': 'openai_compatible', 'base_url': 'http://127.0.0.1:19893/v1',
                       'model': 'saved-m1', 'enabled': True, 'auth': {'type': 'none', 'header': ''}, 'allow_private': True,
                       'allow': ['GET /models', 'POST /chat/completions'], 'revision': 1}],
      'role_connections': {'planner': 'demo'}}, 'saved', ('openai', 'none')),
])
def test_initial_choice_never_drops_the_llm_with_shipped_config(tmp_path, saved, initial, providers):
    harness, capture = runner(tmp_path, SHIPPED)
    with harness as h:
        (h.output_dir / 'wscan_settings.json').write_text(json.dumps({'llm': saved}))
        page = h.new_page()
        page.goto(h.server_url + '/app#/setup')
        page.locator('#cfgLlmConnection').wait_for(state='attached')
        page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
        assert page.locator('#cfgLlmConnection').input_value() == initial
        page.locator('#cfgInputUrl').fill('http://127.0.0.1:19891/')
        payload = page.evaluate("() => VulixSetupModule.buildScanPayload('normal', {document})")
        if initial == 'legacy':
            for mode in ('normal', 'agent', 'hybrid'):
                # 接続欄がない従来の経路と、全項目の送信内容が同じであること。
                before, after = page.evaluate("""mode => {
                    const choice = document.querySelector('#cfgLlmConnection');
                    const after = VulixSetupModule.buildScanPayload(mode, {document});
                    choice.id = 'detached';
                    const before = VulixSetupModule.buildScanPayload(mode, {document});
                    choice.id = 'cfgLlmConnection';
                    return [before, after];
                }""", mode)
                assert after == before
        payload['checks'] = ['security_headers']
        submit(page, payload, capture, 1)
        assert tuple(rows(capture)[0]['roles'][role] for role in ('planner', 'payload')) == providers
        # 割り当てのない初期値では LLM を使う。割り当てがある場合は割り当てた役割だけが使う
        assert rows(capture)[0]['available'] == (initial == 'legacy')
