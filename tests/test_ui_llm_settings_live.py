"""LLM settings against real serve, isolated settings and loopback HTTP only."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from playwright.sync_api import expect

from tests.ui_harness import UIHarness, require_browser
from tests.test_llm_saved_wiring import _mock_llm_server


@pytest.fixture
def live():
    require_browser()
    with _mock_llm_server() as (url, hits, failures), UIHarness(seed_fixtures=False) as harness:
        conn = dict(id="demo", name="Local demo", provider="openai_compatible", base_url=url,
                    model="saved-m1", enabled=True, auth={"type": "none", "header": ""},
                    allow=["GET /models", "POST /chat/completions"], allow_private=True,
                    revision=1, price={"input": 0, "output": 0})
        harness.llm_failures = failures
        path = harness.output_dir / "wscan_settings.json"
        path.write_text(json.dumps({"llm": {"connections": [conn]}}))
        page = harness.new_page(width=1280, height=800)
        page.goto(harness.server_url + "/app#/settings")
        card = page.locator("#llmSettingsCard")
        expect(card.get_by_text("Local demo", exact=False).first).to_be_visible()
        yield harness, page, card, path, url, hits


def tab(card, name):
    card.locator('.llm-settings-tabs button').filter(has_text=name).click()


def test_models_remain_and_form_survives_probe(live):
    _, page, card, _, _, hits = live
    card.locator("article").filter(has_text="Local demo").get_by_role("button", name="モデル一覧", exact=True).click()
    expect(card.locator('.llm-model-result')).to_be_visible()
    expect(card.get_by_text("7 能力を記録", exact=True)).to_be_visible()
    assert any(h['path'].endswith('/models') for h in hits)
    card.get_by_role("button", name="編集", exact=True).click()
    editor = card.locator('.llm-connection-editor')
    editor.get_by_label('名前', exact=True).fill('Unsaved edit')
    card.locator('article').filter(has_text='Local demo').get_by_role('button', name='接続テスト', exact=True).click()
    expect(card.locator('.ui-status').first).to_contain_text('接続テスト 完了')
    expect(editor.get_by_label('名前', exact=True)).to_have_value('Unsaved edit')


def test_role_inheritance_and_labels(live):
    _, _, card, path, _, _ = live
    tab(card, 'モデルと役割')
    expect(card.get_by_label('計画 のモデル', exact=True)).to_have_value('')
    for name in ('計画 の temperature', '計画 の最大出力', '計画 の予備接続'):
        expect(card.get_by_label(name, exact=True)).to_have_count(1)
    with live[1].expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        card.get_by_role('button', name='役割を保存', exact=True).click()
    expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
    saved = json.loads(path.read_text())['llm']
    assert saved['models'] == {}
    assert 'on_llm_exhausted' not in saved


def test_tabs_follow_existing_accessible_pattern(live):
    _, page, card, _, _, _ = live
    tabs = card.get_by_role('tab')
    expect(tabs).to_have_count(3)
    expect(tabs.nth(0)).to_have_attribute('aria-selected', 'true')
    tabs.nth(0).focus()
    page.keyboard.press('ArrowRight')
    expect(tabs.nth(1)).to_be_focused()
    expect(tabs.nth(1)).to_have_attribute('aria-selected', 'true')
    expect(card.get_by_role('tabpanel', name='モデルと役割')).to_be_visible()


def test_auth_defaults_and_secret_cleanup(live):
    _, page, card, _, _, _ = live
    card.get_by_role('button', name='接続を追加', exact=True).click()
    editor = card.locator('.llm-connection-editor')
    expect(editor.get_by_label('認証', exact=True)).to_have_value('none')
    for provider, auth, header in [('claude','header','x-api-key'), ('gemini','header','x-goog-api-key'), ('openai','bearer',''), ('ollama','none','')]:
        editor.get_by_label('種類', exact=True).select_option(provider)
        expect(editor.get_by_label('認証', exact=True)).to_have_value(auth)
        expect(editor.get_by_label('認証ヘッダ名', exact=True)).to_have_value(header)
    editor.locator('details').evaluate('(x) => x.open = true')
    hdr = editor.locator('textarea')
    hdr.fill('X-Dummy: private-dummy-header')
    handle = hdr.element_handle()
    editor.get_by_role('button', name='閉じる', exact=True).click()
    assert handle.evaluate('(x) => x.value') == ''


def test_fallback_has_one_working_location(live):
    _, _, card, path, _, _ = live
    tab(card, '上限と切り替え')
    fallback = card.get_by_label('全体の予備接続順（ID をカンマ区切り）', exact=True)
    expect(fallback).to_be_visible()
    fallback.fill('demo')
    with live[1].expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        card.get_by_role('button', name='切り替えを保存', exact=True).click()
    expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
    assert json.loads(path.read_text())['llm']['fallback_connections'] == ['demo']
    assert card.locator('input[placeholder="接続 ID, 接続 ID"]').count() == 10


def test_duplicate_uses_inline_inputs_and_confirmation(live):
    _, page, card, path, _, _ = live
    dialogs = []
    page.on('dialog', lambda d: (dialogs.append(d.type), d.dismiss()))
    card.get_by_role('button', name='複製', exact=True).click()
    expect(card.get_by_label('複製後の ID', exact=True)).to_be_visible()
    assert dialogs == []
    card.get_by_label('複製後の ID', exact=True).fill('copy')
    with page.expect_response(lambda r: r.url.endswith('/duplicate') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        card.get_by_role('button', name='複製を保存', exact=True).click()
        page.get_by_role('button', name='続ける', exact=True).click()
    expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
    assert len(json.loads(path.read_text())['llm']['connections']) == 2


def test_readonly_connections_have_probes(live):
    _, _, card, _, _, _ = live
    row = card.locator('article').filter(has_text='読み取り専用').first
    for label in ('接続テスト', 'モデル一覧', '推論テスト'):
        expect(row.get_by_role('button', name=label, exact=True)).to_be_visible()
    expect(row.get_by_role('button', name='編集', exact=True)).to_have_count(0)


def test_unreadable_cleanup_displays_targets_and_uses_delete(live):
    _, page, card, path, _, _ = live
    data = json.loads(path.read_text())
    data['llm']['connections'].append({'provider': 'invalid'})
    path.write_text(json.dumps(data))
    card.get_by_role('button', name='再読み込み', exact=True).first.click()
    card.get_by_role('button', name='読めない接続を削除', exact=True).click()
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text('id')
    page.keyboard.press('Escape')
    assert len(json.loads(path.read_text())['llm']['connections']) == 2


def test_additional_headers_clear_on_leave(live):
    _, page, card, _, _, _ = live
    card.get_by_role('button', name='編集', exact=True).click()
    editor = card.locator('.llm-connection-editor')
    editor.locator('details').evaluate('(node) => node.open = true')
    node = editor.locator('textarea')
    node.fill('X-Dummy: private-header-on-leave')
    handle = node.element_handle()
    page.locator('[data-route="portal"]').click()
    page.wait_for_function('(node) => node.value === ""', arg=handle)


def assign_planner(path):
    data = json.loads(path.read_text())
    data['llm']['role_connections'] = {'planner': 'demo'}
    path.write_text(json.dumps(data))


def test_setup_uses_saved_assignments_and_preserves_user_choice(live):
    harness, page, _, path, _, _ = live
    assign_planner(path)
    page.goto(harness.server_url + '/app#/setup')
    choice = page.locator('#cfgLlmConnection')
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    expect(choice).to_be_visible()
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    expect(choice).to_have_value('saved')
    expect(page.locator('#setupLlmEffectiveTable')).to_be_hidden()
    expect(page.locator('#setupLlmEffectiveBox')).to_be_hidden()
    expect(page.locator('#setupLlmProbeBox')).to_be_hidden()
    choice.select_option('demo')
    page.locator('#cfgLlm').select_option('none')
    expect(choice).to_have_value('legacy')


def test_setup_failed_assignment_load_warns_and_keeps_legacy(live):
    harness, page, _, _, _, _ = live
    page.route('**/api/v1/settings/llm', lambda route: route.fulfill(status=503, body='{}', content_type='application/json'))
    page.goto(harness.server_url + '/app#/setup')
    choice = page.locator('#cfgLlmConnection')
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    expect(choice).to_be_visible()
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    expect(choice).to_have_value('legacy')
    expect(page.get_by_role('alert').filter(has_text='保存した設定は使われません')).to_be_visible()


def test_real_conflict_keeps_input_and_secret_out_of_storage(live):
    _, page, card, path, _, _ = live
    card.get_by_role('button', name='編集', exact=True).click()
    form = card.locator('.llm-connection-editor')
    form.get_by_label('名前', exact=True).fill('Keep this edit')
    data = json.loads(path.read_text())
    data['llm']['connections'][0]['revision'] = 2
    path.write_text(json.dumps(data))
    form.get_by_role('button', name='保存', exact=True).click()
    expect(card.locator('.ui-status').first).to_contain_text('ほかで設定が変更されました')
    expect(form.get_by_label('名前', exact=True)).to_have_value('Keep this edit')
    assert json.loads(path.read_text())['llm']['connections'][0]['name'] == 'Local demo'


def test_failed_models_still_allow_manual_input_and_double_click_is_bounded(live):
    _, page, card, _, url, hits = live
    # Failure is at the loopback upstream, not a substituted serve response.
    # A new saved URL that has no model route produces a real upstream 404.
    card.get_by_role('button', name='編集', exact=True).click()
    form = card.locator('.llm-connection-editor')
    form.get_by_label('宛先 URL', exact=True).fill(url + '/redir')
    form.get_by_role('button', name='保存', exact=True).click()
    expect(form).to_have_count(0)
    row = card.locator('article').filter(has_text='Local demo')
    button = row.get_by_role('button', name='モデル一覧', exact=True)
    button.evaluate('(node) => { node.click(); node.click(); }')
    expect(card.locator('.llm-model-result')).to_be_visible()
    expect(card.locator('.ui-status').first).to_contain_text('手入力')
    assert sum(hit['path'].endswith('/redir/models') for hit in hits) == 1
    card.locator('.llm-model-result input').first.fill('manual-model')
    expect(card.locator('.llm-model-result input').first).to_have_value('manual-model')


def test_secret_blank_preserves_and_saved_ui_has_no_values(live):
    _, page, card, path, _, _ = live
    key, header = 'dummy-api-key-unique-77', 'dummy-header-unique-88'
    card.get_by_role('button', name='編集', exact=True).click()
    form = card.locator('.llm-connection-editor')
    form.get_by_label('認証', exact=True).select_option('bearer')
    form.locator('input[type=password]').fill(key)
    form.locator('details').evaluate('(node) => node.open = true')
    form.locator('textarea').fill('X-Dummy: ' + header)
    form.get_by_role('button', name='保存', exact=True).click()
    expect(form).to_have_count(0)
    card.get_by_role('button', name='編集', exact=True).click()
    form = card.locator('.llm-connection-editor')
    expect(form.locator('input[type=password]')).to_have_value('')
    expect(form.locator('textarea')).to_have_value('')
    form.get_by_role('button', name='保存', exact=True).click()
    expect(form).to_have_count(0)
    saved = json.loads(path.read_text())['llm']['connections'][0]
    assert saved['api_key'] == key and saved['headers']['X-Dummy'] == header
    public = page.request.get(page.url.split('/app')[0] + '/api/v1/settings/llm').text()
    for value in (key, header):
        assert value not in public
        assert value not in page.content()
        assert value not in page.url
        assert value not in page.evaluate('() => JSON.stringify(localStorage)')
        assert value not in str(live[0].get_errors(page))


def test_status_and_source_are_japanese(live):
    _, _, card, _, _, _ = live
    row = card.locator('article').filter(has_text='Local demo')
    expect(row).to_contain_text('出所: 画面で保存')
    expect(row).not_to_contain_text('unknown')
    row.get_by_role('button', name='接続テスト', exact=True).click()
    expect(card.locator('.ui-status').first).to_contain_text('接続テスト 完了: 成功')


def test_delayed_setup_response_does_not_override_user_selection(live):
    harness, page, _, _, _, _ = live
    def delayed(route):
        response = route.fetch()
        page.evaluate("() => { const select = document.querySelector('#cfgLlmConnection'); select.value = 'legacy'; select.dispatchEvent(new Event('change')); }")
        route.fulfill(response=response)
    page.route('**/api/v1/settings/llm', delayed)
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    expect(page.locator('#cfgLlmConnection')).to_have_value('legacy')


def test_risky_save_escape_keeps_form_and_file(live):
    _, page, card, path, _, _ = live
    before = path.read_text()
    card.get_by_role('button', name='編集', exact=True).click()
    form = card.locator('.llm-connection-editor')
    form.get_by_label('TLS 証明書を検証', exact=True).uncheck()
    form.get_by_role('button', name='保存', exact=True).click()
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text('TLS')
    page.keyboard.press('Escape')
    expect(dialog).not_to_be_visible()
    expect(form.get_by_label('TLS 証明書を検証', exact=True)).not_to_be_checked()
    assert path.read_text() == before


def test_probe_response_after_leave_cannot_rebuild_settings(live):
    _, page, card, _, _, _ = live
    def delayed(route):
        response = route.fetch()
        page.evaluate("() => { location.hash = '#/portal'; }")
        route.fulfill(response=response)
    page.route('**/connections/demo/models', delayed)
    card.locator('article').filter(has_text='Local demo').get_by_role('button', name='モデル一覧', exact=True).click()
    page.wait_for_function("() => location.hash === '#/portal'")
    expect(page.locator('#settingsSurface')).to_be_hidden()
    expect(page.locator('.llm-model-result')).to_have_count(0)


def test_export_and_import_restore_selected_connection_without_secrets(live):
    harness, page, _, _, _, _ = live
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    choice = page.locator('#cfgLlmConnection')
    choice.select_option('demo')
    with page.expect_download() as download:
        page.get_by_role('button', name='設定を書き出す', exact=True).click()
    data = json.loads(Path(download.value.path()).read_text())
    assert data['llm_connection'] == 'demo'
    for key in ('llm','openai_model','role_models','headers','auth_pass','bearer'):
        assert key not in data
    choice.select_option('legacy')
    page.locator('#setupImportFile').set_input_files({'name':'config.json','mimeType':'application/json', 'buffer':json.dumps(data).encode()})
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    dialog.get_by_role('button', name='反映する', exact=True).click()
    expect(choice).to_have_value('demo')


@pytest.mark.parametrize('failure', [401,403,404,'timeout'])
def test_upstream_failures_keep_manual_models_available(live, failure):
    harness, _, card, path, _, _ = live
    data = json.loads(path.read_text())
    data['llm']['connections'][0]['timeout'] = 1
    data['llm']['connections'][0]['max_retries'] = 0
    path.write_text(json.dumps(data))
    harness.llm_failures.update(left=1, status=failure if isinstance(failure,int) else 200,
                                delay=1.5 if failure == 'timeout' else 0)
    card.locator('article').filter(has_text='Local demo').get_by_role('button', name='モデル一覧', exact=True).click()
    box = card.locator('.llm-model-result')
    expect(box).to_be_visible()
    expect(card.locator('.ui-status').first).to_contain_text('手入力')
    box.locator('input').first.fill('manual-after-failure')
    expect(box.locator('input').first).to_have_value('manual-after-failure')


def test_double_infer_click_has_one_confirmation_and_one_send(live):
    _, page, card, _, _, hits = live
    button = card.locator('article').filter(has_text='Local demo').get_by_role('button', name='推論テスト', exact=True)
    button.evaluate('(node) => { node.click(); node.click(); }')
    dialog = page.get_by_role('dialog')
    expect(dialog).to_contain_text('利用量と費用')
    dialog.get_by_role('button', name='続ける', exact=True).click()
    expect(card.locator('.ui-status').first).to_contain_text('推論テスト 完了')
    assert sum(hit['path'].endswith('/chat/completions') for hit in hits) == 1


def test_profile_restoration_marks_llm_override_without_change_event(live):
    harness, page, _, path, _, _ = live
    assign_planner(path)
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    expect(page.locator('#cfgLlmConnection')).to_have_value('saved')
    page.evaluate("async () => await document.querySelector('#setupSurface')._setupInstance.applyPreset('triage')")
    expect(page.locator('#cfgLlmConnection')).to_have_value('legacy')
    expect(page.locator('#cfgLlm')).to_have_value('none')


@pytest.mark.parametrize('restored,expected', [({'llm':'none'}, 'legacy'), ({'llm_connection':'demo'}, 'demo')])
def test_real_resume_restores_override_or_connection(live, restored, expected):
    from tests.test_ui_ops_config_transfer import _seed_source
    harness, page, _, _, _, _ = live
    _seed_source(harness.output_dir, '20260101_000000', config={'url':'http://127.0.0.1:9/', 'checks':['xss'], **restored})
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    page.evaluate("() => { void document.querySelector('#setupSurface')._setupInstance.transfer.startResume('20260101_000000'); }")
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    dialog.get_by_role('button', name='反映する', exact=True).click()
    expect(page.locator('#cfgLlmConnection')).to_have_value(expected)


def test_seven_capabilities_keep_source_and_timestamp(live):
    harness, page, card, _, _, _ = live
    card.locator('article').filter(has_text='Local demo').get_by_role('button', name='モデル一覧', exact=True).click()
    box = card.locator('.llm-model-result')
    box.locator('details').evaluate('(node) => node.open = true')
    assert box.locator('.llm-capability-row').count() == 7
    box.locator('.llm-capability-row select').first.select_option('supported')
    with page.expect_response(lambda response: response.url.endswith('/capabilities') and response.request.method == 'POST'):
        box.get_by_role('button', name='能力を保存', exact=True).click()
    response = page.request.get(harness.server_url + '/api/v1/settings/llm').json()
    connection = next(row for row in response['connections'] if row['id'] == 'demo')
    caps = connection['cache']['capabilities']['saved-m1']
    assert len(caps) == 7
    assert caps['vision']['state'] == 'supported'
    assert caps['vision']['source'] == 'user'
    assert caps['vision']['updated_at']
