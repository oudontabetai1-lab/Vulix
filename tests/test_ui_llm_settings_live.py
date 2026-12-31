"""LLM settings against real serve, isolated settings and loopback HTTP only."""
from __future__ import annotations

import json
import os
from contextlib import contextmanager
from pathlib import Path

import pytest
from playwright.sync_api import expect

from tests.ui_harness import UIHarness, require_browser
from tests.ui_harness import _mock_llm_server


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


@contextmanager
def rerender(old_control):
    """保存後の再読込が old_control を作り直すまで待つ（状態の文字は前回分が残るので印にならない）。"""
    handle = old_control.element_handle()
    yield
    handle.wait_for_element_state('hidden')


def tab(card, name):
    card.locator('.llm-settings-tabs button').filter(has_text=name).click()


@pytest.mark.parametrize('width', [1440, 1280, 768])
def test_input_ceiling_and_category_retry_form(live, width):
    _, page, card, path, _, _ = live
    page.set_viewport_size({'width': width, 'height': 900})
    card.get_by_role('button', name='編集', exact=True).click()
    editor = card.locator('.llm-connection-editor')
    editor.locator('summary').click()
    editor.get_by_label('入力上限（見積 token・空欄は従来どおり）', exact=True).fill('8000')
    editor.get_by_label('429 レート制限の再試行', exact=True).fill('0')
    editor.get_by_label('5xx・過負荷の再試行', exact=True).fill('3')
    editor.get_by_label('接続・タイムアウトの再試行', exact=True).fill('1')
    expect(editor.get_by_text('Agent にも種類別の再試行回数が適用されます。', exact=False)).to_be_visible()
    assert not page.evaluate('document.documentElement.scrollWidth > innerWidth')
    with rerender(card.get_by_role('button', name='編集', exact=True)), page.expect_response(lambda r: r.url.endswith('/connections/demo') and r.request.method == 'PUT' and not r.request.post_data_json.get('check')):
        editor.get_by_role('button', name='保存', exact=True).focus()
        editor.get_by_role('button', name='保存', exact=True).press('Enter')
    expect(editor).to_have_count(0)
    stored = json.loads(path.read_text())['llm']['connections'][0]
    assert stored['input_limit'] == 8000
    assert stored['retry_limits'] == dict(rate_limit=0, server_error=3, connection_error=1)
    card.get_by_role('button', name='編集', exact=True).click()
    editor = card.locator('.llm-connection-editor')
    editor.locator('summary').click()
    expect(editor.get_by_label('入力上限（見積 token・空欄は従来どおり）', exact=True)).to_have_value('8000')
    expect(editor.get_by_label('429 レート制限の再試行', exact=True)).to_have_value('0')
    if width == 1440 and os.environ.get('WSCAN_REFRESH_DOCS_IMAGES') == '1':
        editor.get_by_label('宛先 URL', exact=True).fill('https://api.example.invalid/v1')
        editor.get_by_label('名前', exact=True).fill('Demo connection')
        editor.screenshot(path=str(Path(__file__).resolve().parents[1] / 'docs/images/settings-llm-controls.png'))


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
    with rerender(card.get_by_role('button', name='役割を保存', exact=True)), live[1].expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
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


@pytest.mark.parametrize('width,columns', [(768, 1), (1280, 3)])
def test_llm_form_preserves_shared_typography_and_scoped_layout(live, width, columns):
    _, page, card, _, _, _ = live
    page.set_viewport_size({'width': width, 'height': 1024})
    card.get_by_role('button', name='接続を追加', exact=True).click()
    field = card.locator('.llm-connection-editor').get_by_label('名前', exact=True)
    layout = field.evaluate("""input => {
        const style = getComputedStyle(input);
        const probe = document.createElement('input');
        probe.className = 'ui-input';
        input.parentElement.appendChild(probe);
        const shared = getComputedStyle(probe);
        const result = {
            font: style.fontSize, sharedFont: shared.fontSize,
            lineHeight: style.lineHeight, sharedLineHeight: shared.lineHeight,
            width: input.getBoundingClientRect().width,
            fieldWidth: input.parentElement.getBoundingClientRect().width,
            columns: getComputedStyle(document.querySelector('.llm-settings-tabs')).gridTemplateColumns.split(' ').length,
            overflow: document.documentElement.scrollWidth > innerWidth,
        };
        probe.remove();
        return result;
    }""")
    assert layout['font'] == layout['sharedFont']
    assert layout['lineHeight'] == layout['sharedLineHeight']
    assert layout['width'] <= layout['fieldWidth'] + 1
    assert layout['columns'] == columns
    assert not layout['overflow']
    for panel in card.locator('[role="tabpanel"][hidden]').all():
        assert panel.evaluate("node => getComputedStyle(node).display") == 'none'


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
    with rerender(card.get_by_role('button', name='切り替えを保存', exact=True)), live[1].expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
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
    with rerender(card.get_by_role('button', name='再読み込み', exact=True).first), page.expect_response(lambda r: r.url.endswith('/duplicate') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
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


def test_failed_assignment_load_cannot_switch_payloads_to_saved(live):
    harness, page, _, path, _, _ = live
    assign_planner(path)
    page.route('**/api/v1/settings/llm', lambda route: route.fulfill(status=503, json={}))
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    for mode in ('normal', 'agent', 'hybrid'):
        before, after = page.evaluate("""mode => {
            const choice = document.querySelector('#cfgLlmConnection');
            choice.value = 'legacy';
            const before = VulixSetupModule.buildScanPayload(mode, {document});
            // 復元等で change を伴わず値が入っても、取得失敗時は保存設定へ送らない。
            choice.value = 'saved';
            const after = VulixSetupModule.buildScanPayload(mode, {document});
            choice.dispatchEvent(new Event('change'));
            return [before, after];
        }""", mode)
        assert after == before
        expect(page.locator('#cfgLlmConnection')).to_have_value('legacy')
    expect(page.get_by_role('alert').filter(has_text='保存した設定は使われません')).to_be_visible()


@pytest.mark.parametrize('fallback', [None, [], ['backup']])
def test_unchanged_role_save_preserves_fallback_override(live, fallback):
    _, page, card, path, _, _ = live
    saved = json.loads(path.read_text())
    saved['llm']['connections'].append({**saved['llm']['connections'][0], 'id': 'backup', 'name': 'Backup'})
    saved['llm'].update(role_connections={'planner': 'demo'}, fallback_connections=['backup'])
    if fallback is not None:
        saved['llm']['role_fallbacks'] = {'planner': fallback}
    path.write_text(json.dumps(saved))
    page.reload()
    tab(card, 'モデルと役割')
    with rerender(card.get_by_role('button', name='役割を保存', exact=True)), page.expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        card.get_by_role('button', name='役割を保存', exact=True).click()
    expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
    result = json.loads(path.read_text())['llm']
    assert result['role_fallbacks'] == ({} if fallback is None else {'planner': fallback})
    assert result['fallback_connections'] == ['backup']
    from wscan.llm_profiles import resolve_llm_config
    snapshot = resolve_llm_config({}, environ={}, saved=result)
    assert snapshot.fallback_ids('planner') == (() if fallback == [] else ('backup',))


def test_role_fallback_override_distinguishes_inherit_empty_and_ordered_list(live):
    _, page, card, path, _, _ = live
    saved = json.loads(path.read_text())
    saved['llm']['fallback_connections'] = ['demo']
    path.write_text(json.dumps(saved))
    page.reload()
    tab(card, 'モデルと役割')
    override = card.get_by_label('計画 の予備接続を個別指定', exact=True)
    fallback = card.get_by_label('計画 の予備接続', exact=True)
    expect(override).not_to_be_checked()
    expect(fallback).to_be_disabled()
    for enabled, value, expected in [(True, '', {'planner': []}), (True, 'demo', {'planner': ['demo']}),
                                      (True, '', {'planner': []}), (False, None, {})]:
        override.set_checked(enabled)
        if value is not None:
            fallback.fill(value)
        with rerender(card.get_by_role('button', name='役割を保存', exact=True)), page.expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
            card.get_by_role('button', name='役割を保存', exact=True).click()
        expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
        assert json.loads(path.read_text())['llm']['role_fallbacks'] == expected
        expect(override).to_be_checked(checked=enabled)


@pytest.mark.parametrize('unavailable', ['missing', 'disabled'])
def test_role_save_preserves_unavailable_connection_until_explicit_change(live, unavailable):
    _, page, card, path, _, _ = live
    saved = json.loads(path.read_text())
    connection = 'missing' if unavailable == 'missing' else 'demo'
    if unavailable == 'disabled':
        saved['llm']['connections'][0]['enabled'] = False
    saved['llm']['role_connections'] = {'planner': connection}
    path.write_text(json.dumps(saved))
    page.reload()
    tab(card, 'モデルと役割')
    with page.expect_request(lambda r: r.url.endswith('/roles') and r.method == 'POST' and r.post_data_json.get('check')) as request:
        card.get_by_role('button', name='役割を保存', exact=True).click()
    assert request.value.post_data_json['role_connections'] == {'planner': connection}
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    with rerender(card.get_by_role('button', name='役割を保存', exact=True)), page.expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        dialog.get_by_role('button', name='続ける', exact=True).click()
    expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
    stored = json.loads(path.read_text())['llm']
    assert stored['role_connections'] == {'planner': connection}
    from wscan.llm_profiles import resolve_llm_config
    assert resolve_llm_config({}, environ={}, saved=stored).role_error('planner')
    choice = card.get_by_label('計画 の接続', exact=True)
    expect(choice).to_have_value(connection)
    expect(choice.locator(f'option[value="{connection}"]')).to_contain_text('参照できない接続')
    choice.select_option('')
    with page.expect_response(lambda r: r.url.endswith('/roles') and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
        card.get_by_role('button', name='役割を保存', exact=True).click()
    assert json.loads(path.read_text())['llm']['role_connections'] == {}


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
    with rerender(card.get_by_role('button', name='編集', exact=True)):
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
    with rerender(card.get_by_role('button', name='編集', exact=True)):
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


@pytest.mark.parametrize('selection,assigned', [('saved', False), ('saved', True), ('legacy', True)])
def test_export_import_preserves_saved_or_screen_selection_in_all_modes(live, selection, assigned):
    harness, page, _, path, _, _ = live
    if assigned:
        assign_planner(path)
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    choice = page.locator('#cfgLlmConnection')
    choice.select_option(selection)
    before = {mode: page.evaluate('mode => VulixSetupModule.buildScanPayload(mode, {document})', mode)
              for mode in ('normal', 'agent', 'hybrid')}
    with page.expect_download() as download:
        page.get_by_role('button', name='設定を書き出す', exact=True).click()
    exported = json.loads(Path(download.value.path()).read_text())
    assert exported['_meta'].get('llm_selection') == selection
    assert 'llm_connection' not in exported
    choice.select_option('legacy' if selection == 'saved' else 'saved')
    page.locator('#setupImportFile').set_input_files({'name': 'config.json', 'mimeType': 'application/json',
                                                   'buffer': json.dumps(exported).encode()})
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    dialog.get_by_role('button', name='反映する', exact=True).click()
    expect(choice).to_have_value(selection)
    for mode, payload in before.items():
        assert page.evaluate('mode => VulixSetupModule.buildScanPayload(mode, {document})', mode) == payload


@pytest.mark.parametrize('restore', ['resume', 'import'])
@pytest.mark.parametrize('leave', [False, True])
def test_restore_waits_for_pending_connection_options(live, restore, leave):
    from tests.test_ui_ops_config_transfer import _seed_source
    harness, page, _, _, _, _ = live
    config = {'url': 'http://127.0.0.1:9/', 'checks': ['xss'], 'llm_connection': 'demo'}
    if restore == 'resume':
        _seed_source(harness.output_dir, '20260101_000000', config=config)
    pending = []
    page.route('**/api/v1/settings/llm', lambda route: pending.append(route))
    page.goto(harness.server_url + '/app#/setup', wait_until='domcontentloaded')
    page.wait_for_function("() => Boolean(document.querySelector('#setupSurface')._setupInstance?.transfer && document.querySelector('#cfgLlmConnection')?.llmReady)")
    if restore == 'resume':
        with page.expect_response(lambda r: r.url.endswith('/resume')):
            page.evaluate("() => { void document.querySelector('#setupSurface')._setupInstance.transfer.startResume('20260101_000000'); }")
    else:
        data = {'_meta': {'kind': 'wscan-scan-config', 'version': 1}, **config}
        page.locator('#setupImportFile').set_input_files({'name': 'config.json', 'mimeType': 'application/json',
                                                       'buffer': json.dumps(data).encode()})
    # 一覧を意図的に保留し、復元処理が先行する順番を作る。
    page.wait_for_timeout(100)
    assert pending
    expect(page.get_by_role('dialog')).to_have_count(0)
    response = pending[0].fetch()
    target = page.locator('#cfgInputUrl').element_handle()
    if leave:
        page.locator('[data-route="portal"]').click()
        page.wait_for_function("() => location.hash === '#/portal'")
    pending[0].fulfill(response=response)
    dialog = page.get_by_role('dialog')
    if leave:
        page.wait_for_timeout(100)
        expect(dialog).to_have_count(0)
        assert target.evaluate('(node) => node.value') == ''
        return
    expect(dialog).to_be_visible()
    expect(dialog).not_to_contain_text('選択肢にない値')
    dialog.get_by_role('button', name='反映する', exact=True).click()
    expect(page.locator('#cfgLlmConnection')).to_have_value('demo')
    payload = page.evaluate("() => VulixSetupModule.buildScanPayload('normal', {document})")
    assert payload['llm_connection'] == 'demo' and 'llm' not in payload


@pytest.mark.parametrize('selection,assigned', [('saved', False), ('saved', True), ('demo', False), ('legacy', False)])
def test_import_retains_unchanged_selection_when_provider_fields_are_restored(live, selection, assigned):
    harness, page, _, path, _, _ = live
    if assigned:
        assign_planner(path)
    page.goto(harness.server_url + '/app#/setup')
    page.locator('#cfgLlmConnection').wait_for(state='attached')
    page.evaluate("async () => await document.querySelector('#cfgLlmConnection').llmReady")
    page.get_by_role('tab', name='AI・自律探索', exact=True).click()
    choice = page.locator('#cfgLlmConnection')
    choice.select_option(selection)
    checks = []
    page.on('request', lambda r: checks.append(r.post_data_json['config'])
            if r.url.endswith('/api/v1/scan/check') and r.method == 'POST' else None)
    data = {'_meta': {'kind': 'wscan-scan-config', 'version': 1},
            'llm_connection': selection, 'llm': 'none', 'openai_model': 'unused-model'}
    page.locator('#setupImportFile').set_input_files({'name': 'config.json', 'mimeType': 'application/json',
                                                   'buffer': json.dumps(data).encode()})
    dialog = page.get_by_role('dialog')
    expect(dialog).to_be_visible()
    dialog.get_by_role('button', name='反映する', exact=True).click()
    expect(choice).to_have_value(selection)
    payload = page.evaluate("() => VulixSetupModule.buildScanPayload('normal', {document})")
    assert checks
    for config in (checks[-1], payload):
        assert config.get('llm_connection') == ('demo' if selection == 'demo' else None)
        assert config.get('llm') == ('none' if selection == 'legacy' or (selection == 'saved' and not assigned) else None)
        assert ('openai_model' in config) == (selection == 'legacy')


def test_model_change_rebinds_capability_controls_and_numeric_limits(live):
    harness, page, card, _, _, _ = live
    for model, capabilities in [('saved-m1', {'vision': {'state': 'supported'},
                                             'context_window': {'state': 'supported', 'value': 32768}}),
                                ('model-b', {'vision': {'state': 'unsupported'},
                                             'context_window': {'state': 'supported', 'value': 4096}})]:
        response = page.request.post(harness.server_url + '/api/v1/settings/llm/connections/demo/capabilities',
                                     data={'revision': 1, 'model': model, 'capabilities': capabilities})
        assert response.status == 200
    page.reload()
    card.locator('article').filter(has_text='Local demo').get_by_role('button', name='モデル一覧', exact=True).click()
    box = card.locator('.llm-model-result')
    box.locator('details').evaluate('(node) => node.open = true')
    vision = box.locator('.llm-capability-row').filter(has=page.get_by_text('Vision', exact=True))
    context = box.locator('.llm-capability-row').filter(has=page.get_by_text('Context Window', exact=True))
    expect(vision.locator('select')).to_have_value('supported')
    model = box.get_by_label('モデル名（一覧が空・取得失敗・未対応でも入力できます）', exact=True)
    model.fill('model-b')
    expect(vision.locator('select')).to_have_value('unsupported')
    expect(context.locator('input')).to_have_value('4096')
    model.fill('model-new')
    for state in box.locator('.llm-capability-row select').all():
        expect(state).to_have_value('unknown')
    expect(context.locator('input')).to_have_value('')
    expect(vision.locator('.ui-note')).to_contain_text('未記録')
    expect(context.locator('.ui-note')).to_contain_text('日時: —')
    with page.expect_response(lambda r: r.url.endswith('/capabilities') and r.request.method == 'POST'):
        box.get_by_role('button', name='能力を保存', exact=True).click()
    public = page.request.get(harness.server_url + '/api/v1/settings/llm').json()
    cached = next(c for c in public['connections'] if c['id'] == 'demo')['cache']['capabilities']
    assert cached['model-new']['vision']['state'] == 'unknown'
    assert cached['model-new']['context_window']['state'] == 'unknown'
    assert cached['saved-m1']['vision']['state'] == 'supported'
    assert cached['model-b']['context_window']['value'] == 4096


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


@pytest.mark.parametrize('area', ['roles', 'limits', 'connection', 'duplicate'])
@pytest.mark.parametrize('failure', ['none', 'save', 'reload'])
def test_save_blocks_inputs_until_reload_and_restores_on_failure(live, area, failure):
    _, page, card, path, _, _ = live
    if area == 'roles':
        tab(card, 'モデルと役割')
        card.get_by_label('計画 の予備接続を個別指定', exact=True).check()
        field = card.get_by_label('計画 の予備接続', exact=True)
        value, later, label, endpoint = '', 'demo', '役割を保存', '/roles'
    elif area == 'limits':
        tab(card, '上限と切り替え')
        field = card.get_by_label('検査全体の token 上限（空欄で上限なし）', exact=True)
        value, later, label, endpoint = '100', '50', '上限を保存', '/limits'
    elif area == 'connection':
        card.get_by_role('button', name='編集', exact=True).click()
        field = card.get_by_label('名前', exact=True)
        value, later, label, endpoint = 'Updated demo', 'Later demo', '保存', '/connections/demo'
    else:
        card.get_by_role('button', name='複製', exact=True).click()
        field = card.get_by_label('複製後の ID', exact=True)
        value, later, label, endpoint = 'demo-copy', '', '複製を保存', '/connections/demo/duplicate'
    field.fill(value)
    save = card.get_by_role('button', name=label, exact=True)
    disabled_before = card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)')
    held = []
    def reload(route):
        if not held: held.append(route)
        else: route.continue_()
    page.route('**/api/v1/settings/llm', reload)
    if failure == 'save':
        def reject(route):
            if route.request.post_data_json.get('check'): route.continue_()
            else: route.fulfill(status=500, content_type='application/json', body='{"error":"save failed"}')
        page.route('**/api/v1/settings/llm' + endpoint, reject)
    save.click()
    if area == 'duplicate': page.get_by_role('button', name='続ける', exact=True).click()
    if failure != 'save':
        for _ in range(100):
            if held: break
            page.wait_for_timeout(20)
        assert held
        expect(field).to_be_disabled()
        expect(save).to_be_disabled()
        if failure == 'reload': held[0].fulfill(status=500, content_type='application/json', body='{"error":"reload failed"}')
        else: held[0].continue_()
    if failure != 'none':
        expect(card.locator('.ui-status').first).to_contain_text('failed')
        expect(field).to_be_enabled()
        expect(field).to_have_value(value)
        expect(save).to_be_enabled()
        expect(save).to_be_focused()
        assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)') == disabled_before
    elif area in {'connection', 'duplicate'}:
        expect(card.locator('.llm-connection-editor')).to_have_count(0)
    else:
        expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
        expect(save).to_be_enabled()
        expect(save).to_be_focused()
        field.fill(later)
        with page.expect_response(lambda r: r.url.endswith(endpoint) and r.request.method == 'POST' and not r.request.post_data_json.get('check')):
            save.click()
        expect(card.locator('.ui-status').first).to_have_text('LLM 設定を読み込みました')
        stored = json.loads(path.read_text())['llm']
        if area == 'roles': assert stored['role_fallbacks'] == {'planner': ['demo']}
        else: assert stored['budget']['tokens'] == 50


@pytest.mark.parametrize('first', ['probe', 'save'])
def test_overlapping_probe_and_failed_save_release_only_their_own_lock(live, first):
    _, page, card, _, _, _ = live
    probe = card.locator('article').filter(has_text='Local demo').get_by_role('button', name='接続テスト', exact=True, include_hidden=True)
    held_probe, held_save = [], []
    page.route('**/api/v1/settings/llm/connections/demo/test', lambda route: held_probe.append(route))
    page.route('**/api/v1/settings/llm/roles', lambda route: held_save.append(route))
    probe.click()
    expect(probe).to_be_disabled()
    tab(card, 'モデルと役割')
    save = card.get_by_role('button', name='役割を保存', exact=True)
    before = card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)')
    save.click()
    for _ in range(100):
        if held_probe and held_save: break
        page.wait_for_timeout(20)
    assert held_probe and held_save
    assert held_save[0].request.post_data_json['check'] is True
    assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.every(node => node.disabled)')
    routes = {'probe': held_probe[0], 'save': held_save[0]}
    status = card.locator('.ui-status').first
    routes[first].fulfill(status=500, content_type='application/json', body=json.dumps({'error': first + ' failed'}))
    expect(status).to_contain_text(first + ' failed')
    if first == 'probe':
        # Finishing the probe must not release the still-pending save lock.
        assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.every(node => node.disabled)')
    else:
        expect(save).to_be_enabled()
        expect(save).to_be_focused()
        expect(probe).to_be_disabled()
        assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)') == before
    second = 'save' if first == 'probe' else 'probe'
    routes[second].fulfill(status=500, content_type='application/json', body=json.dumps({'error': second + ' failed'}))
    expect(status).to_contain_text(second + ' failed')
    expect(save).to_be_enabled()
    expect(probe).to_be_enabled()
    # Fixed controls retain their original state; only the finished probe changes.
    expected = before.copy()
    probe_index = probe.evaluate('(node) => [...document.querySelectorAll("#llmSettingsCard input, #llmSettingsCard select, #llmSettingsCard textarea, #llmSettingsCard button")].indexOf(node)')
    expected[probe_index] = False
    assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)') == expected
    save.click()
    expect(save).to_be_disabled()
    for _ in range(100):
        if len(held_save) == 2: break
        page.wait_for_timeout(20)
    assert len(held_save) == 2
    held_save[1].fulfill(status=500, content_type='application/json', body='{"error":"save retry failed"}')
    expect(save).to_be_enabled()
    tab(card, '接続')
    probe.click()
    for _ in range(100):
        if len(held_probe) == 2: break
        page.wait_for_timeout(20)
    assert len(held_probe) == 2
    held_probe[1].fulfill(status=500, content_type='application/json', body='{"error":"probe retry failed"}')
    expect(probe).to_be_enabled()


def test_probe_refresh_preserves_pending_save_lock_on_new_controls(live):
    _, page, card, _, _, _ = live
    probe = card.locator('article').filter(has_text='Local demo').get_by_role('button', name='接続テスト', exact=True, include_hidden=True)
    held_probe, held_save = [], []
    page.route('**/api/v1/settings/llm/connections/demo/test', lambda route: held_probe.append(route))
    page.route('**/api/v1/settings/llm/roles', lambda route: held_save.append(route))
    probe.click()
    tab(card, 'モデルと役割')
    save = card.get_by_role('button', name='役割を保存', exact=True)
    before = card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)')
    probe_index = probe.evaluate('(node) => [...document.querySelectorAll("#llmSettingsCard input, #llmSettingsCard select, #llmSettingsCard textarea, #llmSettingsCard button")].indexOf(node)')
    before[probe_index] = False
    save.click()
    for _ in range(100):
        if held_probe and held_save: break
        page.wait_for_timeout(20)
    assert held_probe and held_save
    held_probe[0].fulfill(status=200, content_type='application/json', body='{"ok":true,"status":"connected"}')
    expect(card.locator('.ui-status').first).to_contain_text('接続テスト 完了')
    assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.every(node => node.disabled)')
    held_save[0].fulfill(status=500, content_type='application/json', body='{"error":"save failed"}')
    expect(save).to_be_enabled()
    expect(save).to_be_focused()
    assert card.locator('input, select, textarea, button').evaluate_all('(nodes) => nodes.map(node => node.disabled)') == before
    tab(card, '接続')
    expect(probe).to_be_enabled()


def test_model_list_controls_added_during_save_remain_locked(live):
    _,page,card,_,_,_=live
    held_models,held_save,held_get=[],[],[]
    page.route('**/api/v1/settings/llm/connections/demo/models',lambda route:held_models.append(route))
    page.route('**/api/v1/settings/llm/roles',lambda route:held_save.append(route))
    page.route('**/api/v1/settings/llm',lambda route:held_get.append(route))
    card.locator('article').filter(has_text='Local demo').get_by_role('button',name='モデル一覧',exact=True).click()
    tab(card,'モデルと役割')
    card.get_by_role('button',name='役割を保存',exact=True).click()
    page.wait_for_function('() => [...document.querySelectorAll("#llmSettingsCard input, #llmSettingsCard button")].every(n=>n.disabled)')
    assert held_models and held_save
    held_models[0].fulfill(status=200,content_type='application/json',body=json.dumps({'ok':True,'models':['m']}))
    page.wait_for_function('() => document.querySelector("#llmSettingsCard .llm-model-result input")!==null')
    for _ in range(100):
        if held_get: break
        page.wait_for_timeout(20)
    assert held_get
    states=card.locator('.llm-model-result input, .llm-model-result select, .llm-model-result button').evaluate_all('(nodes)=>nodes.map(n=>({tag:n.tagName,disabled:n.disabled}))')
    print('NEW_MODEL_CONTROLS',states)
    try:
        assert all(s['disabled'] for s in states), 'New model-list controls are enabled while save and refresh are pending'
    finally:
        held_get[0].continue_()
        held_save[0].fulfill(status=500,content_type='application/json',body='{"error":"save failed"}')

    expect(card.get_by_role('button', name='役割を保存', exact=True)).to_be_enabled()
    assert card.locator('.llm-model-result input, .llm-model-result select, .llm-model-result button').evaluate_all('(nodes) => nodes.every(node => !node.disabled)')
    tab(card, '接続')
    card.get_by_label('モデル名（一覧が空・取得失敗・未対応でも入力できます）', exact=True).fill('after-save')


@pytest.mark.parametrize('first', ['capability', 'save'])
def test_capability_save_completion_preserves_pending_settings_lock(live, first):
    _,page,card,_,_,_=live
    card.locator('article').filter(has_text='Local demo').get_by_role('button',name='モデル一覧',exact=True).click()
    page.wait_for_selector('.llm-model-result')
    expect(card.locator('.ui-status').first).to_contain_text('モデル一覧 完了')
    card.locator('.llm-model-result details summary').click()
    caps=card.get_by_role('button',name='能力を保存',exact=True,include_hidden=True)
    held_caps,held_save=[],[]
    page.route('**/api/v1/settings/llm/connections/demo/capabilities',lambda route:held_caps.append(route))
    page.route('**/api/v1/settings/llm/roles',lambda route:held_save.append(route))
    caps.click()
    tab(card,'モデルと役割')
    card.get_by_role('button',name='役割を保存',exact=True).click()
    for _ in range(100):
        if held_caps and held_save: break
        page.wait_for_timeout(20)
    assert held_caps and held_save
    routes = {'capability': held_caps[0], 'save': held_save[0]}
    routes[first].fulfill(status=500, content_type='application/json', body=json.dumps({'error': first + ' failed'}))
    expect(card.locator('.ui-status').first).to_contain_text(first + ' failed')
    save = card.get_by_role('button', name='役割を保存', exact=True)
    if first == 'capability':
        expect(caps).to_be_disabled()
        expect(save).to_be_disabled()
    else:
        expect(save).to_be_enabled()
        expect(caps).to_be_disabled()
    second = 'save' if first == 'capability' else 'capability'
    routes[second].fulfill(status=500, content_type='application/json', body=json.dumps({'error': second + ' failed'}))
    expect(save).to_be_enabled()
    expect(caps).to_be_enabled()
    tab(card, '接続')
    caps.click()
    for _ in range(100):
        if len(held_caps) == 2: break
        page.wait_for_timeout(20)
    assert len(held_caps) == 2
    held_caps[1].fulfill(status=500, content_type='application/json', body='{"error":"retry failed"}')
    expect(caps).to_be_enabled()
