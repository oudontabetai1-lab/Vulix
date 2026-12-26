"""LLM settings against real serve, isolated settings and loopback HTTP only."""
from __future__ import annotations

import json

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
