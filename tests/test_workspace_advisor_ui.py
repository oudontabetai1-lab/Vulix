"""右ペインと探索開始面を実ブラウザと実 API で操作する。"""
import pytest
from pathlib import Path

from tests.ui_harness import UIHarness, STANDARD_VIEWPORTS, require_browser
from wscan.monitor import SESSION_COOKIE, _session_value


@pytest.mark.parametrize("width", [1440, 1280, 768])
def test_advisor_attach_question_evidence_note_and_return(width):
    require_browser()
    with UIHarness(auth_token="local-ui-fixture") as harness:
        harness.seed_representative_scans()
        page = harness.new_page(**STANDARD_VIEWPORTS[width])
        page.context.add_cookies([{"name": SESSION_COOKIE, "value": _session_value("local-ui-fixture"), "url": harness.server_url}])
        page.goto(harness.server_url + "/app#/findings?scan=20261026_100000")
        page.locator(".ctx-attach-btn").first.click()
        page.wait_for_selector(".ctx-chat-chip code")
        assert page.locator(".ctx-chat-chip code").first.text_content().startswith("ev:")
        page.get_by_label("Advisor パネル幅").focus()
        page.keyboard.press("ArrowRight")
        assert page.locator("#contextChatPanel").bounding_box()["width"] <= width
        page.locator("#ctxChatQuestionInput").fill("記録された根拠と不足している情報を教えてください")
        page.locator("#ctxChatSendBtn").click()
        page.wait_for_function("() => document.querySelector('#ctxChatStatusRegion').textContent.includes('回答状態:')")
        page.get_by_text("ノート・証跡を追加", exact=True).click()
        page.get_by_label("証跡またはノート", exact=True).fill("保存済み根拠を確認。次は手動検査設定を確認する。")
        page.get_by_role("button", name="Assessment にノートを保存", exact=True).click()
        page.wait_for_function("() => document.querySelector('#ctxAdvisorTools [role=status]').textContent === 'ノートを保存しました。'")
        assert (Path(harness._temp_dir.name) / "state" / "assessment_memory").is_dir()
        harness.save_doc_image(page, f"workspace-advisor-{width}")
        page.get_by_role("link", name="手動検査の設定へ戻る", exact=True).click()
        page.wait_for_url("**/app#/setup")
        page.keyboard.press("Escape")
        assert page.locator("#contextChatPanel").is_hidden()
        harness.assert_no_errors(page)


def test_exploration_preflight_manual_start_stop_and_unavailable_reasons():
    require_browser()
    with UIHarness() as harness:
        page = harness.new_page(**STANDARD_VIEWPORTS[1440])
        page.goto(harness.server_url + "/app#/setup")
        host = page.locator("#workspaceExploration")
        host.get_by_role("heading", name="探索専用プロファイル").wait_for()
        choices = host.locator("input[type=checkbox]")
        assert choices.count() == 4
        assert choices.nth(2).is_disabled()
        assert "権限不足" in host.text_content() or "LLM 無効" in host.text_content()
        choices.nth(3).check()
        host.get_by_role("button", name="選択方式の範囲を確認").click()
        confirm = host.get_by_role("button", name="許可対象・操作範囲・セッション・予算を確認して開始")
        confirm.wait_for()
        assert '"zero_additional_tx": true' in host.text_content()
        assert all("403" in error for error in harness.get_errors(page))
        harness.clear_errors(page)
        confirm.click()
        stop = host.get_by_role("button", name="手動観測 を停止")
        page.wait_for_function("() => [...document.querySelectorAll('#workspaceExploration button')].some(b => b.textContent === '手動観測 を停止' && !b.disabled)")
        harness.save_doc_image(page, "workspace-exploration")
        stop.click()
        page.wait_for_function("() => [...document.querySelectorAll('#workspaceExploration button')].some(b => b.textContent === '手動観測 を停止' && b.disabled)")
        harness.assert_no_errors(page)
