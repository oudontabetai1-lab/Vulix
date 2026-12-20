"""Context Chat (Advisor) UI 契約・アクセシビリティ検証テスト。

Node.js による純粋関数契約検証と、UIHarness（Playwright Chromium）による
/app パネル操作・ラベル・WAI-ARIA tablist・Escape 閉鎖・添付/取り外し・複数会話の
動作検証を行う（実外部通信なし）。
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from tests.ui_harness import (
    STANDARD_VIEWPORTS,
    UIHarness,
    require_browser,
    ui_harness,
)

ROOT = Path(__file__).resolve().parents[1]
MODULE_JS = ROOT / "templates" / "ui" / "context-chat-module.js"


def test_context_chat_js_pure_helpers_contract():
    """context-chat-module.js の純粋ヘルパーが安全リンク・鮮度・予算表示を正しく処理する。"""
    script = f"""
    const mod = require({json.dumps(str(MODULE_JS))});
    const out = {{
      safeHash: mod.safeUiHref('#/findings?scan=s1&finding=f1'),
      blockedJs: mod.safeUiHref('javascript:alert(1)'),
      blockedHttp: mod.safeUiHref('https://evil.example/'),
      freshCls: mod.freshnessBadgeClass('fresh'),
      staleCls: mod.freshnessBadgeClass('stale'),
      missingCls: mod.freshnessBadgeClass('missing'),
      notice: mod.formatBudgetNotice({{
        total_chars: 1200,
        budget_chars: 10000,
        included_count: 2,
        max_items: 12,
        omission_notice: '上限超過により 1 件省略しました。'
      }})
    }};
    console.log(JSON.stringify(out));
    """
    proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout)
    assert res["safeHash"] == "#/findings?scan=s1&finding=f1"
    assert res["blockedJs"] == "#/portal"
    assert res["blockedHttp"] == "#/portal"
    assert res["freshCls"] == "ctx-fresh-fresh"
    assert res["staleCls"] == "ctx-fresh-stale"
    assert res["missingCls"] == "ctx-fresh-missing"
    assert "2/12" in res["notice"]
    assert "省略" in res["notice"]


def test_context_chat_panel_a11y_attach_detach_and_conversations(ui_harness: UIHarness):
    """/app のコンテキストチャットパネルの a11y・添付・取り外し・複数会話・Escape 閉鎖を検証する。"""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261026_100000")
        page.wait_for_selector(".findings-list-card")

        # 1. Findings 詳細から「💬 チャットへ添付」でパネルが開き、項目が添付される
        attach_btn = page.locator(".ctx-attach-btn").first
        attach_btn.wait_for(state="visible")
        attach_btn.click()

        panel = page.locator("#contextChatPanel")
        panel.wait_for(state="visible")
        assert panel.get_attribute("role") == "region"
        assert panel.get_attribute("aria-label") == "コンテキストチャット（Advisor）"

        # 2. Advisor 状態バナーが初期表示・取得後ともに空にならず、状態が明示表示される
        page.wait_for_selector('#ctxChatAdvisorBanner[data-state]:not([data-state="loading"])')
        banner = page.locator("#ctxChatAdvisorBanner")
        banner.wait_for(state="visible")
        banner_text = (banner.text_content() or "").strip()
        assert banner_text, "Advisor banner text must not be empty"
        assert "Advisor" in banner_text or "LLM" in banner_text

        # 3. 添付チップに証跡 ID（ev:finding:...）が表示される
        page.wait_for_selector(".ctx-chat-chip code")
        ev_text = page.locator(".ctx-chat-chip code").first.text_content() or ""
        assert ev_text.startswith("ev:finding:")
        ui_harness.save_doc_image(page, "app-context-chat")

        # 4. WAI-ARIA tablist の構造とキーボード操作（ArrowRight で「添付コンテキスト」タブへ切替）
        tablist = page.locator(".ctx-chat-tablist")
        assert tablist.get_attribute("role") == "tablist"
        chat_tab = page.locator("#ctxChatTab-chat")
        chat_tab.focus()
        page.keyboard.press("ArrowRight")
        assert page.locator("#ctxChatTab-context").get_attribute("aria-selected") == "true"
        assert page.locator("#ctxChatPanel-context").is_visible()

        # 5. パネル内の全表示フォームコントロールにアクセシブルラベルがある
        unlabeled = page.evaluate("""() => {
            const panel = document.getElementById('contextChatPanel');
            const controls = Array.from(panel.querySelectorAll('input:not([type="hidden"]), select, textarea'));
            const bad = [];
            for (const c of controls) {
                if (c.offsetParent === null && !c.getClientRects().length) continue;
                const ok = Boolean(
                    (c.getAttribute('aria-label') || '').trim()
                    || (c.id && document.querySelector(`label[for="${c.id}"]`))
                    || c.closest('label')
                );
                if (!ok) bad.push(c.outerHTML.slice(0, 120));
            }
            return bad;
        }""")
        assert unlabeled == [], f"Unlabeled controls in context chat panel: {unlabeled}"

        # 6. 取り外し操作が動作する
        page.locator("#ctxChatAttachedList .ctx-chat-mini-btn").first.click()
        page.wait_for_function("() => document.querySelectorAll('.ctx-chat-chip').length === 0")
        assert page.locator(".ctx-chat-chip").count() == 0

        # 7. 会話一覧タブで複数会話を作成できる
        page.locator("#ctxChatTab-conversations").click()
        page.locator("#ctxChatNewConvBtn").click()
        page.wait_for_function("() => document.querySelectorAll('#ctxChatConvList .ctx-chat-item-card').length >= 2")
        assert page.locator("#ctxChatConvList .ctx-chat-item-card").count() >= 2

        # 8. Escape キーでパネルが閉じてトグルボタンへフォーカスが戻る（トラップなし）
        page.keyboard.press("Escape")
        panel.wait_for(state="hidden")
        assert page.locator("#contextChatToggleBtn").get_attribute("aria-expanded") == "false"
    finally:
        page.close()


def test_context_chat_structured_answer_and_citation_navigation(ui_harness: UIHarness):
    """回答の 4 区分表示・架空証跡の未確認表示・出典リンクから詳細画面への復帰を検証する。"""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])

    try:
        # ブラウザ側の質問送信応答をスタブ化して 4 区分 + 未確認 + 出典リンク描画を検証
        def _fulfill_turn(route):
            body = {
                "conversation": {
                    "id": "chat_ui_test",
                    "title": "UI 検証",
                    "scope": {"project_id": "default", "assessment_id": "default", "scan_id": "20261026_100000"},
                    "attached_items": [{"kind": "finding", "item_id": "f1", "assessment_id": "default", "scan_id": "20261026_100000"}],
                    "messages": [
                        {"id": "m1", "role": "user", "text": "根拠を整理してください", "created_at": "2026-12-20T06:00:00Z"},
                        {
                            "id": "m2",
                            "role": "assistant",
                            "status": "succeeded",
                            "reason": "ok",
                            "created_at": "2026-12-20T06:00:01Z",
                            "answer": {
                                "valid": True,
                                "observed_facts": [
                                    {
                                        "statement": "SQLi 検出結果が記録されています。",
                                        "evidence_ids": ["ev:finding:f1"],
                                        "citations": [
                                            {
                                                "evidence_id": "ev:finding:f1",
                                                "kind": "finding",
                                                "item_id": "f1",
                                                "label": "[HIGH] sqli",
                                                "freshness": "snapshot",
                                                "ui_link": "#/findings?scan=20261026_100000&finding=f1",
                                            }
                                        ],
                                    }
                                ],
                                "unverified_claims": [
                                    {"statement": "架空証跡に基づく未確認主張", "status": "unverified", "rejected_evidence_ids": ["ev:finding:ghost"]}
                                ],
                                "inferences": ["パラメータ化不足の可能性があります。"],
                                "verification_items": ["該当クエリのバインド実装を確認してください。"],
                                "limitations": ["文脈に存在しない架空の証跡 ID（ev:finding:ghost）を検出したため出典から除外しました。"],
                                "rejected_evidence_ids": ["ev:finding:ghost"],
                            },
                        },
                    ],
                },
                "turn": {"status": "succeeded"},
                "resolved_context": {
                    "items": [],
                    "included_count": 1,
                    "max_items": 12,
                    "total_chars": 300,
                    "budget_chars": 10000,
                    "omission_notice": "",
                },
            }
            route.fulfill(status=200, content_type="application/json", body=json.dumps(body))

        page.route("**/api/v1/context-chat/conversations/*/messages", _fulfill_turn)
        page.goto(f"{ui_harness.server_url}/app#/portal")
        page.wait_for_selector("#contextChatToggleBtn")
        page.locator("#contextChatToggleBtn").click()
        page.locator("#contextChatPanel").wait_for(state="visible")
        page.wait_for_selector("#ctxChatQuestionInput")

        page.locator("#ctxChatQuestionInput").fill("根拠を整理してください")
        page.locator("#ctxChatSendBtn").click()

        page.wait_for_selector(".ctx-ans-facts .ctx-citation-link")
        assert page.locator(".ctx-ans-facts").is_visible()
        assert page.locator(".ctx-ans-unverified").is_visible()
        assert page.locator(".ctx-ans-inferences").is_visible()
        assert page.locator(".ctx-ans-verifications").is_visible()
        assert page.locator(".ctx-ans-limitations").is_visible()

        # 出典リンクから Findings 詳細へ戻れる
        cite = page.locator(".ctx-ans-facts .ctx-citation-link").first
        assert cite.get_attribute("href") == "#/findings?scan=20261026_100000&finding=f1"
        cite.click()
        page.wait_for_function("() => location.hash.includes('/findings') && location.hash.includes('20261026_100000')")
    finally:
        page.close()
