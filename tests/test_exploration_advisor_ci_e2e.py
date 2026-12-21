"""手動観測 UI→観測アーカイブ/サイトマップ→アラート/ノート→コンテキスト付きチャット→検査員レビューの必須 CI 実ブラウザ E2E。

UIHarness（隔離 main.py serve + headless Chromium）だけを用い、
外部ネットワークや攻撃スキャンを一切起こさずに UI 一貫動線を検証する。

データの役割分担を明示する:
- ライブ実行: 手動観測ランチャーの確認トークン取得→開始→停止（外部送信ゼロ）。
  実ループバック対象サーバーに対する実ブラウザのワイヤーゼロ追加通信証明は
  `tests/test_exploration_methods_matrix_e2e.py` で検証する。
- シード済みアーカイブ: `evidence.json` / `http_requests.jsonl` / `passive_alerts.json` を
  明示的に事前配置し、サイトマップ（Dual-Graph）・通知重複統合/案件隔離・Assessment Memory
  ノート保存・コンテキスト付きチャット・Advisor カードレビューの UI と API 永続化を検証する。
"""
from __future__ import annotations

import json
from pathlib import Path

from playwright.sync_api import expect

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser
from wscan.monitor import SESSION_COOKIE, _session_value


SCAN_ID = "20261221_050000"
OTHER_SCAN_ID = "20261221_051000"
SYNTH_COOKIE = "synth-ci-e2e-cookie-001"
SYNTH_NOTE_SECRET = "synth-note-secret-002"


def _seed_workflow_scans(output_dir: Path) -> None:
    """一連のワークフロー E2E 用の合成保存データを配置する（対象サーバーへの通信なし）。"""
    scan_dir = output_dir / SCAN_ID
    scan_dir.mkdir(parents=True, exist_ok=True)
    target = "http://qa-e2e.internal.local"

    (scan_dir / "report.html").write_text("<!doctype html><html><body>QA E2E Report</body></html>", encoding="utf-8")
    (scan_dir / "scan_config.json").write_text(
        json.dumps({
            "config": {
                "url": target,
                "mode": "normal",
                "llm": "none",
                "assessment_id": "default",
                "toggles": {"exploration_only_profile": True},
            }
        }),
        encoding="utf-8",
    )
    (scan_dir / "evidence.json").write_text(
        json.dumps({
            "target": target,
            "scan_date": "2026-12-21T05:00:00Z",
            "status": "done",
            "mode": "normal",
            "assessment_id": "default",
            "visited_urls": [f"{target}/", f"{target}/spa", f"{target}/api/items"],
            "findings": [
                {
                    "id": "f_e2e_1",
                    "url": f"{target}/spa",
                    "field_name": "q",
                    "check_type": "xss",
                    "severity": "high",
                    "evidence": f"Reflected value observed; Cookie: qa_session={SYNTH_COOKIE}",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                }
            ],
        }),
        encoding="utf-8",
    )
    (scan_dir / "http_requests.jsonl").write_text(
        "\n".join([
            json.dumps({
                "id": "tr_e2e_1",
                "ts": 1766293200.0,
                "method": "GET",
                "url": f"{target}/spa",
                "status": 200,
                "source": "manual",
                "session_id": "bs_e2e_1",
                "actor": "manual",
                "observation": {
                    "state_key": "overview",
                    "exploration_method": "manual_observation",
                    "exploration_status": "page",
                    "evidence_provenance": "observed",
                },
            }),
            json.dumps({
                "id": "tr_e2e_2",
                "ts": 1766293205.0,
                "method": "GET",
                "url": f"{target}/api/items",
                "status": 200,
                "source": "manual",
                "session_id": "bs_e2e_1",
                "actor": "manual",
                "observation": {
                    "exploration_method": "manual_observation",
                    "exploration_status": "http_exchange",
                    "evidence_provenance": "observed",
                },
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    (scan_dir / "passive_alerts.json").write_text(
        json.dumps({
            "alerts": [
                {
                    "alert_id": "al_e2e_dup",
                    "rule_id": "missing_content-security-policy",
                    "severity": "medium",
                    "url": f"{target}/spa",
                    "status": "open",
                    "evidence": {
                        "reason": "Missing CSP header",
                        "capture_ids": ["capture-sha256:111111111111111111111111"],
                        "timestamps": ["2026-12-21T05:00:01Z"],
                    },
                },
                {
                    "alert_id": "al_e2e_dup",
                    "rule_id": "missing_content-security-policy",
                    "severity": "medium",
                    "url": f"{target}/spa",
                    "status": "open",
                    "evidence": {
                        "reason": "Missing CSP header",
                        "capture_ids": ["capture-sha256:222222222222222222222222"],
                        "timestamps": ["2026-12-21T05:00:02Z"],
                    },
                },
            ]
        }),
        encoding="utf-8",
    )

    # 隔離検証用の別 Assessment スキャン
    other_dir = output_dir / OTHER_SCAN_ID
    other_dir.mkdir(parents=True, exist_ok=True)
    (other_dir / "report.html").write_text("<!doctype html><html><body>Other</body></html>", encoding="utf-8")
    (other_dir / "evidence.json").write_text(
        json.dumps({
            "target": "http://other-assess.internal.local",
            "scan_date": "2026-12-21T05:10:00Z",
            "status": "done",
            "mode": "normal",
            "assessment_id": "assessment_isolated_b",
            "visited_urls": ["http://other-assess.internal.local/secret"],
            "findings": [],
        }),
        encoding="utf-8",
    )
    (other_dir / "passive_alerts.json").write_text(
        json.dumps({
            "alerts": [
                {
                    "alert_id": "al_other_only",
                    "rule_id": "info_tech_headers",
                    "severity": "critical",
                    "url": "http://other-assess.internal.local/secret",
                    "status": "open",
                    "evidence": {"reason": "OTHER_ASSESSMENT_MARKER"},
                }
            ]
        }),
        encoding="utf-8",
    )


def test_manual_observe_to_sitemap_notes_alerts_chat_and_inspector_review_ci_e2e():
    """手動観測開始/停止→サイトマップ/観測確認→アラート/ノート→コンテキストチャット→検査員レビューを一貫検証。"""
    require_browser()
    with UIHarness(auth_token="local-ci-e2e-token") as harness:
        _seed_workflow_scans(harness.output_dir)
        base = harness.server_url
        page = harness.new_page(**STANDARD_VIEWPORTS[1440])
        page.context.add_cookies([
            {"name": SESSION_COOKIE, "value": _session_value("local-ci-e2e-token"), "url": base}
        ])
        external_blocked: list[str] = []

        def _loopback_only(route):
            req_url = route.request.url
            if req_url.startswith(base + "/") or req_url == base:
                route.continue_()
            else:
                external_blocked.append(f"{route.request.method} {req_url}")
                route.abort()

        page.context.route("**/*", _loopback_only)
        try:
            # 1. ライブ手動観測ランチャー（独立軸ヘッダー・LLM 無効・単回確認トークンによる開始/停止）
            page.goto(f"{base}/app#/setup", wait_until="domcontentloaded")
            page.wait_for_selector("#workspaceHeaderBar", state="visible")
            assist_opts = page.locator("#wsAssistanceSelect option").evaluate_all("opts => opts.map(o => o.value)")
            assert assist_opts == ["manual", "rule_based", "ai_assisted"]
            harness.assert_no_errors(page)

            host = page.locator("#workspaceExploration")
            host.get_by_role("heading", name="探索専用プロファイル").wait_for()
            assert host.locator("input[value=llm_browser_agent]").is_disabled()
            host.locator("input[value=manual_observation]").check()
            # 確認トークンなし初回 POST は仕様通り 403 + requires_confirmation を返す（コンソール 403 は 1 件のみ許容）
            host.get_by_role("button", name="選択方式の範囲を確認").click()
            confirm = host.get_by_role("button", name="許可対象・操作範囲・セッション・予算を確認して開始")
            confirm.wait_for()
            assert '"zero_additional_tx": true' in (host.text_content() or "")
            preflight_errors = harness.get_errors(page)
            assert len(preflight_errors) == 1 and "403" in preflight_errors[0] and "pageerror" not in preflight_errors[0].lower()
            harness.clear_errors(page)
            confirm.click()
            stop_btn = host.get_by_role("button", name="手動観測 を停止", exact=True)
            expect(stop_btn).to_be_enabled()
            stop_btn.click()
            expect(stop_btn).to_be_disabled()
            harness.assert_no_errors(page)

            # 2. シード済み観測アーカイブ（http_requests.jsonl）がサイトマップ（Crawl / Knowledge View）へ投影される
            page.goto(f"{base}/app#/crawl?scan={SCAN_ID}", wait_until="domcontentloaded")
            page.wait_for_selector("#crawlSurface", state="visible")
            dual = page.request.get(f"{base}/api/v1/scans/{SCAN_ID}/dual-graph").json()
            entity_urls = {
                str((e.get("metadata") or {}).get("url") or e.get("label") or "")
                for e in dual["knowledge_view"]["entities"]
            }
            assert any("/spa" in u for u in entity_urls)
            assert any("/api/items" in u for u in entity_urls)
            assert SYNTH_COOKIE not in json.dumps(dual)

            # 3. Findings 画面から証跡を添付してコンテキスト付きチャット・アラート・ノート・検査員レビューを実行
            page.goto(f"{base}/app#/findings?scan={SCAN_ID}", wait_until="domcontentloaded")
            page.wait_for_selector(".ctx-attach-btn", state="visible")
            page.locator(".ctx-attach-btn").first.click()
            expect(page.locator(".ctx-chat-chip code")).to_have_text("ev:finding:f_e2e_1")

            advisor_status = page.locator("#ctxAdvisorTools > p[role=status]")

            # アラート（重複統合＋他 Assessment 隔離）: refreshNotifications() 完了後の実明細行を待機する
            notices_section = page.locator("#ctxAdvisorTools > details", has_text="通知（受動アラート・分析結果）")
            notices_section.locator("> summary").click()
            notice_rows = notices_section.locator("details")
            expect(notice_rows).to_have_count(1)
            expect(notice_rows.locator("> summary")).to_contain_text("受動アラート")
            assert "OTHER_ASSESSMENT_MARKER" not in (notices_section.text_content() or "")

            # ノート（Assessment Memory へ保存＋秘密値マスク）
            notes_section = page.locator("#ctxAdvisorTools > details", has_text="ノート・証跡を追加")
            notes_section.locator("> summary").click()
            notes_section.get_by_label("証跡またはノート", exact=True).fill(
                f"手動観測メモ: Cookie: qa_session={SYNTH_NOTE_SECRET} を除外して記録"
            )
            save_note_btn = notes_section.get_by_role("button", name="Assessment にノートを保存", exact=True)
            save_note_btn.click()
            expect(advisor_status).to_have_text("ノートを保存しました。")
            expect(save_note_btn).to_be_enabled()
            mem_resp = page.request.get(f"{base}/api/v1/projects/default/assessments/default/memory").text()
            assert SYNTH_NOTE_SECRET not in mem_resp

            # コンテキスト付きチャット（LLM 無効でも明示状態で安全に応答）
            page.locator("#ctxChatQuestionInput").fill("添付した根拠と不足している観測を教えてください")
            page.locator("#ctxChatSendBtn").click()
            expect(page.locator("#ctxChatStatusRegion")).to_contain_text("回答状態:")
            assert SYNTH_COOKIE not in (page.locator("#contextChatPanel").text_content() or "")

            # 検査員レビュー（対象 Advisor カードを位置ではなく card.id で特定し、非同期更新の完了を厳密待機する）
            cards_resp = page.request.get(f"{base}/api/v1/scans/{SCAN_ID}/advisor-cards")
            assert cards_resp.status == 200
            target_card = next(
                c for c in cards_resp.json()["cards"]
                if c.get("kind") == "finding_review" and c.get("check_id") == "xss"
            )
            target_card_id = target_card["id"]

            review_section = page.locator("#ctxAdvisorTools > details", has_text="手動分析・再分析・提案レビュー")
            review_section.locator("> summary").click()
            target_card_el = review_section.locator("details", has=page.locator("pre", has_text=target_card_id))
            expect(target_card_el).to_have_count(1)
            target_card_el.locator("> summary").click()
            review_reason = "再現手順を確認後に判断するため保留"
            target_card_el.get_by_label("分析・レビュー理由").fill(review_reason)
            hold_btn = target_card_el.get_by_role("button", name="保留", exact=True)
            hold_btn.click()

            # advisor-panel-module.js は /review POST 直後に status を更新し、続く /memory POST 完了後に
            # <pre> の JSON を書き換えてボタンを再度有効化する。よって <pre> とボタン有効化の両方を待機する。
            expect(advisor_status).to_have_text("分析・レビュー履歴を保存しました。")
            expect(target_card_el.locator("pre")).to_contain_text('"review_status": "deferred"')
            expect(target_card_el.locator("pre")).to_contain_text('"action": "hold"')
            expect(target_card_el.locator("pre")).to_contain_text(review_reason)
            expect(hold_btn).to_be_enabled()

            # 永続化されたカード状態と Assessment Memory のレビュー記録も API で突合する
            updated_cards = page.request.get(f"{base}/api/v1/scans/{SCAN_ID}/advisor-cards").json()["cards"]
            updated_card = next(c for c in updated_cards if c["id"] == target_card_id)
            assert updated_card["review_status"] == "deferred"
            assert any(
                h.get("action") == "hold" and h.get("reason") == review_reason
                for h in (updated_card.get("history") or [])
            )
            mem_after_review = page.request.get(f"{base}/api/v1/projects/default/assessments/default/memory").text()
            assert target_card_id in mem_after_review

            assert external_blocked == [], f"Unexpected external requests: {external_blocked}"
            harness.assert_no_errors(page)
        finally:
            page.close()
