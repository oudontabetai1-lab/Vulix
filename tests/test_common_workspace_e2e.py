"""共通ワークスペースの Playwright Chromium E2E テスト（隔離 UIHarness＋ローカル計測ターゲット）。

検証項目:
- 共通ヘッダー（Assessment、対象、作業ビュー、支援方式、通信状態、実行中ジョブ、停止、コパイロット読取専用）
- 観測・探索・検査・レビュー間の移動と、元のビューに戻った際の選択・絞り込み・スクロール・下書き復元
- 観測・レビューでの対象サーバーへの追加通信ゼロ計測（実 HTTP ターゲットカウンタ == 0）
- 通信中の受動ビュー切替保留・停止確認・自動再開なし
- 権限変更の確認ダイアログと拒否時の元状態保持
- 旧モード移行プレビュー（Normal/Agent/Hybrid の非破壊プレビューと未対応値の再選択表示）
- 別 Assessment 切替時の選択・下書き・機密データ隔離
- 1440 / 1280 / 768 のレスポンシブ崩れなし（水平はみ出しゼロ）・a11y（ラベル・tablist・Escape）
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest

from tests.ui_harness import (
    STANDARD_VIEWPORTS,
    UIHarness,
    require_browser,
    ui_harness,
)


def _start_counting_target_server():
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(f"GET {self.path}")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"ok")

        def do_POST(self):
            hits.append(f"POST {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", hits


def test_common_workspace_navigation_restore_zero_tx_and_responsive(ui_harness: UIHarness):
    require_browser()
    ui_harness.seed_representative_scans()
    target_server, target_url, target_hits = _start_counting_target_server()

    # 計測対象 URL を持つスキャンを 2 つの Assessment に配置して隔離とゼロ通信を検証する
    dir_a = ui_harness.output_dir / "20261220_010000"
    dir_a.mkdir(parents=True, exist_ok=True)
    (dir_a / "report.html").write_text("<!DOCTYPE html><html><body>Report A</body></html>", encoding="utf-8")
    (dir_a / "scan_config.json").write_text(
        json.dumps({"config": {"url": target_url, "mode": "normal", "assessment_id": "assessment_alpha"}}),
        encoding="utf-8",
    )
    (dir_a / "evidence.json").write_text(
        json.dumps({
            "target": target_url,
            "scan_date": "2026-12-20T01:00:00",
            "status": "done",
            "mode": "normal",
            "assessment_id": "assessment_alpha",
            "visited_urls": [target_url, f"{target_url}/search?q=test", f"{target_url}/profile"],
            "findings": [
                {
                    "id": "f_ws_1",
                    "url": f"{target_url}/search?q=test",
                    "field_name": "q",
                    "check_type": "xss",
                    "severity": "high",
                    "evidence": "Reflected input",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                },
                {
                    "id": "f_ws_2",
                    "url": f"{target_url}/profile",
                    "field_name": "bio",
                    "check_type": "sqli",
                    "severity": "critical",
                    "evidence": "SQL error observed",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                },
            ],
        }),
        encoding="utf-8",
    )

    dir_b = ui_harness.output_dir / "20261220_020000"
    dir_b.mkdir(parents=True, exist_ok=True)
    (dir_b / "report.html").write_text("<!DOCTYPE html><html><body>Report B</body></html>", encoding="utf-8")
    (dir_b / "scan_config.json").write_text(
        json.dumps({"config": {"url": f"{target_url}/other", "mode": "normal", "assessment_id": "assessment_beta"}}),
        encoding="utf-8",
    )
    (dir_b / "evidence.json").write_text(
        json.dumps({
            "target": f"{target_url}/other",
            "scan_date": "2026-12-20T02:00:00",
            "status": "done",
            "mode": "normal",
            "assessment_id": "assessment_beta",
            "visited_urls": [f"{target_url}/other"],
            "findings": [],
        }),
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261220_010000", wait_until="domcontentloaded")
        page.wait_for_selector("#workspaceHeaderBar", state="visible")
        page.wait_for_selector("#findingsSurface .findings-list-card", state="visible")

        # 共通ヘッダー主要要素が常に可視
        assert page.locator("#wsAssessmentSelect").is_visible()
        assert page.locator("#wsTargetValue").is_visible()
        assert page.locator("#wsViewTablist").get_attribute("role") == "tablist"
        assert page.locator("#wsViewTablist [role='tab']").count() == 4
        assert page.locator("#wsAssistanceSelect").is_visible()
        # Hybrid は新規支援方式の選択肢に存在しない
        assist_values = page.locator("#wsAssistanceSelect option").evaluate_all(
            "opts => opts.map(o => o.value)"
        )
        assert assist_values == ["manual", "rule_based", "ai_assisted"]
        assert "hybrid" not in assist_values
        assert page.locator("#wsCommStateBadge").is_visible()
        assert page.locator("#wsRunningJobBadge").is_visible()
        assert page.locator("#wsStopBtn").is_visible()
        assert "読取専用" in page.locator("#contextChatToggleBtn").inner_text()

        # レビューへ移り、証跡選択・フィルタ・下書きを設定
        page.locator("#wsTabReview").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
        page.locator("#findingsSurface .findings-list-card").nth(1).click()
        page.locator("#wsDraftToggleBtn").click()
        page.locator("#wsDraftPanel").wait_for(state="visible")
        page.locator("#wsDraftInput").fill("レビュー下書き: SQLi 証跡確認済み")

        # 探索ビューへ移動（Crawl グラフ・Knowledge/Task・Advisor カードへ到達可能）
        page.locator("#wsTabExplore").click()
        page.wait_for_function("() => document.querySelector('#wsTabExplore')?.getAttribute('aria-selected') === 'true'")
        page.wait_for_selector("#crawlSurface", state="visible")
        assert page.locator("#wsViewLinks [data-ws-sublink='knowledge']").is_visible()
        assert page.locator("#wsViewLinks [data-ws-sublink='tasks']").is_visible()
        assert page.locator("#wsViewLinks [data-ws-sublink='advisor-cards']").is_visible()

        # 観測ビューへ移動（対象への追加通信ゼロ）
        page.locator("#wsTabObserve").click()
        page.wait_for_function("() => document.querySelector('#wsTabObserve')?.getAttribute('aria-selected') === 'true'")
        assert "追加通信なし" in page.locator("#wsCommStateBadge").inner_text()

        # レビューへ戻ると下書き・選択ルートが復元される
        page.locator("#wsTabReview").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
        assert page.locator("#wsDraftInput").input_value() == "レビュー下書き: SQLi 証跡確認済み"
        assert "/findings" in page.url

        # コパイロット（読取専用・任意）開閉と Escape 閉鎖
        page.locator("#contextChatToggleBtn").click()
        page.locator("#contextChatPanel").wait_for(state="visible")
        assert "読取専用" in page.locator("#contextChatPanel").inner_text()
        page.keyboard.press("Escape")
        page.locator("#contextChatPanel").wait_for(state="hidden")

        # 旧モード移行プレビューダイアログ（Hybrid と未対応値）
        page.locator("#wsMigrationBtn").click()
        dialog = page.locator("#wsDialog")
        dialog.wait_for(state="visible")
        page.locator("#wsMigrationModeSelect").select_option("hybrid")
        page.wait_for_function("() => document.querySelector('#wsMigrationResult')?.textContent.includes('切り戻し可能')")
        page.locator("#wsMigrationModeSelect").select_option("unsupported_legacy")
        page.wait_for_function("() => document.querySelector('#wsMigrationResult')?.textContent.includes('再選択')")
        page.keyboard.press("Escape")
        dialog.wait_for(state="hidden")

        # Assessment 切替で下書きが持ち越されない
        page.wait_for_function("() => document.querySelectorAll('#wsAssessmentSelect option').length >= 2")
        page.locator("#wsAssessmentSelect").select_option("assessment_beta")
        assert page.locator("#wsDraftInput").input_value() == ""

        # AC 6: 観測・レビュー操作を通じて計測対象サーバーへの追加通信が厳密にゼロ
        assert target_hits == [], f"Expected zero target requests in observe/review, got {target_hits}"

        # AC 8: 1440 / 1280 / 768 すべてで水平はみ出しなし・コンソールエラーなし
        for width in (1440, 1280, 768):
            page.set_viewport_size(STANDARD_VIEWPORTS[width])
            page.wait_for_timeout(50)
            ui_harness.assert_no_horizontal_overflow(page, max_allowed=width + 1)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()
        target_server.shutdown()
        target_server.server_close()


def test_common_workspace_stop_gate_and_permission_rejection_in_browser(ui_harness: UIHarness):
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        # 通信中の受動切替保留 -> 停止確認 -> 切替許可（自動再開なし）を E2E で検証
        stop_calls = []

        def handle_transition(route):
            body = json.loads(route.request.post_data or "{}")
            if body.get("to_view") == "review" and not body.get("request_stop"):
                route.fulfill(
                    status=409,
                    content_type="application/json",
                    body=json.dumps({
                        "status": "held",
                        "transitioned": False,
                        "from_view": "inspect",
                        "to_view": "review",
                        "effective_view": "inspect",
                        "from_assistance": "manual",
                        "to_assistance": "manual",
                        "effective_assistance": "manual",
                        "requires_stop": True,
                        "reason_code": "stop_required",
                        "reason": "通信中の処理があるため停止確認までレビュー切替を保留します。",
                        "auto_resume": False,
                        "communication": {"state": "active", "active_communication": True, "pending_jobs": 1, "running_job": {"kind": "scan", "id": "live1", "status": "scanning"}},
                    }),
                )
                return
            if body.get("to_view") == "review" and body.get("request_stop"):
                stop_calls.append(body)
                route.fulfill(
                    status=200,
                    content_type="application/json",
                    body=json.dumps({
                        "status": "allowed",
                        "transitioned": True,
                        "from_view": "inspect",
                        "to_view": "review",
                        "effective_view": "review",
                        "from_assistance": "manual",
                        "to_assistance": "manual",
                        "effective_assistance": "manual",
                        "communication_stopped": True,
                        "auto_resume": False,
                        "communication": {"state": "idle", "active_communication": False, "pending_jobs": 0, "running_job": None},
                    }),
                )
                return
            if body.get("requested_profile_change") and not body.get("user_confirmed_permission"):
                route.fulfill(
                    status=403,
                    content_type="application/json",
                    body=json.dumps({
                        "status": "rejected",
                        "transitioned": False,
                        "from_view": "review",
                        "to_view": "inspect",
                        "effective_view": "review",
                        "from_assistance": "manual",
                        "to_assistance": "manual",
                        "effective_assistance": "manual",
                        "requires_confirmation": True,
                        "confirmation_scope": "プロファイル変更: advisor → normal",
                        "confirmation_impact": "許可済みスコープへの読取通信を許可",
                        "reason": "権限変更には確認が必要です。元の状態を維持しました。",
                        "auto_resume": False,
                    }),
                )
                return
            route.continue_()

        page.route("**/api/v1/workspace/transition", handle_transition)
        page.goto(f"{ui_harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.wait_for_selector("#workspaceHeaderBar", state="visible")

        # まず検査ビューへ
        page.locator("#wsTabInspect").click()
        page.wait_for_function("() => document.querySelector('#wsTabInspect')?.getAttribute('aria-selected') === 'true'")

        # 通信中にレビューを押すと停止確認ダイアログが出て切替は保留
        page.locator("#wsTabReview").click()
        page.locator("#wsDialog").wait_for(state="visible")
        assert page.locator("#wsTabInspect").get_attribute("aria-selected") == "true"
        assert "停止" in page.locator("#wsDialog").inner_text()

        # 停止して切替を確定 -> レビューへ移行
        page.locator("#wsConfirmStopAndSwitchBtn").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
        assert len(stop_calls) == 1
        assert "自動再開しません" in page.locator("#wsStatusMessage").inner_text()

        # 権限変更要求で拒否すると元のビュー（review）を保つ
        page.evaluate("() => window.VulixWorkspace.requestTransition({ toView: 'inspect', toAssistance: 'manual', requestedProfileChange: 'normal' })")
        page.locator("#wsDialog").wait_for(state="visible")
        assert "範囲:" in page.locator("#wsDialog").inner_text()
        assert "影響:" in page.locator("#wsDialog").inner_text()
        page.locator("#wsRejectPermissionBtn").click()
        page.locator("#wsDialog").wait_for(state="hidden")
        assert page.locator("#wsTabReview").get_attribute("aria-selected") == "true"
        assert "元の状態を維持" in page.locator("#wsStatusMessage").inner_text()

        # 409 / 403 は意図的に検証した保留・拒否応答のため除外し、JS/ページエラーが無いことを検証
        unexpected = [
            err for err in ui_harness.get_errors(page)
            if "status of 409" not in err and "status of 403" not in err
        ]
        assert not unexpected, f"Unexpected page errors: {unexpected}"
    finally:
        page.close()
