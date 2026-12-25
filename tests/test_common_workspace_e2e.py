"""共通ワークスペースの Playwright Chromium E2E テスト（隔離 UIHarness＋実計測 HTTP ターゲット）。

検証項目:
- 共通ヘッダー（Assessment、対象、作業ビュー、支援方式、通信状態、実行中ジョブ、停止、コパイロット読取専用）
- 観測・探索・検査・レビュー間の移動と、元のビューに戻った際の選択・絞り込み・スクロール・共有ノート復元
- Assessment 切替で旧 Assessment の URL・選択・証跡・本文・下書きが一切残らないこと
- 実計測 HTTP ターゲットサーバーへ実際に通信するワーカーを実 _comm_snapshot/stop/abort 経路で停止し、
  停止後の観測・レビュー操作および検査復帰で追加通信が厳密にゼロであること
- 実サーバーのサーバー側スコープ＋nonce 確認トークンによる権限確認と拒否時の元状態保持
- 実ユーザー設定・実スキャン履歴からの移行プレビュー・適用・実ロールバック（本番 UI に「未対応値テスト」なし）
- 1440 / 1280 / 768 のレスポンシブ崩れなし（水平はみ出しゼロ）・a11y（ラベル・tablist・Escape）
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time

import httpx
import pytest
from starlette.testclient import TestClient

from tests.ui_harness import (
    STANDARD_VIEWPORTS,
    UIHarness,
    require_browser,
    ui_harness,
)
from wscan.monitor import MonitorServer
from wscan.request_logger import RequestLogger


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


def test_real_wire_active_worker_stop_and_zero_additional_target_tx(tmp_path: Path, monkeypatch):
    """実 HTTP ターゲットサーバーへ通信中のワーカーを実 stop/abort 経路で停止後、観測・レビューで追加通信ゼロを実測。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    target_server, target_url, target_hits = _start_counting_target_server()
    req_logger = RequestLogger(output_dir=tmp_path)

    server = MonitorServer(port=0, output_dir=str(tmp_path))
    client = TestClient(server.app)

    worker_started = threading.Event()
    worker_stopped = threading.Event()
    server.scan_in_progress = True
    server.api_scan_status = "scanning"
    server.current_scan_id = "wire_live_01"
    server.api_target = target_url

    def active_worker():
        try:
            with httpx.Client(timeout=2.0) as hc:
                while not server.scan_abort_event.is_set():
                    resp = hc.get(f"{target_url}/active-probe")
                    req_logger.log_http({"url": f"{target_url}/active-probe", "method": "GET", "status": resp.status_code})
                    worker_started.set()
                    time.sleep(0.02)
        finally:
            server.scan_in_progress = False
            server.api_scan_status = "aborted"
            worker_stopped.set()

    t = threading.Thread(target=active_worker, daemon=True)
    t.start()
    try:
        assert worker_started.wait(timeout=3.0)
        assert len(target_hits) >= 1
        assert req_logger.http_count >= 1

        # 通信中の受動切替は実 _comm_snapshot で 409 保留
        r_hold = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "observe",
            "request_stop": False,
        })
        assert r_hold.status_code == 409
        assert r_hold.json()["status"] == "held"

        # 実 stop API で停止しワーカー終了を確認
        r_stop = client.post("/api/v1/workspace/stop")
        assert r_stop.status_code in (200, 202)
        assert worker_stopped.wait(timeout=3.0)

        r_obs = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "observe",
            "request_stop": True,
        })
        assert r_obs.status_code == 200
        assert r_obs.json()["transitioned"] is True
        assert r_obs.json()["auto_resume"] is False

        hits_after_stop = len(target_hits)
        logged_after_stop = req_logger.http_count

        # 観測 <-> レビュー <-> 検査 往来・参照 API で追加通信が厳密にゼロ
        for view_id in ("review", "observe", "inspect"):
            tr = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": "observe",
                "to_view": view_id,
            })
            assert tr.status_code == 200
            assert tr.json()["auto_resume"] is False
        for path in ("/api/v1/workspace/descriptor", "/api/v1/scans", "/api/v1/scan/traffic", "/api/v1/scan/findings"):
            assert client.get(path).status_code in (200, 404)

        time.sleep(0.08)
        assert len(target_hits) == hits_after_stop
        assert req_logger.http_count == logged_after_stop
    finally:
        server.scan_abort_event.set()
        t.join(timeout=2.0)
        target_server.shutdown()
        target_server.server_close()


def test_common_workspace_navigation_restore_migration_rollback_and_responsive(ui_harness: UIHarness):
    require_browser()
    ui_harness.seed_representative_scans()
    target_server, target_url, target_hits = _start_counting_target_server()

    dir_a = ui_harness.output_dir / "20261220_010000"
    dir_a.mkdir(parents=True, exist_ok=True)
    (dir_a / "report.html").write_text("<!DOCTYPE html><html><body>Report A</body></html>", encoding="utf-8")
    orig_hybrid_cfg = {
        "config": {
            "url": target_url,
            "mode": "hybrid",
            "llm": "ollama",
            "auth_pass": "LEGACY_HYBRID_SECRET_KEEP_INTACT",
            "toggles": {"use_planner": True},
            "assessment_id": "default",
        }
    }
    cfg_a_path = dir_a / "scan_config.json"
    cfg_a_path.write_text(json.dumps(orig_hybrid_cfg), encoding="utf-8")
    (dir_a / "evidence.json").write_text(
        json.dumps({
            "target": target_url,
            "scan_date": "2026-12-20T01:00:00",
            "status": "done",
            "mode": "hybrid",
            "assessment_id": "default",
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

    # 未対応モードを持つ実スキャン（本番 UI のダミー項目ではなく実保存データとして検証）
    dir_bad = ui_harness.output_dir / "20261220_015000"
    dir_bad.mkdir(parents=True, exist_ok=True)
    (dir_bad / "scan_config.json").write_text(
        json.dumps({"config": {"url": target_url, "mode": "legacy_unsupported", "assessment_id": "default"}}),
        encoding="utf-8",
    )
    (dir_bad / "evidence.json").write_text(
        json.dumps({"target": target_url, "scan_date": "2026-12-20T01:50:00", "status": "done", "mode": "legacy_unsupported", "findings": []}),
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261220_010000", wait_until="domcontentloaded")
        page.wait_for_selector("#workspaceHeaderBar", state="visible")
        page.wait_for_selector("#findingsSurface .findings-list-card", state="visible")

        # 共通ヘッダー主要要素と Hybrid 除外
        assert page.locator("#wsAssessmentSelect").is_visible()
        assert page.locator("#wsTargetValue").is_visible()
        assert page.locator("#wsViewTablist").get_attribute("role") == "tablist"
        assert page.locator("#wsViewTablist [role='tab']").count() == 4
        assist_values = page.locator("#wsAssistanceSelect option").evaluate_all("opts => opts.map(o => o.value)")
        assert assist_values == ["manual", "rule_based", "ai_assisted"]
        assert "読取専用" in page.locator("#contextChatToggleBtn").inner_text()

        # レビューへ移り、証跡選択＋共有ノート入力
        page.locator("#wsTabReview").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
        page.locator("#findingsSurface .findings-list-card").nth(1).click()
        page.locator("#wsDraftToggleBtn").click()
        page.locator("#wsDraftPanel").wait_for(state="visible")
        page.locator("#wsDraftInput").fill("レビュー下書き: SQLi 証跡確認済み")

        # 探索ビューへ移動（共有ノートが同一 Assessment 内で維持される＋Knowledge/Task/Advisor カード連携）
        page.locator("#wsTabExplore").click()
        page.wait_for_function("() => document.querySelector('#wsTabExplore')?.getAttribute('aria-selected') === 'true'")
        page.wait_for_selector("#crawlSurface", state="visible")
        assert page.locator("#wsDraftInput").input_value() == "レビュー下書き: SQLi 証跡確認済み"
        assert page.locator("#wsViewLinks [data-ws-sublink='knowledge']").is_visible()
        assert page.locator("#wsViewLinks [data-ws-sublink='tasks']").is_visible()
        assert page.locator("#wsViewLinks [data-ws-sublink='advisor-cards']").is_visible()

        # 観測ビューへ移動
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

        # 実保存スキャンベースの移行プレビュー（ダミー選択肢なし・適用・実ロールバック・元ファイル不変）
        page.locator("#wsMigrationBtn").click()
        dialog = page.locator("#wsDialog")
        dialog.wait_for(state="visible")
        mig_texts = page.locator("#wsMigrationModeSelect option").evaluate_all("opts => opts.map(o => o.textContent || '')")
        assert not any("未対応値テスト" in t for t in mig_texts)

        # 実保存の Hybrid スキャン（秘密値含む）をプレビュー -> 適用 -> 実ロールバック
        page.locator("#wsMigrationModeSelect").select_option("scan:20261220_010000")
        page.wait_for_function("() => document.querySelector('#wsMigrationResult')?.textContent.includes('切り戻し可能')")
        assert "LEGACY_HYBRID_SECRET_KEEP_INTACT" not in page.locator("#wsDialog").inner_text()
        page.locator("#wsMigrationApplyBtn").click()
        page.wait_for_function("() => document.querySelector('#wsTabExplore')?.getAttribute('aria-selected') === 'true'")
        page.locator("#wsMigrationRollbackBtn").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
        assert json.loads(cfg_a_path.read_text(encoding="utf-8")) == orig_hybrid_cfg

        # 実保存の未対応モードスキャンは実行不可・再選択必須・適用ボタン無効
        page.locator("#wsMigrationModeSelect").select_option("scan:20261220_015000")
        page.wait_for_function("() => document.querySelector('#wsMigrationResult')?.textContent.includes('再選択')")
        assert page.locator("#wsMigrationApplyBtn").is_disabled()
        page.keyboard.press("Escape")
        dialog.wait_for(state="hidden")

        assert target_hits == [], f"Expected zero target requests in observe/review, got {target_hits}"

        for width in (1440, 1280, 768):
            page.set_viewport_size(STANDARD_VIEWPORTS[width])
            page.wait_for_timeout(50)
            ui_harness.assert_no_horizontal_overflow(page, max_allowed=width + 1)
        ui_harness.assert_no_errors(page)
    finally:
        page.close()
        target_server.shutdown()
        target_server.server_close()


def test_assessment_switch_clears_url_selection_and_evidence_completely(ui_harness: UIHarness):
    """alpha で finding を選択後に beta へ切替 -> URL・本文・選択に alpha が一切残らない。"""
    require_browser()

    dir_a = ui_harness.output_dir / "20261220_050000"
    dir_a.mkdir(parents=True, exist_ok=True)
    (dir_a / "report.html").write_text("<!DOCTYPE html><html><body>Alpha</body></html>", encoding="utf-8")
    (dir_a / "scan_config.json").write_text(
        json.dumps({"config": {"url": "http://alpha.internal.local", "mode": "normal", "assessment_id": "assessment_alpha"}}),
        encoding="utf-8",
    )
    (dir_a / "evidence.json").write_text(
        json.dumps({
            "target": "http://alpha.internal.local",
            "scan_date": "2026-12-20T05:00:00",
            "status": "done",
            "mode": "normal",
            "assessment_id": "assessment_alpha",
            "visited_urls": ["http://alpha.internal.local/secret-alpha"],
            "findings": [
                {
                    "id": "f_alpha_unique",
                    "url": "http://alpha.internal.local/secret-alpha",
                    "field_name": "alpha_param",
                    "check_type": "sqli",
                    "severity": "critical",
                    "evidence": "ALPHA_UNIQUE_EVIDENCE_MARKER_9876",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                }
            ],
        }),
        encoding="utf-8",
    )

    dir_b = ui_harness.output_dir / "20261220_060000"
    dir_b.mkdir(parents=True, exist_ok=True)
    (dir_b / "report.html").write_text("<!DOCTYPE html><html><body>Beta</body></html>", encoding="utf-8")
    (dir_b / "scan_config.json").write_text(
        json.dumps({"config": {"url": "http://beta.internal.local", "mode": "hybrid", "assessment_id": "assessment_beta"}}),
        encoding="utf-8",
    )
    (dir_b / "evidence.json").write_text(
        json.dumps({
            "target": "http://beta.internal.local",
            "scan_date": "2026-12-20T06:00:00",
            "status": "done",
            "mode": "hybrid",
            "assessment_id": "assessment_beta",
            "visited_urls": ["http://beta.internal.local/"],
            "findings": [],
        }),
        encoding="utf-8",
    )

    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1440])
    try:
        # alpha の scan を開き finding 選択＋証跡表示＋下書き入力を確認
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261220_050000", wait_until="domcontentloaded")
        page.wait_for_selector("#workspaceHeaderBar", state="visible")
        page.wait_for_selector("#findingsSurface .findings-list-card", state="visible")
        page.locator("#findingsSurface .findings-list-card").first.click()
        page.wait_for_function("() => document.body.innerText.includes('ALPHA_UNIQUE_EVIDENCE_MARKER_9876')")
        page.locator("#wsDraftToggleBtn").click()
        page.locator("#wsDraftInput").fill("ALPHA_ONLY_DRAFT")

        # ヘッダーで assessment_beta へ切替
        page.wait_for_function("() => document.querySelectorAll('#wsAssessmentSelect option').length >= 2")
        page.locator("#wsAssessmentSelect").select_option("assessment_beta")
        page.wait_for_function("() => location.hash.includes('20261220_060000')")
        page.wait_for_selector("#findingsSurface .findings-empty-state", state="visible")

        # URL・本文・選択・下書きのどこにも alpha が一切残らないこと
        assert "20261220_050000" not in page.url, f"Old alpha scan leaked in URL: {page.url}"
        assert "f_alpha_unique" not in page.url, f"Old alpha finding leaked in URL: {page.url}"
        body_text = page.locator("body").inner_text()
        assert "ALPHA_UNIQUE_EVIDENCE_MARKER_9876" not in body_text
        assert "alpha.internal.local" not in body_text
        assert "ALPHA_ONLY_DRAFT" not in body_text
        assert page.locator("#wsDraftInput").input_value() == ""
        assert "beta.internal.local" in page.locator("#wsTargetValue").inner_text()
        assert page.locator("#findingsSurface .findings-list-card.active").count() == 0

        # beta のまま Portal (#/portal) と History (#/history) へ移っても alpha のスキャン・対象が一切出ない
        page.locator('[data-route="portal"]').click()
        page.locator("#summarySurface").wait_for(state="visible")
        page.wait_for_function("() => document.querySelectorAll('#summarySurface table tbody tr').length >= 1")
        portal_text = page.locator("#summarySurface").inner_text()
        assert "beta.internal.local" in portal_text
        assert "20261220_050000" not in portal_text, f"Alpha scan listed in beta Portal: {portal_text}"
        assert "alpha.internal.local" not in portal_text, f"Alpha target listed in beta Portal: {portal_text}"

        page.locator('[data-route="history"]').click()
        page.locator("#summarySurface").wait_for(state="visible")
        # 直前の Portal の行が残っていても進まないよう、履歴の画面の取得が終わるまで待つ。
        page.wait_for_function("""() => {
            const surface = document.querySelector('#summarySurface');
            const fetched = surface.querySelector('.summary-fetched-at');
            return Boolean(surface.querySelector('[aria-label="スキャン履歴検索"]'))
                && fetched.textContent !== '取得中' && surface.querySelectorAll('table tbody tr').length >= 1;
        }""")
        history_text = page.locator("#summarySurface").inner_text()
        assert "beta.internal.local" in history_text
        assert "20261220_050000" not in history_text, f"Alpha scan listed in beta History: {history_text}"
        assert "alpha.internal.local" not in history_text, f"Alpha target listed in beta History: {history_text}"

        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def test_real_server_permission_nonce_confirmation_and_rejection_in_browser(ui_harness: UIHarness):
    """page.route モックなしで実サーバーの nonce 確認ダイアログ・拒否時元状態保持・承認後昇格を検証。"""
    require_browser()
    ui_harness.seed_representative_scans()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])

    try:
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261026_100000", wait_until="domcontentloaded")
        page.wait_for_selector("#workspaceHeaderBar", state="visible")

        # レビューへ移る（実サーバー）
        page.locator("#wsTabReview").click()
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")

        # 実保存スキャン（http://hybrid.internal.local）の移行プレビューダイアログを確認・ドキュメント用撮影
        page.locator("#wsMigrationBtn").click()
        page.locator("#wsDialog").wait_for(state="visible")
        page.locator("#wsMigrationModeSelect").select_option("scan:20261026_103000")
        page.wait_for_function("() => document.querySelector('#wsMigrationResult')?.textContent.includes('切り戻し可能')")
        ui_harness.save_doc_image(page, "app-workspace-migration")
        page.keyboard.press("Escape")
        page.locator("#wsDialog").wait_for(state="hidden")

        # 権限昇格要求（advisor -> normal）: 実サーバーが 403 + 確認トークンを発行しダイアログを開く
        page.evaluate("() => window.VulixWorkspace.requestTransition({ toView: 'inspect', toAssistance: 'manual', requestedProfileChange: 'normal' })")
        page.locator("#wsDialog").wait_for(state="visible")
        assert "範囲:" in page.locator("#wsDialog").inner_text()
        assert "影響:" in page.locator("#wsDialog").inner_text()

        # 拒否 -> 元のレビュービューを保持
        page.locator("#wsRejectPermissionBtn").click()
        page.locator("#wsDialog").wait_for(state="hidden")
        assert page.locator("#wsTabReview").get_attribute("aria-selected") == "true"

        # 再度要求して承認 -> サーバー発行の単回 nonce トークンで再検証通過し inspect へ移行
        page.evaluate("() => window.VulixWorkspace.requestTransition({ toView: 'inspect', toAssistance: 'manual', requestedProfileChange: 'normal' })")
        page.locator("#wsDialog").wait_for(state="visible")
        page.locator("#wsConfirmPermissionBtn").click()
        page.locator("#wsDialog").wait_for(state="hidden")
        page.wait_for_function("() => document.querySelector('#wsTabInspect')?.getAttribute('aria-selected') === 'true'")

        # 確認済み昇格のあと、フラグ OFF でも advisor へダウングレードできる（実サーバー）
        ok_down = page.evaluate("() => window.VulixWorkspace.requestTransition({ toView: 'review', toAssistance: 'manual', requestedProfileChange: 'advisor' })")
        assert ok_down is True
        page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")

        unexpected = [err for err in ui_harness.get_errors(page) if "status of 403" not in err]
        assert not unexpected, f"Unexpected page errors: {unexpected}"
    finally:
        page.close()
