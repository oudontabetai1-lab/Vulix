# 機能パリティ台帳（旧 UI / `/app` / CLI / API / Backend）

本ドキュメントは、旧 UI（`/` = `templates/portal.html`、`/monitor` = `templates/dashboard.html`）、統合 UI（`/app` = `templates/app.html` + `templates/ui/*.js`）、CLI（`main.py`）、HTTP/WebSocket API（`wscan/monitor.py` および `wscan/*_api.py`）、Backend の対応状況を操作単位で一覧化した機能パリティ台帳です。

## 分類と表記ルール

- **区分（6 分類）**:
  - `実際に動作`: 行に書いたすべての操作と API について、実ブラウザから実物の API（`page.route` や `window.fetch` の差し替えを使わない `MonitorServer` / `UIHarness`）まで通る自動テストがある、またはローカル loopback で操作と実 API 応答・保存結果を確認済みの機能。
  - `新UI実装`: `/app` 側に実装済みだが、実ブラウザから実 API までの通し確認が未実施（画面側モック・Node スタブと API 単体のみ等）の機能。
  - `旧UI実装`: 旧画面（`/` または `/monitor`）または共通旧フォームにのみ実装されている機能。
  - `Backend対応`: Backend / API または CLI に実装されているが、UI 画面が未接続の機能。
  - `未実装`: 対象面（`/app` や実行配線など）が未実装の機能。理由を併記する。
  - `意図的非対応`: 設計上 UI 化しない（CLI 専用・自動化専用など）機能。理由を併記する。
- **実際に動作するか（根拠のテスト名）**:
  - `実際に動作` の行には、実 API へ通る自動テスト関数（`file::test`）または `loopback で確認（YYYY-MM-DD）` を記載する。`WSCAN_E2E=1` のときだけ実行されるテストはその旨を併記する。
  - `/api/v1/scan/…`（現在の検査）は検査 ID を指定する形と対になる API で、通し確認は `/api/v1/scans/{scan_id}/…` の側で行っている（crawl-graph は両方）。
  - 通し確認が無い行は `未確認` と記載し、画面側モックや API 単体テストがある場合はその旨を併記する。
- **更新ルール**:
  - `tests/test_feature_parity_doc.py` が `MonitorServer().app` の全 route と `main.py` の全サブコマンドを機械的に抽出し、本書の台帳または末尾の「除外一覧」に記載が無い場合は失敗する。
  - 実装が変わったら、該当する行を事実に合わせて更新する。

---

## 1. 認証・セッション・シェル

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ポータル / モニター / `/app` シェル表示 | `/` (`portal.html`)・`/monitor` (`dashboard.html`) | `/app` (`app.html`) | `serve` | `GET /`, `GET /monitor`, `GET /app` | 動作 (`tests/test_ui_confirm_risk_e2e.py::test_webhook_is_saved_only_after_confirmation`, `tests/test_ui_app_screens_e2e.py::test_legacy_dashboard_surfaces_doc_images`, `tests/test_ui_app_screens_e2e.py::test_app_shell_full_navigation_and_history`) | 実際に動作 |
| 認証状態確認・セッション失効検知（401 / 4401） | `/`・`/monitor` 対応 | 対応（401 / 4401 検知） | `serve --auth-token` | `GET /api/auth-status` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_session_expiry_401_behavior`, `tests/test_ui_monitor_auth_expiry.py::test_expired_session_asks_for_login_and_stops_retrying`) | 実際に動作 |
| ログインフォーム送信 | 対応（共通 `/login`） | 401 時に `/login` へ誘導 | `serve --auth-token` | `GET /login`, `POST /login` | 未確認（HTTP 単体: `tests/test_server_auth.py`） | 旧UI実装（共通 HTML フォーム `/login` を利用） |
| ログアウト実行 | 対応 (`<a href="/logout">`) | 対応（ヘッダーログアウト `POST /logout`） | なし | `GET /logout`, `POST /logout` | 動作（loopback で確認（2026-12-29）: `/app` ログアウトボタンから `POST /logout -> 200`。旧画面の `GET /logout` リンクは通し未確認） | 実際に動作 |
| 権限境界情報の取得 | 非対応 | 非対応（Backend/API 提供） | なし | `GET /api/permission-boundary`, `GET /api/v1/permission-boundary` | 未確認（API 単体: `tests/test_permission_boundary.py` は `/api/permission-boundary` のみ。`/api/v1/permission-boundary` の route 要求テストなし） | Backend対応 |

---

## 2. ポータル・スキャン履歴・レポート・監査・定期実行

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| スキャン履歴の一覧・検索 | `/`・`/monitor` 対応 | Portal / History (`summary-modules.js`) | なし | `GET /api/v1/scans` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_portal_and_history_screens`) | 実際に動作 |
| スキャン履歴のページ送り・ストレージ容量表示 | `/` 対応 | Portal / History (`summary-modules.js`) | なし | `GET /api/v1/scans` | 未確認（API・Node 単体: `tests/test_history_pagination.py`） | 新UI実装 |
| 実行中スキャン状態確認（Portal） | `/`・`/monitor` 対応 | Portal (`summary-modules.js`) | なし | `GET /api/v1/scan/status` | 未確認（API 単体: `tests/test_normal_smoke.py::test_main_apis_respond_without_a_scan`） | 新UI実装 |
| 実行中スキャンの中止（Portal） | `/` 対応 (`abortScan`) | Portal (`summary-modules.js`) | なし | `POST /api/v1/scan/abort` | 未確認（API 単体: `tests/test_portal.py`） | 新UI実装 |
| スキャン成果物 ZIP ダウンロード | `/`・`/monitor` 対応 | History (`summary-modules.js`) | なし | `GET /api/v1/scans/{scan_id}/download` | 動作（loopback で確認（2026-12-29）: `/app#/history` から ZIP 200 応答を確認） | 実際に動作 |
| スキャン成果物の個別削除 | `/` 対応 | History (`summary-modules.js`) | なし | `DELETE /api/v1/scans/{scan_id}` | 動作（loopback で確認（2026-12-29）: `/app#/history` 削除→確認ダイアログから 200 とディレクトリ削除を確認） | 実際に動作 |
| 保持ポリシーに基づく履歴一括整理（Prune） | `/` 対応 (`pruneScans`) | Portal (`summary-modules.js`) | なし | `POST /api/v1/scans/prune` | 未確認（画面側モック: `tests/test_ui_ops_history_logout.py::test_app_logout_schedules_prune_and_settings_confirmations`、API 単体: `tests/test_server_reliability.py`） | 新UI実装 |
| 過去スキャンとの差分比較（Diff） | `/` 対応 | History (`summary-modules.js`) | `scan --previous-scan` | `GET /api/v1/scans/{scan_id}/diff` | 動作 (`tests/test_large_data_views.py::test_e2e_history_diff_dialog_and_audit_safe_details`) | 実際に動作 |
| HTML / SARIF / JSON レポートファイル閲覧（History） | `/`・`/monitor` 対応 | History (`summary-modules.js`) | `scan`（ファイル出力） | `GET /reports/{scan_id}/{file_path:path}` | 動作（loopback で確認（2026-12-29）: `/app#/history` のレポートリンクから 200 応答を確認） | 実際に動作 |
| スキャンレポート / 結果 / 実行詳細 API | 非対応 | 非対応 | なし | `GET /api/v1/scan/report`, `GET /api/v1/scan/results`, `GET /api/v1/scans/{scan_id}/execution` | 未確認（API 単体: `tests/test_dashboard_state_resync.py` (results), `tests/test_monitor_longrun_concurrency.py` (results, report), `tests/test_phase_recording.py` (execution)） | Backend対応 |
| 定期実行スケジュールの一覧・追加・切替・削除 | `/` 対応 | Portal (`summary-modules.js`) | なし | `GET /api/v1/schedules`, `POST /api/v1/schedules`, `POST /api/v1/schedules/{sched_id}/toggle`, `DELETE /api/v1/schedules/{sched_id}` | 動作（loopback で確認（2026-12-29）: `/app#/portal` から追加 200・切替 200・削除 200 を確認） | 実際に動作 |
| 管理操作監査ログの閲覧・詳細伏せ字表示 | `/`・`/monitor` 対応 | Audit (`summary-modules.js`) | なし | `GET /api/v1/audit` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_portal_and_history_screens`, `tests/test_large_data_views.py::test_e2e_history_diff_dialog_and_audit_safe_details`) | 実際に動作 |

---

## 3. スキャン構成（Setup）・事前診断・実行・再開

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| スキャン設定フォーム・スキーマ・初期値取得 | `/monitor`（静的フォーム） | Setup (`setup-module.js`) | `scan` / `agent` | `GET /api/v1/settings/schema`, `GET /api/config/defaults` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_setup_screen_tabs_readiness_and_dummy_secret_protection`) | 実際に動作 |
| 実効設定とプロファイル差分表示 | 非対応 | Setup / Settings (`setup-module.js`, `settings-module.js`) | なし | `GET /api/v1/settings/effective` | 未確認（画面側 Node スタブ: `tests/test_ui_app_setup_view.py::test_effective_config_readout_search_applicability_and_payload`） | 新UI実装 |
| 旧画面の検査プロファイル適用（`applyScanProfile`） | `/monitor` 対応 (`templates/dashboard.html`) | 代替あり（スキーマ定義プロファイル選択） | なし | なし（クライアント側プリセット適用） | 未確認 | 旧UI実装（`/app` はスキーマ定義プロファイルへ移行） |
| 検査項目カタログ参照・ヘルプ表示 | `/monitor` 非対応 | Setup / Findings (`check-help.js`) | `checks`, `check` | `GET /api/v1/check-catalog` | 未確認（画面単体: `tests/test_ui_check_help.py`、API 単体: `tests/test_ui_app_setup_view.py::test_check_catalog_api_locales_and_empty_fallback`） | 新UI実装 |
| 事前診断（Preflight）の実行・結果取得 | `/monitor` 非対応 | Setup (`setup-module.js`) | `scan --preflight`, `--preflight-only` | `POST /api/v1/preflight`, `GET /api/v1/scans/{scan_id}/preflight` | 未確認（画面側モック: `tests/test_ui_app_screens_e2e.py::test_app_setup_screen_tabs_readiness_and_dummy_secret_protection`, `tests/test_setup_readiness_panel.py::test_setup_readiness_panel_ui`、API 単体: `tests/test_setup_readiness_panel.py::test_preflight_api_auth_and_live_channel_checks`, `tests/test_monitor_findings_api.py`） | 新UI実装 |
| 危険設定・未利用秘密の事前確認 | `/monitor` 非対応 | Setup (`confirm-risk.js`) | なし | `POST /api/v1/scan/check` | 動作 (`tests/test_ui_confirm_risk_e2e.py::test_dangerous_change_is_sent_only_after_confirmation`) | 実際に動作 |
| 文章からの自動設定（Auto-Config） | `/monitor` 対応 (`runAutoConfig`) | Setup (`config-transfer.js`) | `setup` | `POST /api/auto-config` | 未確認（画面側モック: `tests/test_ui_ops_config_transfer.py::test_auto_config_applies_only_its_own_keys_and_reports_failures`） | 新UI実装 |
| 設定 JSON のエクスポート / インポート（秘密除外） | `/monitor` 対応 (`exportConfigToFile`) | Setup (`config-transfer.js`) | なし | なし（クライアント JSON 入出力） | 動作 (`tests/test_ui_ops_config_transfer.py::test_export_then_import_gives_the_same_request_without_secrets`) | 実際に動作 |
| ファイルアップロード（Cookie・ヘッダ・証明書・フロー・API 仕様） | `/monitor` 対応 | Setup (`setup-module.js`) | `scan --cookie-file` 等 | `POST /api/v1/upload` | 未確認（画面側モック: `tests/test_ui_ops_upload_totp.py::test_app_setup_upload_totp_mode_and_a11y_e2e`、API 単体: `tests/test_ui_ops_upload_totp.py::test_upload_returns_relative_path_and_request_paths_accept_relative_and_legacy_absolute`） | 新UI実装 |
| TOTP コードのプレビュー検証 | `/monitor` 対応 | Setup (`setup-module.js`) | `scan --mfa-totp-*` | `POST /api/v1/mfa/totp/preview` | 未確認（画面側モック: `tests/test_ui_ops_upload_totp.py::test_app_setup_upload_totp_mode_and_a11y_e2e`、API 単体: `tests/test_ui_ops_upload_totp.py::test_totp_preview_is_no_store_and_leaves_no_disk_audit_or_event_secret`） | 新UI実装 |
| 複数アカウント登録（権限昇格・水平権限検査用） | `/monitor` 対応 (`addAccount`) | Setup (`setup-module.js`) | `scan --accounts`, `--accounts-file` | `WS /ws` (`start_scan`) | 未確認（画面側設定 JSON 入出力: `tests/test_ui_ops_config_transfer.py::test_export_then_import_gives_the_same_request_without_secrets`、API/engine 単体: `tests/test_config_accounts_notifications_serve.py`） | 新UI実装 |
| フローシナリオ構築（多段手順・状態遷移） | `/monitor` 対応 (`openScenarioBuilder`) | Setup (`setup-module.js`) | `record`, `scan --flows` | `WS /ws` (`start_scan`) | 未確認（画面側設定 JSON 入出力: `tests/test_ui_ops_config_transfer.py::test_export_then_import_gives_the_same_request_without_secrets`、API/モデル単体: `tests/test_scenario_builder.py`） | 新UI実装 |
| スキャン開始（通常 / Agent / Hybrid） | `/monitor` 対応 | Setup (`setup-module.js`, `app-entry.js`) | `scan`, `agent`, `replay` | `WS /ws` (`start_scan`) | 動作 (`tests/test_ui_app_setup_view.py::test_setup_credentials_e2e_websocket_payload`, `tests/test_ui_app_scan_identity_e2e.py::test_scan_started_after_connecting_is_shown_to_the_end_and_a_second_start_is_refused`, `tests/test_ui_app_setup_view.py::test_setup_start_scan_accepted_navigates_and_updates_context`) | 実際に動作 |
| スキャン開始 API（画面は使わない） | 非対応 | 非対応 | なし | `POST /api/v1/scan` | 未確認（API 単体: `tests/test_serve_request_paths_run.py`） | Backend対応 |
| 中断した通常検査の再開 | `/monitor` 非対応 | Setup / History (`config-transfer.js`, `summary-modules.js`) | `scan --resume` | `GET /api/v1/scans/{scan_id}/resume`, `WS /ws` (`start_scan`) | 動作 (`tests/test_ui_resume_scan_serve.py::test_interrupted_scan_resumes_from_history_without_resending_done_units`) | 実際に動作 |
| 中断した Hybrid 検査の再開 | `/monitor` 非対応 | Setup / History (`config-transfer.js`, `summary-modules.js`) | `scan --resume` | `GET /api/v1/scans/{scan_id}/resume`, `WS /ws` (`start_scan`) | 未確認（API・配線単体: `tests/test_serve_scan_resume.py`） | 新UI実装 |
| 中断スキャンの再開（Agent・`/app`） | 非対応 | 未実装 | `agent --resume` | 未実装（Agent 再開 API なし） | 未確認 | 未実装（`/app` と API は未実装。現状は CLI `main.py agent --resume` を使用） |
| クローラープロバイダ一覧取得 | `/monitor` 対応 | 非対応（スキーマ経由） | `scan --sasori-crawl` | `GET /api/crawler-providers` | 未確認 | 旧UI実装（`/monitor` が直接参照、`/app` はスキーマ側で制御） |

---

## 4. 手動巡回・遠隔ブラウザ操作

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| 遠隔ブラウザでの手動巡回の開始・操作・停止 | `/monitor` 対応 (`startRemoteBrowser`, `stopManualCrawl`) | Setup (`manual-crawl-panel.js` + `VulixAppBridge`) | `manual-crawl`, `scan --manual-crawl` | `POST /api/v1/manual-crawl/start`, `POST /api/v1/manual-crawl/stop`, `GET /api/v1/manual-crawl/status`, `WS /ws` | 動作 (`tests/test_ui_manual_crawl_remote_serve.py::test_remote_browser_end_to_end`。可視ブラウザの開始 `manualCrawlStartBtn` は通し未確認) | 実際に動作 |
| 手動巡回 URL リスト取込 | `/monitor` 対応 (`importManualCrawl`) | Setup (`manual-crawl-panel.js`) | `manual-crawl` | `POST /api/v1/manual-crawl/import` | 未確認（画面側モック: `tests/test_ui_ops_manual_crawl.py::test_manual_crawl_panel_start_stop_import_and_errors`） | 新UI実装 |
| 遠隔ブラウザでの TOTP 入力・MFA セレクタ指定 | `/monitor` 対応 (`fillRemoteTotp`, `armMfaFieldSelection`) | Setup (`manual-crawl-panel.js`) | なし | `POST /api/v1/manual-crawl/fill-totp`, `POST /api/v1/manual-crawl/mfa-selector` | 未確認 | 新UI実装 |
| 遠隔ブラウザの「Advisor へ添付（読取専用）」 | `/monitor` 対応 (`templates/dashboard.html`) | Setup (`manual-crawl-panel.js` → 既存 `attachPageUrl`、現在の Assessment / Scan) | なし | `PUT /api/v1/context-chat/conversations/{conv_id}/context` | 動作 (`tests/test_workspace_advisor_ui.py::test_manual_crawl_advisor_attachment_uses_saved_context_only`。遠隔状態はモック、Advisor API は実経路。対象への追加通信なし、未保存URL・秘密・利用不可理由・キーボード・英語を確認) | 実際に動作 |

---

## 5. ライブモニター・リアルタイム制御

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| 3 ペインライブモニター・WebSocket イベントストリーム | `/monitor` 対応 | Monitor (`monitor-module.js` + `event-stream.js` + iframe 投影) | なし | `WS /ws` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_monitor_screen_panes_and_live_channel`, `tests/test_ui_monitor_layout_browser.py::test_narrow_monitor_can_reach_all_panes_repro`, `tests/test_ui_app_scan_identity_e2e.py::test_scan_started_after_connecting_is_shown_to_the_end_and_a_second_start_is_refused`) | 実際に動作 |
| ライブストリーム切断時の再同期 | `/monitor` 対応 | Monitor (`event-stream.js`) | なし | `WS /ws` | 未確認（MockStream 単体: `tests/test_ui_monitor_connection_state.py::test_drop_and_reconnect`） | 新UI実装 |
| モニターイベント再同期 API | 非対応 | 非対応 | なし | `GET /api/v1/monitor/events` | 未確認（API 単体: `tests/test_monitor_longrun.py`） | Backend対応 |
| モニター稼働メトリクス表示 | `/monitor` 対応 | Monitor（iframe 投影経由） | なし | `GET /api/v1/monitor/metrics` | 未確認 | 旧UI実装（`/monitor` のみ参照） |
| Monitor の「直前の設定で再実行」（`rerunLastScan`） | `/monitor` 対応 (`rerunLastScan`) | Monitor（iframe 投影経由） | なし | `WS /ws` (`start_scan`) | 未確認 | 旧UI実装（`dashboard.html` iframe 投影に依存） |
| Monitor のスキャン停止ボタン（`confirmAbort`） | `/monitor` 対応 (`confirmAbort`) | Monitor（iframe 投影経由） | なし | `WS /ws` (`intervention`) | 未確認（停止遷移 MockStream: `tests/test_ui_monitor_connection_state.py::test_stop_request_to_end_transition`） | 旧UI実装（`dashboard.html` iframe 投影に依存） |
| 攻撃計画レビュー / 巡回レビュー / 手動介入 / 手動ペイロード投入 | `/monitor` 対応 (`WS /ws`) | Monitor（iframe 投影経由で動作） | `scan --interactive-plan` | `WS /ws` (`plan_confirm`, `crawl_review`, `intervention`, `manual_payload`) | 未確認（WS 経路は `tests/test_ui_event_stream.py` で単体検証） | 旧UI実装（`/app` Monitor は `dashboard.html` iframe 投影に依存） |
| フェーズ操作コマンド API（権限付きの検査は開始できないため、現状は通常・記録専用の検査を 409/422 で断る） | 非対応 | 非対応 | なし | `POST /api/v1/scans/{scan_id}/execution/commands`, `WS /ws` (`execution_command`) | 未確認（API 単体: `tests/test_phase_controls_api.py`） | Backend対応 |

---

## 6. 結果閲覧・調査（Findings / Crawl / Traffic / Knowledge / Task）

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| Findings 一覧・詳細・証拠ビューア・フィルタ | `/monitor`（ライブ一覧のみ） | Findings (`findings-module.js`, `evidence-viewer-registry.js`) | なし | `GET /api/v1/scans/{scan_id}/findings` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_findings_screen_filters_and_deep_links`, `tests/test_large_data_views.py::test_e2e_findings_beyond_500_crosslink_and_filter_sync`) | 実際に動作 |
| 現行スキャン Findings API（画面は使わない） | 非対応 | 非対応 | なし | `GET /api/v1/scan/findings` | 未確認（API 単体: `tests/test_dashboard_state_resync.py`） | Backend対応 |
| Findings 画面の SARIF / JSON ダウンロードリンク | 非対応 | Findings (`findings-module.js`) | なし | `GET /reports/{scan_id}/{file_path:path}` | 未確認 | 新UI実装 |
| Crawl グラフ / ツリー / リスト閲覧 | `/monitor`（巡回マップ） | Crawl (`crawl-module.js`) | なし | `GET /api/v1/scan/crawl-graph`, `GET /api/v1/scans/{scan_id}/crawl-graph` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_crawl_screen_graph_and_completeness`) | 実際に動作 |
| 知識ビュー / タスクビュー / Dual Graph 投影 | 非対応 | Crawl (`knowledge-task-module.js`) | なし | `GET /api/v1/scan/knowledge-view`, `GET /api/v1/scans/{scan_id}/knowledge-view`, `GET /api/v1/scan/task-view`, `GET /api/v1/scans/{scan_id}/task-view`, `GET /api/v1/scan/dual-graph`, `GET /api/v1/scans/{scan_id}/dual-graph` | 動作 (`tests/test_ui_knowledge_task_views.py::test_app_crawl_knowledge_and_task_views_reach_evidence`, `tests/test_workspace_exploration_ui_e2e.py::test_exploration_ui_http_and_browser_start_stop_concurrent_and_graph`) | 実際に動作 |
| HTTP トラフィック閲覧・ページ送り・検索 | `/monitor`（ライブログのみ） | Traffic (`traffic-module.js`) | なし | `GET /api/v1/scan/traffic`, `GET /api/v1/scans/{scan_id}/traffic` | 動作 (`tests/test_large_data_views.py::test_e2e_traffic_large_scale_reach_last_search_and_dom_cap`。method・status・出自・種別の絞り込み結果は通し未確認) | 実際に動作 |
| 受動観測設定・マーカートレース・パージ | 非対応 | 非対応 | `scan --passive-observation` | `GET /api/v1/observation/status`, `POST /api/v1/observation/config`, `POST /api/v1/observation/marker-trace`, `POST /api/v1/observation/purge` | 未確認 | Backend対応（API 実装済み、UI 未接続） |

---

## 7. 共通ワークスペース・Advisor・Context Chat・検査メモリ

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ワークスペース記述子・作業ビュー切替・遷移 | 非対応 | ヘッダーバー (`workspace-module.js`) | なし | `GET /api/v1/workspace/descriptor`, `POST /api/v1/workspace/view-state`, `POST /api/v1/workspace/transition` | 動作 (`tests/test_common_workspace_e2e.py::test_common_workspace_navigation_restore_migration_rollback_and_responsive`, `tests/test_workspace_transition_matrix_e2e.py::test_full_12_direction_browser_matrix_with_counting_server_e2e`（`WSCAN_E2E=1` 時のみ実行）) | 実際に動作 |
| ワークスペース実行中ジョブの停止（`wsStopBtn`） | 非対応 | ヘッダーバー (`workspace-module.js`) | なし | `POST /api/v1/workspace/stop` | 未確認（API 単体: `tests/test_common_workspace_e2e.py::test_real_wire_active_worker_stop_and_zero_additional_target_tx`） | 新UI実装 |
| 探索ジョブ開始・状態確認・停止 | 非対応 | 探索パネル (`exploration-launch-module.js`) | なし | `POST /api/v1/workspace/exploration/start`, `GET /api/v1/workspace/exploration/status`, `POST /api/v1/workspace/exploration/stop` | 動作 (`tests/test_workspace_advisor_ui.py::test_exploration_preflight_manual_start_stop_and_unavailable_reasons`, `tests/test_workspace_exploration_ui_e2e.py::test_exploration_ui_http_and_browser_start_stop_concurrent_and_graph`) | 実際に動作 |
| 旧モード移行プレビュー・適用・ロールバック | 非対応 | ヘッダーバー (`workspace-module.js`) | なし | `POST /api/v1/workspace/migration-preview`, `POST /api/v1/workspace/migration-apply`, `POST /api/v1/workspace/migration-rollback` | 動作 (`tests/test_common_workspace_e2e.py::test_common_workspace_navigation_restore_migration_rollback_and_responsive`) | 実際に動作 |
| ワークスペース通知一覧の取得・ページ送り | 非対応 | 通知パネル (`advisor-panel-module.js`) | なし | `GET /api/v1/workspace/notifications` | 動作 (`tests/test_workspace_advisor_ui.py::test_notification_panel_reports_remaining_and_loads_more`) | 実際に動作 |
| ワークスペース通知の既読化・通知頻度設定 | 非対応 | 通知パネル (`advisor-panel-module.js`) | なし | `POST /api/v1/workspace/notifications/read`, `POST /api/v1/workspace/notifications/preferences` | 未確認（API 単体: `tests/test_workspace_notifications_and_exploration_guards.py` (read), `tests/test_workspace_advisor_and_exploration.py` (preferences)） | 新UI実装 |
| Advisor カード閲覧・レビュー | 非対応 | Advisor パネル (`advisor-panel-module.js`, `crawl-module.js`) | なし | `GET /api/v1/scan/advisor-cards`, `GET /api/v1/scans/{scan_id}/advisor-cards`, `POST /api/v1/scan/advisor-cards/{card_id}/review`, `POST /api/v1/scans/{scan_id}/advisor-cards/{card_id}/review` | 動作 (`tests/test_workspace_advisor_ui.py::test_advisor_review_buttons_popover_and_browser_workbench_bridge`) | 実際に動作 |
| コンテキストチャット（会話作成・一覧・取得・資料添付・メッセージ送信） | 非対応 | コパイロットパネル (`context-chat-module.js`) | なし | `GET /api/v1/context-chat/status`, `GET /api/v1/context-chat/catalog`, `GET /api/v1/context-chat/conversations`, `POST /api/v1/context-chat/conversations`, `GET /api/v1/context-chat/conversations/{conv_id}`, `PUT /api/v1/context-chat/conversations/{conv_id}/context`, `POST /api/v1/context-chat/conversations/{conv_id}/messages` | 動作 (`tests/test_context_chat_ui.py::test_context_chat_panel_a11y_attach_detach_and_conversations`, `tests/test_workspace_advisor_ui.py::test_advisor_attach_question_evidence_note_and_return`, `tests/test_workspace_advisor_ui.py::test_advisor_review_buttons_popover_and_browser_workbench_bridge`) | 実際に動作 |
| コンテキストチャット資料解決 API（画面は使わない） | 非対応 | 非対応 | なし | `POST /api/v1/context-chat/resolve` | 未確認（関数単体: `tests/test_context_chat.py`。route の要求テストなし） | Backend対応 |
| コンテキストチャット会話の削除・JSON / Markdown 出力 | 非対応 | コパイロットパネル (`context-chat-module.js`) | なし | `DELETE /api/v1/context-chat/conversations/{conv_id}`, `GET /api/v1/context-chat/conversations/{conv_id}/export` | 未確認（API 単体: `tests/test_context_chat.py`） | 新UI実装 |
| 検査メモリ（ノート・証跡）の作成 | 非対応 | Advisor パネル (`advisor-panel-module.js`) | なし | `POST /api/v1/projects/{project_id}/assessments/{assessment_id}/memory` | 動作 (`tests/test_workspace_advisor_ui.py::test_advisor_attach_question_evidence_note_and_return`) | 実際に動作 |
| 検査メモリの一覧取得・更新・削除・共有・フィードバック・エクスポート | 非対応 | 非対応（API 提供） | なし | `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory`, `PATCH /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/{item_id}`, `DELETE /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/{item_id}`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/shared`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/feedback`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/export` | 未確認（API 単体: `tests/test_assessment_memory.py`） | Backend対応 |
| フェーズの操作（フェーズ単位の開始・停止・遷移・スキップ） | 非対応 | 未実装 | 非対応 | 未実装（専用 API なし） | 未確認 | 未実装（Backend に `phase_contract.py` / `phase_runtime.py` のみ存在） |

---

## 8. 設定・通知・LLM・テスト値・検査値カタログ・Agent Skills

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| Webhook 通知設定の取得・保存・削除 | `/` 対応 | Settings (`settings-module.js`) | `scan --notify-webhook`, `--notify-severity` | `GET /api/v1/settings`, `POST /api/v1/settings` | 動作 (`tests/test_ui_confirm_risk_e2e.py::test_webhook_is_saved_only_after_confirmation`) | 実際に動作 |
| Webhook テスト通知送信 | `/` 対応 (`testNotification`) | Settings (`settings-module.js`) | なし | `POST /api/v1/settings/test` | 未確認（画面側モック: `tests/test_ui_settings_view.py`。route の要求テストなし） | 新UI実装 |
| 保持ポリシー設定の取得・保存 | 非対応 | Settings (`settings-module.js`) | YAML / ENV | `GET /api/v1/settings/retention`, `POST /api/v1/settings/retention` | 動作（loopback で確認（2026-12-29）: `/app#/settings` から `POST /api/v1/settings/retention -> 200` を確認） | 実際に動作 |
| OOB メール設定の編集・削除・接続テスト | 非対応 | Settings (`settings-module.js`) | ENV (`WSCAN_OOB_*`) | `GET /api/v1/settings/oob`, `POST /api/v1/settings/oob`, `DELETE /api/v1/settings/oob`, `POST /api/v1/settings/oob/test` | 未確認（画面側モック: `tests/test_ui_ops_history_logout.py::test_app_logout_schedules_prune_and_settings_confirmations`、API 単体: `tests/test_server_settings.py`） | 新UI実装 |
| MFA メール（IMAP）設定の取得・保存・削除 | 非対応 | Settings (`settings-module.js`) | `scan --mfa-email-*` | `GET /api/v1/settings/mfa-email`, `POST /api/v1/settings/mfa-email`, `DELETE /api/v1/settings/mfa-email` | 動作 (`tests/test_ui_confirm_risk_e2e.py::test_mail_settings_card_keeps_the_password_out_of_the_screen`) | 実際に動作 |
| MFA メール（IMAP）設定の接続テスト | 非対応 | Settings (`settings-module.js`) | なし | `POST /api/v1/settings/mfa-email/test` | 未確認（route の要求テストなし） | 新UI実装 |
| サーバー設定の取得・保存・削除 | 非対応 | Settings (`settings-module.js`) | YAML / ENV | `GET /api/v1/settings/server`, `POST /api/v1/settings/server`, `DELETE /api/v1/settings/server/{key}` | 動作 (`tests/test_ui_app_server_settings_e2e.py::test_card_saves_confirms_and_shows_fixed_values`) | 実際に動作 |
| サーバー設定の外部インテル接続テスト | 非対応 | Settings (`settings-module.js`) | なし | `POST /api/v1/settings/server/test/{service}` | 未確認（画面側モック: `tests/test_ui_app_server_settings_e2e.py::test_card_saves_confirms_and_shows_fixed_values`、API 単体: `tests/test_server_settings_api.py`） | 新UI実装 |
| LLM 接続の作成・編集・複製・接続テスト・推論確認・モデル取得・能力・10 役割・予算管理 | 非対応 | Settings (`llm-settings-module.js`)・Setup (`setup-module.js`) | `scan --llm*`, `agent --llm*` | `GET /api/v1/settings/llm`, `POST /api/v1/settings/llm/connections`, `PUT /api/v1/settings/llm/connections/{conn_id}`, `POST /api/v1/settings/llm/connections/{conn_id}/duplicate`, `POST /api/v1/settings/llm/connections/{conn_id}/test`, `POST /api/v1/settings/llm/connections/{conn_id}/infer`, `POST /api/v1/settings/llm/connections/{conn_id}/models`, `POST /api/v1/settings/llm/connections/{conn_id}/capabilities`, `POST /api/v1/settings/llm/roles`, `POST /api/v1/settings/llm/limits` | 動作 (`tests/test_ui_llm_settings_live.py::test_input_ceiling_and_category_retry_form`, `tests/test_ui_llm_settings_live.py::test_duplicate_uses_inline_inputs_and_confirmation`, `tests/test_ui_llm_settings_live.py::test_double_infer_click_has_one_confirmation_and_one_send`, `tests/test_ui_llm_settings_live.py::test_model_change_rebinds_capability_controls_and_numeric_limits`, `tests/test_llm_serve_live_wiring.py::test_added_connection_drives_real_inference_only_to_selected_server`) | 実際に動作 |
| LLM 接続の削除・秘密削除・読めない接続の削除 | 非対応 | Settings (`llm-settings-module.js`) | なし | `DELETE /api/v1/settings/llm/connections/{conn_id}`, `DELETE /api/v1/settings/llm/connections/{conn_id}/secret`, `DELETE /api/v1/settings/llm/unreadable` | 未確認（読めない接続の削除はキャンセルのみ: `tests/test_ui_llm_settings_live.py::test_unreadable_cleanup_displays_targets_and_uses_delete`） | 新UI実装 |
| Setup 画面の非保存 LLM 接続テスト・モデル取得 | 非対応 | Setup (`setup-module.js`) | なし | `POST /api/v1/settings/llm/test`, `POST /api/v1/settings/llm/models` | 未確認（画面側モック: `tests/test_ui_setup_llm_probe_e2e.py`） | 新UI実装 |
| テスト値プロファイル・ルール管理（取得・保存・下見・読み込み・初期化）と検査適用 | 非対応 | Settings (`test-values-module.js`)・Setup (`setup-module.js`) | `scan --test-value-profile`, `--test-value`, `agent --test-value*` | `GET /api/v1/settings/test-values`, `PUT /api/v1/settings/test-values`, `POST /api/v1/settings/test-values/preview`, `POST /api/v1/settings/test-values/import`, `POST /api/v1/settings/test-values/reset` | 動作 (`tests/test_ui_test_values_serve_wire.py::test_real_serve_manager_save_setup_select_and_actual_deterministic_send`, `tests/test_ui_test_values_manager.py::test_ui_test_values_manager_crud_reset_order_import_export_409_and_xss`) | 実際に動作 |
| テスト値設定の書き出し | 非対応 | Settings (`test-values-module.js`) | なし | `GET /api/v1/settings/test-values/export` | 未確認（API 単体: `tests/test_ui_test_values_manager.py`） | 新UI実装 |
| 検査値カタログ管理（取得・編集・保存・取り込み・履歴閲覧・復元） | 非対応 | Settings (`test-values-module.js`) | なし | `GET /api/v1/settings/payload-catalog`, `PUT /api/v1/settings/payload-catalog`, `POST /api/v1/settings/payload-catalog/import`, `GET /api/v1/settings/payload-catalog/history`, `POST /api/v1/settings/payload-catalog/restore` | 動作 (`tests/test_ui_payload_manager.py::test_ui_payload_catalog_manager_flows_409_html_text_keyboard_and_widths`) | 実際に動作 |
| 検査値カタログの書き出し | 非対応 | Settings (`test-values-module.js`) | なし | `GET /api/v1/settings/payload-catalog/export` | 未確認（API 単体: `tests/test_payload_catalog_api.py`） | 新UI実装 |
| 検査値カタログの検査への適用 | 非対応 | 未実装 | 未実装 | 未実装 | 未確認 | 未実装（`wscan/payload_catalog.py` は非実行カタログのみで `engine.py`・スキャナ未配線） |
| Agent Skills・機能マニフェスト・ビューアレジストリ閲覧 | 非対応 | Agent Skills (`agent-skills-module.js`, `capability-reader.js`, `feature-viewer-registry.js`) | `capability-matrix` | `GET /api/agent-skills`, `GET /api/capability-manifest`, `GET /api/ui/feature-viewer-registry` | 動作 (`tests/test_ui_app_screens_e2e.py::test_app_settings_and_agent_skills_screens`, `tests/test_ui_registry_consumers.py::test_browser_screens_select_viewers_through_registry`) | 実際に動作 |

---

## 9. CLI 専用機能（自動化・運用ツール）

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ダッシュボードサーバー起動 | 対象外 | 対象外 | `serve` | なし | 動作 (`tests/test_normal_smoke.py::test_main_apis_respond_without_a_scan`) | 意図的非対応（サーバー自体を起動するプロセス入口のため UI 操作対象外） |
| 複数ターゲット一括バッチスキャン | 非対応 | 非対応 | `batch` | なし | 未確認（UI 経路なし） | 意図的非対応（CI・一括自動化向けの CLI 専用サブコマンド） |
| ペイロード未投入の高速トリアージ | 非対応 | 非対応 | `triage` | なし | 未確認（UI 経路なし） | 意図的非対応（CLI 専用の軽量事前分析コマンド） |
| 公開ペイロード集（PaTT / SecLists）の取込 | 非対応 | 非対応 | `import-payloads` | なし | 未確認（UI 経路なし） | 意図的非対応（ローカルファイル生成ツール。UI では検査値カタログ管理を使用） |
| 機能対応マトリクスの CLI 出力 | 非対応 | 代替あり（Agent Skills） | `capability-matrix` | `GET /api/capability-manifest` | 未確認（UI は Agent Skills で `tests/test_ui_app_screens_e2e.py::test_app_settings_and_agent_skills_screens`） | 意図的非対応（CLI/CI レポート出力専用。UI では Agent Skills 画面を提供） |

---

## 除外一覧（内部ルート・静的資産・互換エイリアス）

以下のルートは利用者向け操作ではない内部エンドポイント・静的資産・互換エイリアスであるため、上のパリティ台帳から除外する（`tests/test_feature_parity_doc.py` の検査対象外リストを兼ねる）。

| 種別 | 対象 | 除外理由 |
|---|---|---|
| route | `GET /health` | 死活監視用の内部ヘルスチェック |
| route | `GET /api/status` | `GET /api/v1/scan/status` への後方互換エイリアス |
| route | `GET /api/v1/crawler-providers` | `GET /api/crawler-providers` へのバージョン付き互換エイリアス |
| route | `GET /api/v1/agent-skills` | `GET /api/agent-skills` へのバージョン付き互換エイリアス |
| route | `GET /api/v1/capability-manifest` | `GET /api/capability-manifest` へのバージョン付き互換エイリアス |
| route | `GET /api/v1/ui/feature-viewer-registry` | `GET /api/ui/feature-viewer-registry` へのバージョン付き互換エイリアス |
| route | `GET /favicon.ico` | ブラウザアイコン静的資産 |
| route | `GET /apple-touch-icon.png` | モバイルアイコン静的資産 |
| route | `/ui` | `templates/ui/` 配下の静的ファイルマウント |
| route | `GET,HEAD /openapi.json` | FastAPI 自動生成 OpenAPI スキーマ |
