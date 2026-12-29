# 機能パリティ台帳（旧 UI / `/app` / CLI / API / Backend）

本ドキュメントは、旧 UI（`/` = `templates/portal.html`、`/monitor` = `templates/dashboard.html`）、統合 UI（`/app` = `templates/app.html` + `templates/ui/*.js`）、CLI（`main.py`）、HTTP/WebSocket API（`wscan/monitor.py` および `wscan/*_api.py`）、Backend の対応状況を操作単位で一覧化した機能パリティ台帳です。

## 分類と表記ルール

- **区分（6 分類）**:
  - `実際に動作`: UI から API まで通る自動テストがある、またはローカル loopback で実動作確認済みの機能。
  - `新UI実装`: `/app` 側に実装済みだが、UI〜API 通貫の動作根拠が未確認の機能。
  - `旧UI実装`: 旧画面（`/` または `/monitor`）にのみ実装されている機能。
  - `Backend対応`: Backend / API または CLI に実装されているが、UI 画面が未接続の機能。
  - `未実装`: 対象面（`/app` や実行配線など）が未実装の機能。理由を併記する。
  - `意図的非対応`: 設計上 UI 化しない（CLI 専用・自動化専用など）機能。理由を併記する。
- **実際に動作するか（根拠のテスト名）**:
  - 画面から API まで通る自動テストが存在するものだけテストファイル名を記載する。
  - テストで通貫確認していないものは `未確認` と記載する。
- **更新ルール**:
  - `tests/test_feature_parity_doc.py` が `MonitorServer().app` の全 route と `main.py` の全サブコマンドを機械的に抽出し、本書の台帳または末尾の「除外一覧」に記載が無い場合は失敗する。
  - 進行中タスクの完了時は、該当する 1 行だけを最新の事実に合わせて更新する。

---

## 1. 認証・セッション・シェル

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ポータル / モニター / `/app` シェル表示 | `/` (`portal.html`)・`/monitor` (`dashboard.html`) | `/app` (`app.html`) | `serve` | `GET /`, `GET /monitor`, `GET /app` | 動作 (`tests/test_normal_smoke.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| ログイン・ログアウト・認証状態確認 | 対応（ログイン画面・ログアウト） | 対応（ヘッダーログアウト・401/4401 検知） | `serve --auth-token` | `GET /login`, `POST /login`, `GET /logout`, `POST /logout`, `GET /api/auth-status` | 動作 (`tests/test_server_auth.py`, `tests/test_ui_ops_history_logout.py`, `tests/test_ui_monitor_auth_expiry.py`) | 実際に動作 |
| 権限境界情報の取得 | 非対応 | 非対応（Backend/API 提供） | なし | `GET /api/permission-boundary`, `GET /api/v1/permission-boundary` | 未確認（API 単体は `tests/test_permission_boundary_serve.py`） | Backend対応 |

---

## 2. ポータル・スキャン履歴・レポート・監査・定期実行

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| スキャン履歴一覧・ページ送り・ストレージ容量表示 | `/`・`/monitor` 対応 | Portal / History (`summary-modules.js`) | なし | `GET /api/v1/scans` | 動作 (`tests/test_ui_app_screens_e2e.py`, `tests/test_ui_ops_history_logout.py`) | 実際に動作 |
| 実行中スキャン状態確認・中止 | `/`・`/monitor` 対応 | Portal (`summary-modules.js`) | なし | `GET /api/v1/scan/status`, `POST /api/v1/scan/abort` | 動作 (`tests/test_ui_ops_history_logout.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| スキャン成果物 ZIP ダウンロード | `/`・`/monitor` 対応 | History (`summary-modules.js`) | なし | `GET /api/v1/scans/{scan_id}/download` | 動作 (`tests/test_ui_ops_history_logout.py`) | 実際に動作 |
| スキャン成果物の個別削除 | `/` 対応 | History (`summary-modules.js`) | なし | `DELETE /api/v1/scans/{scan_id}` | 動作 (`tests/test_ui_ops_history_logout.py`) | 実際に動作 |
| 保持ポリシーに基づく履歴一括整理（Prune） | `/` 対応 | Portal (`summary-modules.js`) | なし | `POST /api/v1/scans/prune` | 動作 (`tests/test_ui_ops_history_logout.py`) | 実際に動作 |
| 過去スキャンとの差分比較（Diff） | `/` 対応 | History (`summary-modules.js`) | `scan --previous-scan` | `GET /api/v1/scans/{scan_id}/diff` | 動作 (`tests/test_ui_ops_history_logout.py`) | 実際に動作 |
| HTML / SARIF / JSON レポート閲覧・実行詳細取得 | `/`・`/monitor` 対応 | History (`summary-modules.js`) | `scan`（ファイル出力） | `GET /reports/{scan_id}/{file_path:path}`, `GET /api/v1/scan/report`, `GET /api/v1/scan/results`, `GET /api/v1/scans/{scan_id}/execution` | 動作 (`tests/test_ui_ops_history_logout.py`, `tests/test_monitor_findings_api.py`) | 実際に動作 |
| 定期実行スケジュールの一覧・追加・切替・削除 | `/` 対応 | Portal (`summary-modules.js`) | なし | `GET /api/v1/schedules`, `POST /api/v1/schedules`, `POST /api/v1/schedules/{sched_id}/toggle`, `DELETE /api/v1/schedules/{sched_id}` | 動作 (`tests/test_ui_ops_history_logout.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| 管理操作監査ログの閲覧・詳細伏せ字表示 | `/`・`/monitor` 対応 | Audit (`summary-modules.js`) | なし | `GET /api/v1/audit` | 動作 (`tests/test_ui_app_screens_e2e.py`, `tests/test_ui_ops_history_logout.py`) | 実際に動作 |

---

## 3. スキャン構成（Setup）・事前診断・実行・再開

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| スキャン設定フォーム・スキーマ・実効設定差分表示 | `/monitor`（静的フォーム） | Setup (`setup-module.js`) | `scan` / `agent` | `GET /api/v1/settings/schema`, `GET /api/v1/settings/effective`, `GET /api/config/defaults` | 動作 (`tests/test_ui_app_setup_view.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| 検査項目カタログ参照・ヘルプ表示 | `/monitor` 非対応 | Setup / Findings (`check-help.js`) | `checks`, `check` | `GET /api/v1/check-catalog` | 動作 (`tests/test_ui_check_help.py`) | 実際に動作 |
| 事前診断（Preflight）の実行・結果取得 | `/monitor` 非対応 | Setup (`setup-module.js`) | `scan --preflight`, `--preflight-only` | `POST /api/v1/preflight`, `GET /api/v1/scans/{scan_id}/preflight` | 動作 (`tests/test_ui_app_setup_view.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| 危険設定・未利用秘密の事前確認 | `/monitor` 非対応 | Setup (`confirm-risk.js`) | なし | `POST /api/v1/scan/check` | 動作 (`tests/test_ui_confirm_risk_e2e.py`) | 実際に動作 |
| 文章からの自動設定（Auto-Config） | `/monitor` 対応 | Setup (`config-transfer.js`) | `setup` | `POST /api/auto-config` | 動作 (`tests/test_ui_ops_config_transfer.py`) | 実際に動作 |
| 設定 JSON のエクスポート / インポート（秘密除外） | `/monitor` 対応 | Setup (`config-transfer.js`) | なし | なし（クライアント JSON 入出力） | 動作 (`tests/test_ui_ops_config_transfer.py`, `tests/test_ui_config_export_values.py`) | 実際に動作 |
| ファイルアップロード（Cookie・ヘッダ・証明書・フロー・API 仕様） | `/monitor` 対応 | Setup (`setup-module.js`) | `scan --cookie-file` 等 | `POST /api/v1/upload` | 動作 (`tests/test_ui_ops_upload_totp.py`) | 実際に動作 |
| TOTP コードのプレビュー検証 | `/monitor` 対応 | Setup (`setup-module.js`) | `scan --mfa-totp-*` | `POST /api/v1/mfa/totp/preview` | 動作 (`tests/test_ui_ops_upload_totp.py`) | 実際に動作 |
| 複数アカウント登録（権限昇格・水平権限検査用） | `/monitor` 対応 | Setup (`setup-module.js`) | `scan --accounts`, `--accounts-file` | `POST /api/v1/scan` / `WS /ws` (`start_scan`) | 動作 (`tests/test_config_accounts_notifications_serve.py`, `tests/test_ui_ops_config_transfer.py`) | 実際に動作 |
| フローシナリオ構築（多段手順・状態遷移） | `/monitor` 対応 | Setup (`setup-module.js`) | `record`, `scan --flows` | `POST /api/v1/scan` / `WS /ws` (`start_scan`) | 動作 (`tests/test_scenario_builder.py`, `tests/test_ui_ops_config_transfer.py`) | 実際に動作 |
| スキャン開始（通常 / Agent / Hybrid） | `/monitor` 対応 | Setup (`setup-module.js`, `app-entry.js`) | `scan`, `agent`, `replay` | `POST /api/v1/scan`, `WS /ws` | 動作 (`tests/test_ui_app_scan_identity_e2e.py`, `tests/test_serve_request_paths_run.py`) | 実際に動作 |
| 中断スキャンの再開（通常 / Hybrid） | `/monitor` 非対応 | Setup / History (`config-transfer.js`, `summary-modules.js`) | `scan --resume` | `GET /api/v1/scans/{scan_id}/resume`, `POST /api/v1/scan` | 動作 (`tests/test_ui_resume_scan_serve.py`, `tests/test_serve_scan_resume.py`) | 実際に動作 |
| 中断スキャンの再開（Agent・`/app`） | 非対応 | 未実装 | `agent --resume` | 未実装（Agent 再開 API なし） | 未確認 | 未実装（`/app` と API は未実装。別作業で進行中。現状は CLI `main.py agent --resume` を使用） |
| クローラープロバイダ一覧取得 | `/monitor` 対応 | 非対応（スキーマ経由） | `scan --sasori-crawl` | `GET /api/crawler-providers`, `GET /api/v1/crawler-providers` | 未確認 | 旧UI実装（`/monitor` が直接参照、`/app` はスキーマ側で制御） |

---

## 4. 手動巡回・遠隔ブラウザ操作

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| 手動巡回の開始・停止・状態確認・遠隔ブラウザ操作 | `/monitor` 対応 | Setup (`manual-crawl-panel.js` + `VulixAppBridge`) | `manual-crawl`, `scan --manual-crawl` | `POST /api/v1/manual-crawl/start`, `POST /api/v1/manual-crawl/stop`, `GET /api/v1/manual-crawl/status`, `WS /ws` | 動作 (`tests/test_ui_ops_manual_crawl.py`, `tests/test_ui_manual_crawl_remote_serve.py`) | 実際に動作 |
| 手動巡回 URL リスト取込 | `/monitor` 対応 | Setup (`manual-crawl-panel.js`) | `manual-crawl` | `POST /api/v1/manual-crawl/import` | 動作 (`tests/test_ui_ops_manual_crawl.py`) | 実際に動作 |
| 遠隔ブラウザでの TOTP 入力・MFA セレクタ指定 | `/monitor` 対応 | Setup (`manual-crawl-panel.js`) | なし | `POST /api/v1/manual-crawl/fill-totp`, `POST /api/v1/manual-crawl/mfa-selector` | 動作 (`tests/test_ui_ops_manual_crawl.py`) | 実際に動作 |
| 遠隔ブラウザの「Advisor へ添付（読取専用）」 | `/monitor` 対応 (`templates/dashboard.html`) | 未実装 | なし | `PUT /api/v1/context-chat/conversations/{conv_id}/context` | 未確認 | 旧UI実装（`/app` の `manual-crawl-panel.js` は未実装。別作業で進行中） |

---

## 5. ライブモニター・リアルタイム制御

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| 3 ペインライブモニター・WebSocket イベントストリーム・再同期 | `/monitor` 対応 | Monitor (`monitor-module.js` + `event-stream.js` + iframe 投影) | なし | `WS /ws`, `GET /api/v1/monitor/events`, `GET /api/v1/monitor/metrics` | 動作 (`tests/test_ui_event_stream.py`, `tests/test_ui_monitor_connection_state.py`, `tests/test_ui_monitor_layout_browser.py`, `tests/test_monitor_longrun.py`) | 実際に動作 |
| 攻撃計画レビュー / 巡回レビュー / 手動介入 / 手動ペイロード投入 | `/monitor` 対応 (`WS /ws`) | Monitor（iframe 投影経由で動作） | `scan --interactive-plan` | `WS /ws` (`plan_confirm`, `crawl_review`, `intervention`, `manual_payload`) | 未確認（WS 経路は `tests/test_ui_event_stream.py` で単体検証） | 旧UI実装（`/app` Monitor は `dashboard.html` iframe 投影に依存） |

---

## 6. 結果閲覧・調査（Findings / Crawl / Traffic / Knowledge / Task）

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| Findings 一覧・詳細・証拠ビューア・フィルタ | `/monitor`（ライブ一覧のみ） | Findings (`findings-module.js`, `evidence-viewer-registry.js`) | なし | `GET /api/v1/scan/findings`, `GET /api/v1/scans/{scan_id}/findings` | 動作 (`tests/test_ui_app_screens_e2e.py`, `tests/test_monitor_findings_api.py`, `tests/test_ui_evidence_viewer.py`) | 実際に動作 |
| Crawl グラフ / ツリー / リスト閲覧 | `/monitor`（巡回マップ） | Crawl (`crawl-module.js`) | なし | `GET /api/v1/scan/crawl-graph`, `GET /api/v1/scans/{scan_id}/crawl-graph` | 動作 (`tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| 知識ビュー / タスクビュー / Dual Graph 投影 | 非対応 | Crawl (`knowledge-task-module.js`) | なし | `GET /api/v1/scan/knowledge-view`, `GET /api/v1/scans/{scan_id}/knowledge-view`, `GET /api/v1/scan/task-view`, `GET /api/v1/scans/{scan_id}/task-view`, `GET /api/v1/scan/dual-graph`, `GET /api/v1/scans/{scan_id}/dual-graph` | 動作 (`tests/test_ui_knowledge_task_views.py`) | 実際に動作 |
| HTTP トラフィック閲覧・ページ送り・検索・絞り込み | `/monitor`（ライブログのみ） | Traffic (`traffic-module.js`) | なし | `GET /api/v1/scan/traffic`, `GET /api/v1/scans/{scan_id}/traffic` | 動作 (`tests/test_ui_app_traffic.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| 受動観測設定・マーカートレース・パージ | 非対応 | 非対応 | `scan --passive-observation` | `GET /api/v1/observation/status`, `POST /api/v1/observation/config`, `POST /api/v1/observation/marker-trace`, `POST /api/v1/observation/purge` | 未確認 | Backend対応（API 実装済み、UI 未接続） |

---

## 7. 共通ワークスペース・Advisor・Context Chat・検査メモリ

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ワークスペース記述子・作業ビュー切替・遷移・ジョブ停止 | 非対応 | ヘッダーバー (`workspace-module.js`) | なし | `GET /api/v1/workspace/descriptor`, `POST /api/v1/workspace/view-state`, `POST /api/v1/workspace/transition`, `POST /api/v1/workspace/stop` | 動作 (`tests/test_common_workspace_e2e.py`, `tests/test_workspace_transition_matrix_e2e.py`) | 実際に動作 |
| 探索ジョブ開始・状態確認・停止 | 非対応 | 探索パネル (`exploration-launch-module.js`) | なし | `POST /api/v1/workspace/exploration/start`, `GET /api/v1/workspace/exploration/status`, `POST /api/v1/workspace/exploration/stop` | 動作 (`tests/test_workspace_exploration_ui_e2e.py`, `tests/test_exploration_advisor_ci_e2e.py`) | 実際に動作 |
| 旧モード移行プレビュー・適用・ロールバック | 非対応 | ヘッダーバー (`workspace-module.js`) | なし | `POST /api/v1/workspace/migration-preview`, `POST /api/v1/workspace/migration-apply`, `POST /api/v1/workspace/migration-rollback` | 動作 (`tests/test_common_workspace_e2e.py`) | 実際に動作 |
| ワークスペース通知・既読化・通知設定 | 非対応 | 通知パネル (`advisor-panel-module.js`) | なし | `GET /api/v1/workspace/notifications`, `POST /api/v1/workspace/notifications/read`, `POST /api/v1/workspace/notifications/preferences` | 動作 (`tests/test_workspace_advisor_ui.py`, `tests/test_workspace_notifications_and_exploration_guards.py`) | 実際に動作 |
| Advisor カード閲覧・レビュー | 非対応 | Advisor パネル (`advisor-panel-module.js`, `crawl-module.js`) | なし | `GET /api/v1/scan/advisor-cards`, `GET /api/v1/scans/{scan_id}/advisor-cards`, `POST /api/v1/scan/advisor-cards/{card_id}/review`, `POST /api/v1/scans/{scan_id}/advisor-cards/{card_id}/review` | 動作 (`tests/test_workspace_advisor_ui.py`, `tests/test_advisor_cards.py`) | 実際に動作 |
| コンテキストチャット（Advisor 会話・資料添付・解決・エクスポート） | 非対応 | コパイロットパネル (`context-chat-module.js`) | なし | `GET /api/v1/context-chat/status`, `GET /api/v1/context-chat/catalog`, `POST /api/v1/context-chat/resolve`, `GET /api/v1/context-chat/conversations`, `POST /api/v1/context-chat/conversations`, `GET /api/v1/context-chat/conversations/{conv_id}`, `DELETE /api/v1/context-chat/conversations/{conv_id}`, `PUT /api/v1/context-chat/conversations/{conv_id}/context`, `POST /api/v1/context-chat/conversations/{conv_id}/messages`, `GET /api/v1/context-chat/conversations/{conv_id}/export` | 動作 (`tests/test_context_chat_ui.py`, `tests/test_context_chat.py`) | 実際に動作 |
| 検査メモリ（ノート・会話・観測・レビュー）管理・共有・エクスポート | 非対応 | Advisor パネル (`advisor-panel-module.js`) | なし | `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory`, `POST /api/v1/projects/{project_id}/assessments/{assessment_id}/memory`, `PATCH /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/{item_id}`, `DELETE /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/{item_id}`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/shared`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/feedback`, `GET /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/export` | 動作 (`tests/test_assessment_memory.py`, `tests/test_workspace_advisor_ui.py`) | 実際に動作 |
| フェーズの操作（フェーズ単位の開始・停止・遷移・スキップ） | 非対応 | 未実装 | 非対応 | 未実装（専用 API なし） | 未確認 | 未実装（Backend に `phase_contract.py` / `phase_runtime.py` のみ存在。UI・API 配線は別作業で進行中） |

---

## 8. 設定・通知・LLM・テスト値・検査値カタログ・Agent Skills

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| Webhook 通知設定の保存・テスト送信 | `/` 対応 | Settings (`settings-module.js`) | `scan --notify-webhook`, `--notify-severity` | `GET /api/v1/settings`, `POST /api/v1/settings`, `POST /api/v1/settings/test` | 動作 (`tests/test_ui_app_screens_e2e.py`, `tests/test_config_accounts_notifications_serve.py`) | 実際に動作 |
| 保持ポリシー設定の取得・保存 | 非対応 | Settings (`settings-module.js`) | YAML / ENV | `GET /api/v1/settings/retention`, `POST /api/v1/settings/retention` | 動作 (`tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| OOB メール設定の編集・削除・接続テスト | 非対応 | Settings (`settings-module.js`) | ENV (`WSCAN_OOB_*`) | `GET /api/v1/settings/oob`, `POST /api/v1/settings/oob`, `DELETE /api/v1/settings/oob`, `POST /api/v1/settings/oob/test` | 動作 (`tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| MFA メール（IMAP）設定の編集・削除・接続テスト | 非対応 | Settings (`settings-module.js`) | `scan --mfa-email-*` | `GET /api/v1/settings/mfa-email`, `POST /api/v1/settings/mfa-email`, `DELETE /api/v1/settings/mfa-email`, `POST /api/v1/settings/mfa-email/test` | 動作 (`tests/test_ui_app_screens_e2e.py`) | 実際に動作 |
| サーバー設定管理・削除・外部インテル接続テスト | 非対応 | Settings (`settings-module.js`) | YAML / ENV | `GET /api/v1/settings/server`, `POST /api/v1/settings/server`, `DELETE /api/v1/settings/server/{key}`, `POST /api/v1/settings/server/test/{service}` | 動作 (`tests/test_ui_app_server_settings_e2e.py`, `tests/test_server_settings_api.py`) | 実際に動作 |
| LLM 接続 CRUD・複製・秘密削除・接続テスト・モデル取得・能力・10 役割・予算管理 | 非対応 | Settings (`llm-settings-module.js`)・Setup (`setup-module.js`) | `scan --llm*`, `agent --llm*` | `GET /api/v1/settings/llm`, `POST /api/v1/settings/llm/connections`, `PUT /api/v1/settings/llm/connections/{conn_id}`, `DELETE /api/v1/settings/llm/connections/{conn_id}`, `POST /api/v1/settings/llm/connections/{conn_id}/duplicate`, `POST /api/v1/settings/llm/connections/{conn_id}/test`, `POST /api/v1/settings/llm/connections/{conn_id}/infer`, `POST /api/v1/settings/llm/connections/{conn_id}/models`, `POST /api/v1/settings/llm/connections/{conn_id}/capabilities`, `DELETE /api/v1/settings/llm/connections/{conn_id}/secret`, `POST /api/v1/settings/llm/roles`, `POST /api/v1/settings/llm/limits`, `DELETE /api/v1/settings/llm/unreadable`, `POST /api/v1/settings/llm/test`, `POST /api/v1/settings/llm/models` | 動作 (`tests/test_ui_llm_settings_live.py`, `tests/test_ui_setup_llm_probe_e2e.py`, `tests/test_llm_serve_live_wiring.py`) | 実際に動作 |
| テスト値プロファイル・ルール管理と検査適用 | 非対応 | Settings (`test-values-module.js`)・Setup (`setup-module.js`) | `scan --test-value-profile`, `--test-value`, `agent --test-value*` | `GET /api/v1/settings/test-values`, `PUT /api/v1/settings/test-values`, `POST /api/v1/settings/test-values/preview`, `GET /api/v1/settings/test-values/export`, `POST /api/v1/settings/test-values/import`, `POST /api/v1/settings/test-values/reset` | 動作 (`tests/test_ui_test_values_manager.py`, `tests/test_ui_test_values_serve_wire.py`) | 実際に動作 |
| 検査値カタログ管理（編集・保存・インポート・エクスポート・履歴復元） | 非対応 | Settings (`test-values-module.js`) | なし | `GET /api/v1/settings/payload-catalog`, `PUT /api/v1/settings/payload-catalog`, `GET /api/v1/settings/payload-catalog/export`, `POST /api/v1/settings/payload-catalog/import`, `GET /api/v1/settings/payload-catalog/history`, `POST /api/v1/settings/payload-catalog/restore` | 動作 (`tests/test_ui_payload_manager.py`, `tests/test_payload_catalog_api.py`) | 実際に動作 |
| 検査値カタログの検査への適用 | 非対応 | 未実装 | 未実装 | 未実装 | 未確認 | 未実装（`wscan/payload_catalog.py` は非実行カタログのみで `engine.py`・スキャナ未配線。別作業で進行中） |
| Agent Skills・機能マニフェスト・ビューアレジストリ閲覧 | 非対応 | Agent Skills (`agent-skills-module.js`, `capability-reader.js`, `feature-viewer-registry.js`) | `capability-matrix` | `GET /api/agent-skills`, `GET /api/v1/agent-skills`, `GET /api/capability-manifest`, `GET /api/v1/capability-manifest`, `GET /api/ui/feature-viewer-registry`, `GET /api/v1/ui/feature-viewer-registry` | 動作 (`tests/test_ui_capability_browser.py`, `tests/test_ui_registry_consumers.py`, `tests/test_ui_app_screens_e2e.py`) | 実際に動作 |

---

## 9. CLI 専用機能（自動化・運用ツール）

| 機能 | 旧画面（/ と /monitor） | /app | CLI | API | 実際に動作するか（根拠のテスト名） | 区分 |
|---|---|---|---|---|---|---|
| ダッシュボードサーバー起動 | 対象外 | 対象外 | `serve` | なし | 動作 (`tests/test_normal_smoke.py`) | 意図的非対応（サーバー自体を起動するプロセス入口のため UI 操作対象外） |
| 複数ターゲット一括バッチスキャン | 非対応 | 非対応 | `batch` | なし | 未確認（UI 経路なし） | 意図的非対応（CI・一括自動化向けの CLI 専用サブコマンド） |
| ペイロード未投入の高速トリアージ | 非対応 | 非対応 | `triage` | なし | 未確認（UI 経路なし） | 意図的非対応（CLI 専用の軽量事前分析コマンド） |
| 公開ペイロード集（PaTT / SecLists）の取込 | 非対応 | 非対応 | `import-payloads` | なし | 未確認（UI 経路なし） | 意図的非対応（ローカルファイル生成ツール。UI では検査値カタログ管理を使用） |
| 機能対応マトリクスの CLI 出力 | 非対応 | 代替あり（Agent Skills） | `capability-matrix` | `GET /api/v1/capability-manifest` | 未確認（UI は Agent Skills で `tests/test_ui_capability_browser.py`） | 意図的非対応（CLI/CI レポート出力専用。UI では Agent Skills 画面を提供） |

---

## 除外一覧（内部ルート・静的資産・互換エイリアス）

以下のルートは利用者向け操作ではない内部エンドポイント・静的資産・互換エイリアスであるため、上のパリティ台帳から除外する（`tests/test_feature_parity_doc.py` の検査対象外リストを兼ねる）。

| 種別 | 対象 | 除外理由 |
|---|---|---|
| route | `GET /health` | 死活監視用の内部ヘルスチェック |
| route | `GET /api/status` | `GET /api/v1/scan/status` への後方互換エイリアス |
| route | `GET /favicon.ico` | ブラウザアイコン静的資産 |
| route | `GET /apple-touch-icon.png` | モバイルアイコン静的資産 |
| route | `/ui` | `templates/ui/` 配下の静的ファイルマウント |
| route | `GET,HEAD /openapi.json` | FastAPI 自動生成 OpenAPI スキーマ |
