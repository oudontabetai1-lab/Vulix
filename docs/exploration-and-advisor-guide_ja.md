# 探索専用・Advisor・共通ワークスペース 導入・運用ガイド

本書は、Vulix の **探索専用プロファイル（`exploration_only`）**、**常時受動観測**、**読取専用 Advisor（提案カード・コンテキストチャット・Assessment Memory・通知）**、および **共通ワークスペース（作業ビュー × 支援方式）** の設定・利用導線・安全境界・既存モードからの互換移行をまとめた公式ガイドです。

> 本ツールは、自分が管理している環境、または明示的な許可を得た環境のみを対象に使用してください。

## 1. 権限境界と実行の違い

Vulix では、**観測・探索・検査・レビュー** の 4 つの作業ビューと、**手動・ルールベース・AI 支援** の 3 つの支援方式を独立した軸として扱います。実行権限は `wscan/permission_boundary.py` の `PERMISSION_MATRIX` が単一の正本となり、作業ビューと支援方式を組み合わせても権限は合算（拡大）されません。

### 実行プロファイルと権限マトリクス

| プロファイル | 機能フラグ | 観測 | 許可範囲内の読取通信 | 状態変更・不明操作 | LLM による能動スキャナ | 人間の明示的な能動検査 | Advisor（ローカル証跡参照） | 任意リクエスト / コマンド |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `normal` | 不要 | 許可 | 許可 | `state_profile` 制御 | 禁止 | 許可 | 許可 | 禁止 |
| `agent` | 不要 | 許可 | 許可 | スコープ・ガード制御 | 許可 | 許可 | 許可 | 禁止 |
| `hybrid` | 不要 | 許可 | 許可 | スコープ・ガード制御 | 許可 | 許可 | 許可 | 禁止 |
| `exploration_only` | `features.exploration_only_profile` | 許可 | 許可（`GET`/`HEAD`/`OPTIONS` のみ） | **禁止（fail-closed）** | **禁止** | 許可（別実行として分離） | 許可 | **禁止** |
| `advisor` | `features.exploration_only_profile` | 許可（ローカルのみ） | **禁止（`network_forbidden`）** | **禁止** | **禁止** | 許可（別実行として分離） | 許可 | **禁止** |

### 6 つの概念の違い

1. **許可対象（スコープ）**: サーバー側の `ScopePolicy`（`scan.target_urls` / `scan.access_urls` / `scan.exclude_urls`）および `monitor.allowed_target_hosts` / `monitor.denied_target_hosts` のみで解決します。API リクエスト本文の自己申告 URL や LLM 出力でスコープを広げることはできません。未設定時は `unconfigured_scope` で fail-closed します。
2. **操作範囲**: `exploration_only` では許可済みスコープ内の `GET` / `HEAD` / `OPTIONS`（ボディなし）のみ許可されます。状態変更を伴う `POST` / `PUT` / `PATCH` / `DELETE`、破壊的 URL/ラベル、およびフォーム入力・送信系ブラウザ操作（`input_text` / `input` / `send_keys` / `upload_file` / `submit` / `submit_form`）は `state_changing_operation`（`LLMExplorationAdapter` の `fill` は `auth_bootstrap_forbidden`）、状態変更の有無が不明な操作や汎用ブラウザ操作（`click` / `click_element` / `click_element_by_index` / `select_dropdown_option` / `drag_drop` 等）は `unknown_operation_safety` として安全側に拒否します。
3. **探索設定**: `features.exploration_only_profile` は既定 `false`（opt-in）です。無効のまま `exploration_only` / `advisor` を要求した場合、従来の `agent` へ黙ってフォールバックせず `feature_disabled` で拒否します。探索の予算（`max_steps` / `max_requests` / `max_duration_seconds` / `max_concurrency`）は開始時に固定され、LLM 提案で変更できません。
4. **常時受動観測 ON / OFF**: `features.passive_observation`（既定 `false`、CLI `--passive-observation`、API `POST /api/v1/observation/config`）で切り替えます。**純粋受動**であり、観測を理由とした対象への再送・リプレイ・追加通信は一切発生しません。未設定・無効・停止中・スコープ外のイベントは記録しない（fail-closed）設計です。
5. **Advisor の読取専用権限**: 常駐 Advisor パネル、コンテキストチャット、Advisor 提案カード、通知はすべて **読取専用・対象通信ゼロ** です。ネットワーク送信（`network_forbidden`）、ブラウザ起動、能動スキャナ起動（`active_scanner_forbidden`）、任意コマンド実行（`arbitrary_command_forbidden`）の経路を持ちません。提案カードを採用しても自動スキャンは起動せず、正本 Finding の確証状態も変わりません。
6. **人間の明示実行**: 能動的な脆弱性検査（`scan` / `agent` / `hybrid`、または `/app#/setup` からのスキャン開始）は探索専用・Advisor と明確に分離されています。作業ビュー（`observe` / `explore` / `inspect` / `review`）を移動するだけでは開始・再開・再送・権限変更は起きません。権限を上げる遷移には範囲と影響の明示確認（サーバー発行の単回確認トークン）とサーバー側 `PermissionBoundary` 再検証が必須です。権限を下げる遷移（ダウングレード）は常に許可されます。

> **探索と検査の区別**: 探索で発見した画面・URL・エンドポイント件数（母数不明・変動中）は、検査 Coverage や安全性（脆弱性なし）を意味しません。Knowledge / Task ビューでも発見元と検査状態は独立表示されます。

## 2. 探索 5 方式の比較・併用・認証・SPA・共有 Knowledge

`/app` の探索ビューおよび Scan Setup 内の探索開始面（API: `/api/v1/workspace/exploration/*`）では、探索専用プロファイルの 5 方式を個別または併用で選択し、サーバー発行の単回確認トークンを通したうえで開始・方式別停止できます。

### 5 方式の比較

| 方式 ID | 表示名 | 決定論 / LLM | LLM なし動作 | 対象への追加通信 | 必須前提 | 主な用途 |
| --- | --- | --- | --- | --- | --- | --- |
| `http_crawler` | HTTP Crawler | 決定論 | **可** | あり（`GET`/`HEAD`/`OPTIONS` のみ） | `features.exploration_only_profile`、許可スコープ | 許可範囲内のリンク・ページ構造の低影響収集 |
| `browser_crawler` | 決定論的 Browser Crawler | 決定論 | **可** | あり（読取ブラウザ巡回のみ） | `features.exploration_only_profile`、許可スコープ、Chromium | 画面遷移・DOM・SPA 状態の決定論的観測 |
| `sasori_crawler` | Sasori Browser Crawler | 決定論 | **可** | あり（ローカル制御プロキシ経由で `GET`/`HEAD`/`OPTIONS` のみ許可・本文付き/Upgrade/除外 URL/スコープ外/HTTPS は送信前に遮断） | `features.exploration_only_profile`、`features.sasori_crawl`、許可スコープ（HTTP loopback のみ・HTTPS 対象は TLS 復号未実装のため `https_target_unsupported` で利用不可）、導入済み Sasori（`browser.sasori_dir` / `WSCAN_SASORI_DIR`・固定 SHA 一致）、Node.js | OWASP Sasori（MIT License `Copyright (c) 2024 Karthik UJ`）。全ブラウザ通信をローカル制御プロキシに通して探索専用の境界を強制し、`exclude_urls` もプロキシと `excludeRegexes` の二層で遮断します。予算は `max_duration_seconds` とプロセス全体の同時実行上限（1）のみ適用（`max_steps` / `max_requests` は非適用） |
| `llm_browser_agent` | LLM Browser Agent | LLM | 不可（理由表示） | あり（隔離ブラウザ・読取境界内） | `features.exploration_only_profile`、許可スコープ、有効な LLM 送信ポリシー、**人間が選択した認証済み `storage_state`** | 複雑な UI 導線の探索計画補助 |
| `manual_observation` | 手動観測 | 決定論（受動） | **可** | **ゼロ（追加通信なし）** | なし（他 Assessment で占有中でないこと） | 人間のブラウザ操作を受動記録して Knowledge へ反映 |

- **個別・併用と停止**: 複数の方式を同時に選択して開始でき、実行中は方式ごとに個別停止または全停止できます（`POST /api/v1/workspace/exploration/stop`）。通信中または待機中処理が残った状態で「観測」または「レビュー」ビューへ移ろうとすると、停止と完了確認が終わるまで切替を保留します（戻っても自動再開しません）。
- **手動観測の追加通信ゼロと排他**: `manual_observation` のみを選択した場合、Vulix から対象サイトへの追加リクエストは厳密に 0 件です。手動観測の受信元を別 Assessment が使用中の場合は HTTP 409 で理由を返し、確認トークンは消費しません。
- **LLM なしで動く方式**: `llm.provider: none` や `llm.send_policy: disabled` の環境でも、`http_crawler`、`browser_crawler`、`sasori_crawler`（導入・フラグ有効時）、`manual_observation` はそのまま利用できます。利用不可な方式（例: `llm_browser_agent` や未導入時の `sasori_crawler`）には理由が表示されます（`browser.sasori_dir` のパスは UI に表示しません）。
- **状態変更・不明操作の除外**: `http_crawler` / `browser_crawler` / `sasori_crawler` / `llm_browser_agent` のいずれも、POST/PUT/PATCH/DELETE・リクエスト本文付き送信・WebSocket・スコープ外リダイレクト・サインアウト系リンク・破壊的または状態変更有無が不明な操作を境界で遮断します。なお `sasori_crawler` は TLS 復号が未実装のため、HTTPS の対象（`https://`）は `https_target_unsupported` で利用不可とし、実行中の `CONNECT` / `https://` 通信も制御プロキシで fail-closed に遮断します。
- **Sasori 制御プロキシの既知制限（WebRTC UDP・クエリ除外・HEAD）**: `sasori_crawler` の HTTP 通信（および遮断対象の CONNECT / HTTPS）はローカル制御プロキシを通りますが、WebRTC の STUN/TURN が使う UDP は HTTP プロキシを経由しないため遮断できません。固定コミットの Sasori（`src/browser/browser.ts`）は Chromium の追加起動フラグを設定しないため、Sasori 側設定でも WebRTC UDP を停止することはできません。また、除外 URL の既存仕様 `is_url_excluded` では `/` で始まるパス形式パターンは URL のパスだけで比較し、クエリ文字列は比較しないため、`/i?action=logout` のようなクエリ形式指定は効きません（パス部分のみ指定するか、クエリを含む完全 URL 形式で指定してください。`:80` など明示ポート付き完全 URL が正規形 URL に一致しない場合もあります）。クエリを含む完全 URL 形式はクエリパラメータの順序にも依存し、`?x=1&action=logout` のように順序が異なると一致しません。さらに、制御プロキシは `HEAD` 応答の本文を転送しないため、上流の `Content-Length` を削除して `Content-Length: 0` に書き換えます。判定に迷う形のパス（エンコードされた区切り文字、`;`、`..` など）は制御プロキシで fail-closed に遮断します。

### 認証済みセッションの選択と失効時の引継ぎ

- **認証情報の非露出**: 探索開始前の確認画面および `/api/v1/workspace/exploration/status` には、認証済みセッションの状態ラベルのみ表示し、パスワード・Cookie・Bearer・ヘッダ・`storage_state` の生値は一切返却しません。
- **モデルによる自動ログイン禁止**: `exploration_only` では、LLM にユーザー名・パスワード・TOTP を入力させてログインする処理（認証ブートストラップ）を `auth_bootstrap_forbidden` で禁止しています。認証済み領域の探索では、人間が事前に準備・選択した Playwright `storage_state` JSON を複製した隔離コンテキスト（Service Worker 無効・ダウンロード無効）へ渡します。
- **失効検知と人間への引継ぎ**: 探索中に認証失効（HTTP 401/403 やログイン画面への遷移等）を検知すると、`session_expired` で安全に停止し、`human_reauthentication_required` として人間へ引き継ぎます。自動的に再ログインを試行したり資格情報をモデルへ渡したりしません。未完了 URL は `CrawlState` に残るため、人間がセッションを更新してから再開できます。

### SPA 画面状態の可視化と共有 Knowledge の見方

- **SPA 画面状態の区別**: 同一 URL でも DOM / ルート状態が異なる SPA 画面は `state_key` と `session_id` の組で区別され、同じ画面に対する複数方式の証跡が Knowledge 内で統合されます。時刻付き・同一セッションの画面観測間には「観測順序」の辺を表示します（クリック等による直接遷移の証明とは区別します）。
- **共有 Knowledge / Task ビュー**: `/app#/crawl?mode=knowledge`（および `mode=tasks` / `mode=graph`）で、すべての探索方式と受動観測から投影された Knowledge を確認できます。
  - **出自（provenance）**: `observed`（実観測）、`discovered`（発見）、`inferred`（推定）、`unknown`（不明）を明示分離します。
  - **検査状態**: `untested` / `in_progress` / `tested` / `verified` / `unverified` / `blocked` / `error` / `unknown` を出自と独立して表示します。
  - **絞り込み**: 発見元（HTTP Crawler / 決定論的 Browser Crawler / LLM Browser Agent / 手動観測）、実行状態、要素種別（画面・endpoint・TestSurfaceRef）、actor、session で絞り込み、ノードから保存済み証跡へ直接移動できます。

### 外部 Crawler の位置づけ

Katana / GoSpider / Hakrawler 等の外部 Crawler バイナリは **採用しておらず、必須依存でもありません**。Vulix は標準の `PermissionBoundary` と統合された独自の `HttpCrawlerAdapter` / `BrowserCrawlerAdapter`、および既存のシード取り込み経路（`manual-crawl`、`--har`、`--proxy-export`、`--api-spec`）で探索を完結させます。

## 3. LLM ポリシー・機密最小化・予算/停止・データ保持/削除・検査単位

### LLM 送信ポリシーと送信カテゴリ・機密最小化

`config/wscan.yaml` の `llm` セクション（または CLI / ダッシュボード設定）で検査単位に制御します。

| `llm.send_policy` | 挙動 | 備考 |
| --- | --- | --- |
| `disabled` | ローカル・外部とも LLM 送信を完全禁止 | 手動・ルールベース・決定論探索・Advisor 閲覧は継続可能 |
| `local_only`（既定） | loopback（`localhost` / `127.0.0.1` / `::1`）のローカル LLM のみ許可 | 機密案件向けの安全な既定値 |
| `external_explicit` | `llm.allow_external_llm: true` を併用したときのみ外部 LLM を許可 | `llm.allowed_endpoints` 指定時は一致する送信先のみ許可 |

- **LLM へ送信されるデータカテゴリ（`wscan/llm_privacy.py` と各呼び出し側）**: すべての LLM 送信は `prepare_llm_egress` を通過し、以下の `sent_categories`（`source_categories`）として記録されます。既定の `llm.send_policy: local_only` では **外部 LLM への送信は全カテゴリで既定禁止**（ローカル loopback LLM のみ許可）です。全カテゴリの一括無効化は `llm.send_policy: disabled`（CLI: `--llm-send-policy disabled`）または `llm.provider: none`（`scan` / `triage` / `setup`）で行えます。

| 送信カテゴリ（`sent_categories`） | 主な送信経路・内容 | 既定の送信可否（`local_only` 時） | 個別・一括の無効化方法 |
| --- | --- | --- | --- |
| `prompt` | 全 LLM 呼び出し共通の指示プロンプト（`llm_client.py` / `llm_runtime.py` 等） | ローカル LLM のみ可、外部不可 | `llm.send_policy: disabled` / `llm.provider: none` |
| `dom`, `http` | 攻撃計画（`attack_planner.py`）・適応ペイロード変異（`adaptive_payload.py`）向けの対象 DOM・HTTP 抜粋 | ローカル LLM のみ可（該当機能実行時）、外部不可 | `--no-planner` / `--fast` / `llm.send_policy: disabled` |
| `note` | 自然言語セットアップ・メモ解析（`auto_config.py`、`prompt` を併用） | ローカル LLM のみ可（`setup` / `auto_config` 実行時）、外部不可 | `features.auto_config: false` / `llm.send_policy: disabled` |
| `page_analysis` | ページ分析（`page_analysis.py`、`http`・`dom`・`prompt` を併用） | ローカル LLM のみ可（ページ分析実行時）、外部不可 | `llm.send_policy: disabled` |
| `passive_alert`, `evidence` | 受動アラート分析・証跡要約（`passive_alerts.py`、`prompt` を併用） | ローカル LLM のみ可（受動アラート分析時）、外部不可 | `features.passive_observation: false` / `llm.send_policy: disabled` |
| `observation`, `manual_question` | 手動質問・観測要約（`llm_runtime.py`、`prompt` を併用） | ローカル LLM のみ可（手動実行時）、外部不可 | 手動質問を実行しない / `llm.send_policy: disabled` |
| `context_chat` | Advisor コンテキストチャット（`context_chat.py`、`manual_question`・`observation`・`prompt` を併用） | ローカル LLM のみ可（チャット送信時）、外部不可 | チャットを送信しない / `llm.send_policy: disabled` |

- **機密最小化と参照 ID（`wscan/llm_privacy.py`）**: 全 LLM 送信経路で、`Cookie` / `Set-Cookie` / `Authorization` / `Bearer` / `JWT` / CSRF トークン / API キー / 秘密鍵 / 資格情報 / PII（メール・電話番号・カード番号等）を検出・マスクします。原文は `scan_id` 単位で分離されたローカル証跡（`LocalEvidenceRefStore`）にのみ保持し、LLM へは原文を含まない参照 ID（`ref_<category>_<seq>`）のみ渡します。判断不能なバイナリや高エントロピー塊は送信を保留します。
- **非信頼データの分離と監査**: 対象サイト由来の DOM・HTTP・ノートは非信頼データとして指示から分離します。`llm_calls.jsonl` には送信先・送信カテゴリ（`sent_categories`）・マスク件数・モデル・所要時間・失敗種別・sha256 ハッシュのみ記録し、プロンプト本文や生シークレットは保存しません。
- **送信直前の検査**: 推論・到達確認・モデル一覧・Agent の要求は、送る直前に接続の宛先・操作・送信ポリシー・認証ヘッダを照合し、合わなければ送らず `llm_denied:<理由>:<役割>` を残します。リダイレクトは追いません。LLM の Web 検索（「LLM Web 閲覧」）は `external_explicit` かつ `allow_external_llm` のときだけ送り、それ以外は `llm_web_tools_blocked:<理由>` を残します。Agent が使う browser-use 自身の利用統計・版確認・拡張機能の取得などは無効にしています。

### 予算と停止制御

- **非同期 LLM ランタイム（`llm.runtime`）**: 有界キュー（`queue_capacity: 64`）、並列数（`max_concurrency: 2` / `background_concurrency: 1`）、手動優先のプリエンプト（`preempt_background_for_manual: true`）、分あたりリクエスト上限（`max_requests_per_minute: 30`）、総トークン上限（`max_total_tokens: 200000`）、総コスト上限（`max_cost_usd: 2.0`）、総時間上限（`max_total_time_seconds: 600.0`）、および `model_budgets` によるモデル別上書きで暴走と過剰課金を防ぎます。
- **探索予算（`BoundaryBudget`）**: 探索開始時に `max_steps`（既定 25、上限 200）、`max_requests`（既定 50、上限 500）、`max_duration_seconds`（既定 180、範囲 5〜1800）、`max_concurrency`（既定 1、上限 2）を指定します。上限到達時は `budget_exhausted` で安全停止します。
- **停止操作**: 共通ワークスペースバーの停止ボタン（`POST /api/v1/workspace/stop`）で実行中スキャン・手動巡回・能動探索を一括停止でき、探索方式単位の停止（`POST /api/v1/workspace/exploration/stop`）も可能です。

### データ保持と削除

| データ種別 | 保存場所 | 保持・削除の制御 |
| --- | --- | --- |
| スキャン成果物（レポート・証跡・ログ） | `output/<scan_id>/` | `monitor.retention_days` / `retention_max_scans` / `retention_max_bytes`（`/api/v1/settings/retention`、0=無制限）、ポータルからの削除・整理 |
| 受動観測パイプラインのインメモリ記録 | メモリ（永続化時は既存 `http_requests.jsonl`） | `POST /api/v1/observation/purge`（`owner=manual` / `owner=monitor` / `scan_id=...` で対象パイプラインのみ削除） |
| コンテキストチャット会話 | サーバー管理の会話ストア（Assessment / Scan 単位） | `DELETE /api/v1/context-chat/conversations/{conv_id}`、伏字済みエクスポート（`GET .../export`） |
| Assessment Memory | `<state_dir>/assessment_memory/`（`FileKnowledgeStore`） | 既定保持 30 日（上限 5 年）、期限切れは自動除外・物理削除、`DELETE /api/v1/projects/{project_id}/assessments/{assessment_id}/memory/{item_id}`、`assessment_memory.share_generalized: false`（既定） |
| Advisor カードレビュー履歴 | `output/<scan_id>/advisor_reviews.jsonl` | 追記専用（上限 100 イベント、黙って削除しない）。スキャン成果物削除に連動 |

### 検査単位（`Project > Assessment > Scan`）の区別と隔離

- **Project**: 案件・システム単位の上位スコープ（既定 `default`）。
- **Assessment**: 1 回の診断プロジェクト・評価単位（従来の `inspection_id` に相当、既定 `default`）。ワークスペースの表示状態・共有ノート・通知・探索スコープ・Assessment Memory・コンテキストチャットは Assessment 単位（かつ認証トークン由来 principal 単位）で隔離されます。別の Assessment へ切り替えたとき、URL・選択・下書き・機密・許可は一切持ち越しません。
- **Scan**: Assessment 内で実行された個別のスキャンまたは探索の実行単位（`scan_id`）。証跡・Finding・`http_requests.jsonl`・`advisor_reviews.jsonl`・遅れて届いた結果は常に元の `scan_id` へ紐づきます。

## 4. 既存 Normal / Agent / Hybrid からの互換・移行・既知制限

### 互換性と移行（非破壊・切り戻し可能）

- **既存モードの維持**: 従来の `normal`（`scan`）、`agent`（`agent`）、`hybrid`（ダッシュボード「ハイブリッド」タブ）の CLI・設定ファイル・保存済みスキャン履歴・レポート・出自ラベル（`source=scanner` / `source=agent`）はすべてそのまま維持されます。
- **Hybrid の位置づけ**: 共通ワークスペースの新規支援方式（`manual` / `rule_based` / `ai_assisted`）には `hybrid` を独立選択肢として含めません。これは「作業ビュー」と「支援方式」を分離したためであり、既存の Hybrid 設定・履歴・タブを廃止するものではありません。
- **非破壊の移行プレビューとロールバック**: `/app` 上部ヘッダーの「旧モード移行」から、現在のダッシュボード設定や保存済みスキャン履歴をもとに移行プレビュー（`POST /api/v1/workspace/migration-preview`）、表示状態のみの適用（`POST /api/v1/workspace/migration-apply`）、元の表示状態への切り戻し（`POST /api/v1/workspace/migration-rollback`）を行えます。元の実行設定や履歴は上書きされません（`workspace.preserve_legacy_modes: true`）。
- **旧設定ファイル・旧データの読取**: `workspace`、`llm.runtime`、`assessment_memory`、`features.exploration_only_profile`、`features.passive_observation` が存在しない古い `config/wscan.yaml` も `dict.get` の安全な既定値でそのまま読み込めます。古いスキャン出力ディレクトリも既存の履歴・Findings・Crawl・Knowledge ビューから参照可能です。

### 機能フラグとフォールバック

- `features.exploration_only_profile: false`（既定）: 探索専用 / Advisor の新規権限境界を無効のまま、従来の Normal / Agent / Hybrid のみ運用できます。
- `features.passive_observation: false`（既定）: 常時受動観測を無効のまま運用できます。
- `llm.provider: none` または `llm.send_policy: disabled`: AI 支援や LLM Browser Agent・Advisor 再分析は理由付きで抑止されますが、手動・ルールベース操作、決定論的スキャン、HTTP Crawler、決定論的 Browser Crawler、手動観測、Advisor カードの決定論候補・コンテキストチャットの添付確認・エクスポートはすべて継続利用できます。

### 既知の制限

- **Assessment Memory の永続保存**: `serve --auth-token`（または `WSCAN_AUTH_TOKEN`）でサーバー認証を有効にした場合のみ利用可能です（未認証時は HTTP 403）。単一サーバーの FileBackend 前提です。
- **認証セッションの複製範囲**: `storage_state` の複製では Cookie / `localStorage` を引き継ぎますが、ブラウザのインメモリ状態・`sessionStorage`・Service Worker・開いているダイアログは引き継ぎません。
- **ブラウザエンジン**: CDP ベースの通信捕捉・遮断・スクリーンキャストは Chromium 専用です。
- **手動観測の同時利用**: 手動観測は同時に 1 つの Assessment のみ所有できます（別 Assessment で開始しようとすると HTTP 409）。
- **Advisor 再分析の LLM 設定反映**: Advisor カードの再分析ランタイムは初回再分析時に LLM 設定を読み込むため、稼働中に LLM 設定を変更した場合は `serve` の再起動が必要です。
- **保存先のない live scan**: `output/<scan_id>/` が存在しないライブ状態では Advisor カードは参照専用となり、レビュー追記は 409 となります。

## 5. 許可済みローカル fixture を使った Fresh Install 検証手順

外部ネットワークや実認証情報を一切使わず、隔離した一時状態ディレクトリとローカル loopback（`127.0.0.1`）のテスト用 fixture アプリだけで、権限分離・観測・Advisor・探索設定の一致を確認できます。

### 1) テスト用ローカル fixture サーバーを起動

```bash
python3 -m uvicorn tests.fixtures.vuln_app:create_app --factory --host 127.0.0.1 --port 18080
```

### 2) 隔離した状態ディレクトリで Vulix ダッシュボードを起動

```bash
WSCAN_STATE_DIR=/tmp/vulix-fresh-verify \
WSCAN_NO_AUTO_OPEN=1 \
WSCAN_ALLOWED_HOSTS=127.0.0.1 \
python3 main.py serve --host 127.0.0.1 --port 18765 --auth-token verify-local-token --no-open-browser
```

### 3) 権限分離・ワークスペース・観測・Advisor の確認

1. ブラウザで `http://127.0.0.1:18765/app` を開き、`verify-local-token` でログインします。
2. API で権限境界とワークスペース状態を確認します（`Authorization: Bearer verify-local-token` を付与）。
   - `GET /api/v1/permission-boundary` — 5 プロファイル（`normal` / `agent` / `hybrid` / `exploration_only` / `advisor`）の権限マトリクス、`denial_reasons`、`feature_flag: "features.exploration_only_profile"`、`feature_enabled` を確認。
   - `GET /api/v1/workspace/descriptor?assessment_id=default` — 4 作業ビュー（`observe` / `explore` / `inspect` / `review`）、3 支援方式（`manual` / `rule_based` / `ai_assisted`）、`effective_permissions`（非加算）、`copilot`（`read_only: true` / `zero_target_tx: true`）を確認。
   - `GET /api/v1/observation/status` — 既定で `config.enabled: false`（fail-closed）であることを確認。
   - `GET /api/v1/workspace/exploration/status?assessment_id=default` — 5 方式（`http_crawler` / `browser_crawler` / `sasori_crawler` / `llm_browser_agent` / `manual_observation`）の可否と理由を確認（フラグ OFF 時も `manual_observation` は `available: true`・`zero_additional_tx: true`）。
   - `GET /api/v1/context-chat/status` — Advisor コンテキストチャットの読取専用状態と LLM 送信ポリシー状態を確認。
3. **手動観測と Advisor の追加通信ゼロ確認**: `manual_observation` を開始（単回確認トークン付き `POST /api/v1/workspace/exploration/start`）し、コンテキストチャット・Advisor カード・通知を参照しても、ローカル fixture サーバー（`127.0.0.1:18080`）へのアクセスログが 0 件のままであることを確認します。
4. **CLI 権限境界の fail-closed 確認**: フラグ OFF のまま `--execution-profile exploration_only` を指定すると安全側に拒否（`feature_disabled` で非 0 終了）されること、また `--execution-profile exploration_only --exploration-only-profile` で明示 opt-in できることを確認します（`main.py agent` の `--llm` は `claude` / `openai` / `openai_compatible` / `ollama` のみ受理するため、LLM 送信抑止は `--llm-send-policy disabled` を併用します）。

```bash
python3 main.py agent http://127.0.0.1:18080 \
  --execution-profile exploration_only \
  --no-exploration-only-profile \
  --llm ollama --llm-send-policy disabled --no-monitor --no-open-report
```

### 設定・CLI・API・UI の対応表

| 関心事 | `config/wscan.yaml` | CLI (`main.py`) | API | UI (`/app`) |
| --- | --- | --- | --- | --- |
| 探索専用 / Advisor 権限境界 | `features.exploration_only_profile` | `agent --execution-profile` / `--exploration-only-profile` | `GET /api/v1/permission-boundary` | Scan Setup「探索専用/Advisor 権限境界」トグル |
| 常時受動観測 ON / OFF | `features.passive_observation` | `scan --passive-observation` | `GET /api/v1/observation/status`, `POST /api/v1/observation/config`, `POST /api/v1/observation/purge` | Scan Setup「常時受動観測」トグル（共通ワークスペースバーは通信状態表示のみ） |
| 共通ワークスペース初期表示 | `workspace.default_view`, `workspace.default_assistance`, `workspace.copilot_default_open`, `workspace.preserve_legacy_modes` | — | `GET /api/v1/workspace/descriptor`, `POST /api/v1/workspace/transition`, `POST /api/v1/workspace/stop` | 上部共通ワークスペースバー（観測 / 探索 / 検査 / レビュー × 手動 / ルールベース / AI 支援） |
| 旧モード移行・ロールバック | `workspace.preserve_legacy_modes` | — | `POST /api/v1/workspace/migration-preview`, `migration-apply`, `migration-rollback` | ヘッダー「旧モード移行」ダイアログ |
| 探索 5 方式の開始・停止 | `features.exploration_only_profile` + `scan.target_urls` 等 | `agent --storage-state` | `GET /api/v1/workspace/exploration/status`, `POST .../start`, `POST .../stop` | 探索ビュー / Scan Setup 探索開始面 |
| LLM 送信ポリシー・予算 | `llm.send_policy`, `llm.allow_external_llm`, `llm.allowed_endpoints`, `llm.runtime.*` | `--llm-send-policy`, `--allow-external-llm`, `--allowed-llm-endpoints` | `/api/v1/settings/llm/test`, `/api/v1/context-chat/status` | Scan Setup LLM 設定 / Settings |
| Advisor カード・チャット・メモリ・通知 | `assessment_memory.share_generalized` | — | `/api/v1/scans/{scan_id}/advisor-cards`, `/api/v1/context-chat/*`, `/api/v1/projects/{project_id}/assessments/{assessment_id}/memory`, `/api/v1/workspace/notifications` | 右側常駐 Advisor パネル / Crawl → Knowledge・Task ビュー |

## 6. 設計参考元と依存・ライセンス方針

- **設計参考元（ARTEX / FURTEX）**: Knowledge / Task の二重グラフ投影、探索と能動検査の分離、証跡に裏付けられた読取専用 Advisor の概念設計において **ARTEX** および **FURTEX** を設計参考元としています。これらの実行基盤や攻撃機能の移植は一切行っていません。
- **ライセンスと依存方針**: 本機能群はすべて Vulix 本体の MIT License の下で独自実装されており、外部コードの持ち込みや不要な外部依存の追加はありません。決定論的な探索・受動観測・Advisor の基本機能は本体の `requirements.txt` のみで動作します（LLM Browser Agent / 既存 Agent・Hybrid を利用する場合のみ既存の `requirements-agent.txt` を使用します）。

## 関連ドキュメント

- [探索専用プロファイルと権限境界 ADR](exploration-permission-boundary-adr.md)
- [ダッシュボード利用ガイド](dashboard_usage_ja.md)
- [Advisor カード](advisor-cards.md)
- [検査メモリ API](assessment-memory.md)
- [Browser session adapter](browser-session-adapter.md)
- [UI コンテキストヘルプ一覧](ui-context-help-inventory.md)
