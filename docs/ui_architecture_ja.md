# Vulix ダッシュボード UI アーキテクチャ

本ドキュメントは、Vulix（旧称 WScan）の Web ダッシュボード（`/app` シェル）の内部アーキテクチャ、UI とサーバー間の通信契約、責務境界、拡張レジストリ、および設定値の解決について、現行のソースコードに基づいて解説する開発者・運用者向けドキュメントです。

---

## 1. `/app` ダッシュボードのモジュール構造

Vulix の操作インターフェースは、`templates/app.html` を起点とするモジュール化されたシングルページアプリケーション（SPA）シェルとして構成されています。旧来の単一 HTML（`templates/dashboard.html`）から構造を分離し、各画面が疎結合な独立モジュールとして動作します。

```
templates/
├── app.html                      # /app シェル HTML（レイアウト、サイドバー、サーフェス定義）
├── portal.html                   # / ルートのサーバーポータル画面
├── dashboard.html                # /monitor ルートのレガシーライブモニター（兼トランスポートオーナー）
└── ui/
    ├── tokens.css                # デザイントークン（色・余白・フォント定義）
    ├── components.css            # 共通 UI コンポーネントスタイル
    ├── api-client.js             # 型付き HTTP クライアント (ApiClient / ScopedApiClient)
    ├── event-stream.js           # WebSocket イベントストリーム・カーソル投影
    ├── app-shell.js              # モジュールレジストリ（＋レガシーシェル用ディスパッチャ）
    ├── app-entry.js              # /app ルーター & エントリポイント
    ├── capability-reader.js      # 機能マニフェスト読み取りクライアント
    ├── evidence-viewer-registry.js # 脆弱性証拠ビューアレジストリ
    ├── monitor-module.js         # 3ペイン Monitor 画面モジュール
    ├── setup-module.js           # Scan Setup 画面モジュール（5タブ + Preflight）
    ├── findings-module.js        # Findings 画面モジュール（2ペイン一覧/詳細）
    ├── check-help.js             # Setup / Findings 共通の検査カタログ取得と説明ポップオーバー
    ├── knowledge-task-module.js  # 知識ビュー / タスクビュー（読み取り専用投影）
    ├── crawl-module.js           # Crawl 画面モジュール（Graph / Tree Explorer / List / 知識ビュー / タスクビュー）
    ├── traffic-module.js         # HTTP トラフィック閲覧画面モジュール
    ├── settings-module.js        # Settings（設定・通知）画面モジュール
    ├── agent-skills-module.js    # Agent Skills 画面モジュール
    ├── summary-modules.js        # Portal, History, Audit 画面モジュール群
    └── summary-reader.js         # サマリーデータ取得ヘルパー
```

### 1.1 アプリケーションシェル (`templates/app.html`)

`templates/app.html` は左サイドバー（ナビゲーションレール）と右メイン領域の 2 カラムレイアウトを提供します。
- **サイドバー (`aside`)**: ブランドロゴとナビゲーションボタン群（ポータル、スキャン履歴、監査ログ、Scan Setup、Monitor、Findings、Crawl、Traffic、Agent Skills、Settings）を配置。各ボタンは `data-route="<route-id>"` 属性を持ちます。
- **ヘッダー (`header`)**: 現在のアクティブ画面名（`#viewTitle`）およびスキャンコンテキスト（`#scanContext`、スキャン ID とステータス）を表示。
  - Monitor は dashboard の旧ヘッダーを Shadow DOM へ移植します。共通ヘッダーと重複する状態表示・対象 URL（`.header` および `#scanConfigBar` 内の `.shell-duplicate` と `#wsBadge`）は、移植先の style（`monitor-module.js`）だけで非表示にします。単独の `/monitor` には影響しません。
  - 配信されていないスキャン（`freshness: snapshot` または `unavailable`）は、`app-entry.js` の `savedScan` が `/api/v1/scans` の記録から状態と対象を補います。画面を移るたびと、配信が止まった時点で取り直し、直前の配信の値は引き継ぎません。一覧 API はフェーズと進捗を返しません。
  - 実行状態の表示語と進捗の分母は、`scan-presentation.js` の純粋関数 `describeState` / `describeProgress` が決めます。
- **サーフェスコンテナ (`#surface`)**: 画面ごとに独立したコンテナ要素（`#summarySurface`, `#findingsSurface`, `#crawlSurface`, `#trafficSurface`, `#agentSkillsSurface`, `#setupSurface`, `#settingsSurface`, `#message`）および Monitor 投影用要素（`#monitorModule`, `#monitorFrame`）を持ち、アクティブな画面のみ `hidden` 属性を解除して表示します。

### 1.2 モジュールレジストリとルーター (`templates/ui/app-shell.js`, `templates/ui/app-entry.js`)

`/app` の画面遷移は `templates/ui/app-entry.js` のルーターが担い、`templates/ui/app-shell.js` からは汎用の `ModuleRegistry` を利用します。

- **`ModuleRegistry` (`templates/ui/app-shell.js:17`)**:
  画面モジュールの定義（`id`, `title`, `route`, `mount(ctx)`, `unmount(ctx)`）を登録・保持し、画面遷移時の `transition(targetId, ctx)` によって前画面の `unmount` と新画面の `mount` を順序通り実行します。既定 ID は `live` ですが、`app-entry.js:432` で `portal` に変更されます。
- **`/app` のルーター (`templates/ui/app-entry.js:434` `parseRoute`, `:540` `renderRoute`)**:
  `window` の `hashchange` を購読し（`app-entry.js:569`）、ハッシュからルートを解析して `registry.transition()` を呼び出します。解析またはモジュールの取得に失敗した場合はアクティブなモジュールを破棄し、`#message` 領域にエラーメッセージを表示します。
- **`NavigationDispatcher` (`templates/ui/app-shell.js:162`)**:
  `templates/dashboard.html` が呼ぶ `setupAppShell`（`dashboard.html:7410`）向けの、許可ハッシュ→view id 対応表と既定 view `live` へのフォールバックを持つディスパッチャです。`/app` 側では生成されません。
- **ルート解析 (`parseRoute`)**:
  許可ルートは `/portal`, `/history`, `/audit`, `/setup`, `/monitor`, `/findings`, `/crawl`, `/traffic`, `/agent-skills`, `/settings` で、クエリパラメータはホワイトリスト方式で検証します。
  - `/monitor`: `scan`
  - `/findings`: `scan`, `finding`, `url`, `search`, `severity`, `checkType`, `verification`, `provenance`
  - `/crawl`: `scan`, `node`, `url`, `mode`, `kind`, `search`
  - `/traffic`: `scan`, `entry`, `url`, `method`, `status`, `source`, `type`, `search`
  不正なクエリキー、長すぎる文字列、複数の同一キー指定は拒否され（`null` を返す）、`renderRoute` がエラーメッセージを表示します。

### 1.3 共通コンポーネントとデザイントークン (`templates/ui/tokens.css`, `templates/ui/components.css`)

- **デザイントークン (`templates/ui/tokens.css`)**:
  背景色（`--bg: #161826`）、サーフェス色（`--surface: #1c1e2c`, `--surface2: #232532`）、ブランド色（`--accent: #9184d9`）、境界線（`--border: #3f424d`）、セマンティックステータス色（`--status-pass`, `--status-fail`, `--status-warning`, `--status-not-checked`, `--status-unknown`, `--status-unavailable`, `--status-stale`）を一元定義します。`tests/test_ui_module_no_hardcoded_colors.py` は `templates/ui/*-module.js` を対象に、コメントを除去した上で 16 進カラーリテラル（`#rgb`〜`#rrggbbaa`）が許可リスト（現在は空）以外に現れないことを検証します。CSS ファイルや `rgb()` / `rgba()` 表記は対象外です。同テストは `tokens.css` のレガシー別名（`--success`, `--warning`, `--running`）が `--status-*` トークンを参照していることも検証します。
- **共通スタイル (`templates/ui/components.css`)**:
  ボタン、バッジ、フォーム入力、テーブル、カード、モーダルなどの共通スタイルと、視認可能なキーボードフォーカスリング（`:focus-visible`）を定義します。

### 1.4 API クライアント (`templates/ui/api-client.js`)

サーバーとの HTTP 通信を一元管理するクライアントです。
- **型付き結果オブジェクト (`ApiResult`, `api-client.js:22`)**:
  通信結果を単一のブール値ではなく、明確なステート種別（`success`, `unauthorized`, `http_error`, `network_error`, `decode_error`, `aborted`）としてカプセル化します。HTTP 401 応答時には `isUnauthorized()` が true となり、認証切れを明確にハンドリングできます。
- **スコープ付きキャンセル (`ScopedApiClient`, `api-client.js:153`)**:
  スコープごとに `AbortController` を保持し、`cancelAll()`（`api-client.js:219`）でそのスコープを通じて発行した進行中リクエストを一括中断します。`/app` では Setup（`app-entry.js:166`）、スキャン指定付き Monitor（`app-entry.js:285`）、Findings（`findings-module.js:694`）、Crawl（`crawl-module.js:1739`）、Traffic（`traffic-module.js:268`）、Settings（`settings-module.js:460`）がスコープを生成し、アンマウント時に `cancelAll()` を呼びます。一方、Portal / History / Audit（`summary-modules.js`）は共有 `ApiClient` を直接呼び、スコープを持ちません（アンマウント時は世代カウンタを進めて古い応答を無視し、DOM を空にします）。Agent Skills も共有 `ApiClient` 経由でマニフェストを取得します。したがって中断が保証されるのはスコープ内の通信だけで、スコープ外の遅延応答は各画面側の判定に委ねられます。

### 1.5 イベントストリームクライアント (`templates/ui/event-stream.js`)

WebSocket（`/ws`）経由のリアルタイム通知を受信・処理するクライアントです。
- 単一 WebSocket コネクションの維持と、既定 3000ms の再接続タイマー（`reconnectDelay`）。
- HTTP/WS コード 4401（未認証・セッション失効）の検知と再接続ループの即時停止。
- 受信イベントのシーケンス番号管理（`CursorProjection`）による順序保証・重複排除・欠落時再同期。
- `requestAnimationFrame` によるバッチ描画（1フレームあたり最大50件）。
詳細な通信契約は「2. UI とサーバー間の契約」に後述します。

### 1.6 各画面モジュールの責務

`templates/ui/` 配下の各画面モジュールは、特定のドメイン責務を受け持ちます。

| 画面名 | ソースファイル | 主な責務・機能 |
|---|---|---|
| **Portal** | `templates/ui/summary-modules.js` | サーバー全体の稼働概要、実行中スキャンの状態確認・中止、ストレージ使用状況、過去スキャンの保持ポリシー整理（Prune）、定期スケジュール設定の一覧・追加・切り替え・削除。 |
| **Setup** | `templates/ui/setup-module.js` | 5 つのカテゴリタブ（クロール・スコープ、検査項目・ペイロード、認証・ネットワーク、AI・自律探索、高度な設定・フロー）によるスキャン構成作成。事前診断（Preflight）の実行。構成プロファイルの選択と実効差分表示。スキャン開始要求の発行。 |
| **Monitor** | `templates/ui/monitor-module.js` | 3 ペイン（左: Event Log・Findings・Network、中央: 巡回マップ / ブラウザ / 進捗タブ、右: Scan Workspace）によるリアルタイムスキャン進捗監視。ペインのリサイズ、折りたたみ、最大化、レイアウトプリセットの保存（状態・保存・プリセットは `templates/ui/workspace-layout.js` の共通コントローラに委譲し、Monitor は DOM への反映だけを持つ）。 |
| **Crawl** | `templates/ui/crawl-module.js` | サイト巡回構造と観測投影の可視化。5 つの表示モード（SVG インタラクティブグラフ、ツリーエクスプローラー、テーブルリスト、知識ビュー、タスクビュー）。ノード詳細ドロワー（フォーム、入力パラメータ、検出脆弱性）と証跡参照リンク。 |
| **Findings** | `templates/ui/findings-module.js` | 検出脆弱性の一覧・詳細分割表示（2 ペイン）。重要度、検証状態（reproduced / assumed 等）、出自（通常スキャナ / Agent 発見）によるフィルタリングと検索。証拠ビューアの描画。 |
| **Traffic** | `templates/ui/traffic-module.js` | スキャン中に記録された HTTP リクエスト/レスポンスログ（`http_requests.jsonl`）の読み取り専用閲覧。メソッド・ステータス・URL フィルタリング。機密パラメータのマスキング。 |
| **Settings** | `templates/ui/settings-module.js`、`templates/ui/llm-settings-module.js`、`templates/ui/test-values-module.js` | 設定スキーマと実効値の表示、Webhook 通知、OOB/MFA メール、保持ポリシー、サーバー設定に加え、LLM 接続 CRUD・モデル/能力・10 役割・予算、およびテスト値プロファイル/ルール管理を提供。 |
| **Agent Skills** | `templates/ui/agent-skills-module.js` | 静的機能マニフェスト（Capability Manifest）に基づく Agent / Hybrid / 通常スキャナの機能一覧・契約メタデータの閲覧。 |
| **History** | `templates/ui/summary-modules.js` | 過去スキャンの一覧表示（ページ送り・フィルタ検索）、HTML/SARIF/JSON/ZIP 出力、成果物の個別削除、中断スキャンの再開、差分（Diff）比較モーダル表示。 |
| **Audit** | `templates/ui/summary-modules.js` | 管理操作監査ログ（スキャン開始・中止・削除、履歴整理、定期実行の追加/切替/削除、ファイル配置、設定変更など）の一覧表示。時刻・操作名・クライアント IP に加え、サーバー側（`wscan/audit_detail.py`）の許可リスト書式に合う詳細のみ伏せ字化して描画し、合わない行（`detail_suppressed: true`）は「（詳細非表示）」、詳細が無い行は「（詳細なし）」と表示します（`summary-modules.js:119-127`）。 |

### 1.7 新規画面モジュールの追加手順

既存の画面モジュールを変更せずに、新しい画面モジュールを追加できます（シェル側の `app.html` と `app-entry.js` には登録を追加します）。

1. **画面モジュールスクリプトの作成**:
   `templates/ui/my-feature-module.js` を作成し、ファクトリ関数を定義します。
   ```javascript
   (function (global) {
     'use strict';
     function createMyFeatureModule(options) {
       const { api, surfaceEl, titleEl, contextEl, unavailable, clearMessage, hideOthers } = options;
       return {
         id: 'my-feature',
         title: 'My Feature',
         route: '#/my-feature',
         capabilities: ['optional-cap'],
         mount(route) {
           hideOthers();
           clearMessage();
           titleEl.textContent = 'My Feature';
           surfaceEl.hidden = false;
           // ScopedApiClient を使用してデータ取得
           const scope = api.createScope();
           this._scope = scope;
           scope.get('/api/v1/my-data').then(res => {
             if (res.isSuccess()) {
               surfaceEl.textContent = JSON.stringify(res.data);
             }
           });
         },
         unmount() {
           if (this._scope) {
             this._scope.cancelAll('MyFeature unmounted');
             this._scope = null;
           }
           surfaceEl.hidden = true;
           surfaceEl.replaceChildren();
         }
       };
     }
     global.VulixMyFeatureModule = { createMyFeatureModule };
   })(window);
   ```
2. **`templates/app.html` への要素と script の追加**:
   - サイドバー内にナビゲーションボタンを追加:
     `<button class="history-btn" type="button" data-route="my-feature">My Feature</button>`
   - `#surface` 内に専用コンテナを追加:
     `<div id="myFeatureSurface" hidden></div>`
   - `<script src="/ui/my-feature-module.js"></script>` を読み込みに追加。
3. **`templates/ui/app-entry.js` への登録**:
   - `hideOthers()` 内で `myFeatureSurface.hidden = true;` を追加。
   - `parseRoute` の許可ルート一覧およびパラメータ定義に `'/my-feature'` を追加。
   - レジストリへ登録:
     ```javascript
     if (global.VulixMyFeatureModule) {
       registry.register(global.VulixMyFeatureModule.createMyFeatureModule({
         api,
         surfaceEl: document.getElementById('myFeatureSurface'),
         titleEl: title,
         contextEl: context,
         unavailable,
         clearMessage,
         hideOthers,
       }));
     }
     ```
既存の `findings-module.js` (`templates/ui/app-entry.js:343`) や `crawl-module.js` (`templates/ui/app-entry.js:387`) が同様の登録パターンを採用しています。

---

## 2. UI とサーバー間の契約

### 2.1 HTTP API エンドポイント一覧

UI スクリプト（`templates/ui/*.js`）から実際に呼び出されるサーバー側（`wscan/monitor.py`）の HTTP API エンドポイントは以下の通りです。

| HTTPメソッド | パス | 主な呼び出し元 | 処理概要・レスポンス形式 |
|---|---|---|---|
| `GET` | `/api/v1/scans` | `summary-reader.js`, `app-entry.js`, `findings-module.js`, `crawl-module.js`, `traffic-module.js` | 過去および実行中スキャンの一覧とストレージ容量情報を返却（任意の `offset` / `limit` ページ送り対応）。`{scans: [...], storage: {...}}` |
| `GET` | `/api/v1/scans/{id}/download` | `summary-modules.js` | 指定スキャンの成果物一式（レポート、ログ、JSON）を ZIP 形式でダウンロード。 |
| `GET` | `/api/v1/scans/{id}/diff` | `summary-modules.js` | 同一対象の直前スキャンとの脆弱性差分（新規/修正済み/継続）を返却。比較対象がなければ 404。 |
| `POST` | `/api/v1/scans/prune` | `summary-modules.js` | 保持ポリシーに基づき古いスキャンディレクトリを削除。`{status: "ok", deleted: [...]}` |
| `GET` | `/api/v1/audit` | `summary-reader.js` | サーバー管理操作ログ（`output/management_audit.jsonl`）を返却。`{audit: [...]}` |
| `GET` | `/api/v1/scan/status` | `summary-reader.js` | 実行中スキャンのステータス概要を返却。 |
| `POST` | `/api/v1/scan/abort` | `summary-modules.js` | 実行中スキャンの中止を要求。 |
| `GET` | `/api/v1/schedules` | `summary-reader.js` | 定期実行スケジュール一覧を返却。`{schedules: [...]}` |
| `POST` | `/api/v1/schedules` | `summary-modules.js` | 新規定期実行スケジュールを登録。 |
| `POST` | `/api/v1/schedules/{id}/toggle` | `summary-modules.js` | スケジュールの有効/停止を切り替え。 |
| `DELETE` | `/api/v1/schedules/{id}` | `summary-modules.js` | 定期実行スケジュールを削除。 |
| `GET` | `/api/capability-manifest`<br>`/api/v1/capability-manifest` | `capability-reader.js`, `agent-skills-module.js` | スキャナおよび Agent の静的機能宣言マニフェストを返却（後述）。 |
| `GET` | `/api/agent-skills`<br>`/api/v1/agent-skills` | `agent-skills-module.js` | 同梱 Agent Skill の metadata と、直近の Agent 実行での選択結果（無ければ `null`）。本文は返さない。 |
| `GET` | `/api/v1/settings/schema` | `setup-module.js`, `settings-module.js` | 設定フォーム構築のための宣言的スキーマ（フィールド定義、型、制約、プロファイル）。 |
| `GET` | `/api/v1/check-catalog?lang=ja|en` | `check-help.js`（Setup / Findings から利用） | 共有検査項目カタログから説明、制約、参考情報を返却。 |
| `GET` | `/api/v1/settings/effective` | `setup-module.js`, `settings-module.js` | フォーム初期値（serve の `default_scan_cfg`）に選択プロファイルを適用した値と差分（秘密値は除外、宣言上の解決）。 |
| `POST` | `/api/v1/preflight` | `setup-module.js` | DNS 解決、HTTP GET 到達性（直接およびプロキシ経由）、TLS 証明書検証の可否、Playwright Chromium の起動可否、出力ディレクトリの書き込み可否、ログインページへの非破壊 GET（認証情報は送信せず、スコープ内のみ）、認証準備状態、指定した checks の前提条件、Agent 用バックエンドの import 可否、ライブチャネル、OOB 設定の有無を診断（`wscan/preflight.py:351` `run_preflight`）。検査用ペイロードは送信しませんが、到達性確認とログインページ確認のために HTTP GET を送ります。 |
| `GET` | `/api/v1/settings` | `settings-module.js` | Webhook 通知設定を取得（URL は伏字マスク化）。 |
| `GET` / `POST` / `PUT` / `DELETE` | `/api/v1/settings/llm` 以下 | `llm-settings-module.js` | LLM 接続の表示・保存・複製・削除・テスト、モデル/能力、10 役割、予算の管理。変更 API は `check` の警告確認後に `confirm` 付きで保存し、revision 不一致は 409 で返却。秘密は取得応答へ含めません。 |
| `POST` | `/api/v1/settings` | `settings-module.js` | Webhook 通知設定を更新保存。 |
| `POST` | `/api/v1/settings/test` | `settings-module.js` | 設定中の Webhook URL へテスト通知を送信。 |
| `GET` / `POST` / `DELETE` | `/api/v1/settings/mfa-email` | `settings-module.js` | MFA メール受信（IMAP）の取得・保存・削除。パスワードは返しません。 |
| `POST` | `/api/v1/settings/mfa-email/test` | `settings-module.js` | 実効値で受信サーバーへ接続します（要求本文の宛先は使いません。証明書を検証します）。 |
| `POST` | `/api/v1/scan/check` | `confirm-risk.js` | 検査を始めずに、確認が必要な項目と使わない秘密を返します。 |
| `GET` | `/api/v1/scans/{id}/findings`<br>`/api/v1/scan/findings` | `findings-module.js`, `traffic-module.js` | 指定スキャン（`/api/v1/scans/{id}/findings`）は完了後に `output/<scan_id>/evidence.json` を読み取り、現行スキャン（`/api/v1/scan/findings`）はメモリ上の `self.api_findings` を返却。 |
| `GET` | `/api/v1/scans/{id}/crawl-graph`<br>`/api/v1/scan/crawl-graph` | `crawl-module.js` | 指定スキャンまたは現行スキャンの巡回ノード・エッジ・完了状態を返却。 |
| `GET` | `/api/v1/scans/{id}/knowledge-view`<br>`/api/v1/scan/knowledge-view` | `crawl-module.js`, `knowledge-task-module.js` | 取得済み観測データから生成する読み取り専用の知識ビュー（出自・検査状況・証跡参照付き）を返却。新規通信は発生しません。 |
| `GET` | `/api/v1/scans/{id}/task-view`<br>`/api/v1/scan/task-view` | `crawl-module.js`, `knowledge-task-module.js` | 探索目的・WorkItem・依存・完了理由・欠落観測と知識エンティティ参照を含む読み取り専用のタスクビューを返却。 |
| `GET` | `/api/v1/scans/{id}/dual-graph`<br>`/api/v1/scan/dual-graph` | 外部連携 / UI | 知識ビューとタスクビューを同一スナップショットからまとめて返却する読み取り専用エンドポイント。 |
| `GET` | `/api/v1/scans/{id}/traffic`<br>`/api/v1/scan/traffic` | `traffic-module.js` | 記録された HTTP リクエスト/レスポンス履歴（`http_requests.jsonl`）を返却。`offset` / `limit` / `method` / `status` / `source` / `type` / `search` / `entry_id` によるサーバー側ページ送り・絞り込み・検索に対応し、`total`・`truncated` を返却（`wscan/traffic_reader.py`）。 |
| `GET` | `/api/v1/context-chat/status` | `context-chat-module.js` | Advisor 権限境界・LLM 利用可否・送信ポリシー状態・選択可能な `(assessment_id, scan_id)` スコープ一覧を返却。 |
| `GET` | `/api/v1/context-chat/catalog` | `context-chat-module.js` | 指定 `(assessment_id, scan_id)` 内で添付可能な通信・画面・Finding・受動アラート・Check Catalog・要約一覧を返却（他案件は 403）。 |
| `POST` | `/api/v1/context-chat/resolve` | `context-chat-module.js` | 選択アイテムを解決・最小化し、証跡 ID・鮮度・欠損・上限省略内訳を返却。 |
| `GET` / `POST` / `DELETE` | `/api/v1/context-chat/conversations`<br>`/api/v1/context-chat/conversations/{id}` | `context-chat-module.js` | 指定 `(assessment_id, scan_id)` に隔離された複数会話の一覧・作成・取得・削除。 |
| `PUT` | `/api/v1/context-chat/conversations/{id}/context` | `context-chat-module.js` | 会話への資料添付・取り外し・置換（他案件項目の添付は 403）。 |
| `POST` | `/api/v1/context-chat/conversations/{id}/messages` | `context-chat-module.js` | 既存の非同期 LLM 分析ランタイム（手動質問優先）経由で Advisor 回答を生成し、スキーマ検証・架空証跡 ID 拒否・マスキング後に保存。 |
| `GET` | `/api/v1/context-chat/conversations/{id}/export` | `context-chat-module.js` | マスキング済み会話の JSON / Markdown エクスポート。 |

スキャン終了時の公開 status は、HTTP API の status snapshot と WebSocket の `status` / `scan_complete` イベントで共通です。このリリースから `error` は `failed` として返ります。連携先では `failed` を失敗として判定し、旧サーバーとの移行期間には `error` も受け付けてください。

### 2.2 WebSocket イベントストリーム (`/ws`)

リアルタイム通知は `wscan/monitor.py:600` の `@app.websocket("/ws")` エンドポイントで提供され、クライアント側は `templates/ui/event-stream.js` が接続と投影を管理します。

#### 接続確立と認証ハンドシェイク
- WebSocket ハンドシェイク時、サーバーは Cookie またはトークンによる認証検証（`_ws_authorized`）を行います。
- 認証に失敗した場合、サーバーは WebSocket を受理した直後に **カスタム切断コード `4401`**（`wscan/monitor.py` の `websocket_endpoint`）で閉じます。受理前に閉じると HTTP 403 になり、ブラウザには `1006` しか届かないためです。受理と切断の間にデータは送受信せず、配信先にも登録しません。
- クライアント側（`event-stream.js`）は `code === 4401` を検知すると、**自動再接続タイマーを直ちに停止**し、リトライストームを抑止した上でログイン案内メッセージを発行します。それ以外の切断は一時的な切断として再接続します。`sendWhenConnected` の保留メッセージは、サーバーから最初のメッセージを受信するまで送りません。

#### 初期スナップショット (`scan_snapshot`)
接続が受理されると、サーバーは現在のスキャン状態をまとめたスナップショットイベントを先頭で送信します（`_scan_snapshot_event()` の定義は `wscan/monitor.py:2356`、送信は `:608`）。
スナップショット送信中にバックエンドで発生した新規イベントは `_ws_sync_buffers` に一時バッファリングされ、スナップショット完了後に順序を保ってクライアントへ配信されます。スナップショットのカーソルを基準に後続イベントを適用することで、両者の競合を避けています。

#### イベントエンベロープとシーケンス管理 (`CursorProjection`)
WebSocket で流れるイベントは、カーソル付きのものとカーソルなしのものがあります。

**カーソル付きイベント**（`emit()` が配信する通常イベントと `scan_snapshot`、`wscan/monitor.py:2470-2496` / `:2356`）:
```json
{
  "server_id": "srv_xxxx",
  "run_id": "run_yyyy",
  "scan_id": "20261104_120000_target",
  "sequence": 42,
  "type": "finding",
  "timestamp": 1730718000.123,
  "data": { ... },
  "backend_version": "1.0.0"
}
```

**カーソルなしイベント**:
- keep-alive の ping は `{"type": "ping"}` のみ（`wscan/monitor.py:632`）。
- `manual_crawl_frame`（`broadcast_ephemeral()`）は `type` / `timestamp` / `data` / `backend_version` で、`server_id` / `run_id` / `sequence` を持ちません。`backend_version` が無いイベントを受けると、クライアントは回線を stale とみなして以後のイベントを捨てるため、カーソルなしでも必ず付けます。
- `/ws` の開始拒否の `status`（`data.state` が `warning`）は、その接続だけに返すため、カーソルを持ちません。

`validateWireEvent()` は ping を `data` と版の検査より前に受け流します（最終受信時刻には数えます）。耐久イベントを要求する場合、これら以外にはカーソルを要求します。

- **シーケンス番号 (`sequence`)**: スキャン実行ごとに `_scan_sequence` が 0 から始まり、`emit()` のたびに 1 ずつ増えてイベントに載ります（`wscan/monitor.py:2482-2489`）。`scan_snapshot` は現在の `_scan_sequence` をそのまま載せるため、イベント未発生なら 0、発生済みなら最新値です。クライアントはスナップショット適用時にカーソルをその値へ合わせます（`applyScanSnapshot`, `templates/dashboard.html`）。
- **重複排除**: クライアントが保持する `lastEventSequence` 以下のシーケンス番号を持つイベントが届いた場合、重複として破棄（`drop`）されます。
- **シーケンス欠落の検知と再同期**: 受信したシーケンス番号が `lastEventSequence + 1` より大きい場合、通信途絶等によるイベント欠落と判断し、クライアントは `reconnect_on_gap` で WebSocket を再接続して最新の `scan_snapshot` を再取得します（`event-stream.js:231-243`, `:482`）。
- **新規スキャンリセット**: `run_id` が現在と異なるイベントは `scan_started` かつ `sequence === 1` の場合のみ受理して状態を初期化します。新規 `run_id` の他の種別は破棄され、`sequence` が 1 でない `scan_started` は欠落とみなして再接続します（`event-stream.js:212-228`）。

#### 既知イベント種別 (31 種)
`templates/ui/event-stream.js:77` の `KNOWN_EVENTS` で定義されるイベント種別:
`status`, `page_start`, `scan_config`, `payload_test`, `phase`, `page_graph_update`, `page_graph_vuln`, `subphase`, `phase_timing`, `url_start`, `url_complete`, `screenshot`, `finding`, `finding_update`, `scan_gap`, `request`, `response`, `progress`, `scan_complete`, `plan_review`, `crawl_review`, `intervention_state`, `manual_crawl_status`, `manual_crawl_frame`, `ai_analysis`, `waf_detected`, `awaiting_config`, `scan_rejected`, `scan_started`, `scan_snapshot`, `ping`。

#### 未知・不正形式イベントの安全な処理
- **エンベロープ検証 (`validateWireEvent`, `event-stream.js:123`)**:
  受信した JSON がオブジェクトでない場合や、`type` が空でない文字列でない、`data` がオブジェクトでない場合は不正イベントとして扱われます。`backend_version` が必須で、クライアントが保持するマニフェストの `schema_version` と一致しない場合も不正です。
- **カーソルの必須扱い**:
  `ping`・`manual_crawl_frame`・開始拒否の `status` 以外のイベントに `server_id` / `run_id` / `sequence` が無い場合は `missing_cursor` として不正になり、回線を stale（`_wireStale = true`）にして再接続します。カーソル付きの未知種別イベントは受理され、既存ハンドラへ渡ります。
- **不正形式・解析エラー**:
  カーソル付きの不正形式イベントや JSON 解析エラーが発生した場合、回線を stale としてマークし、再接続によって正常なスナップショットからの回復を図ります（stale 中は `scan_snapshot` 以外を処理しません）。
- **バージョン不一致 (`backend_version_mismatch`)**:
  バックエンドとフロントエンドのバージョン不一致は回線の物理切断ではなく互換性の状態であるため、再接続せずに stale 状態を通知します（`event-stream.js:457-462`）。

### 2.3 スキーマ検証コードと検証テスト

通信契約は以下のコードおよび自動テスト群によって厳格に保護されています。
- **スキーマ検証実装**:
  - `templates/ui/event-stream.js`: `validateWireEvent()`, `CursorProjection`
  - `wscan/settings_schema.py`: `validate_settings_schema()`, `build_effective_config()`
  - `wscan/capability_manifest.py`: `validate_capability_manifest()`
- **テストスイート**:
  - `tests/test_ui_event_stream.py`: WebSocket 切断コード 4401 のハンドリング、シーケンス欠落検知と再接続、重複排除、RAF バッチング、フィクスチャに基づくカーソル投影テスト。
  - `tests/test_ui_api_client.py`: `ApiClient` の型付き結果判定、アンマウント時の `AbortController` キャンセル動作、HTTP 401 境界テスト。
  - `tests/test_settings_schema.py`: 設定スキーマの版検証、制約違反の検出、プロファイル上書きの整合性検証。
  - `tests/test_capability_manifest.py`: 機能マニフェストの必須フィールド検証、カバレッジ禁止キーワードの非含有テスト。
  - `tests/test_ui_app_screens_e2e.py`: Playwright で `/app` シェル上の各画面遷移、フォーム操作、セッション失効時の画面動作を検証。

---

## 3. 移行ノート (Migration Notes)

### 3.1 単一 `dashboard.html` からモジュール構成への分割

Vulix の UI は、当初 `templates/dashboard.html` という単一の大規模 HTML ファイル（約 40 万バイト）内に HTML、CSS、JavaScript、WebSocket 制御、各種ビュー描画ロジックが混在していました。
これを現代的なモジュール構造へ移行するにあたり、以下の原則で段階的な分離が行われました。

1. **トランスポートと描画の分離**:
   WebSocket の接続維持、スキャンのインメモリ状態管理、生イベントの購読といった低レイヤーの責務を、新 UI 画面の描画ライフサイクルから切り離しました。
2. **画面ごとの独立ファイル化**:
   各画面（Setup, Monitor, Findings, Crawl, Traffic, Settings, Agent Skills）を `templates/ui/*.js` として独立させ、共通の `ModuleRegistry` インターフェース（`mount` / `unmount`）に従う形へ再構築しました。
3. **画面破棄時の状態整理**:
   旧来のインライン切り替えでは、非表示になった画面の通信やタイマーが背後で動き続ける問題がありました。新設計では Setup / Monitor / Findings / Crawl / Traffic / Settings が `api.createScope()` で生成したスコープを保持し、画面破棄時に `cancelAll()` で保留中のリクエストを中断します。Portal / History / Audit などのサマリ系モジュールはスコープを持たず、世代カウンタで古い応答を破棄する方式です。

### 3.2 保持されている後方互換性と稼働中のレガシールート

新 UI（`/app`）の導入後も、既存の運用スクリプトやブックマークを破壊しないよう、サーバー（`wscan/monitor.py`）は従来の全エンドポイントを現在もそのまま提供しています。

- **`/` (Server Portal)**:
  `templates/portal.html` を返却（`wscan/monitor.py:577`）。スキャン履歴の確認、レポート表示、新規スキャン起動を行う従来のポータル画面です。テンプレートが存在しない場合は `/monitor` へ 307 リダイレクトします。
- **`/monitor` (Legacy Live Monitor)**:
  `templates/dashboard.html` を返却（`wscan/monitor.py:586`）。3ペイン構成のライブモニターと従来のインライン設定オーバーレイを備えた単一画面です。
- **`/app` (Modern Application Shell)**:
  `templates/app.html` を返却（`wscan/monitor.py:593`）。サイドバーナビゲーションを備えた新しいモジュール型統合ダッシュボードです。

旧画面でしかできない操作は、次のとおりです（旧 UI / `/app` / CLI / API の全機能対応は [機能パリティ台帳](feature_parity_ja.md) を参照してください）。

- 遠隔ブラウザの「Advisor へ添付（読取専用）」

`/app` の Setup には文章からの自動設定、秘密を除いた設定 JSON の書き出し / 読み込み、中断した通常 / Hybrid スキャンの再開があります。Hybrid 再開では偵察をやり直すか、偵察なしで通常スキャンとして続けるかを選びます。後者は偵察でのみ発見した URL の未検査分を加えません。checkpoint の完了単位は再送しませんが、送信 fingerprint が不完全な単位は未完了として保守的に扱います。Agent の再開は `/app` ではなく `python3 main.py agent <対象URL> --output <元の出力先> --resume` を使います。

旧画面を外してよいのは、次の 5 条件がすべて揃ったときです。

1. 上の操作を含め、旧画面の操作が `/app` でそろい、必須 CI が通っている。
2. Monitor とイベント受信が `dashboard.html` の iframe に依存しない。
3. `/` を `/app` へ誘導し、ログイン成功後の行き先も `/app` にしたうえで、1 マイナー版以上前に告知している。
4. `tests/` と `scripts/check_docs.py` が旧画面を参照しない。
5. 旧画面だけを使う既知の運用が無いことを確認している。

### 3.3 iframe トランスポートオーナーと `VulixAppBridge`

`/app` シェル上で Monitor 画面やスキャン起動を行う際、システムは `templates/dashboard.html` を破棄して再実装するのではなく、**iframe トランスポートオーナー** として安全に再利用しています。

- `templates/app.html` 内の `<iframe id="monitorFrame" hidden></iframe>` は `/monitor` を読み込みます。
- この iframe 内の `dashboard.html` が単一の WebSocket（`/ws`）を保持し、**Transport Owner** としてリアルタイム通信を一元管理します。
- iframe の `window.VulixAppBridge`（`templates/dashboard.html:2959`）を通じて、親シェル（`/app`）と以下の API で連携します:
  - `getContext()`: 現在のスキャン ID、ステータス、サーバー識別子を取得。
  - `mountMonitor(host, scanId)`: iframe 内の 3 ペイン DOM を親シェルの `#monitorModule`（または ShadowRoot）へ投影。
  - `unmountMonitor()`: 投影を解除。
  - `setSurface(surface)`: `'setup'` または `'monitor'` のサーフェス表示を切り替え。
  - `startScan(config)`: WebSocket 経由でスキャン開始コマンド（`{action: "start_scan", config}`）を送信。
  - `subscribeManualCrawl(listener)` / `sendManualCrawlInput(event)`: 手動巡回の状態・遠隔ブラウザの画像の受け取りと、操作の送信。使うのは `templates/ui/manual-crawl-panel.js` です。画像はイベント履歴に無いため、表示側は `{type: "refresh"}` を送って今の画像を取り直します。
- 状態変更時は `window.parent.postMessage({ type: 'vulix:scan-context', context }, origin)`（`dashboard.html:2956`）により親シェルへ通知され、ヘッダーの表示が同期されます。`context.progress` は最後に受け取った進捗（`current` / `total` / `unit` / `phase` / `total_known`）です。`context.status` は `scan_started` と終端の `status` イベントでも更新します。

### 3.4 レガシー DOM アダプタ (`createLegacyViewAdapter`)

`templates/ui/app-shell.js:325` の `createLegacyViewAdapter` は、`dashboard.html` 内部に残る従来の DOM 要素（`viewLiveMonitor`, `viewScanHistory`, `viewAuditLog` 等のコンテナや `navLiveMonitor`, `hdrBtnLive` 等のボタン）を操作するためのアダプタです。
グローバル関数 `switchMainView(viewName)`（`app-shell.js:476`）のシグネチャを完全に維持しているため、レガシーなインライン `onclick="switchMainView('history')"` もそのまま正常に動作します。

---

## 4. 責務境界とデータの所在

バックエンドが定義・検証するデータをフロントエンドで二重管理しない、という方針で各画面を構成しています。以下は現行コードでの定義場所・配信経路・UI 側の扱いです。

| 関心事 | 定義・検証するコード | 配信エンドポイント | UI 側の実装 |
|---|---|---|---|
| **設定スキーマ & プロファイル** | `wscan/settings_schema.py`<br>（`FIELDS`, `PROFILES`, `validate_settings_schema`） | `GET /api/v1/settings/schema` | Setup は `schema.fields` からフォームを、`schema.profiles` からプリセットを生成します（`setup-module.js:965`, `:1126`）。Settings の一般設定は `schema.fields` を使い、LLM 接続・モデル・役割・予算は独立した `llm-settings-module.js` が専用 API を使います。プリセット一覧は画面内の固定リストです（`settings-module.js:226-233`）。 |
| **実効設定 & 秘密値** | `wscan/settings_schema.py`<br>（`build_effective_config`）<br>`main.py`（`apply_config_secret_fallback`） | `GET /api/v1/settings/effective` | サーバーが「serve のフォーム初期値（`monitor.default_scan_cfg`、`config/wscan.yaml` 由来で秘匿値は空）→ 選択プロファイルの `overrides`」の順で解決した値と差分を返します（`settings_schema.py:320-365`, `resolution_scope: "serve_form_defaults_then_scan_profile"`）。起動引数や環境変数を含む最終的な実行時優先順位ではありません。`redacted_keys` の項目は値が `null` で返り、UI は秘匿値を保持しません。スキャン開始時に空で届いた秘匿値だけが `apply_config_secret_fallback` で config から補われます（6 章参照）。 |
| **事前診断 (Preflight)** | `wscan/preflight.py`<br>（`run_preflight`, `classify_exception`） | `POST /api/v1/preflight`<br>`GET /api/v1/scans/{id}/preflight` | 判定はサーバーで実行し、UI は `pass`, `warning`, `fail`, `not_checked`, `not_applicable` をそのまま表示します（`setup-module.js:47-90`）。 |
| **静的機能マニフェスト** | `wscan/capability_manifest.py`<br>（`SCANNERS` と任意の `ScannerContract`） | `GET /api/capability-manifest`<br>`GET /api/v1/capability-manifest` | Agent Skills 画面は「宣言情報（表示専用）」として一覧表示します（`agent-skills-module.js:106`）。マニフェストは `declaration_only: true` / `execution_coverage_claimed: false` を持ち、実行カバレッジの主張は含みません。 |
| **証拠ビューア** | `templates/ui/evidence-viewer-registry.js` | フロントエンド内部レジストリ | 受信した Finding をサニタイズし、機密キーをマスキングした上で種別ごとのビューア（DOM / JSON / HTTP / Fallback）に振り分けます（5.2 参照）。 |
| **検出結果** | `wscan/engine.py`<br>`wscan/scanners/base.py` (`Finding`)<br>`output/<scan_id>/findings.json` | `GET /api/v1/scans/{id}/findings`<br>WebSocket `finding` イベント | `verification_state` を `reproduced` / `assumed` / `unreproduced` / `untested` / `unknown` のバッジとして表示します。出自は `source`（`agent` か否か）と `agent_verified` から `scanner` / `agent` / `agent_verified` の 3 状態として判定し、フィルタにも同じ判定を使います（`findings-module.js:132-224`, `:229-274`）。 |

---

## 5. 拡張レジストリ

### 5.1 機能マニフェスト (`wscan/capability_manifest.py`)

機能マニフェストは、Vulix に組み込まれている全スキャナおよび Agent 機能の静的宣言メタデータを JSON 形式でクライアントへ提供します。

- **バージョニングとスキーマ検証**:
  マニフェストは `SCHEMA_VERSION = "1.0.0"`（`capability_manifest.py:32`）を持ちます。`REQUIRED_TOP_LEVEL_FIELDS`（`capability_manifest.py:42-52`）は `schema_version`, `manifest_kind`, `declaration_only`, `execution_coverage_claimed`, `declaration_disclaimer`, `default_checks`, `scanner_count`, `scanner_ids`, `scanners` で、`validate_capability_manifest()`（`capability_manifest.py:337`）が存在・型に加えて `declaration_only === true`、`execution_coverage_claimed === false`、`scanner_count` と `scanner_ids` の整合、許可外のトップレベルフィールドの不在を検証します。
- **スキャナ契約との連動**:
  `build_capability_manifest()`（`capability_manifest.py:284`）は `SCANNERS` レジストリの各スキャナから、重症度、CVSS スコア、副作用分類、コスト、前提条件、対応キャリアなどのメタデータを組み立てます。`CONTRACT`（`ScannerContract`）が設定されているスキャナはその宣言値を使い、設定されていないスキャナは `StateChangeClass.CONDITIONAL` などの既定値とモジュール属性で補います（`capability_manifest.py:219-221`, `:244-251`）。`ScannerContract` の宣言は任意です。
- **カバレッジ偽装の防止 (`FORBIDDEN_COVERAGE_KEYWORDS`)**:
  静的マニフェストが実行結果のカバレッジと誤認されるのを防ぐため、`capability_manifest.py:168` では禁止キーワード（`coverage`, `tested`, `passed`, `verified`, `runtime_coverage`, `execution_count`, `test_passed`）を定義し、宣言内にこれらの語が混入していないことをテストで保証しています。
- **未実装機能の明示**:
  トラフィックの改ざん再送（mutation）、リプレイ（replay）、プロキシ（proxy）機能はサーバー側に実装されておらず、マニフェストでも宣言されていません（`capability_manifest.py:141` のコメント参照）。UI 側（`traffic-module.js`）はマニフェストの `capabilities` に該当する宣言がある場合のみボタンを有効化し、宣言が無ければ「not available in this version」として非活性にします（`resolveTrafficActions`, `traffic-module.js:151-196`）。

### 5.2 エビデンスビューアレジストリ (`templates/ui/evidence-viewer-registry.js`)

脆弱性の証拠（Evidence）を安全かつ柔軟に表示するための拡張レジストリです。

- **ビューアの登録 API (`EvidenceViewerRegistry.register`)**:
  ```javascript
  EvidenceViewerRegistry.register('custom_check', function ({ finding, safe, escape }) {
    return `<div class="custom-evidence">${escape(finding.evidence)}</div>`;
  });
  ```
  `kind`（文字列）と描画関数（`render`）を渡して登録します。
- **種別判定とフォールバック階層 (`render` / `evidenceKind`, `evidence-viewer-registry.js:62`, `:46`)**:
  `finding.evidence_type`（無ければ `finding.check_type`）を小文字化した `type` を使います。まず `render` が `viewers.has(type)` を確認し、登録済みビューア名と完全一致すればそのカスタムビューアを使います。一致しない場合は `evidenceKind()` が次の順で組み込み種別を決めます。
  1. 組み込み `dom`: 正規表現 `/(?:dom|html|xss|reflection|dialog|sink)/` に合致
  2. 組み込み `json`: 正規表現 `/(?:json|graphql|mass_assignment|nosql|api)/` に合致
  3. 組み込み `http`: 正規表現 `/(?:http|request|response|trace|websocket)/` に合致
  4. `finding.injection_location === 'json_body'` なら `json`
  5. `finding.request` または `finding.response` が非空なら `http`
  6. 組み込み `fallback`: 上記のいずれにも該当しない場合
  正規表現の判定が `injection_location` より先なので、`check_type` に `http` を含む Finding に `injection_location: "json_body"` が付いていても HTTP ビューアが選ばれます。
- **機密フィールドの自動マスキング (`clean`)**:
  証拠オブジェクトのキー名が `sensitiveKey`（`evidence-viewer-registry.js:6`）に一致する場合、値は自動的に `'[redacted]'` に置換されます。入れ子のオブジェクトと配列も再帰的に処理します。
  - 対象キーの例: パスワード（`password`, `passwd`, `pwd`）、トークン・シークレット（`secret`, `token`, `bearer`, `jwt`）、セッション・Cookie（`cookie`, `session_id`, `sid`, `phpsessid`, `jsessionid`）、API キー（`api_key`, `access_key`, `auth_key`）、認証ヘッダ・署名（`auth`, `authorization`, `signature`, `credentials`）、CSRF・SAML・ワンタイム（`csrf`, `xsrf`, `samlresponse`, `otp`, `ticket`）。完全な一覧は正規表現を参照してください。
  - `url` / `uri` / `request_url` / `response_url` キーの値は `helpers.redactUrl` で表示用にマスクされます（`http://user:pass@host/` → `http://<redacted>@host/` など。実装は `findings-module.js:31` の `redactDisplayUrl`、`helpers` への公開は `:71`）。それ以外の文字列は `helpers.redactText`（`findings-module.js:56` の `redactDisplayText`、公開は `:72`）で `Bearer` / `Basic` 認証値や `key=value` 形式の機密パラメータがマスクされます。
- **スクリーンショットの安全性検証 (`screenshot`)**:
  JPEG マジックバイト（`FF D8 FF`）および Base64 文字列の正当性を検証した画像のみをレンダリングし、XSS や不正データの埋め込みを防ぎます。

---

## 6. 設定値の解決

設定の宣言は `wscan/settings_schema.py` にあります。`FIELDS` が画面の項目、`WIRING` が engine の引数・CLI の dest・要求キー、`SOURCES` が設定ファイルのパスと環境変数です。`scripts/check_settings_parity.py` が実際の入口と照合し、宣言の無い設定が増えると CI が失敗します。

### 6.1 強い順

| 入口 | 強い順 |
|---|---|
| CLI (`scan`) | 引数 > 設定ファイル > 内蔵の既定 |
| `/app`・`/monitor` | 画面の入力 > preset > 設定ファイル > 内蔵の既定 |
| API・定期実行 | 要求 > 設定ファイル（6.2 の表で「設定ファイル」の項目だけ）> 内蔵の既定 |

例外:

- 除外 URL・除外フィールドは上書きではなく和です。どの入口でも設定ファイルの分は外せません。外すには設定ファイルを編集します。
- 秘密の値は画面へ返しません。要求で空の項目は、`serve` が送り先と通信の扱いの一致する要求にだけ設定ファイルの値で補います（6.4 の 6）。
- `WSCAN_HEADER_SCOPE_ENFORCE` と `WSCAN_LLM_SEND_POLICY` は設定ファイルにも画面の入力にも勝ちます。`/app` では読み取り専用になり、API の指定が負けた場合は応答の `overridden` に出ます。`WSCAN_LLM_SEND_POLICY` は CLI の引数にも勝ち、不正な値は `disabled` と同じです（`llm_privacy.LLMPrivacyPolicy` で適用します）。
- 設定ファイルの `llm.send_policy: disabled` と空でない `llm.allowed_endpoints` は、検査の要求から緩められません（`MonitorServer._llm_policy_error`）。
- `/api/auto-config` が本文から使うのは、provider、モデル名、タイムアウト、接続先 URL だけです。送信ポリシーと接続の定義はサーバー設定から取り、サーバーと違う `openai_base_url` には環境変数の API キーを付けません。
- `WSCAN_POPUP_HEADER_INTERCEPT` は設定ファイルに勝ちます。
- MFA は CLI では引数 > 設定ファイル > `WSCAN_MFA_*`、画面では入力 > 環境変数（空欄のとき）です。`mfa_type` が空文字なら無効化します。
- Bearer は CLI では引数 > `WSCAN_BEARER` > 設定ファイルです。

互換のために残している食い違い:

- API で省略した `llm` は `none`、`headless` は `true` です。設定ファイルの値は使いません。
- `default` が設定ファイル由来の `store_true` フラグ（`--headless`、`--tls-verify`、`--ctf` など）は、CLI から off にできません。
- `--fast` は `headless`、planner、AI 分析、WAF 検出、サイトマップ、`delay`、`max_payloads` を上書きします。
- `features.open_report`（6.2 の表に含めていません）は、CLI では `--no-open-report` の既定と画面の初期値になります。API で省略すると開きます。`--no-monitor` や `--no-open-browser` のときは開きません。

### 6.2 省略したとき、設定ファイルの値が届くか

次の表は `tests/test_settings_precedence.py` が 3 つの入口を実際に動かして作り、一致を確認します（手で編集せず `UPDATE_SNAPSHOT=1` を付けて作り直します）。「内蔵」は、設定ファイルに書いた値がその入口では使われないことを表します。

`auth_user` / `auth_pass`・`headers`・`mfa_totp_*` などサーバーの秘密は、送り先と通信の扱いが設定ファイルと同じ要求にだけ補います（6.4 の 6）。この表は `browser.tls_verify: true` で作るので、TLS 検証を指定しない「url だけ」の API 要求には補いません。

<!-- precedence:begin -->
| 設定 | 設定ファイル | 環境変数 | CLI で省略 | `/app` でそのまま開始 | API で url だけ |
|---|---|---|---|---|---|
| `checks` | `scan.checks` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `depth` | `scan.depth` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `max_forms` | `scan.max_forms` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `timeout` | `scan.timeout` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `request_delay` | `scan.request_delay` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `navigation_retries` | `scan.navigation_retries` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `exclude_fields` | `scan.exclude_fields` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `exclude_urls` | `scan.exclude_urls` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `target_urls` | `scan.target_urls` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `access_urls` | `scan.access_urls` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `manual_crawl_file` | `scan.manual_crawl_file` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `proxy_export_file` | `scan.proxy_export_file` | - | 内蔵 | 設定ファイル | 内蔵 |
| `state_profile` | `scan.state_profile` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.allow_state_changing_probes` | `scan.allow_state_changing_probes` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.headless` | `browser.headless` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `proxy` | `browser.proxy` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `tls_client_cert` | `browser.tls_client_cert` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `tls_client_key` | `browser.tls_client_key` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `tls_client_pfx` | `browser.tls_client_pfx` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `tls_client_cert_password` | `browser.tls_client_cert_password` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `tls_ca_cert` | `browser.tls_ca_cert` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `tls_verify` | `browser.tls_verify` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `header_scope_enforce` | `browser.header_scope_enforce` | `WSCAN_HEADER_SCOPE_ENFORCE` | 設定ファイル | 設定ファイル | 設定ファイル |
| `popup_header_intercept` | `browser.popup_header_intercept` | `WSCAN_POPUP_HEADER_INTERCEPT` | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.sasori_required` | `browser.sasori_required` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `llm` | `llm.provider` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `ollama_model` | `llm.ollama_model` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `ollama_url` | `llm.ollama_url` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `openai_model` | `llm.openai_model` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `openai_base_url` | `llm.openai_base_url` | `WSCAN_LLM_BASE_URL` `OPENAI_BASE_URL` | 設定ファイル | 設定ファイル | 内蔵 |
| `gemini_model` | `llm.gemini_model` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `claude_model` | `llm.claude_model` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `allow_external_llm` | `llm.allow_external_llm` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `allowed_llm_endpoints` | `llm.allowed_endpoints` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `role_models` | `llm.models` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.use_planner` | `planner.enabled` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.interactive_plan` | `planner.interactive` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `login_url` | `auth.login_url` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `login_user_field` | `auth.login_user_field` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `login_pass_field` | `auth.login_pass_field` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `login_success_indicator` | `auth.login_success_indicator` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `auth_user` | `auth.auth_user` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `auth_pass` | `auth.auth_pass` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `headers` | `auth.headers_text` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_type` | `auth.mfa_type` | `WSCAN_MFA_TYPE` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_field` | `auth.mfa_field` | `WSCAN_MFA_FIELD` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_selector` | `auth.mfa_selector` | `WSCAN_MFA_SELECTOR` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_account` | `auth.mfa_email_account` | `WSCAN_MFA_EMAIL_ACCOUNT` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_address` | `auth.mfa_email_address` | `WSCAN_MFA_EMAIL_ADDRESS` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_imap_host` | `auth.mfa_email_imap_host` | `WSCAN_MFA_EMAIL_IMAP_HOST` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_imap_port` | `auth.mfa_email_imap_port` | `WSCAN_MFA_EMAIL_IMAP_PORT` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_imap_user` | `auth.mfa_email_imap_user` | `WSCAN_MFA_EMAIL_USER` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_email_imap_password` | `auth.mfa_email_imap_password` | `WSCAN_MFA_EMAIL_IMAP_PASSWORD` `WSCAN_MFA_EMAIL_PASSWORD` | 設定ファイル | 設定ファイル | 設定ファイル |
| `mfa_email_imap_ssl` | `auth.mfa_email_imap_ssl` | `WSCAN_MFA_EMAIL_IMAP_SSL` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_uri` | `auth.mfa_totp_uri` | `WSCAN_MFA_TOTP_URI` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_secret` | `auth.mfa_totp_secret` | `WSCAN_MFA_TOTP_SECRET` `WSCAN_TOTP_SECRET` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_qr` | `auth.mfa_totp_qr` | `WSCAN_MFA_TOTP_QR` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_digits` | `auth.mfa_totp_digits` | `WSCAN_MFA_TOTP_DIGITS` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_period` | `auth.mfa_totp_period` | `WSCAN_MFA_TOTP_PERIOD` | 設定ファイル | 設定ファイル | 内蔵 |
| `mfa_totp_algorithm` | `auth.mfa_totp_algorithm` | `WSCAN_MFA_TOTP_ALGORITHM` | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.enable_ai_analysis` | `features.ai_analysis` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.enable_waf_detection` | `features.waf_detection` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.enable_payload_learning` | `features.payload_learning` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.payload_evolution` | `features.payload_evolution` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.payload_mutation` | `features.payload_mutation` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.token_lifecycle_manager` | `features.token_lifecycle_manager` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.community_payloads` | `features.community_payloads` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.enable_sitemap_crawl` | `features.sitemap_crawl` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.skip_registration` | `features.skip_registration` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.spa_crawl` | `features.spa_crawl` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.auto_spa_crawl` | `features.auto_spa_crawl` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.interactive_crawl_review` | `features.interactive_crawl_review` | - | 内蔵 | 設定ファイル | 内蔵 |
| `toggles.passive_observation` | `features.passive_observation` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.component_intel` | `features.component_intel` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.tls_scan` | `features.tls_scan` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.sasori_crawl` | `features.sasori_crawl` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `toggles.auto_register` | `accounts.auto_register` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `auto_register_count` | `accounts.auto_register_count` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `accounts` | `accounts.list` | - | 設定ファイル | 内蔵 | 内蔵 |
| `learning_file` | `learning.file` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `toggles.ctf_mode` | `ctf.enabled` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `ctf_flag_pattern` | `ctf.flag_pattern` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `webhook_url` | `notifications.webhook_url` | - | 設定ファイル | 内蔵 | 内蔵 |
| `notify_min_severity` | `notifications.min_severity` | - | 設定ファイル | 内蔵 | 内蔵 |
| `report_lang` | `output.language` | - | 設定ファイル | 設定ファイル | 設定ファイル |
| `output_dir` | `output.dir` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `payloads_file` | `output.payloads_file` | - | 設定ファイル | 設定ファイル | 内蔵 |
| `test_values` | `test_values` | - | 設定ファイル | 設定ファイル | 設定ファイル |
<!-- precedence:end -->

### 6.3 環境変数だけで渡すもの

- LLM の API キー（`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `WSCAN_LLM_API_KEY`）。
- OOB メール検査の `WSCAN_OOB_*`（画面で保存した値より優先します）。
- 保持設定の `WSCAN_RETENTION_*` は起動時に設定ファイルより優先します。

### 6.4 設定項目ごとの個別ルール

1. **MFA TOTP ソースの排他解決 (`resolve_submitted_totp_sources`)**:
   TOTP の設定ソースには `mfa_totp_uri`, `mfa_totp_secret`, `mfa_totp_qr` の 3 つが存在します。
   - ダッシュボードから **1 つでも非空の値が送信された場合**: 送信された項目のみを採用し、画面で空だった項目を `config/wscan.yaml` で補完しません（排他制御）。
   - **3 項目すべてが空の場合に限り**: `config/wscan.yaml` の値へフォールバックします。
2. **MFA 有効/無効トグル (`mfa_type`)**:
   ダッシュボードは常に `mfa_type` を送信し、`""` は「無効」を意味します。
   - `""` が届いた場合: `ScanEngine` 側で環境変数 `WSCAN_MFA_TYPE` より優先して **明示的に無効化** します（`wscan/engine.py`）。
   - キー自体が欠落（`None`）している場合のみ: 環境変数・config の値に委ねます。
3. **特定機能トグル (`enable_tls_scan`, `enable_component_intel`)**:
   - `enable_tls_scan`: 明示指定がない（`None`）場合、既定値 `False` で上書きせず、`ScanEngine` が `checks` に `'tls_scan'` があるか、`features.tls_scan` に従って決めます。
   - `enable_component_intel`: 未指定（`None`）時は `checks` に `'outdated_components'` が含まれるか、`config/wscan.yaml` の `features.component_intel` に従います（`wscan/engine.py`）。
4. **サーバー設定・通知設定 (`output/wscan_settings.json`)**:
   ダッシュボードの Settings 画面で設定する Webhook 通知設定（`/api/v1/settings`）は、`config/wscan.yaml` ではなく `output/wscan_settings.json` にアトミックに永続化されます（`wscan/monitor.py` `_save_settings`）。スキャン完了時の通知送信には、この永続化された設定が使用されます（`_notify_settings`, `wscan/monitor.py`）。OOB と MFA メール（`/api/v1/settings/mfa-email`）のパスワードも同じファイルに平文（POSIX では 0600）で保存します。MFA メールは一番弱い層で、`bind_server_secrets` が `wscan/mfa.py` `merge_saved_mail` で指定の無い項目を補います。
5. **画面で保存するサーバー設定 (`wscan/server_settings.py`)**:
   `SETTINGS` が項目の種類・表示名・効くタイミング・内蔵の既定値の正本で、画面は `GET /api/v1/settings/server` の一覧から 1 つの部品で描きます。順序は環境変数 > 設定ファイル（内蔵と違う値の指定だけ）> `output/wscan_settings.json` の `server` > 内蔵で、制限の項目だけは指定より厳しい保存値を採用します（`merge`）。すぐ効く項目は `MonitorServer.apply_server_settings`、次の検査の項目は `engine_overrides` が `ScanEngine` の `component_intel_server`・`mfa_defaults` へ渡します。危険な側の判定は `settings_schema.RISKY` を共有します。保存ファイルの読めない値は `load` が落とし、制限の項目（`RESTRICTIONS`）にあれば `MonitorServer.saved_settings_error` が REST・WebSocket・定期実行の開始を断ります。保存と削除は他の項目の生の値を残します。API は `run_serve` が `server_configured` を入れた場合だけ使えます。LLM 接続の保存 API（`/api/v1/settings/llm`、`wscan/llm_settings.py`・`wscan/llm_settings_api.py`）も同じく `output/wscan_settings.json` に平文・0600 で保存し、`resolve_request_connection` と `llm_gate` の宛先検査（IP 分類・`allow_private`・proxy 併用拒否・`.corrupt` 既定停止）を経て検査および `/llm/test`・`/models` に使用します。
6. **サーバーの秘密の送り先 (`main.bind_server_secrets`)**:
   REST・WebSocket・定期実行の要求は serve のループでこの 1 か所を通り、通常・Agent・Hybrid の両段階が同じ値を受け取ります。
   - 設定ファイルの送り先は `auth.login_url`・`scan.target_urls`・`scan.access_urls` の scheme・ホスト・ポートです。要求の `url`・`login_url`・`target_urls`・`access_urls`・フローの遷移先がすべて含まれる場合だけ補います。送り先の指定が無ければ補いません。
   - proxy・CA の差し替えと TLS 検証の緩和（全秘密）、認証ヘッダの対象限定を外す指定（Bearer と追加ヘッダ）も、補わない理由です。
   - MFA メールのパスワードは接続先（ホスト・ポート・TLS・ユーザー）の一致で判定します。
   - engine が直接読む環境変数の TOTP / IMAP パスワードと外部 TOTP プロバイダは、使わない場合に `mfa_type` を `""` にします。指定された TOTP の入力は単独で使い、環境変数の値や外部プロバイダへ切り替えません（`MFAConfig.from_env`）。
   - MFA メールのコードはログイン先へ入力されます。要求がパスワードを指定するか画面の保存パスワードを使う場合は利用者のメールで、`mfa_own_mailbox` を立てて engine へ渡します（要求が送ってきた同名の値は捨てます）。engine は `MFAConfig.from_env` の `email_own` で、渡された値だけから組み立てます: アカウント名は実行ごとの専用の名前（一覧・本文の引数でも指定）、`email_server_env` は空、MCP の子プロセスへはアカウントと受信先の `MCP_EMAIL_SERVER_*` を引き継ぎません。アドレス・IMAP ホスト・ポートが欠けるか不正なら `mfa_type` を `""` にします（`own_mailbox_problems`。保存 API も同じ判定）。
   - それ以外（パスワードが設定ファイル・env、または登録アカウント）はサーバーのメールで、上の送り先でなければ `mfa_type` を `""` にします。
   - 環境変数の LLM API キーは `llm_endpoint.resolve_api_key(provider, base_url)` が判定します。serve だけが `serve_base_url`（設定ファイルの base URL）を入れ、設定外の送信先には `NO_API_KEY` を返します。知らせは要求の欄でなく `resolve_instance_base` が返す実際の送信先で判定します。要求の送信先が入りうるのは暗黙の `default` 接続と Agent の主接続で、`llm.connections` に書いた接続は対象外です。
   - 使わなかった項目名と直し方は、`/api/v1/scan/check` の `notices`、REST の `warnings`、`scan_warnings`、`/api/v1/scan/status` の `withheld_secrets`、コンソール、`wave_errors`（通常・Agent・Hybrid の両段階）に出します。
7. **危険な設定の確認 (`wscan/settings_schema.py` `RISKY` / `missing_confirmations`)**:
   画面は `/api/v1/scan/check`（保存は `check: true`）で確認事項を受け取り、取り消しなら送りません。REST・WebSocket・保存 API は受け付けて警告します。新しい危険な項目は `RISKY` に判定を 1 行足します。

Scan Setup の接続選択は専用 API の `has_assignments` で初期化し、開始はその取得完了を待ちます。復元と利用者の変更は画面指定へ切り替える共通処理を呼び、復元した接続 ID は最後に反映します。`resolve_request_connection` は既定で接続上書きを拒否し、検査開始の呼び出しだけが `scan_request=True` で対象用の `headers` と `tls_verify` を別扱いにします。probe 側はこの引数を渡しません。
