# Architecture Decision Record: OWASP Sasori 統合（決定論的 Browser Crawler）

## Status

Proposed（設計・上流検証段 / Phase 1）

## Context

Vulix は現在、Playwright ベースの BFS クローラ（`ScanEngine._phase_crawl`、`wscan/engine.py:4618` / `BrowserManager`、`wscan/browser.py:827`）、手動巡回レコーダー（`ManualCrawlSession`、`wscan/manual_crawl.py:544`）、および LLM 自律ブラウザ探索（`AgentEngine.run_recon`、`wscan/agent_engine.py:518`）を備えている。また、権限境界 ADR（[exploration-permission-boundary-adr.md](exploration-permission-boundary-adr.md)）では `EXPLORATION_METHODS`（`wscan/permission_boundary.py:45-47`）の 1 方式として `browser_crawler` を定義している。

一方、SPA（Single Page Application）や JavaScript 駆動のイベント委譲・状態遷移を伴うモダン Web アプリでは、URL 遷移中心の BFS クローラだけでは画面状態・クリック起点エンドポイントの網羅に限界があり、LLM 自律探索は非決定性・コスト・再現性の課題がある。そこで、OWASP Incubator Project である **OWASP Sasori** を決定論的 Browser Crawler 候補として実物確認し、Vulix の既存探索契約・権限境界・障害境界と整合する統合方式を決定する。

### 上流実物確認の記録

- **確認対象**:
  - OWASP プロジェクトページ: `https://owasp.org/projects/sasori`（HTTP 200 確認済み、上流リポジトリへのリンクを確認）
  - 上流リポジトリ: `https://github.com/karthikuj/sasori`
- **取得日**: `2026-12-22`（UTC）
- **版・ピン留め候補**:
  - 確認時点の default branch HEAD コミット SHA: `bfaba964b589ec8143b2ee1954fdd8aa307c48dd`（`2026-11-30`）
  - 最新リリース タグ: `v2.0.0`（tag object `fae72ebce34376b3c5d7b7a100a54ff4db24821f` / commit `6e5f5e0a58d5074b394802334377c216e372deea`、`package.json` の `name: "sasori-crawl"`, `version: "2.0.0"`）
  - 実装段では上記リリース タグ `v2.0.0` または検証済みコミット SHA を明示的に固定する。
- **ライセンス**:
  - **MIT License**（リポジトリ直下 `LICENSE` および `package.json` の `"license": "MIT"` を実物確認済み。著作権表示: `Copyright (c) 2024 Karthik UJ`）。
  - 公開リポジトリである Vulix での利用条件:
    - **外部サービス呼び出し（別プロセス／REST API）**: Sasori 本体を Vulix リポジトリへ同梱・再配布しない場合、配布物へのソース同梱義務は生じない。利用ガイドおよびサードパーティ表記に MIT ライセンスと出典を明記する。
    - **依存・同梱（npm パッケージ参照・コンテナイメージ同梱等）**: MIT ライセンス条項に従い、著作権表示と MIT ライセンス全文を配布物に含める。
- **実行形態（実物ソース確認済み）**:
  - **言語・ランタイム**: TypeScript 5.9 / Node.js `>=22.12.0`（`package.json` の `engines.node`）。ブラウザ駆動は `puppeteer ^25.18.1`（Chromium）＋ `@puppeteer/replay ^4.0.2`、REST API は `express ^5.2.1`、設定検証は `joi ^17.12.2`。
  - **CLI モード**（`bin/index.ts`）: `sasori start --config <path> [--output urls.txt] [--inventory inv.json] [--crawl-graph graph.json] [--timings profile.jsonl]`。
  - **REST API サーバーモード**（`bin/index.ts`, `src/api/startApiServer.ts`, `src/api/createApiApp.ts`）: `sasori api --host <host> --port <port>`（既定 `0.0.0.0:8080`）。
    - `POST /api/v1/scans`（JSON ボディ＝クローラ設定でスキャン開始、201 + `ScanRecord`）
    - `GET /api/v1/scans`（一覧）、`GET /api/v1/scans/:id`（状態: `running` / `completed` / `failed` / `stopped`）
    - `GET /api/v1/scans/:id/inventory`（実行中もライブ取得可、終了後はスナップショット返却）
    - `GET /api/v1/scans/:id/crawl-graph`（`recordCrawlGraph: true` 指定時のみ取得可、無効時は 404）
    - `DELETE /api/v1/scans/:id`（協調停止）
    - `GET /health`（ヘルスチェック `{ "status": "ok" }`）
    - API 自体に認証機構はない。
  - **ライブラリ利用**: `package.json` の `main` は `dist/bin/index.js`（CLI エントリポイント）であり、公式なライブラリ API は提供していない（また Python 実装の Vulix からは直接インポート不可）。
- **入力**:
  - 開始 URL・シード: `crawler.entryPoint`（必須）、`crawler.extraSeeds`（任意、最大 1000 件）、`crawler.sitemap`（`robots.txt` / `sitemap.xml` からのシード収集、`respectRobots` は既定 `false`）。
  - スコープ: `crawler.includeRegexes`（必須、1 件以上）、`crawler.excludeRegexes`（必須配列、除外が優先）。
  - 探索制約: `crawler.elements`（CSS セレクタおよび独自 `[click]` / `[event]`）、`maxDepth`（1〜100）、`maxChildren`（0〜1000）、`maxDuration`（0〜3,600,000 ms）、`eventTimeout`（1,000〜300,000 ms）、`navigationTimeout`（1,000〜300,000 ms）、`eventWait`（0〜10,000 ms）、`maxActionRetries`（1〜10）、`skipKnownLinks`、`recordCrawlGraph`、`maxCrawlGraphEdges`。
  - ブラウザ・プロキシ・TLS: `browser.headless`、`instances`（1〜10）、`sessionMode`（`shared` / `perBrowser`）、`proxy`（`enabled`/`host`/`port`）、`tls.extraCaCerts`（NSS `certutil` 必須）・`tls.allowInsecureFallback`（既定 `false`）。
  - 認証: `crawler.authentication.basicAuth`（HTTP Basic）、`recorderAuth`（Chrome DevTools Recorder JSON ファイルパス `pptrRecording`）、`sessionCheck`（ログイン状態監視・自動再ログイン）、`reloginIntervalMs`。**Playwright 形式の `storage_state`、任意 Cookie 配列、任意 HTTP ヘッダ（`Authorization: Bearer` 等）を直接注入する設定キーは存在しない**（`src/config/configSchema.ts`, `src/types/auth.ts`）。
- **出力**:
  - URL リスト（CLI `--output`）: 到達したスコープ内 URL の行区切りテキスト。
  - Inventory（`CrawlInventory`、`src/types/inventory.ts`）: `schemaVersion`, `entryPoint`, `stats`（`endpoints`, `states`, `requests`）, `endpoints`（`method`, `url`（query/fragment 除去済み）, `queryParams`, `bodyParams`, `contentTypes`, `resourceTypes`, `requests`）, `states`（`url`, `stateHash`, `crawlDepth`, `arrivalType`（`link` / `dom`）, `actions` 件数, `inputs`（`element[type]` セレクタ文字列の配列））, `robotsBlocked?`。
  - Crawl Graph（`CrawlGraph`、`src/crawler/crawlGraph.ts`）: `version`, `entryPoint`, `truncated?`, `edgesDropped?`, `source`（`recorded` / `reconstructed`）, `stateCount`, `edgeCount`, `statusCounts`, `nodes`（`id`, `stateHash`, `url`, `crawlDepth`, `arrivalType`, `actions`, `inputs`, `isRoot`）, `edges`（`from`, `to`, `toStateHash`, `element`, `action`, `cssPath`, `actionHash`, `status`（`executed` / `revisited` / `out-of-scope` / `pruned` / `deduped` / `no-child-state`）, `skipped?`）。
- **停止・タイムアウト手段**:
  - `crawler.maxDuration`（全体時間上限、シード読み込み時間も含む）、`eventTimeout`、`navigationTimeout`。
  - 協調停止: API は `DELETE /api/v1/scans/:id` → `ScanRegistry.stopScan()` → `Crawler.stopCrawling()`（`AbortController.abort()`・タイマー停止・ブラウザ終了）。CLI は `SIGINT`/`SIGTERM` で `stopCrawling()` を呼び、途中までの出力を書き出す。
- **イベント通知の有無**:
  - WebSocket / SSE 等のリアルタイム進捗ストリームは **無し**（実行中監視は `GET /api/v1/scans/:id`・`/inventory`・`/crawl-graph` のポーリング）。
  - 完了通知: `POST /api/v1/scans` ボディに `nara_callback: { url, secret?, backend_scan_id }` を渡すと、`CompletionOutbox`（ファイル永続化＋指数バックオフ最大 12 回＋`dead-letter/` 退避、`X-Sasori-Callback-Secret` ヘッダ付き POST）が動作する（`src/api/createApiApp.ts`, `src/api/completionOutbox.ts`）。ただし README 未記載の内部連携用フィールドのため、仕様変更リスクを考慮し Vulix はポーリングを一次手段とする。
- **未確認項目（本 ADR 時点で実測していない事項）**:
  - 実ターゲットに対する Sasori の起動・クロール実行結果（メモリ消費、Chromium 子プロセスのクリーンアップ挙動、大規模 SPA での停止応答時間）: 本 ADR ではコード読解のみとし上流コードを実行していないため **未確認**。
  - タグ `v2.0.0` と default branch HEAD（`bfaba964b589ec8143b2ee1954fdd8aa307c48dd`）間の全コミット差分、および npm レジストリ上の `sasori-crawl@2.0.0` 配布物との一致: **未確認**。
  - `puppeteer` / Chromium を含む推移依存パッケージ全体のライセンス網羅監査: **未確認**。
  - macOS / Linux / Windows 各環境での `certutil`（`libnss3-tools`）を用いた `browser.tls.extraCaCerts` 実動作: **未確認**。
  - Sasori の入力自動充填・クリック実行時に、対象アプリへ `POST`/`PUT`/`DELETE` 等の状態変更リクエストがどの頻度で発生するか、および Vulix 側制御プロキシによる遮断時の Sasori のエラー耐性: **未確認**（Phase 2〜3 の結合検証対象）。

## Decision

Vulix への OWASP Sasori 統合方式として、**「独立サービス（ローカル REST API）＋ Vulix 側 Adapter（Optional Crawler Provider）」** を採用する。上流リポジトリのフォークは行わず、上流の無改変リリースを外部プロセスまたはローカルサービスとして起動し、Vulix 側は HTTP クライアントとデータ変換・権限境界を担う Adapter 層を実装する。

### 1. 採用理由・代替案と却下理由

| 案 | 概要 | 採否 | 理由 |
| --- | --- | --- | --- |
| **A. 独立サービス（ローカル REST API）＋ Adapter** | `sasori api --host 127.0.0.1 --port <port>` を独立プロセス／外部サービスとして稼働させ、Vulix の Crawler Provider が REST API 経由で開始・ポーリング・停止・結果取得を行う。 | **採用** | ① Python ランタイム（Vulix）と Node.js 22+ / Puppeteer（Sasori）の依存を完全に分離できる。② `GET /api/v1/scans/:id/inventory` と `/crawl-graph` により実行中進捗の観測と `DELETE /api/v1/scans/:id` による協調停止が可能。③ API プロセス側に `unhandledRejection` / `uncaughtException` ガードがあり（`src/api/startApiServer.ts`）、単一クロール失敗でプロセス全体が落ちにくい。④ 上流追従コストが最小。 |
| **B. CLI サブプロセス都度起動（`sasori start`）** | スキャンごとに `sasori start --config ... --inventory ... --crawl-graph ...` を子プロセス起動し、終了後にファイルを読む。 | 却下（補助手段のみ） | 実行中のライブ進捗（エンドポイント数・状態数）を標準出力のパース以外に取得できず、終了前にクラッシュした場合の切り分けが難しい。また毎回 Node.js 起動オーバーヘッドが生じる。ただしローカル検証時の補助ランナーとしての再利用余地は残す。 |
| **C. 上流フォーク／Vulix リポジトリへの同梱** | Sasori をフォークして `storage_state` 注入や読み取り専用モードを追加し、Vulix と一体配布する。 | 却下 | 上流は活発に更新されており（`v2.0.0` 以降も継続開発中）、フォーク維持コストが高い。さらに Vulix 本体に Node.js 22+・Chromium（Puppeteer 版）の必須依存を持ち込むと既存の Python 配布・CI 負荷が大きく悪化する。認証ヘッダやスコープ／メソッド制限は Vulix 管理のローカル制御プロキシ経由で上流無改変のまま強制できるため、現時点でフォークは不要。 |
| **D. 既存 Playwright BFS のみ拡張し Sasori を不採用** | `ScanEngine._phase_crawl` と `BrowserManager` に状態グラフ・イベント委譲クリック探索を自前実装する。 | 却下 | DOM ハッシュによる状態同定・アクションリプレイ・並列ブラウザ共有グラフの再実装コストが大きく、決定論的 SPA クローラを早期に検証する目的に合わない。一方、既存 Playwright BFS はフォールバックおよび補完取得（HTML・フォーム詳細）として引き続き維持する。 |

> [!NOTE]
> 上流 API 認証の欠如（`src/api/createApiApp.ts`）を補うため、Vulix が管理起動する場合は必ず `127.0.0.1` にバインドし、外部指定エンドポイント接続時も loopback 以外への接続は明示的オプトインとする。

### 2. データ契約（Sasori 出力 → Vulix 既存型への対応）

Vulix 側の既存データ契約は以下を正典とする:

- `CrawledPage`（`wscan/engine.py:823`）: `url`, `html`, `forms`, `url_params`, `depth`, `external_scripts`, `source`
- `BrowserManager.find_forms`（`wscan/browser.py:2251`）: `index`, `action`, `method`, `labels`, `inputs`（`index`, `name`, `type`, `id`, `placeholder`, `value`）
- `BrowserManager.get_url_params`（`wscan/browser.py:2309`）: クエリパラメータ名リスト
- `ScanEngine.page_graph[url]`（`wscan/engine.py:5181-5208`）: `parent`, `screenshot_b64`, `depth`, `via`, `forms`, `inputs`, `params`
- `project_crawl_graph`（`wscan/crawl_graph.py:143`）: `KNOWN_NODE_KINDS`（`page`, `form`, `param`、`wscan/crawl_graph.py:17`）、エッジ種別（`navigates_to`, `has_param`, `contains_form`, `contains_param`）、`determine_completeness`（`wscan/crawl_graph.py:79`）
- `ManualCrawlSeed`（`wscan/manual_crawl.py:33`） / `AgentHandoffData`（`wscan/agent_engine.py:82`）: シード URL・Cookie・フォーム・カバレッジ完全性（`coverage_complete`, `coverage_gaps`, `incomplete_reason`）

#### 対応表

| Sasori 出力フィールド | Vulix 側の対応先 | 変換ルール・備考 |
| --- | --- | --- |
| `CrawlInventory.states[].url` / `CrawlGraph.nodes[].url` | `CrawledPage.url` / `page_graph` キー / `crawl_graph` の `kind="page"` ノード | `redact_url` + `normalize_url_for_key`（`wscan/crawl_graph.py:26`）を通して重複統合。同一 URL の複数 DOM 状態（`stateHash` 差）は `metadata` に状態ハッシュ一覧・件数を保持しつつ、ページノードへ集約する（Phase 4 で状態ノード表現の要否を再評価）。 |
| `CrawlInventory.states[].crawlDepth` / `CrawlGraph.nodes[].crawlDepth` | `CrawledPage.depth` / `page_graph[url]["depth"]` | 同一 URL に複数状態がある場合は最小 `crawlDepth` を採用。 |
| `CrawlInventory.endpoints[].queryParams` | `CrawledPage.url_params` / `crawl_graph` の `kind="param"`（`carrier="url_param"`、`has_param` エッジ） | `endpoints[].url` に紐づく `queryParams` を重複除去して統合。 |
| `CrawlInventory.endpoints[].bodyParams` + `method` + `url` | フォーム／API パラメータ候補（`crawl_graph` の `form` または `param` 補助メタデータ） | `POST`/`PUT`/`PATCH` 等で観測された `bodyParams` と `contentTypes` は、HTML `<form>` 抽出がない API エンドポイントの入力面として記録。 |
| `CrawlGraph.edges[]`（`status="executed"` かつ `from`/`to` の URL が異なるもの） | `page_graph[url]["parent"]` / `crawl_graph` の `navigates_to` エッジ | `from` ノードの URL を `parent`、`element`・`action` を `via` メタデータ（秘匿化済み）へ写像。 |
| `CrawlGraph.truncated` / `edgesDropped` / `statusCounts.pruned` / `statusCounts["no-child-state"]` | `determine_completeness`（`wscan/crawl_graph.py:79`）の `truncation_counts` / `scan_gaps` | 打ち切り・未実行フロンティア・リプレイ失敗があれば `partial` 理由として伝播。 |
| `CrawlInventory.robotsBlocked` | `scan_gaps` | `respectRobots` 有効時にブロックされたパス群をカバレッジ欠損として記録（既定は `respectRobots: false`）。 |
| `ScanRecord.status`（`completed` / `stopped` / `failed`） | `determine_completeness` の `status` / `aborted`、`AgentHandoffData.coverage_complete` / `incomplete_reason` 相当 | `stopped` → `aborted=True`、`failed` → `status="error"`。`completed` でも `node_count == 0` なら `unknown`（`empty_scan`）。 |

#### 足りない情報と補完方針

Sasori の `CrawlInventory` / `CrawlGraph` には以下が含まれない:

1. **ページの生 HTML（`CrawledPage.html`）と外部スクリプト本文（`CrawledPage.external_scripts`）**: 受動解析（`js_static` 等）や攻撃計画に必要なため、Sasori が発見した URL 集合をシードとして Vulix の既存 Playwright / HTTP 取得パスで補完取得するか、制御プロキシ経由の観測パイプライン（Phase 4）から HTML/レスポンスを収集する。
2. **フォーム構造の詳細（`BrowserManager.find_forms` 相当の `action`, `method`, `labels`, 各入力要素の `name`/`id`/`placeholder`/`value`）**: Sasori の `InventoryState.inputs` は `input[text]` のような要素種別セレクタのみで `name` 属性や `<form>` 単位のグルーピングを持たない。Phase 2〜3 では発見 URL を既存シード入力（`ManualCrawlSeed` 相当）として渡し、必要に応じて既存ブラウザでフォーム抽出を補完する。
3. **スクリーンショット（`page_graph[url]["screenshot_b64"]`）**: Sasori はスクリーンショットを出力しない。未取得時は空文字列／省略として扱い、UI 側で欠損表示を許容する。
4. **HTTP レスポンス本文・レスポンスヘッダ・ステータスコード**: Sasori の `InventoryEndpoint` はリクエスト側のメタデータのみ集計する。常時受動観測やトラフィック証跡へ流すには、Vulix 管理のローカル制御プロキシ（Phase 3〜4）でリクエスト/レスポンス対を捕捉する。

#### 捨てる情報（Vulix 側へ取り込まない項目）

- Sasori 内部の DOM 再現用識別子（`CrawlGraphEdge.cssPath`、`actionHash`、`skipped` フラグ、および CLI が生成する `.mmd` / `.dot` ファイル）。
- `--timings` のアクション単位プロファイル（開発者向け計測専用であり API では無効化されている）。
- `CrawlGraphEdge.status == "deduped"` の個別エッジ詳細（件数サマリのみ診断ログへ残し、グラフノードは増やさない）。

### 3. 障害境界（Fail-Closed・フォールバック・偽の完了禁止）

`AgentEngine.run_recon`（`wscan/agent_engine.py:610-644`）および `determine_completeness`（`wscan/crawl_graph.py:79-140`）の既存不変条件に合わせ、以下の障害境界を設ける。

| 障害事象 | 検知手段 | Vulix の振る舞い | 完了状態・記録 |
| --- | --- | --- | --- |
| **Sasori 未導入 / サービス未起動 / `/health` 失敗** | 起動前ヘルスチェック・バイナリ/URL 確認 | Sasori Provider を `unavailable` と判定。ユーザー設定がフォールバック許可の場合は既存 Playwright BFS（`ScanEngine._phase_crawl`）へフォールバック。明示的に Sasori 必須指定の場合は fail-closed で開始拒否。 | 未実行理由（例: `sasori_unavailable`）を記録。フォールバック実行時は使用プロバイダが `playwright_bfs` であることを明示。 |
| **実行中クラッシュ / 接続断 / `status="failed"`** | ポーリング HTTP エラーまたは `ScanRecord.status == "failed"` | 取得可能な範囲の inventory/graph があれば部分成果として回収しつつ、既存 Playwright BFS へフォールバック可能（または中断）。 | `scan_gaps` に失敗理由を記録。`determine_completeness` で `partial`（またはノード 0 件なら `unknown`）とし、**偽の `complete`（探索完了）は絶対に出さない**。 |
| **ハング / 時間超過** | Vulix 側ウォッチドッグ（`maxDuration + grace`）および API タイムアウト | `DELETE /api/v1/scans/:id` で協調停止を要求し、応答がなければ管理起動プロセスを `SIGTERM` → `SIGKILL` で終了。 | `aborted=True` および `scan_gaps`（`sasori_timeout`）を記録。途中までの発見 URL を保持しつつ `partial` 扱いとする。 |
| **スコープ外アクセス試行** | Vulix ローカル制御プロキシの `runtime_scope_decision`（`wscan/runtime_scope_guard.py:217`）が `deny` を返す | プロキシが送信前に遮断（HTTP 403 相当を返し外部へ egress しない）。遮断件数と理由を `network_guard_errors` / `scan_gaps` へ記録。 | 外部送信ゼロを保証。遮断が発生したスキャンは `coverage_gaps` に記録する。 |
| **0 件終了（`completed` だが URL/ノード 0 件）** | `CrawlInventory.stats.states == 0` かつ `endpoints == 0` | 正常完了として扱わず不完全終了と分類。 | `determine_completeness` の `unknown`（`empty_scan`）契約を維持。 |

### 4. スコープ・権限境界

1. **探索専用モードでの能動検査禁止**:
   - `ExecutionProfile.EXPLORATION_ONLY`（`wscan/permission_boundary.py:39`、[exploration-permission-boundary-adr.md](exploration-permission-boundary-adr.md)）では、Sasori の探索結果から能動的な脆弱性スキャナを自動起動しない（`DenialReason.ACTIVE_SCANNER_FORBIDDEN`）。Sasori の出力は探索結果（URL・状態・パラメータ・グラフ・受動観測入力）の構築のみに限定する。
2. **既存 Scope Guard（`ScopePolicy` / `runtime_scope_decision`）を通す方法**:
   - **上流挙動のリスク**: Sasori の `ScopeMatcher`（`src/crawler/scopeMatcher.ts`）は正規表現ベースであり、さらに認証処理中に `widenToHost(url)`（`src/crawler/scopeMatcher.ts:196`）で `includeRegexes` を動的に拡張する。これだけでは Vulix の `ScopePolicy`（`wscan/runtime_scope_guard.py:44`: `target_urls`, `access_urls`, `exclude_urls`, `allowed_external_origins`）と完全一致しない。
   - **強制方式（二層防御）**:
     - **第 1 層（設定変換）**: Vulix の `ScopePolicy` から厳密な `includeRegexes` / `excludeRegexes`（および `is_signout_url` 相当のログアウト除外、`wscan/browser.py:213`）を生成して Sasori に渡す。
     - **第 2 層（強制境界・正典）**: Vulix 管理のローカル制御プロキシを起動し、Sasori の `browser.proxy`（`host`, `port`）および `browser.tls.extraCaCerts` 経由で **Sasori のブラウザ全通信を必ず通す**。プロキシ内で `runtime_scope_decision(url, policy, actor="sasori")`（`wscan/runtime_scope_guard.py:217`）を全リクエスト・全リダイレクト hop に対して評価し、不許可宛先は送信前に fail-closed で遮断する。
3. **探索専用モード（`exploration_only`）での状態変更操作・認証の扱い**:
   - Sasori はボタンクリックやフォーム入力を自動実行する設計のため、`exploration_only` プロファイルでは上記ローカル制御プロキシ上で **HTTP メソッド制限（`GET` / `HEAD` / `OPTIONS` のみ許可、リクエストボディ付きおよび `POST`/`PUT`/`PATCH`/`DELETE`・破壊的パターンは `state_changing_operation` で遮断）** を強制する（[exploration-permission-boundary-adr.md](exploration-permission-boundary-adr.md) の権限マトリクス準拠）。
   - `exploration_only` では認証 bootstrap を禁止する（`DenialReason.AUTH_BOOTSTRAP_FORBIDDEN`）ため、`recorderAuth` や `basicAuth` によるログイン実行は許可しない。既存の認証済みセッションを再利用する場合は、Phase 3 でローカル制御プロキシによるスコープ限定 Cookie/ヘッダ注入（対象オリジン一致時のみ付与）で対応する。

### 5. 依存関係と配布

- **Optional 依存としての位置づけ**:
  - Vulix のコア要件（Python のみで動作する通常スキャン・既存 Playwright BFS・CI テスト）は **Node.js および Sasori なしで完結** させる。
  - Sasori は optional provider とし、未導入環境ではインポートエラーや起動クラッシュを起こさない。
- **固定版と配布**:
  - 対応版は上流タグ `v2.0.0`（または検証済みコミット SHA）へ明示的に固定し、Provider 起動時に互換バージョン・`/health` 応答を検証する。
  - 導入手段は ① ユーザー環境への `sasori-crawl` 導入（Node.js `>=22.12.0`）、または ② 任意の別コンテナ／サイドカー起動（外部 URL 指定）を想定し、Vulix リポジトリ自体へ上流ソースやバイナリをコピーしない。
- **ライセンス表記**:
  - サードパーティ表記および導入ガイドに OWASP Sasori の MIT License（`Copyright (c) 2024 Karthik UJ`）を明記する。将来コンテナイメージへ同梱する場合は、推移依存（Chromium 等）のライセンス監査を完了してから実施する。
- **未導入・未利用可能時の UI / CLI 表示**:
  - Provider 検出または `/health` に失敗した場合、UI/CLI・API の capability 応答で `status: "unavailable"` と具体的な理由（例: `node_missing`, `sasori_binary_missing`, `service_unreachable`, `unsupported_version`）を明示表示する。
  - 利用不可時に「利用可能」と誤表示せず、未導入のまま Sasori を明示要求された場合は理由付きで拒否またはフォールバック通知を行う。

### 6. 段階的実装計画と各段の受け入れ条件案

本 ADR をゲートとして、後続実装を以下の 3 段に分割する。

| 段 | スコープ | 主な成果物 | 受け入れ条件案 |
| --- | --- | --- | --- |
| **Phase 2: Provider・実行ライフサイクル** | Sasori Adapter の骨格、起動・ヘルスチェック・停止・タイムアウト・障害フォールバック | Crawler Provider 抽象、Sasori REST API クライアント、`unavailable` 判定と UI/CLI 表示、モックサーバーを用いた単体・結合テスト | ① Sasori 未導入環境で既存テスト・通常スキャンに影響がない。② 起動失敗・クラッシュ・タイムアウト時に `DELETE /api/v1/scans/:id` 協調停止と既存探索へのフォールバックが動作し、偽の `complete` を出さない。③ 固定版メタデータと `unavailable` 理由が UI/CLI/API で一致する。 |
| **Phase 3: 認証・スコープ統合** | Vulix ローカル制御プロキシ経由の `ScopePolicy` 強制、`exploration_only` の読み取り専用制約、既存認証セッション連携 | `runtime_scope_decision` を組み込んだ制御プロキシ、`ScopePolicy` → Sasori `includeRegexes`/`excludeRegexes` 変換、`exploration_only` のメソッド遮断・`auth_bootstrap_forbidden` 整合、既存 `storage_state`/Cookie/ヘッダのスコープ限定注入 | ① Sasori が `widenToHost` や外部リンクでスコープ外へ出ようとしても外部送信が 0 件で遮断され、`network_guard_errors` に記録される。② `exploration_only` で `POST`/`PUT`/`DELETE` および能動スキャナ自動実行が遮断される。③ 認証済みローカル fixture でセッション維持した探索が再現できる。 |
| **Phase 4: Traffic / State Graph 統合** | `CrawlInventory` / `CrawlGraph` および制御プロキシ観測トラフィックの Vulix `CrawledPage` / `project_crawl_graph` / 受動観測パイプラインへの統合 | Inventory・Graph → `CrawledPage` / `page_graph` / `project_crawl_graph` 変換器、不足情報（HTML・フォーム詳細）の補完パイプライン、`truncated`・`pruned` の `determine_completeness` 連携 | ① Sasori 出力から決定論的な `project_crawl_graph` スナップショットが生成され、URL・パラメータの秘匿化（`redact_url`）が維持される。② `truncated` / `pruned` / 0 件終了が正しく `partial` / `unknown` に分類される。③ SPA ローカル fixture で既存 BFS 単体より発見エンドポイント・状態が増加し、回帰テストが通る。 |
