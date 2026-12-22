# Architecture Decision Record: OWASP Sasori 統合（決定論的 Browser Crawler）

## Status

Proposed（設計・上流検証段 / Phase 1）

- **承認条件**: 本 ADR の合意をもって Phase 2（Provider 骨格・モック/loopback 検証）へ進む。実ターゲットに対する Sasori 起動の解禁は Phase 3a（最小の第 1 層 `includeRegexes` 生成・ローカル制御プロキシによる `runtime_scope_decision` とメソッド遮断・`ScanEngine` 境界の能動送信経路拒否ガードの実装と検証）完了を前提とする。なお HTTPS の TLS 復号は Phase 3a の範囲外とし、復号して判定できない HTTPS 通信は制御プロキシで fail-closed に遮断する。HTTPS 実ターゲットは別途の復号実装と検証が済むまで遮断を維持する。
- **却下・撤回時の戻し先**: 既存の Playwright BFS クローラ（`wscan/engine.py` の `ScanEngine._phase_crawl` および `wscan/browser.py` の `BrowserManager`）をそのまま維持する。

## Context

Vulix は現在、Playwright ベースの BFS クローラ（`wscan/engine.py` の `ScanEngine._phase_crawl`、`wscan/browser.py` の `BrowserManager`）、手動巡回レコーダー（`wscan/manual_crawl.py` の `ManualCrawlSession`）、および LLM 自律ブラウザ探索（`wscan/agent_engine.py` の `AgentEngine.run_recon`）を備えている。また、権限境界 ADR（[exploration-permission-boundary-adr.md](exploration-permission-boundary-adr.md)）では `wscan/permission_boundary.py` の `EXPLORATION_METHODS` の 1 方式として `browser_crawler` を定義している。

一方、SPA（Single Page Application）や JavaScript 駆動のイベント委譲・状態遷移を伴うモダン Web アプリでは、URL 遷移中心の BFS クローラだけでは画面状態・クリック起点エンドポイントの網羅に限界があり、LLM 自律探索は非決定性・コスト・再現性の課題がある。そこで、OWASP Incubator Project である **OWASP Sasori** を決定論的 Browser Crawler 候補として実物確認し、Vulix の既存探索契約・権限境界・障害境界と整合する統合方式を決定する。

### 上流実物確認の記録

- **確認対象**:
  - OWASP プロジェクトページ: `https://owasp.org/projects/sasori`（HTTP 200 確認済み、上流リポジトリへのリンクを確認）
  - 上流リポジトリ: `https://github.com/karthikuj/sasori`
- **取得日**: `2026-12-22`（UTC）
- **固定版とリリース差分**:
  - **固定先コミット SHA**: `bfaba964b589ec8143b2ee1954fdd8aa307c48dd`（`2026-11-30`、default branch HEAD）
  - **直近リリース タグ**: `v2.0.0`（tag object `fae72ebce34376b3c5d7b7a100a54ff4db24821f` / commit `6e5f5e0a58d5074b394802334377c216e372deea`、`package.json` の `name: "sasori-crawl"`, `version: "2.0.0"`）
  - **`v2.0.0` → `bfaba96` 間の差分（10 コミット、比較 API で確認済み）**:
    - `fa0d1a7`（PR #100）: `robots.txt` の `respectRobots` 既定 `false` 化および `CrawlInventory.robotsBlocked`（`InventoryRobotsBlock`）追加
    - `dda8f6f`（PR #101）: CLI 専用 `--timings` プロファイル出力追加
    - `e926271`（PR #102）: `skipKnownLinks`（既定 `true`）および `CrawlGraphEdge.skipped` 追加
    - `f83e57f`（PR #103）: `[click]` 非リンク要素探索の 1 リスナークエリ化
    - `2579114`（PR #99）: README メディア URL の絶対化
  - 上記のとおり `robotsBlocked`・`skipKnownLinks`・`--timings` は `v2.0.0` タグには存在せず `bfaba96` 以降のみ。本 ADR は `bfaba964b589ec8143b2ee1954fdd8aa307c48dd` を固定先とし、もし後続段で npm パッケージ `sasori-crawl@2.0.0` を参照する場合はこれら 3 項目を前提としない。
- **ライセンス**:
  - **MIT License**（リポジトリ直下 `LICENSE` および `package.json` の `"license": "MIT"` を実物確認済み。著作権表示: `Copyright (c) 2024 Karthik UJ`）。
  - 公開リポジトリである Vulix での利用条件:
    - **外部サービス呼び出し（別プロセス／REST API）**: Sasori 本体を Vulix リポジトリへ同梱・再配布しない場合、配布物へのソース同梱義務は生じない。利用ガイドおよびサードパーティ表記に MIT ライセンスと出典を明記する。
    - **依存・同梱（npm パッケージ参照・コンテナイメージ同梱等）**: MIT ライセンス条項に従い、著作権表示と MIT ライセンス全文を配布物に含める。
- **実行形態（実物ソース確認済み）**:
  - **言語・ランタイム**: TypeScript 5.9 / Node.js `>=22.12.0`（`package.json` の `engines.node`）。ブラウザ駆動は `puppeteer ^25.18.1`（Chromium）＋ `@puppeteer/replay ^4.0.2`、REST API は `express ^5.2.1`、設定検証は `joi ^17.12.2`。
  - **CLI モード**（`bin/index.ts`）: `sasori start --config <path> [--output urls.txt] [--inventory inv.json] [--crawl-graph graph.json] [--timings profile.jsonl]`（`--timings` は `bfaba96` 以降）。
  - **REST API サーバーモード**（`bin/index.ts`, `src/api/startApiServer.ts`, `src/api/createApiApp.ts`）: `sasori api --host <host> --port <port>`（既定 `0.0.0.0:8080`）。
    - `POST /api/v1/scans`（JSON ボディ＝クローラ設定でスキャン開始、201 + `ScanRecord`）
    - `GET /api/v1/scans`（一覧）、`GET /api/v1/scans/:id`（状態: `running` / `completed` / `failed` / `stopped`）
    - `GET /api/v1/scans/:id/inventory`（実行中もライブ取得可、終了後はスナップショット返却）
    - `GET /api/v1/scans/:id/crawl-graph`（`recordCrawlGraph: true` 指定時のみ取得可、無効時は 404）
    - `DELETE /api/v1/scans/:id`（協調停止）
    - `GET /health`（ヘルスチェック `{ "status": "ok" }`）
    - **API 認証は存在せず**、既定バインドが `0.0.0.0:8080` のため、そのまま起動すると外部から `POST /api/v1/scans` で任意 URL をクロールさせられるリスクがある。
  - **ライブラリ利用**: `package.json` の `main` は `dist/bin/index.js`（CLI エントリポイント）であり、公式なライブラリ API は提供していない（また Python 実装の Vulix からは直接インポート不可）。
- **入力**:
  - 開始 URL・シード: `crawler.entryPoint`（必須）、`crawler.extraSeeds`（任意、最大 1000 件）、`crawler.sitemap`（`robots.txt` / `sitemap.xml` からのシード収集、`respectRobots` は `bfaba96` で既定 `false`）。
  - スコープ: `crawler.includeRegexes`（必須、1 件以上）、`crawler.excludeRegexes`（必須配列、除外が優先）。
  - 探索制約: `crawler.elements`（CSS セレクタおよび独自 `[click]` / `[event]`）、`maxDepth`（1〜100）、`maxChildren`（0〜1000）、`maxDuration`（0〜3,600,000 ms）、`eventTimeout`（1,000〜300,000 ms）、`navigationTimeout`（1,000〜300,000 ms）、`eventWait`（0〜10,000 ms）、`maxActionRetries`（1〜10）、`skipKnownLinks`（`bfaba96` 以降）、`recordCrawlGraph`、`maxCrawlGraphEdges`。
  - ブラウザ・プロキシ・TLS: `browser.headless`、`instances`（1〜10）、`sessionMode`（`shared` / `perBrowser`）、`proxy`（`enabled`/`host`/`port`）、`tls.extraCaCerts`（NSS `certutil` 必須）・`tls.allowInsecureFallback`（既定 `false`）。なお、`src/browser/browser.ts` はプロキシ有効時に Chromium 起動引数へ `--proxy-bypass-list=<-loopback>` を付与するため、ループバック宛て通信もプロキシを経由する（ローカル制御プロキシおよび loopback fixture 検証に有利）。
  - 認証: `crawler.authentication.basicAuth`（HTTP Basic）、`recorderAuth`（Chrome DevTools Recorder JSON ファイルパス `pptrRecording`）、`sessionCheck`（ログイン状態監視・自動再ログイン）、`reloginIntervalMs`。**Playwright 形式の `storage_state`、任意 Cookie 配列、任意 HTTP ヘッダ（`Authorization: Bearer` 等）を直接注入する設定キーは存在しない**（`src/config/configSchema.ts`, `src/types/auth.ts`）。
- **出力**:
  - URL リスト（CLI `--output`）: 到達したスコープ内 URL の行区切りテキスト。
  - Inventory（`CrawlInventory`、`src/types/inventory.ts`）: `schemaVersion`, `entryPoint`, `stats`（`endpoints`, `states`, `requests`）, `endpoints`（`method`, `url`（query/fragment 除去済み）, `queryParams`, `bodyParams`, `contentTypes`, `resourceTypes`, `requests`）, `states`（`url`, `stateHash`, `crawlDepth`, `arrivalType`（`link` / `dom`）, `actions` 件数, `inputs`（`element[type]` セレクタ文字列の配列））, `robotsBlocked?`（`bfaba96` 以降）。
  - Crawl Graph（`CrawlGraph`、`src/crawler/crawlGraph.ts`）: `version`, `entryPoint`, `truncated?`, `edgesDropped?`, `source`（`recorded` / `reconstructed`）, `stateCount`, `edgeCount`, `statusCounts`, `nodes`（`id`, `stateHash`, `url`, `crawlDepth`, `arrivalType`, `actions`, `inputs`, `isRoot`）, `edges`（`from`, `to`, `toStateHash`, `element`, `action`, `cssPath`, `actionHash`, `status`（`executed` / `revisited` / `out-of-scope` / `pruned` / `deduped` / `no-child-state`）, `skipped?`（`bfaba96` 以降））。
- **停止・タイムアウト手段**:
  - `crawler.maxDuration`（全体時間上限、シード読み込み時間も含む）、`eventTimeout`、`navigationTimeout`。なお `src/api/scanRegistry.ts` では `maxDuration` 満了による正常終了も `ScanRecord.status = "completed"` になり得る。
  - 協調停止: API は `DELETE /api/v1/scans/:id` → `ScanRegistry.stopScan` → `Crawler.stopCrawling`（`AbortController.abort`・タイマー停止・ブラウザ終了）。CLI は `SIGINT`/`SIGTERM` で `stopCrawling` を呼び、途中までの出力を書き出す。
- **イベント通知の有無**:
  - WebSocket / SSE 等のリアルタイム進捗ストリームは **無し**（実行中監視は `GET /api/v1/scans/:id`・`/inventory`・`/crawl-graph` のポーリング）。
  - 完了通知: `POST /api/v1/scans` ボディに `nara_callback: { url, secret?, backend_scan_id }` を渡すと、`CompletionOutbox`（ファイル永続化＋指数バックオフ最大 12 回＋`dead-letter/` 退避、`X-Sasori-Callback-Secret` ヘッダ付き POST）が動作する（`src/api/createApiApp.ts`, `src/api/completionOutbox.ts`）。ただし README 未記載の内部連携用フィールドのため、仕様変更リスクを考慮し Vulix はポーリングを一次手段とする。
- **未確認項目（本 ADR 時点で実測していない事項）**:
  - 実ターゲットに対する Sasori の起動・クロール実行結果（メモリ消費、Chromium 子プロセスのクリーンアップ挙動、大規模 SPA での停止応答時間）: 本 ADR ではコード読解のみとし上流コードを実行していないため **未確認**。
  - npm レジストリ公開物（`sasori-crawl@2.0.0`）の実体と GitHub `v2.0.0` タグの一致、および `bfaba96` 以降の次期 npm リリース有無: **未確認**（GitHub 上の `v2.0.0...bfaba96` の 10 コミット差分自体は確認済み）。
  - `puppeteer` / Chromium を含む推移依存パッケージ全体のライセンス網羅監査: **未確認**。
  - macOS / Linux / Windows 各環境での `certutil`（`libnss3-tools`）を用いた `browser.tls.extraCaCerts` 実動作: **未確認**。
  - Sasori の入力自動充填・クリック実行時に発生する状態変更リクエストの頻度と、Vulix 制御プロキシによる遮断時の Sasori 側エラー耐性: **未確認**（Phase 3a の結合検証対象）。

## Decision

Vulix への OWASP Sasori 統合方式として、**「独立サービス（Vulix 管理起動のローカル REST API）＋ Vulix 側 Adapter（Optional Crawler Provider）」** を採用する。上流リポジトリのフォークは行わず、固定コミット `bfaba964b589ec8143b2ee1954fdd8aa307c48dd` の無改変ビルドを Vulix が子プロセスとして管理起動し、Vulix 側は HTTP クライアント・ローカル制御プロキシ・データ変換・権限境界を担う Adapter 層を実装する。

### 1. 採用理由・代替案と却下理由

| 案 | 概要 | 採否 | 理由 |
| --- | --- | --- | --- |
| **A. 独立サービス（ローカル REST API）＋ Adapter** | Vulix が子プロセスとして `node <install_dir>/dist/bin/index.js api --host 127.0.0.1 --port <ephemeral>` を管理起動し、Crawler Provider が REST API 経由で開始・ポーリング・停止・結果取得を行う。 | **採用** | ① Python ランタイム（Vulix）と Node.js 22+ / Puppeteer（Sasori）の依存を完全に分離できる。② `GET /api/v1/scans/:id/inventory` と `/crawl-graph` により実行中進捗の観測と `DELETE /api/v1/scans/:id` による協調停止が可能。③ API プロセス側に `unhandledRejection` / `uncaughtException` ガードがあり（`src/api/startApiServer.ts`）、単一クロール失敗でプロセス全体が落ちにくい。④ 上流追従コストが最小。 |
| **B. CLI サブプロセス都度起動（`sasori start`）** | スキャンごとに `sasori start --config ... --inventory ... --crawl-graph ...` を子プロセス起動し、終了後にファイルを読む。 | 却下（補助手段のみ） | 実行中のライブ進捗（エンドポイント数・状態数）を標準出力のパース以外に取得できず、終了前にクラッシュした場合の切り分けが難しい。また毎回 Node.js 起動オーバーヘッドが生じる。 |
| **C. 上流フォーク／Vulix リポジトリへの同梱** | Sasori をフォークして `storage_state` 注入や読み取り専用モードを追加し、Vulix と一体配布する。 | 却下 | 上流は活発に更新されておりフォーク維持コストが高い。さらに Vulix 本体に Node.js 22+・Chromium（Puppeteer 版）の必須依存を持ち込むと既存の Python 配布・CI 負荷が大きく悪化する。認証ヘッダやスコープ／メソッド制限は Vulix 管理のローカル制御プロキシ経由で上流無改変のまま強制できるため、現時点でフォークは不要。 |
| **D. 既存 Playwright BFS のみ拡張し Sasori を不採用** | `ScanEngine._phase_crawl` と `BrowserManager` に状態グラフ・イベント委譲クリック探索を自前実装する。 | 却下 | DOM ハッシュによる状態同定・アクションリプレイ・並列ブラウザ共有グラフの再実装コストが大きく、決定論的 SPA クローラを早期に検証する目的に合わない。一方、既存 Playwright BFS はフォールバックおよび補完取得（HTML・フォーム詳細）として引き続き維持する。 |

#### ローカル API 起動・公開面の制約

上流 API は認証機構を持たず既定で `0.0.0.0:8080` にバインドするため、以下を必須制約とする:

1. **起動ごとの空きポート割り当て**: 固定ポート（`8080` 等）は使わず、起動時に OS の空きエフェメラルポートを確保して `--port` へ渡す。
2. **`127.0.0.1` 限定バインド**: 常に `--host 127.0.0.1` を指定し、外部インターフェースへ露出しない。
3. **Vulix 管理起動のみ（固定起動コマンド・作業ディレクトリ・PID 管理）**: Phase 2〜3 では Vulix が直接管理する子プロセスのみを許可し、起動コマンドは `node <install_dir>/dist/bin/index.js api --host 127.0.0.1 --port <p>` に固定する（`PATH` 上の `sasori` コマンドは使用しない）。子プロセスの作業ディレクトリは Vulix が管理する専用ディレクトリ（例: スキャン出力ディレクトリ配下）に固定し、`logs` や `.sasori/outbox` 等がそこに生成されるようにする（生成パスの挙動は未実測の推定）。終了時には子プロセスおよび配下の Chromium 子プロセスを確実に回収する（外部常駐サービスへの接続オプトインは後続検討）。
4. **Phase 2 の対象 URL 制限と最小設定**: 第 2 層（制御プロキシ）が入る前の Phase 2 では、クロール対象 URL もモック／loopback（`127.0.0.1` / `localhost`）以外を Provider 入口で拒否する。また上流の `includeRegexes`（1 件以上必須）制約を満たすため、Phase 2 では loopback の entry origin に対する固定 regex（`^<escaped_origin>(?:[/?#]|$)`）を直接渡す。

なお、上流 API の設定検証（`src/models/configModel.ts` の `ConfigValidator.validate`）は `stripUnknown: true` のため、モデル未定義キーや綴りを誤ったキー（`recordCrawlGraph` 等）はエラーにならず黙って削除される。したがって Provider は送信ペイロードのキー名を厳密な単体テストで検証する。

### 2. データ契約（Sasori 出力 → Vulix 既存型への対応）

Vulix 側の既存データ契約は以下を正典とする:

- `wscan/engine.py` の `CrawledPage`（`url`, `html`, `forms`, `url_params`, `depth`, `external_scripts`, `source`）および `ScanEngine.page_graph[url]`（`parent`, `screenshot_b64`, `depth`, `via`, `forms`, `inputs`, `params`）
- `wscan/engine.py` の `ScanEngine.wave_errors` / `ScanEngine._record_scan_note`（および `wscan/scanners/base.py` の `BaseScanner._record_scan_note`）: 通常スキャン経路における欠損・遮断の観測ログ
- `wscan/browser.py` の `BrowserManager.find_forms`（`index`, `action`, `method`, `labels`, `inputs`）および `BrowserManager.get_url_params`
- `wscan/crawl_graph.py` の `KNOWN_NODE_KINDS`（`page`, `form`, `param`）、`generate_node_id`、`determine_completeness`、`project_crawl_graph`（URL 秘匿化は `wscan/request_logger.py` の `redact_url`、正規化は `wscan/url_normalize.py` の `normalize_url_for_key` を利用）
- `wscan/manual_crawl.py` の `ManualCrawlSeed`、`wscan/agent_engine.py` の `AgentHandoffData`

#### 対応表

| Sasori 出力フィールド | Vulix 側の対応先 | 変換ルール・備考 |
| --- | --- | --- |
| `CrawlInventory.states[].url` / `CrawlGraph.nodes[].url` | `CrawledPage.url` / `page_graph` キー / `crawl_graph` の `kind="page"` ノード | `redact_url` + `normalize_url_for_key` を通して重複統合。同一 URL の複数 DOM 状態（`stateHash` 差）は `metadata` に状態ハッシュ一覧・件数を保持しつつページノードへ集約する（Phase 4 で状態ノード表現の要否を再評価）。 |
| `CrawlInventory.states[].crawlDepth` / `CrawlGraph.nodes[].crawlDepth` | `CrawledPage.depth` / `page_graph[url]["depth"]` | 同一 URL に複数状態がある場合は最小 `crawlDepth` を採用。 |
| `CrawlInventory.endpoints[].queryParams` | `CrawledPage.url_params` / `crawl_graph` の `kind="param"`（`carrier="url_param"`、`has_param` エッジ） | `endpoints[].url` に紐づく `queryParams` を重複除去して統合。 |
| `CrawlInventory.endpoints[].bodyParams` + `method` + `url` | フォーム／API パラメータ候補（`crawl_graph` の `form` または `param` 補助メタデータ） | `POST`/`PUT`/`PATCH` 等で観測された `bodyParams` と `contentTypes` は、HTML `<form>` 抽出がない API エンドポイントの入力面として記録。 |
| `CrawlGraph.edges[]`（`status="executed"` かつ `from`/`to` の URL が異なるもの） | `page_graph[url]["parent"]` / `crawl_graph` の `navigates_to` エッジ | `from` ノードの URL を `parent`、`element`・`action` を `via` メタデータ（秘匿化済み）へ写像。 |
| `CrawlGraph.truncated` / `edgesDropped` / `statusCounts.pruned` / `statusCounts["no-child-state"]` | `ScanEngine.wave_errors` → `scan_data["truncation_counts"]` / `scan_data["scan_gaps"]` → `determine_completeness` | 打ち切り・未実行フロンティア・リプレイ失敗があれば `partial` 理由として伝播。`recordCrawlGraph=false` の場合はこれらを観測できないため完全性の上限を `unknown`/`partial` とする。 |
| `CrawlInventory.robotsBlocked`（`bfaba96` 以降のみ） | `ScanEngine.wave_errors` → `scan_data["scan_gaps"]` | `respectRobots` 有効時にブロックされたパス群をカバレッジ欠損として記録（既定は `respectRobots: false`）。 |
| `ScanRecord.status`（`completed` / `stopped` / `failed`）＋経過時間 | `determine_completeness` の `status` / `aborted` / `scan_gaps` | `failed` → `status="error"` → **`partial`（`scan_error`、ノード 0 件でも `partial`）**。`stopped` → `aborted=True` → **`partial`（`scan_aborted`）**。`completed` でも経過時間が `maxDuration` に達していれば **`partial`（`sasori_duration_exhausted`）**。`completed` かつ理由なし・`node_count == 0` のときだけ **`unknown`（`empty_scan`）**。 |

#### 足りない情報と補完方針

1. **ページの生 HTML（`CrawledPage.html`）と外部スクリプト本文（`CrawledPage.external_scripts`）**: 受動解析（`js_static` 等）に必要なため、発見 URL をシードとして既存 Playwright / HTTP 取得パスで補完取得するか、ローカル制御プロキシ経由の観測パイプライン（Phase 4）から収集する。
2. **フォーム構造の詳細（`BrowserManager.find_forms` 相当の `action`, `method`, `labels`, 入力要素の `name`/`id`/`placeholder`/`value`）**: Sasori の `InventoryState.inputs` は `input[text]` のような要素種別セレクタのみで `name` 属性や `<form>` 単位のグルーピングを持たない。発見 URL を既存シード（`ManualCrawlSeed` 相当）として渡し、必要に応じて既存ブラウザでフォーム抽出を補完する。
3. **スクリーンショット（`page_graph[url]["screenshot_b64"]`）**: Sasori はスクリーンショットを出力しない。未取得時は省略／空値とし、UI 側で欠損表示を許容する。
4. **HTTP レスポンス本文・ヘッダ・ステータスコード**: `InventoryEndpoint` はリクエスト側メタデータのみ集計する。常時受動観測やトラフィック証跡へ流すにはローカル制御プロキシ（Phase 3a〜4）でリクエスト/レスポンス対を捕捉する。

#### 捨てる情報（Vulix 側へ取り込まない項目）

- Sasori 内部の DOM 再現用識別子（`CrawlGraphEdge.cssPath`、`actionHash`、`skipped` フラグ、および CLI が生成する `.mmd` / `.dot` ファイル）。
- `--timings` のアクション単位プロファイル（開発者向け計測専用であり API では無効化されている）。
- `CrawlGraphEdge.status == "deduped"` の個別エッジ詳細（件数サマリのみ診断ログへ残し、グラフノードは増やさない）。

### 3. 障害境界（Fail-Closed・フォールバック・偽の完了禁止）

`wscan/agent_engine.py` の `AgentEngine.run_recon` および `wscan/crawl_graph.py` の `determine_completeness` の不変条件に合わせ、以下の障害境界を設ける。通常スキャン経路では `monitor`（`wscan/monitor.py`）に依存せず（`monitor=None` でも動作するよう）、**欠損・遮断事象は `ScanEngine.wave_errors`（`ScanEngine._record_scan_note` / `BaseScanner._record_scan_note` 相当）へ記録し、`project_crawl_graph` に渡す `scan_data["scan_gaps"]` へ橋渡しする**。

| 障害事象 | 検知手段 | Vulix の振る舞い | 完了状態・記録（`determine_completeness` 準拠） |
| --- | --- | --- | --- |
| **Sasori 未導入 / サービス起動失敗 / `/health` 失敗** | 起動前チェック（`browser.sasori_dir` 未設定または `<install_dir>/dist/bin/index.js` 欠如で `sasori_binary_missing`）・ヘルスチェック | Sasori Provider を `unavailable` と判定。`browser.sasori_required=false`（既定）なら既存 Playwright BFS（`ScanEngine._phase_crawl`）へフォールバック。`browser.sasori_required=true` なら fail-closed で開始拒否。 | `wave_errors` に未実行理由（例: `sasori_binary_missing`, `sasori_unavailable`）を記録。フォールバック時は使用プロバイダが既存 BFS である旨を明示。 |
| **非互換版 / 互換確認失敗（`unsupported_version`）** | `sasori_binary_missing` を通過した後の互換確認（`<install_dir>/dist/.vulix-sasori-sha` の欠如、または記録値が固定コミット `bfaba964b589ec8143b2ee1954fdd8aa307c48dd` と不一致） | いずれかに該当した場合は fail-closed で `unsupported_version` と判定し Provider を `unavailable` 扱いとする。`browser.sasori_required=false`（既定）なら既存 Playwright BFS へフォールバック、`browser.sasori_required=true` なら開始拒否。 | `wave_errors` に `unsupported_version` を記録（偽の `complete` を出さず、フォールバック時は既存 BFS 使用を明示）。 |
| **実行中クラッシュ / 接続断 / `status="failed"`** | ポーリング HTTP エラーまたは `ScanRecord.status == "failed"` | 取得可能な範囲の inventory/graph を部分成果として回収しつつ、既存 Playwright BFS へフォールバック可能（または中断）。 | `status="error"` と失敗理由を `wave_errors` → `scan_gaps` に記録。`determine_completeness` は理由ありのためノード 0 件を含め **`partial`（`scan_error`）** を返し、偽の `complete` を出さない。 |
| **ハング / `maxDuration` 満了** | Vulix 側ウォッチドッグ（`maxDuration + grace`）、または `status="completed"` かつ経過時間 `>= maxDuration` | ハング時は `DELETE /api/v1/scans/:id` で協調停止し、無応答ならプロセスグループを `SIGTERM` → `SIGKILL` で終了（Chromium 子プロセス含む）。 | ハング時は `aborted=True`＋`sasori_timeout`、時間満了時は `sasori_duration_exhausted` を `wave_errors` → `scan_gaps` へ記録し **`partial`** とする。 |
| **スコープ外アクセス試行** | ローカル制御プロキシの `runtime_scope_decision` が `deny` を返す | プロキシが送信前に遮断（外部 egress ゼロ）。 | `wave_errors` に `scope_guard_blocked:<dest>:<reason>` を記録する（`<dest>` は記録前に必ず `wscan/request_logger.py` の `redact_url` を通して秘匿化する）。これを `scan_data["scan_gaps"]`（Agent 経路では `network_guard_errors` / `coverage_gaps`）へ橋渡し。 |
| **`completed` かつ 0 件終了** | `status="completed"`・エラー/時間満了なし・`node_count == 0` | 正常完了とせず空スキャンとして分類。 | `determine_completeness` の **`unknown`（`empty_scan`）** を維持。 |
| **`recordCrawlGraph=false` での終了** | 設定値チェック | 打ち切り・未実行フロンティアが観測不能なため完全性を主張しない。 | 上限を **`unknown` / `partial`** とする（Phase 3 以降は `recordCrawlGraph=true` を必須化）。 |

### 4. スコープ・権限境界

#### プロファイル別の Sasori 利用可否と制約

| `ExecutionProfile` | Sasori 利用可否 | 必須境界 | メソッド制限・認証・能動検査の扱い |
| --- | --- | --- | --- |
| `exploration_only` | 可（機能フラグ有効時、既定 off） | 第 1 層（正規表現）＋ **第 2 層（制御プロキシ必須）**＋ `recordCrawlGraph=true` | `GET`/`HEAD`/`OPTIONS` のみ許可（ボディ付き・`POST`/`PUT`/`PATCH`/`DELETE`・破壊的パターンはプロキシで遮断）。認証 bootstrap 禁止（`auth_bootstrap_forbidden`）。能動検査フェーズへは非接続。 |
| `normal` / `hybrid` | 可（機能フラグ有効時、既定 off） | 第 1 層（正規表現）＋ **第 2 層（制御プロキシ必須）**＋ `recordCrawlGraph=true` | スコープ強制は常に必須。状態変更メソッド制限はスキャン設定（例: 状態変更許可ポリシー）に従う。認証は Phase 3b のスコープ限定注入または設定済み認証を利用。 |
| `agent` | 対象外 | — | LLM 自律ブラウザ探索が主体（将来連携する場合も明示的シード供給のみ）。 |
| `advisor` | **不可** | `LocalEvidenceAdvisor` | `network_forbidden`。ブラウザ起動・ローカルサービス起動・ネットワーク送信をすべて拒否。 |

#### 能動検査との構造的分離

`wscan/permission_boundary.py` の `DenialReason.ACTIVE_SCANNER_FORBIDDEN` は LLM 経由の能動スキャナ呼び出しを遮断する仕組みであり、非 LLM である Sasori Provider の出力が能動スキャンへ流れない保証にはならない。したがって、以下を構造的不変条件とする:

- **探索専用プロファイルにおける非接続**: Sasori Provider は探索成果物（`CrawledPage` 相当・`page_graph`・`crawl_graph` 入力）を返す／書き出す責務のみを持ち、`wscan/engine.py` の `ScanEngine._phase_attack` や後続の能動検査経路・検査キューへは一切渡さない。
- **防御的ガード**: 現時点で `wscan/engine.py` の `ScanEngine` には `exploration_only` への参照がないため、Phase 3a の新規成果物として `ScanEngine` 境界に「`ExecutionProfile.EXPLORATION_ONLY` のときは `ScanEngine` の能動送信経路すべて（`_phase_attack`・`_phase_verify` に加え、`_run_api_template_checks`・`_run_json_injection_checks`・`_run_xml_injection_checks`・`_run_tls_seed_scans`・ログインページ事前検査の `_attack_one_page` を含む）の呼び出しを即時拒否する」ガードを実装する（既存権限境界アサーション、または必要に応じて非 LLM 経路用の `DenialReason` を追加）。第 2 層の制御プロキシは Sasori の通信を対象とするため、`ScanEngine` 自身の能動送信はこのエンジン境界ガードで止める。能動検査は別実行の明示的な人間操作のみとする。

#### 既存 Scope Guard（`ScopePolicy` / `runtime_scope_decision`）を通す二層防御

上流 `src/crawler/scopeMatcher.ts` の `ScopeMatcher` は正規表現ベースであり、認証処理中に `ScopeMatcher.widenToHost` で `includeRegexes` を動的に拡張する。これだけでは Vulix の `ScopePolicy`（`wscan/runtime_scope_guard.py`）と一致しないため、以下の二層防御を採用する:

1. **第 1 層（設定変換: `ScopePolicy` → Sasori `includeRegexes` / `excludeRegexes`）**:
   - **最小の第 1 層（Phase 3a）**: 上流 Sasori は `includeRegexes` を 1 件以上必須とするため、実ターゲット起動解禁の前提となる Phase 3a に最小の第 1 層を含める。entry origin と `target_urls` のみから厳密な正規表現を生成し、オリジン一致は先頭 `^`＋エスケープ済みオリジンの直後に `(?:[/?#]|$)` を要求する形とする（上流 `ScopeMatcher` が非固定の `RegExp.test` を用いるため、`:3000` が `:30001` や前方一致する類似ホストに誤一致するのを防ぐ）。パス指定がある場合はパス境界もエスケープして記述する。なお entry origin 全体を許可する場合、`target_urls` のパス制限は第 1 層では効かないため、パス単位の厳密な制限は正典の第 2 層（制御プロキシ）が担う。
   - **拡張変換器（Phase 3b）**: Phase 3a の最小第 1 層を拡張し、以下の `ScopePolicy` 全項目へ対応させる:
     - `target_urls` / `access_urls` / `allowed_external_origins`: オリジン・パス単位の厳密な正規表現へ変換して `includeRegexes` に設定する。
     - `exclude_urls` およびログアウト系（`wscan/browser.py` の `is_signout_url` 相当）: 最優先の `excludeRegexes` へ変換する。
     - `login_url`: `exploration_only`（認証 bootstrap 禁止）では `includeRegexes` に含めない。`normal`/`hybrid` でログイン遷移が必要な場合のみ `login_url` のオリジン/パスを許可対象に含める。
     - `allow_external`: `allow_external=True` でも Sasori へ無制限な `.*` は渡さず、`includeRegexes` は `target_urls`/`access_urls` ベースに絞る（外部宛先の最終許可は第 2 層に委ねる）。
2. **第 2 層（強制境界・正典: Vulix 管理のローカル制御プロキシ）**:
   - Sasori の `browser.proxy` にローカル制御プロキシを指定し、全通信を通す。上流 `src/browser/browser.ts` は `--proxy-bypass-list=<-loopback>` を付与するため、loopback 宛てを含む全リクエストが制御プロキシを経由する。
   - プロキシ内で `wscan/runtime_scope_guard.py` の `runtime_scope_decision` を全リクエスト・全リダイレクト hop に対して評価し、不許可宛先は送信前に fail-closed で遮断する。
   - `exploration_only` では同プロキシ上で `GET`/`HEAD`/`OPTIONS` のみ許可（`wscan/state_profile.py` の `is_state_changing` / `looks_destructive` 相当を適用）し、Sasori の自動クリック・フォーム入力による状態変更リクエストを送信前に遮断する。
   - **HTTPS の扱い（fail-closed）**: TLS を復号しない限りプロキシは `CONNECT` の `host:port` しか観測できず、メソッド遮断およびパス単位の `exclude_urls` を強制できない。TLS 復号自体は Phase 3a の範囲外とし、復号して判定できない HTTPS 通信は制御プロキシで遮断する。HTTPS 実ターゲットは別途の復号実装と検証が済むまで遮断を維持する。
   - `exploration_only` での既存認証セッション再利用は、Phase 3b にて制御プロキシから対象オリジン一致時のみ Cookie / 認証ヘッダを付与する方式とし、Sasori の `recorderAuth` / `basicAuth` による認証 bootstrap は禁止する（`auth_bootstrap_forbidden`）。

### 5. 依存関係と配布

- **Optional 依存**: Vulix のコア要件（通常スキャン・既存 Playwright BFS・標準 CI テスト）は **Node.js および Sasori なしで完結** させる。未導入環境でインポートエラーや起動クラッシュを起こさない。
- **固定版・導入手段・起動時互換確認・設定キー・機能フラグ**:
  - **導入手順と SHA 記録**: `git clone https://github.com/karthikuj/sasori <install_dir>` → `git checkout bfaba964b589ec8143b2ee1954fdd8aa307c48dd` → `npm ci && npm run build` を実行し、ビルド完了直後に導入手順（または Vulix 提供の導入ヘルパースクリプト）が作業ツリーの clean 状態を確認したうえで `git rev-parse HEAD` の 40 文字 hex SHA を `<install_dir>/dist/.vulix-sasori-sha` へ書き出す。
  - **起動コマンドと作業ディレクトリ**: Vulix は `node <install_dir>/dist/bin/index.js api --host 127.0.0.1 --port <p>` のみで起動し、`PATH` 上の `sasori` コマンドは使用しない。子プロセスの作業ディレクトリは Vulix が管理する専用ディレクトリ（例: スキャン出力ディレクトリ配下）に固定し、`logs` や `.sasori/outbox` 等がそこに作られるようにする（生成パスは未実測の推定）。
  - **設定キーとオペレーター専用境界**:
    - 機能フラグ: `features.sasori_crawl`（既定 `false`）。
    - 必須指定: `browser.sasori_required`（既定 `false`。`false` のときは利用不可時に既存 Playwright BFS へフォールバックし、`true` のときは fail-closed で開始拒否）。
    - 導入先ディレクトリ: `browser.sasori_dir`（環境変数オーバーライド `WSCAN_SASORI_DIR`、既定は空文字＝未設定）。この値は実行するコードの場所を決定するため（先例: `wscan/mfa.py` の `WSCAN_MFA_TOTP_COMMAND`）、**オペレーター専用設定**として YAML（`config/wscan.yaml`）および `WSCAN_SASORI_DIR` からのみ読み込む。ダッシュボード・REST API・WebSocket のスキャン設定からは受け付けず、ダッシュボードには利用可否（`available` / `unavailable`）と理由コードのみを表示する。
  - **起動時の利用可否・互換確認の判定順序**: `package.json` の `version` は `v2.0.0` と `bfaba96` の双方で `"2.0.0"` のまま区別できないため、Provider 起動前チェックは次の順序で評価する:
    1. `features.sasori_crawl` が `false` なら `feature_disabled`。
    2. `browser.sasori_dir`（`WSCAN_SASORI_DIR`）が未設定、または `<install_dir>/dist/bin/index.js` が存在しなければ `sasori_binary_missing`。
    3. そうでなければ `<install_dir>/dist/.vulix-sasori-sha` を確認し、SHA ファイルが無い、または記録値が固定コミット `bfaba964b589ec8143b2ee1954fdd8aa307c48dd` と一致しなければ fail-closed で `unsupported_version` と判定し起動を拒否する。
    4. 上記を通過したうえで `node` 実行可否（`node_missing`）および起動後の `/health`（`service_unreachable`）を検証する。
  - **解禁条件**: **Sasori Provider は Phase 3a（最小の第 1 層 `includeRegexes` 生成・制御プロキシによるスコープ強制とメソッド遮断・`ScanEngine` 境界の能動送信経路拒否ガード）完了まで `features.sasori_crawl=false`（既定）で無効化**し、実ターゲットへの誤起動を防ぐ。なお HTTPS の TLS 復号は Phase 3a の範囲外とし、HTTPS 実ターゲットは別途の復号実装と検証が済むまで遮断する。
  - Vulix リポジトリ自体へ上流ソースやバイナリはコピーしない。
- **ライセンス表記**: サードパーティ表記および導入ガイドに OWASP Sasori の MIT License（`Copyright (c) 2024 Karthik UJ`）を明記する。将来コンテナ同梱を行う場合は推移依存（Puppeteer / Chromium 等）のライセンス監査を事前に完了させる。
- **未導入・利用不可時の UI / CLI 表示**: Provider 検出または `/health` に失敗した場合、UI/CLI・API の capability 応答で `status: "unavailable"` と理由コード（`feature_disabled`, `node_missing`, `sasori_binary_missing`, `service_unreachable`, `unsupported_version` 等）を明示表示する。

### 6. 段階的実装計画と各段の受け入れ条件案

| 段 | スコープ | 主な成果物 | 受け入れ条件案 |
| --- | --- | --- | --- |
| **Phase 2: Provider・実行ライフサイクル** | Sasori Adapter の骨格、管理起動・版確認・ヘルスチェック・協調停止・タイムアウト・障害フォールバック | Crawler Provider 抽象、Sasori REST API クライアント、`features.sasori_crawl`（既定 `false`）・`browser.sasori_required`（既定 `false`）・オペレーター専用 `browser.sasori_dir`（`WSCAN_SASORI_DIR`、YAML/環境変数限定）解決と判定順序（`sasori_binary_missing` → `unsupported_version`）、`node <install_dir>/dist/bin/index.js api --host 127.0.0.1 --port <p>` 固定起動と専用作業ディレクトリ設定、Phase 2 用の entry origin 固定 regex（`^<escaped_origin>(?:[/?#]\|$)`）設定、`unavailable` 判定と UI/CLI 表示（ダッシュボードには利用可否と理由コードのみ）、モックサーバーおよび loopback fixture テスト | ① Sasori 未導入環境で既存テスト・通常スキャンに影響がない。② Provider は `features.sasori_crawl=false`（既定）で無効化されており、`browser.sasori_dir` はダッシュボード・REST・WS から上書き不可。Phase 2 時点ではモック／loopback（`127.0.0.1`/`localhost`）以外の対象 URL 接続を拒否し、loopback 起動時は entry origin の固定 regex を `includeRegexes` に渡す。③ `sasori_dir` 未設定・`dist/bin/index.js` 欠如で `sasori_binary_missing`、`.vulix-sasori-sha` 欠如・固定 SHA 不一致で `unsupported_version`（`unavailable`）となり、起動失敗・クラッシュ・タイムアウト時も `DELETE /api/v1/scans/:id` 協調停止と `browser.sasori_required=false` 時の既存 BFS フォールバックが動作して偽の `complete` を出さない。④ 停止・クラッシュ・タイムアウト後に Sasori 子プロセスおよび配下の Chromium 子プロセスが孤児として残存しないことを PID / プロセスグループ検査で確認する。 |
| **Phase 3a: 最小の第 1 層・制御プロキシ・スコープ強制・メソッド遮断（認証なし fixture）** | 最小の第 1 層 `includeRegexes` 生成、ローカル制御プロキシによる第 2 層強制（TLS 復号は範囲外・復号不能な HTTPS は遮断）、`exploration_only` 読み取り専用・能動送信経路の完全遮断、完全性判定と `wave_errors` 変換基盤の実装 | ① 最小の第 1 層変換器（entry origin と `target_urls` のみから、先頭 `^`＋エスケープ済みオリジン直後に `(?:[/?#]\|$)` を要求しパス境界もエスケープした厳密な `includeRegexes` を生成。パス単位の最終制限は正典の第 2 層が担う）、② `runtime_scope_decision` 組み込みローカル制御プロキシ（TLS 復号は Phase 3a の範囲外とし、復号して判定できない HTTPS 通信は fail-closed で遮断。HTTPS 実ターゲットは別途の復号実装と検証が済むまで遮断）、③ メソッド遮断（`GET`/`HEAD`/`OPTIONS`）、④ `ScanEngine` 境界で `ExecutionProfile.EXPLORATION_ONLY` のときに `ScanEngine` の能動送信経路すべて（`_phase_attack`・`_phase_verify`・`_run_api_template_checks`・`_run_json_injection_checks`・`_run_xml_injection_checks`・`_run_tls_seed_scans`・`_attack_one_page` 等）の呼び出しを拒否するガード（新規実装）、⑤ `recordCrawlGraph=true` 必須化と `maxDuration` 満了時の `partial` 判定、⑥ `wave_errors` 記録（`monitor=None` 動作、`<dest>` の `redact_url` 秘匿化）および `wave_errors` を `scan_data["scan_gaps"]` と `scan_data["truncation_counts"]` へ変換する処理（Phase 3a ではプロキシ遮断・タイムアウト・`maxDuration` 満了・`failed` 等の実行ライフサイクル由来エラーを変換する基盤を担当） | ① entry origin と `target_urls` から先頭 `^`＋エスケープ済みオリジン＋`(?:[/?#]\|$)` 形式の `includeRegexes` が 1 件以上生成されて上流の設定検証を通過し、類似オリジン（例: `:3000` に対する `:30001` や前方一致する別ホスト）に一致しないことを検証する否定テストが通る。② 認証なし loopback fixture に対し、`browser.proxy`（`--proxy-bypass-list=<-loopback>`）経由で全通信が制御プロキシを通過し、復号して判定できない HTTPS 通信は遮断される（HTTPS 実ターゲットは別途の TLS 復号実装・検証が完了するまで遮断）。③ スコープ外リンクやリダイレクトが外部送信 0 件で遮断され、`redact_url` 済み `<dest>` を含む `wave_errors` が変換処理経由で `scan_data["scan_gaps"]` に記録される（`monitor=None` でも動作）。④ `exploration_only` で `POST`/`PUT`/`PATCH`/`DELETE` がプロキシで遮断され、`ScanEngine` 経由を含む対象 fixture への能動検査リクエストが 0 件である。⑤ `maxDuration` 満了および `failed`（0 件含む）が `wave_errors` → `scan_gaps` / `truncation_counts` 変換経由で `partial` になり、`completed` かつ 0 件のみ `unknown` になる。 |
| **Phase 3b: 第 1 層拡張（完全な ScopePolicy → regex 変換）・認証セッション統合（認証付き fixture）** | Phase 3a の最小第 1 層を完全な `ScopePolicy` → 正規表現変換へ拡張し、既存認証セッションを安全に再利用 | Phase 3a の最小第 1 層を拡張した完全な `ScopePolicy`（`access_urls`, `exclude_urls`, `login_url`, `allow_external`, `allowed_external_origins` 等）→ `includeRegexes`/`excludeRegexes` 変換器、制御プロキシによるオリジン限定 Cookie/ヘッダ注入、`exploration_only` の `auth_bootstrap_forbidden` 整合 | ① Phase 3a の最小第 1 層と後方互換を保ちつつ、`access_urls`・`exclude_urls`・`login_url`・`allow_external` を含む各種 `ScopePolicy` 変換の単体テストが通る。② `exploration_only` で `recorderAuth`/`basicAuth` による認証 bootstrap が拒否される。③ 認証付き loopback fixture で、既存セッション Cookie/ヘッダが対象オリジンのみに付与され、別オリジンへ漏洩せずセッション維持した探索が再現できる。 |
| **Phase 4: Traffic / State Graph 統合** | `CrawlInventory` / `CrawlGraph` および制御プロキシ観測トラフィックの Vulix 既存グラフ・受動観測への統合 | Inventory・Graph → `CrawledPage` / `page_graph` / `project_crawl_graph` 変換器、不足情報（HTML・フォーム詳細）の補完パイプライン、プロキシ観測トラフィックの受動解析接続 | ① Sasori 出力から決定論的な `project_crawl_graph` スナップショットが生成され、`redact_url` による秘匿化が維持される。② Phase 3a の `wave_errors` → `scan_gaps` / `truncation_counts` 変換基盤との分担として、Phase 4 で取り込む Sasori 出力固有シグナル（`truncated` / `edgesDropped` / `pruned` / `no-child-state` / `robotsBlocked`）を `wave_errors` へ出力し、同基盤経由で正しく `partial` に分類される。③ SPA ローカル fixture で既存 BFS 単体より発見エンドポイント・状態が増加し、回帰テストが通る。 |

## Consequences

### 期待される効果

- SPA や JavaScript 駆動のイベント委譲 UI に対し、LLM 非依存かつ再現可能な決定論的クロールを提供できる。
- Python 本体と Node.js / Puppeteer ランタイムをプロセス境界で分離することで、未導入環境や通常 CI への影響をゼロに保てる。
- 第 2 層（ローカル制御プロキシ）により、上流をフォークせずに Vulix 正典の `ScopePolicy`・`exploration_only` 読み取り専用制約・受動トラフィック観測を一元強制できる。

### リスクとトレードオフ

- **運用・環境依存**: Sasori 利用環境には Node.js `>=22.12.0` と Puppeteer Chromium（および HTTPS プロキシ時の `certutil` / `libnss3-tools`）が必要になる。
- **上流仕様変更リスク**: コミット `bfaba96` へのピン留めにより当面の安定性は確保するが、上流が破壊的変更を行った場合は Adapter 側の追従が必要になる（非公開の `nara_callback` には依存しない）。
- **制御プロキシ遮断時の探索影響**: `exploration_only` で `POST` 等をプロキシ遮断すると、SPA によっては画面遷移やデータ取得が進まなくなる可能性がある（カバレッジ欠損として `wave_errors` に可視化する）。
- **HTTPS / TLS 設定コスト**: HTTPS の TLS 復号は Phase 3a の範囲外であり、HTTPS 実ターゲットは別途の復号実装と検証が済むまで遮断する。復号実装を行う際は、OS ごとの `certutil` 挙動差により `tls.extraCaCerts` の運用ハードルが生じる可能性がある（`allowInsecureFallback` は原則 `false` を維持する）。

### 撤回条件

以下のいずれかに該当した場合、Sasori Provider の統合方針を見直すか撤回し、機能フラグ・Adapter を削除して既存の Playwright BFS クローラ（`ScanEngine._phase_crawl` / `BrowserManager`）へ完全に戻す:

1. Phase 3a の結合検証において、制御プロキシ経由のスコープ／メソッド遮断が fail-closed に機能しない、または Chromium 子プロセスの孤児化が解消できない場合。
2. Phase 4 の SPA ローカル fixture 比較において、既存 Playwright BFS に対する発見カバレッジの優位性が導入・保守コストに見合わない場合。
3. 上流プロジェクトのライセンス変更・保守停止により固定版の安全な維持が困難になった場合。
