# Vulix — self-learning browser security exploration engine

検査ごとのノート・観測・会話・レビューを保存するバックエンド API は
`/api/v1/projects/{project_id}/assessments/{assessment_id}/memory` です。
通常・Agent・Hybrid 共通で利用でき、確証・承認・スコープは変更しません。
認証を有効にした serve が必要です。既定の保有期限は30日、共通知識への共有候補の取得は既定で無効です。
使い方と保存・秘匿化の範囲は [検査メモリ API](docs/assessment-memory.md) を参照してください。

**Vulix**（VULIX = Vulnerability Understanding, Learning & Intelligent eXploration）は、対象アプリと対話しながら状態を理解し、観測結果で次の行動を決める **security exploration engine** です（旧称 WScan）。Playwright による実ブラウザ操作、決定論スキャナ、LLM を組み合わせ、用途に応じて、再現性と確証を重視する **通常モード (`scan`)**、LLM の独自解釈と探索力を重視する **Agent モード (`agent`)**、両者を両立する **Hybrid モード（ダッシュボード）**を使い分けます。Hybrid は Agent を URL 偵察だけに使うのではなく、Agent が見つけた脆弱性仮説も最終レポートへラベル付きで併記します。

> **exploration engine への進化は段階的**です。現行の実装・CLI（`python3 main.py …`・内部パッケージ `wscan/`）はそのまま利用でき、Vulix ブランドと新しいエンジン語彙（Observer/Mapper/Planner/Executor/Evaluator/Learner）へ加算的に移行します。

> **基本の操作面はブラウザで開くダッシュボードです**（`python3 main.py serve --host 127.0.0.1`）。通常・Agent・Hybrid の起動、機能フラグの切り替え、進捗確認、結果閲覧までダッシュボードで完結します。`scan`・`agent` などの CLI サブコマンドは自動化・CI・スクリプト用の補助入口です。

Vulix のモジュール入口では `python -m vulix explore URL` を `scan` の別名として、`python -m vulix replay URL --flows FILE`（または `--har FILE`）を記録フロー/HAR 再生として利用できます（`replay` は `scan` の別名で、内部は同じ `--flows`/`--har` 経路）。利用可能な別名は `python -m vulix --help` にも表示されます。パッケージとして `pip install .` すると、同じ入口が `vulix <subcommand> ...` コマンドとしても使えます（`python -m vulix` と同等の委譲）。

> Vulix は、自分が管理している環境、または明示的な検査許可を得た環境だけに使用してください。

## 目次

`/app` の Crawl では、グラフの投影を **Knowledge グラフ・サイトマップ** または **Task グラフ**へ切り替えられます。発見元、観測状態、実行状態、画面・endpoint・TestSurfaceRef、actor、session で絞り込み、ノードから保存済み証跡へ進めます。探索候補（母数不明・変動中）の件数と検査 Coverage は別表示です。[操作と表示上の制限](docs/dashboard_usage_ja.md#探索グラフと計画の確認)を参照してください。

1. [概要 — 3モードの使い分け](#1-概要--3モードの使い分け)
2. [主要スクリーンショット](#2-主要スクリーンショット)
3. [クイックスタート](#3-クイックスタート)
4. [インストール](#4-インストール)
5. [ダッシュボード](#5-ダッシュボード)
6. [CLI リファレンス](#6-cli-リファレンス)
7. [設定リファレンス](#7-設定リファレンス)
8. [LLM アーキテクチャ](#8-llm-アーキテクチャ)
9. [Finding の読み方](#9-finding-の読み方)
10. [Hybrid フロー](#10-hybrid-フロー)
11. [長時間スキャン・見逃し防止](#11-長時間スキャン見逃し防止)
12. [出力・連携](#12-出力連携)
13. [認証・MFA・スコープ・TLS](#13-認証mfaスコープtls)
14. [高度機能](#14-高度機能)
15. [トラブルシューティング](#15-トラブルシューティング)
16. [免責・ライセンス](#16-免責ライセンス)

関連ドキュメント:

| ドキュメント | 内容 |
| --- | --- |
| [ダッシュボード利用ガイド](docs/dashboard_usage_ja.md) | 画面操作をスクリーンショット付きで説明 |
| [探索専用・Advisor・共通ワークスペース 導入・運用ガイド](docs/exploration-and-advisor-guide_ja.md) | 権限境界、探索 5 方式、常時受動観測、LLM ポリシー・予算、旧モード互換移行、ローカル fixture 検証 |
| [探索専用プロファイルと権限境界 ADR](docs/exploration-permission-boundary-adr.md) | `exploration_only` / `advisor` の権限マトリクスと fail-closed 設計 |
| [OWASP Sasori 統合 ADR](docs/sasori-integration-adr.md) | 決定論的 Browser Crawler としての Sasori 統合設計（実行形態・データ契約・障害/権限境界） |
| [Advisor カード](docs/advisor-cards.md) / [検査メモリ API](docs/assessment-memory.md) | 証跡ベースの提案カードと Project > Assessment > Scan 単位の検査メモリ |
| [UI アーキテクチャ](docs/ui_architecture_ja.md) | /app シェルのモジュール構造、API/WebSocket契約、設定優先順位 |
| [Evidence completion](docs/evidence-completion.md) | 通常スキャンでの証拠完了状態と計測範囲 |
| [実検査運用ガイド](docs/operation_guide_ja.md) | 認証、スコープ、検査強度、証跡、再検査 |
| [サーバー導入ガイド](docs/server_deployment_ja.md) | 常駐、イントラネット公開、トークン認証、Docker |
| [高度機能](docs/advanced_features.md) | batch、flow、HAR などの詳細 |
| [チェックリファレンス（日本語）](docs/checks_ja.md) / [English](docs/checks_en.md) | カタログ説明と静的な capability 宣言 |
| [OOB メール設定](docs/oob_email_ja.md) | blind XSS/SSRF、メールヘッダ注入の確証 |
| [トラブルシューティング](docs/troubleshooting_ja.md) | アクセス失敗、認証、検出漏れの切り分け |
| [コントリビューションガイド](CONTRIBUTING.md) | 開発環境、テスト、PR の手順 |
| [セキュリティポリシー](SECURITY.md) | 脆弱性の非公開報告手順 |

## 1. 概要 — 3モードの使い分け

| モード | 入口 | 狙い | Finding の扱い | 向いている場面 |
| --- | --- | --- | --- | --- |
| 通常 | `python3 main.py scan URL` またはダッシュボードの「スキャン開始」 | 確実性 | 決定論スキャナが証拠を判定。LLM は主に計画・ペイロード生成・分析を補助 | 定期診断、再検査、CI/CD、根拠を重視する確認 |
| Agent | `python3 main.py agent URL` または「Agent Browser」タブ | 独自性 | LLM がブラウザを自律操作して発見。`source=agent` として未確証を明示 | 複雑な操作、未知の導線、探索的な仮説発見 |
| Hybrid | ダッシュボードの「ハイブリッド」タブ | 確実性と独自性の中間 | Agent Finding と決定論 Finding を出自ラベル付きで併記 | SPA、複雑な認証導線、探索範囲と再現性を両方取りたい場合 |

通常モードでは、LLM が利用できなくても既定・コミュニティ・決定論的変異ペイロードと静的修正テンプレートへフォールバックできます。Agent モードは LLM 自体が操作主体なので、対応プロバイダーと `browser-use` が必要です。

### 共通ワークスペース・探索専用プロファイル・読取専用 Advisor

`/app` の共通ワークスペースでは、同一 Assessment 内で **作業ビュー（観測 `observe` / 探索 `explore` / 検査 `inspect` / レビュー `review`）** と **支援方式（手動 `manual` / ルールベース `rule_based` / AI 支援 `ai_assisted`）** を独立して選択します。

- **権限分離と非加算**: ビュー移動や支援方式の切替だけでは開始・再開・再送・権限変更は起きません。`features.exploration_only_profile`（既定 `false`、opt-in）を有効にした探索専用プロファイル（`exploration_only`）は許可範囲内の読取通信（`GET` / `HEAD` / `OPTIONS`）のみ許可し、状態変更・不明操作・能動スキャナ起動・自動ログイン（認証ブートストラップ）を境界で拒否します。
- **探索 5 方式と LLM なし動作**: 探索開始面から **HTTP Crawler**・**決定論的 Browser Crawler**・**Sasori Browser Crawler**（`features.sasori_crawl` 有効時、導入済み Sasori・HTTP loopback 対象で利用可能。HTTPS 対象は TLS 復号未実装のため `https_target_unsupported`）・**LLM Browser Agent**・**手動観測** を個別または併用で開始・停止できます。手動観測のみなら対象への追加通信は 0 件で、LLM 無効時も決定論的な方式を利用できます。外部 Crawler バイナリは必須依存ではありません。
- **常時受動観測と読取専用 Advisor**: 常時受動観測（`features.passive_observation`、既定 `false`）は追加通信なしの純粋受動記録です。Advisor パネル・コンテキストチャット・提案カード・通知はすべてローカル証跡の読取専用（対象通信ゼロ）であり、能動検査の開始は人間の明示操作として分離されています。
- **既存 Normal / Agent / Hybrid 互換**: `hybrid` は新規ワークスペースの支援方式選択肢から外れていますが、従来の Normal / Agent / Hybrid の設定・履歴・出自・タブはそのまま維持され、ヘッダーの「旧モード移行」から非破壊のプレビュー・表示状態のみ適用・切り戻しが可能です。

設定手順・5 方式の詳細・LLM 予算/機密最小化・データ保持/削除・ローカル fixture 検証手順は [探索専用・Advisor・共通ワークスペース 導入・運用ガイド](docs/exploration-and-advisor-guide_ja.md) を参照してください。

通常層の確実性を保ちながら SPA の非同期 API を取りこぼさないため、Angular / React / Next.js / Vue / Nuxt の固有マーカー（本番ビルドの `self.__next_f`・`__NUXT_DATA__`・React SSR/RSC コメントマーカーや、空のマウント要素＋アプリバンドルの本番シェルを含む）を初回ページで検出すると SPA クロールを自動有効化します（既定 ON）。マウントに内容がある静的サイトや無関係な単発 script（analytics 等）では有効化せず、不要なクリック探索を避けます。フレームワーク固有のマーカーを一切出さない完全クライアント描画ページは自動判定できないため、その場合は `--spa-crawl` を明示してください。自動判定を使わない場合は `--no-auto-spa` を指定します（`batch` では `global.auto_spa_crawl: false`）。 自動有効化時のクリック探索と観測 JSON body（POST/PUT/PATCH）の攻撃再送は状態変更（削除/送信/管理操作）を起こしうるため既定では read-only（settle＋観測 GET/XHR の harvest のみ）で、クリックによるルート探索と非GET body 注入は明示 `--spa-crawl` か `--allow-state-changing-probes` を指定したときだけ行います。

通常層（`scan`）は認証設定時（ログイン・Cookie・ヘッダ等）、クロール中にサインアウト系リンク（path が `logout` / `signout` / `signoff` 系。例 `/logout`、`/sign-out`）を辿りません。自セッションの破棄・再ログイン・アカウントロックを避けるためで、スキップした URL は未到達（unreached）として理由 `sign-out link skipped while authenticated` 付きで1回だけ報告します。サインアウト URL を明示的に対象・シードに指定した場合は従来どおり訪問し、認証未設定のスキャンでも挙動は変わりません。

### 対応チェック種別

チェック一覧の正本は `wscan.scanners.SCANNERS` です。

```text
sqli xss dom_xss os ssti path_traversal csrf header_injection mail_header
open_redirect clickjacking session privesc stored_xss cors info_disclosure directory_artifacts
host_header security_headers nosql deserialization request_smuggling ssrf
graphql jwt cms xxe ldap file_upload race_condition websocket secret_leak sri
js_static prototype_pollution cache_poisoning mass_assignment http_methods tls_scan transport_security
```

**既定チェック（`--checks` / `scan.checks` 省略時）**: `wscan.capability_manifest.DEFAULT_CHECKS`（`SCANNERS` から動的導出）を使用します。状態を変える検査（`state_change=always`）・検査用データを残す検査（`persistent_write`）・外部前提が必要な検査・opt-in 検査は既定に含めません（除外した検査と理由はレポートおよび SARIF の coverage に表示されます）。なお、既定に含まれる注入検査はフォーム送信を伴います。

```text
cache_poisoning clickjacking cms cors csrf directory_artifacts dom_xss
header_injection host_header http_methods info_disclosure js_static jwt ldap
open_redirect os path_traversal privesc secret_leak security_headers session
sqli sri ssrf ssti transport_security xss
```

既定の検査数が増えるため、従来の 3 チェック（`sqli xss os`）に比べて実行時間・リクエスト数が増加します（フィクスチャ実測で約 1.8 倍）。短時間で実行したい場合は `--checks sqli xss os` で検査を絞るか、`--fast` を使用してください。

**`transport_security`（HTTP method・TLS 通信路の観測）**: 読取専用の検査のため既定
チェックに含まれます（`--checks transport_security` や `--all-checks` でも指定可）。存在するページと不存在の
同一オリジン control に GET/OPTIONS/TRACE/CONNECT/PROPFIND を送り、Allow 告知だけを確証にしません。
TRACE の marker 反射、DAV XML の resource/capability、CONNECT の資源固有の受理を記録します。
CONNECT は外部 tunnel を開きません。認証情報を追加せず匿名で probe するため、認証必須の資源や
control がスコープ外の場合は未検査として表示します。method override は GET→OPTIONS のみを
canonical OPTIONS・通常 GET・無効 override と比較し、認証回避や書込み成立は主張しません。

PUT/DELETE/PATCH および状態変更 override は本番 scanner から送信しません。専用の使い捨て
fixture でのみ書込み・読み戻し・cleanup をテストし、通常スキャンの coverage には未実行理由を残します。
HTTP の最初の redirect が HTTPS へ移行するか、捕捉済み request の credentials/token/cookie が
平文で送られたか、HTTPS document が active HTTP resource を宣言するかも検査します。
mixed content は宣言の観測で、ブラウザでの実行成功を意味しません。機密値を証跡へ保存しません。
HTTPS のみを対象にした場合、HTTP 側の upgrade は未検査です。HTTP URL も対象に含めてください。

HTTPS では独立した TLS handshake で trust-chain 検証結果、peer leaf の期限・SAN hostname・
署名/hash・key 強度、negotiated protocol/cipher を記録します。leaf 解析には optional な
`cryptography`（TLS extras に含まれる）を利用し、未導入・取得失敗は coverage gap です。
proxy/mTLS 経路を迂回せず、その環境では専用 analyzer が必要な旨を表示します。
negotiated connection は全 protocol/cipher の列挙ではありません。弱 protocol の列挙は別 check
`tls_scan` の sslyze 実行結果を確認してください。弱 cipher の全列挙・中間証明書の強度・revocation
は本 check では未検査です。環境差で検査不能な項目を「0件＝安全」と扱わず、HTML/JSON coverage に
理由と取得済み証拠を表示します。既存 `http_methods` の TRACE/WebDAV と同じ証拠は dedup します。

**`outdated_components`（EOL・脆弱コンポーネント検査・opt-in）**: 2 種類の無料 API へ照会して
既知の問題を持つコンポーネントを検出します。
- **EOL 判定**: `Server` / `X-Powered-By` / `X-AspNet-Version` / `X-Generator` バナーから製品名+
  バージョンを抽出し、[endoflife.date](https://endoflife.date) でサポート終了（EOL）版を検出。
- **既知脆弱性（JS ライブラリ）**: ページが読み込む外部 JS ライブラリ（jsdelivr/cdnjs/unpkg 等の
  `name@version`）を [OSV.dev](https://osv.dev) へ照会し、CVE/GHSA のある版を検出。

**既定は無効**（有効時のみスキャン中に製品名/ライブラリ名を外部 API へ送信するため、`config/wscan.yaml` の
`features.component_intel: true` かダッシュボードの「EOL コンポーネント検査」トグルで opt-in）。
外部へ送るのは製品名/パッケージ名+バージョンのみで、対象 URL やヘッダ値全体は送信しません。API のベース URL・
タイムアウトは `config/wscan.yaml` の `component_intel` ブロックで管理します（`eol_base_url` / `osv_base_url`。
self-host 版へ差し替え可）。

- **CVE 照会（NVD・限定オプション）**: `config/wscan.yaml` の `component_intel.nvd_enabled: true` で有効化すると、
  少数の対応製品（nginx/apache/php/tomcat/openssl 等の保守的な CPE マップ）について [NVD](https://nvd.nist.gov)
  の CVE を照会します。CPE 一致は範囲が広く誤差を含むため、**参考情報（低深刻度の集約）**として件数・最大深刻度・
  代表 CVE を報告します。API キーは環境変数 `WSCAN_NVD_API_KEY` で渡すとレート制限が緩和されます（**無くても動作**）。
  `serve` では Settings 画面の「サーバー設定」でも API の URL・有効化・キーを保存できます。

Agent モードの CLI で選べる検査種別は `xss sqli ssti os path_traversal ssrf open_redirect csrf header_injection` です。

### IPA 準拠カバレッジ

| IPA 章番号 | 脆弱性 | チェック名 | 主な手法 |
| --- | --- | --- | --- |
| 1.1 | SQL インジェクション | `sqli` | エラー・ブール・時間ベース |
| 1.2 | OS コマンドインジェクション | `os` | 出力パターン・時間ベース |
| 1.3 | ディレクトリトラバーサル | `path_traversal` | ファイル内容パターン |
| 1.4 | セッション管理の不備 | `session` | Cookie 属性確認 |
| 1.5 | 反射型 XSS | `xss` | ダイアログ確認・反射検出 |
| 1.5 | DOM-based XSS | `dom_xss` | DOM シンクフック |
| 1.5 | 格納型 XSS | `stored_xss` | マーカー注入後の横断検出 |
| 1.5 | 危険な JavaScript 静的評価 | `js_static` | source-to-sink 静的解析 |
| 1.6 | CSRF | `csrf` | POST フォームのトークン有無 |
| 1.7 | HTTP ヘッダインジェクション | `header_injection` | CRLF 注入とレスポンスヘッダ確認 |
| 1.8 | メールヘッダインジェクション | `mail_header` | 反射・エラー漏えい。OOB 設定時は注入 Bcc の到達を確証 |
| 1.9 | クリックジャッキング | `clickjacking` | X-Frame-Options / CSP `frame-ancestors` |
| 1.11 | オープンリダイレクト | `open_redirect` | リダイレクト先検証 |

このほか、権限昇格/IDOR、CORS、情報漏洩、Host ヘッダ、セキュリティヘッダ、NoSQL、デシリアライズ、リクエストスマグリング、SSRF、GraphQL、JWT、CMS、XXE、LDAP、ファイルアップロード、Race Condition、WebSocket、シークレット漏洩、SRI、Prototype Pollution、Cache Poisoning/Deception、Mass Assignment、HTTP メソッド設定不備、TLS 設定不備を検査できます。

`info_disclosure` は、詳細エラー/技術バナーに加えて、**忘れ物 artifact**（`.git/config`・`.git/HEAD`・`.svn`・`.hg`・`.env`・`.htpasswd`・`.npmrc`・`.aws/credentials`・`id_rsa`・`.DS_Store`・`*.bak`・`*.sql`/`*.zip` 等のバックアップ/ダンプ）と、**ディレクトリリスティング**（autoindex）も検出します。誤検知を避けるため、各ファイルは内容シグネチャ（または非 HTML の実体）で「実際に配信された」ことを確認してから報告します。

## 2. 主要スクリーンショット

ダッシュボードで検査条件を入力し、実行前にスコープ・認証・チェック種別を確認できます。

![設定入力済みのダッシュボード](docs/images/dashboard-configured.png)

実行中の通信、進捗、スクリーンショット、Finding を同じ画面で確認できます。

![検査結果を表示したダッシュボード](docs/images/dashboard-results.png)

### 統合ダッシュボード (/app)

Vulix の標準ダッシュボードは `/app` です。`python3 main.py serve --host 127.0.0.1` を起動すると、ブラウザで `/app`（ポータル表示）が既定で開きます。`main.py scan` および `main.py agent` コマンドでダッシュボードを起動する場合も `/app` シェルが標準となり、開始されたスキャンのライブ Monitor 画面（`/app#/monitor?scan=<scan_id>`）へ直接ディープリンクして表示・ブラウザオープンします。ポータルではなく該当スキャンのライブ監視画面へ直接着地するため、従来のライブモニターと同じ感覚で進捗を確認できます（`--no-monitor` 指定時および `batch` モード実行時はダッシュボードの起動・ブラウザオープンは行われません）。

`/app` の上部には **共通ワークスペースヘッダー** を常駐させ、同じ Assessment の中で **4 つの作業ビュー（観測・探索・検査・レビュー）** と **独立した支援方式（手動・ルールベース・AI 支援）** を往来できます。ヘッダーには Assessment、対象（資格情報マスク済み）、現在の作業ビュー、支援方式（利用不可の組み合わせは理由を表示。Hybrid は新規の独立選択肢には含めず、旧 Normal / Agent / Hybrid 設定の出自・履歴・切り戻しを維持した非破壊の移行プレビューを提供）、通信状態、実行中ジョブ、停止操作、および全ビューで任意・読取専用のコパイロット（コンテキストチャット連携・LLM 無効時でも基本操作は継続可能）を常に表示します。ビューを移るだけでは開始・再開・再送・権限変更のどれも起こらず、権限変更には範囲と影響の明示確認とサーバー側権限境界の再検証を通します。通信中に観測またはレビューへ移る際は追加通信と待機中処理の停止を確認してから切り替え（停止不能・状態不明時は理由を示して保留、戻っても自動再開なし）、観測・レビューでは対象への追加通信を行いません。同じ Assessment 内ではサイトマップ/グラフ・通信履歴・結果/証跡・会話・ノート・進捗を共有しつつ、別の Assessment や認証主体には選択・機密データ・下書き・許可を持ち越しません。詳細は [ダッシュボード利用ガイド](docs/dashboard_usage_ja.md#共通ワークスペースの作業ビューと支援方式) を参照してください。

統合ダッシュボードは公式ロゴ（`templates/ui/vulix-logo-mark.png`）を配した左ナビゲーションレイルと上部ヘッダー（現在画面タイトル・ライブ接続状態）を備え、ポータル、スキャン履歴、監査ログ、Scan Setup、Monitor、Findings（検出結果一覧・詳細）、Crawl、Traffic（記録済みHTTPトラフィック閲覧）、Agent Skills（Agent機能一覧と、Agent / Hybrid 偵察が対象 check に合わせて選んだ Security Playbook〈Skill〉とその理由。Skill は tool を追加せず、tool の登録は Runtime Profile で決まる）、Settings を切り替えられます。これは通常の Web 運用および `serve` によるダッシュボード操作面（UI シェル）であり、自律探索を行う Agent / Hybrid エンジン内部の動作そのものとは区別されます。ポータル・履歴・監査ログは共通の安全な読み取り処理で要約を表示し、URL の資格情報やクエリの秘密値を画面上でマスクします。レポート・SARIF・JSON・ZIP 成果物の出力、検査成果物の個別削除（確認ダイアログ付き・実行中は不可）、差分、ストレージ整理（削除件数表示、`retention_max_bytes` 指定時も有効）、定期スキャンの追加・切替・削除（成否を画面表示）を利用できます。認証トークン有効時はヘッダーから「この端末のログアウト」（`POST /logout`、実行中の検査はサーバー側で継続）を行えます。Findings 画面でも選択中スキャンの SARIF / JSON 出力に対応し、Settings 画面では OOB・MFA メール・Webhook 設定の削除時に確認ダイアログを表示し、環境変数固定の保持設定は読み取り専用として明示します。Crawl は読み取り専用のクロールグラフ API を、ネイティブ SVG（ズーム・検索）、一覧、エクスプローラで表示し、完全性（complete/partial/unknown）を明示します。API が返さない参照は「利用不可」と表示します。あわせて Crawl 画面のモード切替（知識ビュー / タスクビュー）および読み取り専用 API（`/api/v1/scan/knowledge-view`・`/api/v1/scan/task-view`・`/api/v1/scan/dual-graph` および `/api/v1/scans/{scan_id}/...`）から、取得済み観測に基づく知識エンティティ（出自と検査状況を分離表示）と探索タスク・欠落観測を新規通信なしで参照し、Findings・Traffic 等の証跡へ直接移動できます。Traffic 画面（`/app#/traffic`）はスキャン中に Vulix が記録した HTTP トラフィックの安全な読み取り専用閲覧画面です。URL・ヘッダ・本文の資格情報は伏字化され、取得状態（取得済み・一部欠損・切詰め・省略・未対応プロトコル）と保存状況（監査ログ保存済み・メモリ保持のみ）を区別して表示します。リプレイ・ミューテーション・プロキシ連携は現バージョンでは利用不可（not available in this version）として安全に無効表示されます。さらに、ヘッダーの「💬 コンテキストチャット」ボタンおよび Findings・Traffic・Crawl の各詳細画面の「💬 チャットへ添付」ボタンから **コンテキストチャット（Advisor 専用）** パネルを開けます。選択した Assessment・Scan 内の取得済み通信・画面・Finding・受動アラート・Check Catalog・スキャン要約だけを添付して質問でき、各参照の証跡 ID・鮮度・欠損・上限省略を明示しながら、回答を「観測事実（出典リンク付き）」「推測」「確認事項」「限界」に分けて表示します（対象への通信・ツール実行・再現コマンド生成は行わず、文脈外の架空証跡 ID は拒否／未確認扱いにします。複数会話の保存・削除・マスキング済み JSON/Markdown エクスポート、他案件の隔離、LLM 無効・ポリシー制限・障害状態の表示に対応）。常時受動観測（ダッシュボードの「常時受動観測 (Passive Observation)」トグル、`config/wscan.yaml` の `features.passive_observation`、CLI の `--passive-observation`、既定 OFF）を有効化すると、明示されたスコープ内の手動ブラウザ・Proxy・既存 Scanner のイベントを共通 Envelope へ正規化し、通信処理から分離された非同期パイプラインで重複を冪等処理しながら LLM なしでも受動記録します（観測を理由としたリクエスト再送は行わず、`/api/v1/observation/status`・`/api/v1/observation/config`・`/api/v1/observation/purge` で検査単位の ON/OFF・停止・保持削除を制御できます）。Scan Setup はサーバーの設定宣言（`/api/v1/settings/schema`）に連動する5つのタブ（クロール・スコープ、検査項目・ペイロード、認証・ネットワーク、AI・自律探索、高度な設定・フロー）で構成され、通常・Agent・Hybrid モードに応じた設定入力とスキャン開始に対応します。スキャン開始エリアには最新の事前準備診断（readiness preflight）の結果・非合格項目・設定変更時の再確認案内を表示する事前サマリーパネル（Setup readiness panel）を備え、開始前の準備状況確認や診断の再実行に対応します。Monitor は統合画面内の独立モジュールとして表示され、3つのペイン（巡回マップ・ブラウザ画面・ログ/Findings）の境界をポインタードラッグおよびキーボード（矢印キー）でリサイズでき、各ペインの折りたたみ・最大化、3種のレイアウトプリセット（標準・ブラウザ優先・ログ優先）、localStorage へのレイアウト保持、狭小画面での縦積み表示に対応します。Findings 画面では過去および最新スキャンの脆弱性一覧を重大度・検査種別・確証状態・出自（決定論スキャナ / Agent独自解釈）で絞り込み、エビデンスビューアによる安全な証跡表示、確証・レビュー状態・出自の別バッジ表示、URL hash によるスキャン・Finding のディープリンクに対応します。Crawl 画面のノード詳細からは該当 URL の Finding 一覧へのリンク（件数表示、データ未読込時は「unknown」と明示）を提供し、Findings 詳細からは Crawl グラフ上の該当ノードと Traffic の該当通信行への直接リンク（存在しない場合はリンクにせず理由を表示）を提供します（Crawl<->Findings<->Traffic 相互連携）。各画面のアクション入口（ブラウザで開く等）はバックエンド実装が存在するものに限定し、未提供のアクションは理由（「not available in this version」）付きで無効表示されます。URL hash によりノード選択・Finding 選択・フィルタ条件が保持され、戻る/進むや再読み込みでも状態を復元します。既存どおり停止・再開・中断、レビュー、手動ペイロード操作を提供し、WebSocket とライブ状態は1つだけ維持します。上部ヘッダーの鮮度が `stale`（切断中、または 30 秒以上イベントなし）のときは、進捗・フェーズ・ETA を確定値として扱わず、どの画面でも「↻ 再同期」ボタンで最新の状態を取り直せます。ポータルとスキャン履歴の一覧には取得時刻（`HH:MM:SS 時点の値`）を表示します。URL の hash は画面と選択中の scan を表し、戻る/進むや再読み込みでも選択を保ちます。既存の `/` ポータルと `/monitor` も後方互換として引き続き利用可能であり、新ダッシュボードへのリンクも提供しています。

Scan Setup では自然文からの自動設定、秘密を除いた設定 JSON の書き出し / 読み込み、中断したスキャンの再開も利用できます。自動設定と読み込みは適用前に変更一覧を確認します。フローの入力値は、欄を直接指す指定（`#id`・`[name=x]`・`input[name=x]`・欄名）で、名前を区切った語がすべて `user` / `username` / `email` / `mail` / `login` / `name` / `search` / `query` / `q` の場合だけ書き出し、それ以外は落として「書き出していません」に表示します。履歴の「再開」は元の検査項目と対象に合う checkpoint を確認してから既存の開始手順で続行し、秘密値、伏せられた対象 URL、フローの入力値（欄の種類を問わず全部）は入力し直します。Hybrid は「偵察をやり直す」か「偵察せず通常スキャンで続ける」を選びます。後者では偵察でのみ見つかった URL の未検査分は対象になりません。checkpoint に記録された完了単位は再送せず、送信内容の fingerprint が不完全な単位は安全のため未完了のまま扱います。Agent の再開は `/app` ではなく、`python3 main.py agent <対象URL> --output <元の出力先> --resume` を使います。

![統合画面のポータル](docs/images/app-portal.png)
![統合画面の Scan Setup](docs/images/app-setup.png)
![統合画面の Monitor](docs/images/app-monitor.png)
![統合画面の Findings](docs/images/app-findings.png)
![統合画面の Agent Skills](docs/images/app-agent-skills.png)
![統合画面の Crawl](docs/images/app-crawl.png)
![統合画面の Settings](docs/images/app-settings.png)
![統合画面のコンテキストチャット（Advisor 専用）](docs/images/app-context-chat.png)

過去 scan のライブ Monitor は表示できません。存在しない、削除済み、または現在の Monitor と一致しない scan ID は利用不可として表示します。
認証セッションが切れると明示的な再ログイン案内が表示されます。既存のログイン後の遷移先はポータル (`/`) のため、ログイン後に `/app` を再度開いてください。

## 3. クイックスタート

> 基本はダッシュボードです。`python3 main.py serve --host 127.0.0.1` で起動し、ブラウザから設定・実行するのが標準的な使い方です（[5. ダッシュボード](#5-ダッシュボード)）。以下の CLI 手順は自動化・最短確認用の補助です。

### 通常モード — 最短手順

初回は [本体のインストール](#本体) を済ませ、checkout のルートで実行します。

```bash
python3 main.py scan https://example.com --headless --llm none
```

ダッシュボードから開始する場合:

```bash
python3 main.py serve --host 127.0.0.1 --port 8765
```

ブラウザで `http://localhost:8765/` を開き、「新規スキャン」から設定します。

### Agent モード — 最短手順

```bash
python3 -m pip install -r requirements-agent.txt
export ANTHROPIC_API_KEY="<api-key>"
export WSCAN_BEARER="<target-token>"
python3 main.py agent https://example.com --llm claude --headless \
  --bearer "$WSCAN_BEARER"
```

`agent` は `--bearer`、`-H/--header`、`--header-file` を Agent ブラウザへ適用します。Agent/Hybrid Phase 1 では、対応する browser-use 環境なら CDP `Fetch` で全リクエストを傍受し、各リクエスト URL が明示された target/access スコープのオリジンに属する場合だけ認証ヘッダを付与します。このため、第三者オリジンのサブリソースや外部へのリダイレクト／遷移には認証ヘッダを付与しません。

Agent/Hybrid の browser-use ツールからは、ローカルファイルの読み書き・置換（アップロード・PDF 保存を含む）と外部検索を除外します。ページ遷移・クリック・入力・抽出・完了は引き続き利用できます。ツールの除外を確認できない browser-use 環境では、エラーを記録して Agent の起動を停止します。

通常ツール層で認証ヘッダをオリジン単位にスコープ制御する場合は、既定で CDP `Fetch` のリクエスト段階を傍受します。応答本文はバッファリングしないため、SSE（`text/event-stream`）などのストリーミング応答を維持したまま、許可オリジンにだけヘッダを付与します。Service Worker 経由の通信を確実に傍受できないため、スコープ制御時は Service Worker を無効化します。

通常ツール層（`scan`）の popup は、既定では Playwright の `context.on("page")` で best-effort に傍受します。この安全な既定ではローカル DevTools ポートを開かず、popup の初回リクエストには Bearer/カスタム認証ヘッダが付きません（フェイルクローズ）。page へ傍受を設定した後の2本目以降のリクエストには、許可オリジンの場合だけヘッダが付きます。初回リクエストにも必要な場合だけ `--popup-header-intercept`、`WSCAN_POPUP_HEADER_INTERCEPT=1`（または `true`）、あるいは `browser.popup_header_intercept: true` で明示的に有効化できます。有効化すると Chromium 終了まで無認証の DevTools ポートが loopback に開き、同一ホストの別プロセスから Cookie・セッションを含むブラウザ全体を操作され得るため、共有ホストやサーバ運用では推奨しません。

> ⚠️ **WebSocket 認証の制約**: 認証ヘッダのスコープ制御が有効な間、CDP `Fetch` とフォールバック先の Playwright `context.route()` は WebSocket のアップグレード要求へ認証ヘッダを付与しないため、WebSocket ハンドシェイクには Bearer/カスタム認証ヘッダが付きません。`route_web_socket()` でもハンドシェイクヘッダは変更できません。WS 認証が必要な対象や `websocket` スキャナを使う場合は、`config/wscan.yaml` の `browser.header_scope_enforce: false` または環境変数 `WSCAN_HEADER_SCOPE_ENFORCE=0` を指定してください。これは従来のコンテキスト全体適用へ戻す逃げ道であり、第三者サブリソースにも認証ヘッダが送信されるため、対象専用かつ最小権限のトークンを使用してください。既定値は `true` で、通常のスコープ制御は変わりません。

> ⚠️ **残存リスク**: Agent 層は対応する browser-use / cdp_use では新 target を停止状態で検知し、`Fetch.enable` 後に再開します。イベント購読 API が利用できない場合は各ステップ開始時の未設定 target 検出を継続しますが、新 target の初回リクエストには間に合わず、追加認証ヘッダなしで送信される可能性があります（フェイルクローズ）。初期 target で `Fetch.enable` 自体ができない場合は、探索を停止せず従来の CDP `Network.setExtraHTTPHeaders` 方式へフォールバックします。この方式ではブラウザターゲットの全リクエストにヘッダが適用されるため、第三者サブリソースや1ステップ内の外部リダイレクト／遷移へ送信される可能性が残ります。通常ツール層（`scan`）は CDP `Fetch` と httpx の直接送信先 URL の双方でオリジンを判定します。Service Worker 経由やクロスオリジン iframe（OOPIF）など CDP session の傍受対象外になる経路には認証ヘッダを付与しません（フェイルクローズ）。CDP を利用できない環境では従来の Playwright `route.fetch()` / `route.fulfill()` 方式へ切り替えるため、SSE など終端しないストリーミング応答が途中で切れる可能性があります。さらに route 登録にも失敗した場合だけコンテキスト全体適用へフォールバックします。ただし、既存検査との互換性のため `follow_redirects=True` を使う一部の httpx リクエストは自動追尾を維持しており、許可オリジンへ付けたカスタム認証ヘッダが外部のリダイレクト先へ引き継がれる可能性が残ります。**フォールバック環境、外部リダイレクト、外部リソースを多数含む対象で高権限トークンを使う場合は、影響範囲を絞ったトークンを用意してください。**Agent が申告する Finding は、決定論 Finding と同じ確証を意味しません。HTML レポートの「🤖 Agent発見」バッジと証拠を確認してください。

### Hybrid モード — 最短手順

Hybrid は現在ダッシュボードから開始します。

```bash
python3 -m pip install -r requirements-agent.txt
export ANTHROPIC_API_KEY="<api-key>"
python3 main.py serve --host 127.0.0.1 --port 8765
```

1. `http://localhost:8765/app`（または従来の `/monitor`）を開く。
2. 「基本設定」「検査項目」「認証・Cookie」を設定する。
3. 「ハイブリッド」タブで偵察用 LLM とステップ数を設定する。
4. 「ハイブリッドスキャン開始」を押す。

![ハイブリッド設定タブ](docs/images/dashboard-hybrid.png)

## 4. インストール

### 本体

Python 3.11 以上を推奨します。

```bash
git clone https://github.com/oudontabetai1-lab/Vulix.git
cd Vulix
```

<!-- vulix-install:start -->
```bash
python3 -m pip install -r requirements.txt
python3 -m playwright install chromium
```
<!-- vulix-install:end -->

Linux で OS 依存不足により Chromium が起動しない場合は、apt 系ディストリビューションで `python3 -m playwright install-deps chromium` を実行してください（管理者権限が必要です）。
CI はこの本体導入ブロックをそのまま実行し、CLI の起動と Chromium の起動・終了を確認します。

`vulix` コマンドとして使いたい場合は、パッケージをインストールします。base 依存（`requirements.txt`）も同時に入るため、上の `pip install -r requirements.txt` は省略できます（`python -m vulix` と同等の入口です）。

```bash
python3 -m pip install .     # `vulix <subcommand> ...` が使えるようになる
# ソースを編集しながら使う場合は python3 -m pip install -e .
```

通常インストールにも既定設定・ペイロード・ダッシュボード/レポート HTML を同梱します。設定はインストール先の `config/wscan.yaml`（editable インストールではソース側）を読みます。通常・Agent スキャンとポータルの既定保存先は、起動時の作業ディレクトリ配下 `output/` です。書込み可能なディレクトリで起動してください。CLI の `--output DIR` はスキャン出力先を明示指定できます。

### Optional extras

fresh clone のルートで、必要な機能の extra を指定できます。extras は base 依存に加算され、既存の `requirements-*.txt` と同じ依存・バージョン指定を使います。

| Extra | 機能 | 依存の正本 |
| --- | --- | --- |
| `agent` | Agent / Hybrid（browser-use） | `requirements-agent.txt` |
| `mcp` | MCP による MFA 取得・OOB メールサーバー | `requirements-mcp.txt` |
| `tls` | TLS 設定検査・証明書解析（sslyze / cryptography） | `requirements-tls.txt` |
| `qr` | TOTP の QR 画像読取（OpenCV / NumPy / Pillow） | `requirements-qr.txt` |
| `laya` | 任意の Laya ローカル推論 | `requirements-laya.txt` |

```bash
python3 -m pip install '.[qr,tls]'                # 必要な機能だけ
python3 -m pip install '.[agent,mcp,tls,qr,laya]' # 全 optional Python 依存
# editable の場合: python3 -m pip install -e '.[agent,mcp,tls,qr,laya]'
python3 -m playwright install chromium
```

extras は Python 依存を導入します。ブラウザ実行環境、LLM の認証・接続設定、外部 MCP サーバーと Node.js/uvx、メール受信箱、Laya の重み・推論環境は別途準備してください。導入だけでは optional 機能は有効になりません。Laya は `WSCAN_LAYA` で有効化する既定 OFF の機能で、モデル取得と PyTorch による容量・実行資源が必要です。`tls` は既存の cryptography 版を変更する場合があります。`qr` の headless OpenCV と他の OpenCV distribution は併用しないでください。既存の `pip install -r requirements-*.txt` も引き続き使えます。

### Agent / Hybrid の追加依存

```bash
python3 -m pip install -r requirements-agent.txt
```

`browser-use` と、Claude/OpenAI/OpenAI 互換/Ollama のいずれかを準備します。ダッシュボードの Agent/Hybrid タブで選択できるプロバイダーは Claude、OpenAI、Ollama です。CLI の `agent` は `openai_compatible` も選択できます。

### MCP / OOB メール

MFA コード取得や blind XSS/SSRF・メールヘッダ注入の OOB 確証を使う場合:

```bash
python3 -m pip install -r requirements-mcp.txt
```

`serve` では、`auth` に書いた認証情報を使うのは、`scan.target_urls` / `scan.access_urls` / `auth.login_url` が指す送り先への検査だけです。環境変数の LLM API キーは、設定ファイルか環境変数が指す base URL にだけ付けます。MFA メールのアカウントは Settings 画面でも保存・接続テストできます（受け取ったコードは検査で指定したログイン先へ入力されます。パスワードは `output/wscan_settings.json` に平文、0600 で保存します）。LLM 接続・モデル・10 役割・予算は `/app` の Settings にある「LLM」画面から編集でき、API キーと追加ヘッダ値は `output/wscan_settings.json` に暗号化せず平文・0600（POSIX）で保存します。保存した接続は通常・Hybrid・Agent 検査および `/api/v1/settings/llm/test`・`/models`・`/connections/{id}/{test|models|infer}`（要求の `llm_connection` または既定解決）で宛先検査（IP 分類・`allow_private`・proxy 併用拒否）を経て使用されます。10 役割（`planner` / `payload` / `adaptive` / `triage` / `report` / `page_analysis` / `passive_alert` / `manual_question` / `agent` / `recon`）の割当・モデル・`disabled_roles`・役割パラメータ（`temperature` / `max_output` / `reasoning_effort`）・切り替え先は `POST /api/v1/settings/llm/roles` で保存でき、モデル一覧・状態・7 能力は `output/wscan_llm_cache.json`（0600・秘密なし・原子的更新）へキャッシュします（役割・モデル・能力は `/app` の Settings の「LLM」画面で管理できます。`infer` は明示実行時のみ固定文・最大出力 8 以下・検査データなしで動作します）。秘密は認証欄か、名前で秘密と分かるヘッダに入れてください（非機微名の短いヘッダ値は成果物 JSON を壊さないよう伏せ対象から除外されます）。公開ホスト名の接続時差し替え（DNS リバインド）は送信境界の都度解決でも完全には防ぎ切れず、環境 proxy は運用者の信頼された設定として扱います。保存した接続の SDK には保存した認証とヘッダだけを渡し、環境変数・認証プロファイル・WIF（トークン交換）から認証を探させません。`llm_connection` で設定ファイルの OpenAI 互換接続を選んだ場合は、その接続の `api_key_env` のキーだけを付けます（未指定なら環境のキーは付けず、中身の無い値 `no-api-key` で送ります。値の無い `api_key_env` は送りません。公式の `openai` は `OPENAI_API_KEY`、claude / gemini は各 provider の環境変数のキーです）。定期スキャンには `llm_connection` を指定できません。 Scan Setup は画面で役割に接続を割り当てて保存している場合に保存設定を初期選択します。接続・上限・モデル・パラメータ・予備の接続・無効にした役割・上限到達時の動作だけの保存や、設定ファイルだけの指定では、従来の画面のプロバイダー指定を使います。取得失敗時も画面指定を保ち、保存設定への切り替えを無効にして警告を表示します。接続選択時も検査対象用の認証ヘッダと TLS 設定は対象にだけ適用し、LLM 接続には保存したヘッダと TLS 設定を使います。

TOTP はネイティブ生成を利用でき、従来の `mcp-totp-authenticator` も互換経路として残っています。メール MFA は `mcp-email-server` を使います。OOB メールの設定（環境変数またはダッシュボード Settings 画面からの設定・接続テスト）と受信ボックスは [OOB メール設定](docs/oob_email_ja.md) を参照してください。API キー、TOTP シークレット、メールパスワードはリポジトリや YAML に保存しないでください。

## 5. ダッシュボード

```bash
python3 main.py serve --host 127.0.0.1 --port 8765
```

- **統合ダッシュボード (`/app`)**: `python3 main.py serve --host 127.0.0.1` 実行時に既定で起動・表示される標準ダッシュボードです。公式ロゴ（`vulix-logo-mark.png`）を配した左ナビゲーションレイルと上部ヘッダー（現在タイトル・接続バッジ）を備え、ポータル、スキャン履歴、監査ログ、Scan Setup、Monitor、Findings、Crawl、Traffic、Agent Skills、Settings のすべての機能を1つの画面で完結して利用できます。`main.py scan` および `main.py agent` コマンドでダッシュボードを起動する場合も `/app` シェルのライブ Monitor 画面（`/app#/monitor?scan=<scan_id>`）へ直接ディープリンクして表示・ブラウザオープンします（`--no-monitor` 指定時および `batch` モード実行時はダッシュボードの起動・ブラウザオープンは行われません）。これは通常の Web 運用および `serve` によるダッシュボード操作面（UI シェル）であり、自律探索を行う Agent / Hybrid エンジン内部の自律動作そのものとは区別されます。Traffic 画面（`/app#/traffic`）はスキャン中に記録された HTTP トラフィックの読み取り専用閲覧を提供し、100 件単位のページ送り・総件数と表示範囲の表示・全件の伏せ字済み URL／メソッド／本文先頭プレビュー（256 字まで）の検索に対応します（リプレイ・ミューテーション・プロキシ連携は未提供のため無効表示）。履歴の「差分」はフォーカス管理付きダイアログで 0 件・失敗を含めて表示し、監査ログ（`/app#/audit`）はサーバー側許可リストで伏せ字済みの安全な詳細のみを表示します。Findings では絞り込みから外れた選択項目に「絞り込みの対象外」を明示し、一覧・詳細・URL を同期します。
- **3ペイン Monitor**: 統合画面内の Monitor は巡回マップ・ブラウザ画面・ログ/Findings の3ペイン構成で、境界セパレータのドラッグ操作およびキーボード（矢印キー）によるリサイズ、折りたたみ・最大化、3種のレイアウトプリセット（標準・ブラウザ優先・ログ優先）、localStorage へのレイアウト保持、狭小画面での縦積み表示に対応します。
- **Scan Setup と事前診断パネル (Readiness Panel)**: 5つの設定タブ（クロール・スコープ、検査項目・ペイロード、認証・ネットワーク、AI・自律探索、高度な設定・フロー）に加え、スキャン開始前に準備状況（DNS、HTTP 到達性、Proxy、TLS、Chromium、出力先、認証、WebSocket、スキャナ前提条件）を診断する事前サマリーパネル（Setup readiness panel）を備え、非合格項目の確認や設定変更時の再診断に対応します。
- **危険な設定の確認と認証情報の送り先**: 設定ファイルより危険な側へ変える検査や保存は、画面が確認してから送ります（API は受け付けて警告します）。サーバーに置いた認証情報は、設定ファイルが指す送り先への検査にだけ使い、使わなかった場合は理由を表示します。詳しくは[危険な設定の確認](docs/dashboard_usage_ja.md#危険な設定の確認)と[サーバーの認証情報を使う条件](docs/dashboard_usage_ja.md#サーバーの認証情報を使う条件)を参照してください。
- **設定の初期値と出所**: `/app` の Scan Setup は `config/wscan.yaml` の値を初期値にし、各欄に出所（画面 / preset / 設定ファイル / 環境変数 / 既定）を表示します。画面の変更はその検査だけに適用します。秘密の値は画面へ返さず、設定ファイルの除外は画面から外せません。詳しくは[画面の初期値と値の出所](docs/dashboard_usage_ja.md#画面の初期値と値の出所)を、以前の版から結果が変わる場合は[こちら](docs/dashboard_usage_ja.md#以前の版から結果が変わる場合)を参照してください。
- **Crawl <-> Findings 相互連携**: Crawl グラフ上のノード詳細から該当 URL の Finding 一覧（件数表示、未読込時は「unknown」）へ遷移でき、Findings 詳細からは Crawl グラフ上の該当ノード（未検出時は「クロールグラフ未検出」）へ直接リンクできます。
- **Server Portal (`/`)**: 従来のスキャン履歴、現在の実行、保存済みレポート、定期スキャン、監査ログ、通知設定を扱う画面です。新ダッシュボードへのリンクを備えており、後方互換として引き続き利用可能です。スキャン一覧や定期スキャン等の対象 URL は表示時に資格情報（query/fragment/matrix/cookieless session）を伏せ、HTTP(S) として解釈できない値や曖昧な入力は中立のプレースホルダ（`（URL非表示）`）で安全に表示します（表示時のみ。保存済みの設定やスキャン入力は変更しません）。
- **ライブモニター (`/monitor`)**: 従来の独立した設定画面兼ライブモニターです。新ダッシュボードへのリンクを備えており、後方互換として引き続き利用可能です（旧画面でしかできない操作と、旧画面を外す条件は [UI アーキテクチャ](docs/ui_architecture_ja.md)を参照）。スキャン対象 URL は表示時に資格情報を伏せ、監査ログの任意詳細は一律で非表示（（詳細非表示））として安全に秘匿表示します。HTTP(S) として解釈できない値や曖昧な入力は中立のプレースホルダで安全に表示します。検出件数を確定できない履歴は「未取得」と表示し、0 件（検出なし）とは区別します。
- `--auth-token` または `WSCAN_AUTH_TOKEN` を設定すると、Web UI はログインを要求し、API は `Authorization: Bearer <token>` を要求します。
- 認証トークンが無い場合は、IP アドレス・`localhost`・許可したホスト名以外の `Host` での接続を、画面・API・WebSocket を含むすべての経路で拒否します（403）。社内の名前などで開くには、トークンを設定するか、`monitor.allowed_ws_origins` / `WSCAN_ALLOWED_WS_ORIGINS` にその Origin を指定してください。詳細は[接続先の名前の確認](docs/server_deployment_ja.md#接続先の名前の確認トークン未設定時)を参照してください。
- 画面や API から指定できるファイルパスは、書き込みは `output/` の中、読み込みは `output/`（アップロード先を含む）の中に限ります。それ以外はアップロードするか、CLI / 設定ファイルで指定してください。詳細は[指定できるパス](docs/server_deployment_ja.md#画面api-から指定できるパス)を参照してください。
- ダッシュボードの WebSocket（`/ws`）は、アクセスしたホスト・ポートと同じ `Origin` だけを受け付けます（認証に追加する確認で、認証無効時も適用）。`Host` を書き換えるリバースプロキシ配下などでは `monitor.allowed_ws_origins` / `WSCAN_ALLOWED_WS_ORIGINS` に公開 URL の Origin を指定してください。詳細は[サーバー公開ガイド](docs/server_deployment_ja.md#4-リバースプロキシ--https)を参照してください。
- 状態を変える HTTP 要求（POST / PUT / PATCH / DELETE）も同じ基準で別オリジンを拒否します（403）。JSON API は `Content-Type: application/json` が必要です（415）。
- `header_refresh_cmd` はシェルでコマンドを実行するため、`serve` では要求（REST / WebSocket）から受け付けません。`scan --header-refresh-cmd` で使ってください。
- `0.0.0.0` はイントラネットから到達できる既定値です。ローカル限定なら `--host 127.0.0.1` を指定してください。

### 通常設定

| タブ | 主な内容 |
| --- | --- |
| 基本設定 | Depth、Timeout、Max Forms、並列数、ペイロード上限、遅延、遷移リトライ、プロキシ、TLS、Headless |
| 検査項目 | 実行する決定論スキャナ |
| 認証・Cookie | Cookie、自動ログイン、低権限 Cookie、ネイティブ TOTP、Bearer/カスタムヘッダ、複数アカウント |
| LLM設定 | provider、モデル、互換ベース URL、役割別モデル |
| 機能フラグ | Planner、AI 分析、WAF、学習、community / 適応 / 文脈適応 / 変異ペイロード、フォームトークンの追随、途中保存、再ログイン、SARIF、sitemap、SPA、巡回レビューなど |
| スコープ・除外 | 攻撃対象、アクセスのみ許可、除外 URL、除外フィールド |
| 手動巡回 | 可視ブラウザ、遠隔ブラウザ、URL リストから巡回シードを作成 |
| 攻撃フロー | navigate / fill / click / wait 等の複数手順 |

「スキャン開始」は通常モードです。`planner.interactive=true` または画面の攻撃プラン確認を有効にした場合、巡回後にフィールド、チェック、カスタムペイロードを確認してから攻撃へ進みます（確認待ちは 600 秒で打ち切り、未編集のプランのまま続行します。確認画面の「⏹ スキャンを中断」で、確認待ちのまま中断できます。SQL インジェクションでログインを突破した後の再巡回で新しいページが見つかると、攻撃の途中でもう一度確認が出ます。その確認画面には、ログイン後に見つかったページの追加プランであることを表示します）。無効（既定）のときはダッシュボード起動でも待たず、プラン件数をログに出して自動で攻撃を開始します。

確認画面の Skip（端末の編集では `s` または検査項目の `none`）を付けた欄には、どの検査の段からも攻撃の値を送りません。フォームのほかの欄を検査するときは、その欄に普通の値が入ります。ヘッダや Cookie のように応答を読むだけのページ単位の検査は止まりません。値を書き込むページ単位の検査（`mass_assignment`、`prototype_pollution` のサーバー側、`graphql`、`race_condition`、`request_smuggling`、`privesc` のフォーム送信）は、API 操作やフォームの欄をすべて飛ばすと、その送り先へは送りません。一部だけ飛ばした場合は送り、飛ばした欄には普通の値が入ります。飛ばした欄は検査済みにせず、件数と欄名をコンソールとレポートの到達性カバレッジに出します。指定は checkpoint に保存され、`--resume` では確認画面を出さなくても引き続き飛ばします。保存した指定が変わるのは確認画面で操作したときだけで、今の画面と照合した結果では書き換わりません。飛んでいる行を確認画面で戻すと検査します。下記の「1 つに決まらない」理由で飛んでいた行を戻した場合は、元の指定を残したままその行だけを検査し、指定したフォームが元の形で現れれば引き続き飛ばします。登録した秘密の値が送り先や欄名に含まれ、伏せて保存した指定は、値だけが違う別の欄と見分けられないため、戻しても飛ばしたままにします。フォームの送り先が伏せた部分を含む指定は、送り先や中身から相手を推測せず、同じページ・同じ method・同じ欄名のフォームをすべて飛ばします。`--resume` で読み込んだ指定は、伏せた部分を任意の値とみなして照合するため、指定より広く飛ぶことがあります（URL では `/` `?` `#` `&` をまたぎません。理由は「1 つに決まらない」として出します）。このため、区切りを URL encode せず含む秘密の値が URL に入り、再開時にその値の登録が無い指定だけは当たりません。フォームは並び順ではなく、送り先（クエリを含む）・欄名・hidden の値・ボタンの文言で見分けます（hidden の値は要約だけを持ち、token 欄と秘密らしい名前の欄の値は使いません）。見分けられないフォームや、指定したときから変わって 1 つに決まらないフォームは、該当しうるものをすべて飛ばし、理由をコンソールとレポートに出します。送り先だけが一致して指定時の中身がページのどこにも無いときは、path やクエリの値の数字だけが違う送り先（`/items/0/delete` と `/items/1/delete`、`/delete?i=0` と `/delete?i=1`。scheme・ホスト・ポート・クエリの項目名と順は同じもの）も飛ばします。欄名か method が変わったフォームと、送り先も中身も同じに見える別のフォームは区別できません。巡回前に行うログインフォームの検査と Agent の偵察は、確認画面より前に実行されます。

「検査項目」タブでは、機能マニフェストから動的に読み込まれた決定論スキャナを選択できます。既定の有効項目は、状態を変える検査・検査用データを残す検査・前提不足・opt-in 検査を除いた 27 項目です（一覧は「対応チェック種別」参照。注入検査はフォーム送信を伴い、除外された検査と理由はレポートの coverage に表示されます）。Normal および Hybrid モードで利用でき、Agent モードでは非対応スキャナが自動的に淡色表示（無効化）されます。マニフェスト未取得時は安全な Unavailable 状態となり、推測で検査を有効化しません。機能マニフェストが未取得・ロード中・利用不可の状態では、誤った部分検査の開始を防ぐため Normal および Hybrid スキャンの送信は行われません。

「検査項目」タブ下部の **Carrier Coverage Matrix** を開くと、通常モード / Hybrid の決定論スキャナ全体について、scanner × carrier の宣言上の対応と未実装セルを確認できます。各セルにマウスを重ねると value kind・transport・非対応理由を表示します。`s` は宣言上の対応（E2E 未接続）、`P` は実装予定、`U` は非対応、`?` は未分類です。選択した検査項目や実行済みの検査を示す表ではなく、Agent の探索範囲も含みません。

![入力経路ごとの宣言上の対応表](docs/images/dashboard-carrier-coverage.png)

認証タブの TOTP は `otpauth://` URI、Base32 シークレット、QR 画像からサーバー内でローカル生成します。Bearer トークンまたは1行1件のカスタムヘッダは、通常ツール層（`scan`）の crawl と全 HTTP リクエストに加え、Agent モードと Hybrid Phase 1 の Agent 偵察にも適用されます。明示した `Authorization` ヘッダは Bearer 欄より優先されます。TOTP URI/シークレットと Bearer は設定 export やブラウザ保存へ含めません。任意コマンドを実行する `header_refresh_cmd` はサーバー配備時の RCE 面になるため、ダッシュボードには公開していません。

サーバー配備時は、TLS 証明書/秘密鍵/PFX/CA、カスタムペイロード、手動巡回 JSON をブラウザからアップロードできます。保存先は `output/uploads/`、上限は1ファイル 8MBです。拡張子は用途別に制限されます。サーバー側パスの手入力は `output/` の中に限ります。出力ディレクトリと手動巡回の保存先はアップロード対象ではないため、リモート運用では空欄（自動）を推奨します。

### Agent タブ

Agent は LLM がページを観察し、操作、ペイロード選択、結果判断を行います。プロバイダー、モデル、最大ステップ数、検査種別、ログイン情報を設定して「Agent Browser スキャン開始」を押します。通常モードの決定論判定とは品質基準が異なり、独自性を優先します。

### Hybrid タブ

偵察用 LLM、モデル、Ollama URL、最大ステップ数を設定します。認証情報と検査項目は通常設定のタブから引き継ぎます。Phase 1 の URL と Agent Finding を Phase 2 に渡し、通常スキャンの Finding と一緒に最終レポートへ出します。

![通常・Agent・Hybrid を切り替える設定画面](docs/images/dashboard-hybrid.png)

### 実行中・結果

実行中は Crawl / Plan / Attack / Report のフェーズ、巡回マップ、ブラウザ画面、チェック進捗、現在の URL/Field/Check/Payload、Findings、Request/Response、Event Log を確認できます。一時停止、再開、フィールド/ページのスキップ、中断、手動ペイロード実行も利用できます。中断すると終端状態は「中断」と表示され、通常完了とは区別されます。その時点までに得られた Finding の部分レポートは保存されます。

Findings 件数は確証（再現済み）と未確証（hypothesis）を分けて表示し、未確証があるときはヘッダーに `確証件数 (N hyp)` と出します。Findings パネルでは確証状態でも絞り込めます。0 件のときは、中断による部分結果か、未検査の対象・入力が残っているかを併記します。正常完了時の進捗率は 100% です。

完了・中断後は結果画面を保持します。次のスキャンは「＋ 新規スキャン」から設定できます。

![中断したスキャンの終端状態](docs/images/dashboard-aborted.png)

詳しい画面操作は [ダッシュボード利用ガイド](docs/dashboard_usage_ja.md) を参照してください。

## 6. CLI リファレンス

現在のサブコマンドは次の 10 個です。

```text
scan agent triage serve setup batch record manual-crawl import-payloads capability-matrix
```

Vulix ブランドの別名として `explore`（=`scan`）と `replay`（=`scan`、記録フロー/HAR 再生向け）も使えます。`explore` は `python -m vulix` / `vulix` 入口で、`replay` は `main.py` / `python -m vulix` / `vulix` のいずれでも利用できます。

正確なローカル既定値は `config/wscan.yaml` の影響を受けます。実行環境では次も確認してください。

```bash
python3 main.py --help
python3 main.py scan --help
```

### `checks` / `check` — チェック情報

`python3 main.py checks [--lang ja|en]` はカタログのチェック一覧と宣言された入力経路を表示します。`python3 main.py check CHECK_ID [--lang ja|en]` は説明、制約、前提条件、carrier、参考資料を表示します。これらはメタデータ参照用でありスキャンを実行しません。静的な capability 宣言は実行カバレッジや検出保証を意味しません。カタログから生成する詳細ページは[日本語](docs/checks_ja.md)と[英語](docs/checks_en.md)を参照してください。

生成済みページの整合性は `python3 scripts/check_reference_docs.py --check` で確認できます。通常のテストスイートでもこの同期チェックを実行します。

### `scan` — 通常スキャン

```bash
python3 main.py scan URL [URL ...] [options]
```

`--preflight` はスキャン前に DNS、HTTP/proxy、TLS、Playwright Chromium、出力先、認証設定、WebSocket ライブ通信チャネルおよび宣言済み scanner 前提を確認し、結果を `preflight.json` に保存します。重大な準備失敗があればスキャンを開始せず終了コード 1 を返します。`--preflight-only` は同じ結果を保存してスキャンを行いません。HTTP 確認には対象への GET を使い、スキャン用ペイロードは送信しません。設定済み proxy の認証情報は proxy 接続時だけ使い、結果には含めません。

認証準備確認（`authentication`）では、ログインURL・アカウント・セレクタの設定時に、設定の完全性（ログインURLの指定とスコープ内検証、アカウントの存在、必須フィールドの入力）およびログイン画面への GET 到達性を非破壊で確認します（資格情報の送信は行わず、実際のログイン成否は事前診断では検証しないため、ステータスは `warning`（`login_not_verified`）となります。実際のログインはスキャン開始時に検証されます。パスワードなどの秘密値は結果・ログへ一切含めません。認証設定がない場合は `not_applicable` となります）。

ライブ通信チャネル（`websocket`）では、ダッシュボード monitor によるリアルタイム進捗配信が利用可能かを判定します（monitor 有効時は `pass`、`--no-monitor` やバッチモード時は `not_applicable` として正直に報告します）。

保存済みの結果は認証済み read-only API `GET /api/v1/scans/{scan_id}/preflight`、およびダッシュボード設定画面の「⚡ スキャン準備チェック」（`POST /api/v1/preflight`）から取得できます。

`URL` は複数指定できる（`scan https://a https://b https://c`）。先頭がクロール起点、
2 つ目以降は追加攻撃スコープ（`--target-url` と同義）となり、**1 回のスキャン＝同一
ログインセッション**で全対象を巡回・攻撃する（ログインが共通のサブドメイン群などに便利）。
ダッシュボードでは「検査対象URL（攻撃あり）」欄に 1 行 1 URL で列挙する。
ログインが別々のサイトを個別（並列）にスキャンするなら [`batch`](#batch--複数ターゲット) を使う。

基本・LLM:

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `URL` | 必須 | 検査対象 URL（複数指定可。先頭がクロール起点、以降は追加攻撃スコープ） |
| `-p, --payloads FILE` | `output.payloads_file` / なし | カスタムペイロード YAML |
| `--checks CHECK...` | `SCANNERS` 由来の既定 27 項目 | 実行するチェック（状態を変える検査・検査用データを残す検査・前提不足・opt-in 検査は既定から除外され、除外理由が coverage へ記録される。注入検査はフォーム送信を伴う。短縮したい場合は `--checks sqli xss os` または `--fast`）。選択肢は「対応チェック種別」参照 |
| `--all-checks` | 無効 | 登録済みの全 scanner を実行（`--checks` を上書き）。状態変更・永続書き込み・opt-in 検査も含めて全検査を実行する |
| `-d, --depth N` | `2` | クロール深度 |
| `--headless` | `browser.headless` (`false`) | ブラウザ非表示 |
| `--no-monitor` | monitor 有効 | ライブモニターを無効化（HTML レポートの自動表示も抑止。有効時は `/app#/monitor?scan=<scan_id>` を自動表示） |
| `--llm PROVIDER` | `ollama` | `ollama/claude/openai/openai_compatible/gemini/none` |
| `--ollama-model MODEL` | `llama3` | Ollama モデル |
| `--openai-model MODEL` | `gpt-4o-mini` | OpenAI / OpenAI 互換モデル |
| `--llm-base-url URL` | 空 | OpenAI 互換 API のベース URL |
| `--gemini-model MODEL` | `gemini-2.0-flash` | Gemini モデル |
| `--claude-model MODEL` | `claude-haiku-4-5-20251001` | Claude モデル |
| `--planner-model MODEL` | provider モデル | 計画用モデル上書き |
| `--payload-model MODEL` | provider モデル | ペイロード生成用モデル上書き |
| `--adaptive-model MODEL` | provider モデル | 適応ペイロード用モデル上書き |
| `--triage-model MODEL` | provider モデル | トリアージ用モデル上書き |
| `--report-model MODEL` | provider モデル | 分析・修正提案用モデル上書き |
| `-o, --output DIR` | `output/<timestamp>/` | 証跡・レポート出力先 |
| `--port PORT` | `8765` | モニターポート |
| `--timeout SECS` | `30` | HTTP/ページ読み込みのタイムアウト（**LLM ではない**） |
| `--llm-timeout SECS` | config `llm.timeout_seconds`（`30`） | LLM 1回（one-shot: baseline/adaptive本体/report/triage）の応答上限。正の有限値のみ |
| `--llm-stream-timeout SECS` | config `llm.stream_timeout_seconds`（`90`） | LLM streaming（planner・適応ペイロード変異）の1回応答上限。正の有限値のみ |
| `--llm-send-policy POLICY` | config `llm.send_policy`（`local_only`） | LLM 送信ポリシー（`disabled` / `local_only` / `external_explicit`） |
| `--allow-external-llm` | `false` | 外部 LLM（Claude/OpenAI/Gemini/外部互換）への送信を明示許可 |
| `--allowed-llm-endpoints URL...` | 空 | 送信を許可する LLM エンドポイント URL/オリジン一覧 |
| `--max-forms N` | `50` | 1ページの最大フォーム数 |
| `--flows FILE...` | なし | `record` で保存したフロー JSON を、その `navigate` 先が一致したクロール済みページの攻撃直前に再生（カート投入等のページ単位前提操作）。複数指定可。サイト全体の認証は `--cookie`/自動ログインを使う |

運用者が送信ポリシーを固定するときは、環境変数 `WSCAN_LLM_SEND_POLICY`（`disabled` / `local_only` / `external_explicit`）を使います。CLI の引数、画面、API、設定ファイルより優先し、通常・Agent・Hybrid・triage・batch・定期実行・接続テスト・フォールバックのすべてに効きます。不正な値は `disabled` と同じ扱いで、起動時に警告します。`serve` では、設定ファイルの `llm.send_policy: disabled` と空でない `llm.allowed_endpoints` も、検査の要求から緩められません。

既存設定で通常スキャン等から外部 LLM を使う場合は、`llm.send_policy: external_explicit` と `llm.allow_external_llm: true` を明示してください（未設定時は `local_only`）。`allow_external_llm` は真偽値の `true` だけを有効とみなし（`"false"` などの文字列は無効）、`allowed_endpoints` に不正な型を指定した場合は全送信先を止めます。外部 LLM が止まった場合は、理由がコンソール警告とレポートの observability（`llm_policy_blocked:external_blocked_local_only` など）に記録されます。Agent/Hybrid は browser-use のメッセージ（テキスト／画像 part）を構造を保ったまま走査し、各テキストの機密を伏せてから送ります。外部 provider は上記の明示許可（`external_explicit` + `allow_external_llm`）があるときだけ送信され、許可が無ければ実行が停止します。スクリーンショット等の画像 part は伏せられないため、外部 provider へは明示許可に加えて vision が有効（`agent_vision` が `off` でない）のときだけ送られ、vision 無効時は画像を含む呼び出しを止めます。未知の part 型や判断不能な内容を含む呼び出しはその 1 回だけ止め、理由（`llm_input_blocked:<理由>`）をカバレッジの欠落として記録します。

スコープ・認証・通信:

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `-e, --exclude PARAM...` | `[]` | 除外フィールド名 |
| `--exclude-file FILE` | なし | 除外フィールドを1行1件で読む |
| `--exclude-urls-file FILE` | なし | 除外 URL/プレフィックスを1行1件で読む |
| `--target-url URL_OR_PREFIX` | なし | 巡回・攻撃対象を追加。複数指定可 |
| `--target-urls-file FILE` | なし | 追加攻撃対象をファイルで指定 |
| `--access-url URL_OR_PREFIX` | なし | 到達は許可するが攻撃しない範囲。複数指定可 |
| `--access-urls-file FILE` | なし | アクセスのみ許可する範囲をファイルで指定 |
| `--cookie COOKIES` | 空 | `name=value; ...` 形式の Cookie |
| `--cookie-file FILE` | 空 | ブラウザエクスポート形式の Cookie JSON |
| `--low-priv-cookies COOKIES` | 空 | 垂直権限昇格検査用の低権限 Cookie |
| `--low-priv-cookie-file FILE` | 空 | 低権限 Cookie JSON |
| `-H, --header "Name: Value"` | `[]` | 全リクエストに追加。複数指定可 |
| `--header-file FILE` | 空 | JSON/YAML/1行1ヘッダ形式 |
| `--header-refresh-cmd CMD` | 空 | stdout からヘッダを更新するコマンド |
| `--header-refresh-interval SECONDS` | `0` | ヘッダ更新間隔。0 は無効 |
| `--bearer TOKEN` | 空 | `Authorization: Bearer TOKEN` を全リクエストへ付与 |
| `--auth-user USER` / `--auth-pass PASS` | config / 空 | ログインフォーム用資格情報 |
| `--login-url URL` | 空 | 自動ログイン URL |
| `--login-user-field NAME` | `username` | ユーザー名入力欄 |
| `--login-pass-field NAME` | `password` | パスワード入力欄 |
| `--login-success TEXT` | 空 | 成功確認用の URL/ページ内文字列 |
| `--mfa-type totp\|email` | 未指定 | ネイティブ TOTP または外部 MCP で MFA コード取得 |
| `--mfa-field NAME` | 空（実行時既定 `otp`） | MFA 入力欄の name/id。見つからなければ自動検出 |
| `--mfa-selector CSS` | 空 | OTP 欄の完全 CSS selector（最優先）。曖昧・非表示なら入力しない |
| `--mfa-totp-uri URI` | 空 | `otpauth://totp/...` からネイティブ TOTP を生成 |
| `--mfa-totp-secret BASE32` | 空 | 生 Base32 シークレットからネイティブ TOTP を生成 |
| `--mfa-totp-qr FILE` | 空 | QR 画像からネイティブ TOTP を生成（`qr` extra が必要） |
| `--mfa-totp-digits N` | `6` | 生 Base32 / QR 用の TOTP 桁数 |
| `--mfa-totp-period SEC` | `30` | 生 Base32 / QR 用の TOTP 周期秒 |
| `--mfa-totp-algorithm ALG` | `SHA1` | 生 Base32 / QR 用のハッシュ（SHA1/SHA256/SHA512） |
| `--mfa-email-account EMAIL` | 空 | 登録済み `account_name` |
| `--mfa-email-address EMAIL` | 空 | 動的 IMAP のメールアドレス |
| `--mfa-email-imap-host HOST` | 空 | 動的 IMAP の受信ホスト |
| `--mfa-email-imap-port PORT` | 空（実行時既定 `993`） | IMAP ポート |
| `--mfa-email-imap-user USER` | 空（実行時はアドレス） | IMAP ユーザー |
| `--mfa-email-imap-password PASS` | 空 | IMAP パスワード。環境変数推奨 |
| `--mfa-email-imap-ssl true\|false` | 未指定（実行時 `true`） | IMAP SSL |
| `--include-registration` | 登録フォームを除外 | 登録/サインアップも検査 |
| `--allow-state-changing-probes` | 無効 | 状態変更し得る権限昇格・SPAプローブを許可（ダッシュボードの機能フラグ「状態変更プローブ許可」） |
| `--state-profile unrestricted\|controlled-write\|read-only` | `unrestricted` | 注入フォームの送信方針。既定は従来どおり全送信 |
| `--accounts USER:PASS,...` | 空 | 複数アカウント権限昇格検査 |
| `--accounts-file FILE` | 空 | `accounts:` 配列を持つ YAML |
| `--auto-register` | 無効 | テストアカウント自動登録 |
| `--auto-register-count N` | `2` | 自動登録数 |
| `--proxy URL` | 空 | 通常/Agent Browser と httpx の HTTP プロキシ。認証付きは `http://user:pass@host:port`（[認証は Basic だけ](#認証付きプロキシ)） |
| `--tls-client-cert FILE` / `--tls-client-key FILE` | 空 | mTLS 用 PEM 証明書/秘密鍵 |
| `--tls-client-pfx FILE` | 空 | Playwright 用 PFX/PKCS#12 |
| `--tls-client-cert-password TEXT` | 空 | 証明書/PFX パスフレーズ |
| `--tls-ca-cert FILE` | 空 | httpx の CA バンドル |
| `--tls-verify` | `false` | httpx のサーバ証明書検証を有効化 |

> **実行時リダイレクトのスコープ検証と除外優先**
> HTTP クライアント経由のリダイレクト（Location ヘッダによる追従）は、送信直前の各 hop ごとに宛先がターゲット・アクセス・ログイン等の許可スコープ内にあるかを実行時に厳格に検証し、スコープ外宛先への通信流出を自動遮断します。また、`exclude_urls`（`--exclude-urls-file`）による除外設定は `allow_external` や許可スコープよりも常に優先され、除外対象へのリダイレクトは安全側に倒して即座にブロックされます。
>
> **クエリ形式の除外指定の制限**: 既存の `is_url_excluded` 仕様では、`/` で始まるパス形式の除外パターンは URL のパスだけで比較し、クエリ文字列は比較に使いません。そのため `/i?action=logout` のようなパス形式のクエリ付き指定は除外として一致せず、効きません。パス部分だけの `/i` を指定するか、クエリを含む完全 URL 形式で指定してください。また、明示ポートを省いた正規形 URL と `:80` 明示指定のように表記が異なる完全 URL は一致しないことがあります。クエリを含む完全 URL 形式はクエリパラメータの順序にも依存し、`?x=1&action=logout` のように順序が異なると一致しません。
>
> **Sasori Browser Crawler の制御プロキシ制限**: HTTP（および遮断対象の CONNECT / HTTPS）はローカル制御プロキシを経由して判定・遮断されますが、WebRTC の STUN/TURN が使う UDP は HTTP プロキシを通らないため制御プロキシでは止められません。固定コミットの Sasori（`browser.ts`）は Chromium の追加フラグを設定しないため、Sasori 側の設定でも WebRTC UDP を無効化できません。WebRTC を禁止する場合は Chromium のポリシー/起動フラグやネットワーク境界側で別途制限してください。また、制御プロキシは `HEAD` 応答の本文を転送しないため、上流の `Content-Length` を削除して `Content-Length: 0` に書き換えます（本来のリソースサイズはブラウザへ伝わりません）。判定に迷う形のパス（エンコードされた区切り文字、`;`、`..` など）は制御プロキシで fail-closed に遮断します。
>
> 通常スキャンでは、内蔵ブラウザ（Playwright）の遷移・ポップアップ・iframe・フォーム送信・fetch/XHR も同じ判定を送信前に通り、スコープ外宛先は送られずに止まります。ただしブラウザが内部で追うリダイレクト（30x）の転送先は判定できません（HTTP クライアント側は各 hop を判定します）。CDN などスコープ外の静的資産（script・CSS・画像・フォント等）の GET は受動的な読み込みとして通します（除外設定に一致するものは止めます）。ログイン処理中は、ログインしているブラウザだけ判定を止めます（SSO の認証サーバーへの遷移を壊さないため）。止めた宛先は理由・送信元の操作・送信元（httpx/Playwright）とともに `scope_blocks.jsonl` とレポートの観測性セクション（`scope_guard_blocked`）に残ります。

検査制御・出力:

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `--ctf` | `false` | SSTI を追加し待機を短縮 |
| `--ctf-flag-format REGEX` | 自動検出 | Flag 正規表現 |
| `--no-planner` | planner 有効 | AI 攻撃計画を無効化 |
| `--interactive-plan` | `false` | 攻撃前に計画を編集 |
| `--no-open-report` | 自動表示有効 | 完了時の HTML 自動表示を無効化 |
| `--open-report` | 自動表示（`--no-monitor` 時は抑止） | `--no-monitor` でも HTML レポートを強制的に開く |
| `--learning-file FILE` | `<state>/payload_learning.json` | 学習データファイル（`<state>` は下記） |
| `--dom-xss` | `false` | `--checks` で検査項目を明示的に絞ったとき `dom_xss` を追加する互換フラグ（既定の 27 項目には `dom_xss` が含まれるため、既定スキャンでは指定不要。外したいときは `--checks` で明示指定） |
| `--no-ai-analysis` | 有効 | スキャン後 AI 分析を無効化 |
| `--no-waf-detection` | 有効 | WAF 検出を無効化 |
| `--no-payload-learning` | 有効 | 成功率学習を無効化 |
| `--community-payloads / --no-community-payloads` | `true` | 生成済み公開ペイロードを使用/不使用 |
| `--no-adaptive-payloads` | adaptive 有効 | LLM 適応ラウンドを無効化 |
| `--no-sitemap-crawl` | 有効 | sitemap/robots シードを無効化 |
| `-j, --concurrency N` | `1` | 攻撃フェーズの並列ブラウザ数。推奨 2〜4。`>1` では攻撃前フロー（pre-attack flow）を持つページはそのページの攻撃中は単独で実行（直列化）し、Cookie は worker ごとに分離する。並列中の再ログインは共有 Cookie jar に影響しうるため、発生時は観測性サマリに `cookie_jar_shared_relogin` として記録される |
| `--llm-concurrency N` | `0`（自動） | LLM 呼び出しの並列度上限。0=自動（ollama/none は 1、cloud は 3）。planner のページ単位 LLM call を絞りローカルモデルの timeout 連発を防ぐ。ブラウザ worker 数とは独立 |
| `--llm-budget-tokens N` | 上限なし | この検査の LLM の token 上限（[予算・レート・使用量](#予算レート使用量)） |
| `--llm-budget-cost-usd USD` | 上限なし | この検査の LLM の費用上限（USD）。使う接続の単価が必要 |
| `-F, --fast` | `false` | 深さ1、上限12、遅延0等の高速プリセット |
| `--max-payloads N` | `0`（無制限） | フィールド×チェックの標準ペイロード上限 |
| `--delay SECS` | `0.5` | リクエスト間隔 |
| `--navigation-retries N` | `2` | ページ遷移の再試行回数 |
| `--no-sarif` | SARIF 有効 | `report.sarif` を出力しない |
| `--report-lang ja\|en` | `output.language` (既定 `ja`) | HTML 全テンプレート・SARIF の出力文言の言語 |
| `--notify-webhook URL` | 空 | Finding 通知の Slack/汎用 Webhook |
| `--notify-severity LEVEL` | `high` | `critical/high/medium/low` の通知閾値 |
| `--har FILE` | 空 | HAR の URL/Cookie をシード化 |
| `--proxy-export PATH` | 空 | OWASP ZAP (JSON) または Burp Suite (XML) のエクスポートから URL/ヘッダ/JSON 操作をシード化 |
| `--manual-crawl FILE` | config / 空 | 手動巡回 JSON をシード化 |
| `--api-spec FILE` | 空 | OpenAPI/Swagger/Postman を直接検査 |
| `--resume DIR` | 空 | 前回の `checkpoint.json` から再開 |
| `--no-checkpoint` | 保存有効 | チェックポイントを無効化 |
| `--allowed-hours WINDOW` | なし | 許可時間帯。複数指定可 |
| `--forbidden-hours WINDOW` | なし | 禁止時間帯。複数指定可 |
| `--no-relogin` | 自動再ログイン有効 | セッション失効時の再ログインを無効化 |
| `--logged-in-marker TEXT` | `--login-success` を流用 | 認証済み判定文字列 |
| `--spa-crawl` | `false` | SPA を検査（動的ルート探索＋描画確定待ち＋観測した GET API/XHR を攻撃対象化） |
| `--no-auto-spa` | SPA 自動有効化有効 | フレームワーク固有マーカー検出時の SPA クロール自動有効化を無効化（明示 `--spa-crawl` は優先） |
| `--sasori-crawl` | `features.sasori_crawl` (`false`) | 任意の OWASP Sasori ブラウザクローラ Provider を有効化（既定 OFF・ローカル制御プロキシ経由で HTTP loopback 対象を探索。HTTPS 対象は TLS 復号未実装のため `https_target_unsupported` で利用不可） |
| `--sasori-required` | `browser.sasori_required` (`false`) | Sasori 利用不可・クラッシュ・タイムアウト時に既存 BFS へフォールバックせず中断扱いにする |
| `--previous-scan DIR` | なし | 前回 `evidence.json` と差分比較 |
| `--passive-observation` | `features.passive_observation` (`false`) | 設定スコープに対する常時受動観測パイプラインを有効化（追加通信なし） |
| `--auto-config / --no-auto-config` | `false` | 起動時の設定ウィザード |

> **`features.dom_xss` / `--dom-xss` の挙動**: `dom_xss` は既定の 27 項目（`DEFAULT_CHECKS`）に含まれるため、`features.dom_xss: false` にしても既定スキャンでは実行されます。外したいときは `--checks` で実行する検査項目を明示的に指定してください。`--dom-xss` は `--checks` で絞った場合に `dom_xss` を追加するフラグです。

通常モードの自動ログインは設定した入力欄を優先し、フォーム単位の自動検出で単一画面・ユーザー名→パスワードの二段階・ログイン modal・SPA の送信ボタンを補います。登録・再設定・検索・プロフィール更新や複数候補は自動入力を止め、理由を観測性レポートに残します。成功文字列の指定がない場合は独立した成功証拠が2つ必要です（URL遷移だけでは成功扱いしません）。認証要求・応答の本文とヘッダは監査ログに保存しません。

### `agent` — Agent Browser

```bash
python3 main.py agent URL [options]
```

Agent / Hybrid 偵察はローカルのテキスト専用モデルでも DOM・テキストだけで動作します。画像にしか現れない情報や視覚的な検査は対象外となり、結果にも制限を記録します。ダッシュボードの Agent 設定「画像入力」で自動・有効・無効を選べます（設定 `agent_vision: auto`、CLI `--agent-vision auto|on|off`）。自動では Ollama のモデル能力を起動時に確認し、能力不明時は画像入力を維持します。最初のモデル呼び出しが画像非対応エラーなら一度だけテキスト専用で再開します。

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `--llm` | `claude` | `claude/openai/openai_compatible/ollama` |
| `--llm-base-url URL` | 空 | OpenAI 互換ベース URL |
| `--model MODEL` | provider 既定 | Agent 用モデル |
| `--agent-vision auto/on/off` | `auto` | 画像入力を自動判定 / 強制有効 / DOM 専用 |
| `--proxy URL` | `browser.proxy` / 空 | Agent ブラウザの HTTP プロキシ |
| `--ollama-url URL` | `http://localhost:11434` | Ollama API |
| `--checks CHECK...` | `xss sqli ssti os path_traversal ssrf` | Agent の検査種別 |
| `--max-steps N` | `100` | 最大操作ステップ |
| `--headless / --no-headless` | headless | 非表示/表示ブラウザ |
| `--auth-user`, `--auth-pass`, `--login-url` | config / 空 | 事前ログイン |
| `--totp-secret SECRET` | `WSCAN_TOTP_SECRET` / 空 | TOTP ログイン。secret は証跡やプロンプトへ平文保存しない |
| `--storage-state FILE` | 空 | Playwright/browser-use の認証済み storage state を復元 |
| `--bearer TOKEN` | `WSCAN_BEARER` / config / 空 | Agent ブラウザへ Bearer 認証を付与 |
| `-H, --header "Name: Value"` | `[]` | Agent ブラウザへカスタムヘッダを追加。複数指定可 |
| `--header-file FILE` | 空 | JSON/YAML/1行1ヘッダ形式 |
| `-o, --output DIR` | `output/agent_<timestamp>/` | 出力先 |
| `--resume` | 無効 | `--output DIR` の checkpoint から、同一条件・残予算で再開 |
| `--jit-context` | 無効 | Agent の JIT コンテキストと構造化ノートを有効化（`features.agent_jit_context`、既定: false） |
| `--experience-memory` | 無効 | Agent の経験記憶を有効化。episode の結果を出力先へ残し、同じ対象の次の episode と `--resume` で参考情報として文脈へ載せる（Agent Skills と合わせて上限付き。`features.agent_experience_memory`、既定: false） |
| `--grounding-tools` / `--no-grounding-tools` | 有効 | Agent に決定論の確認ツール（注入オラクル・JS 静的解析・バイパス変種・技術特定）を渡す（`features.agent_grounding_tools`、既定: true）。通信しない純粋関数で、攻撃対象外の URL は拒否。一致は Finding に注記するだけで Finding を消さず確度も上げない |
| `--runtime-profile minimal\|standard\|experimental` | `agent_runtime_profile`（既定 `standard`） | Agent の Runtime Profile。`minimal` は実験機能（決定論確認ツール・JIT コンテキスト・情報利得の観測・経験記憶）を外し、capability manifest で任意の grounding / scanner tool を登録対象から除き、最大ステップを 50 に抑える。`standard` は各フラグの設定どおり。`experimental` は実験機能をすべて有効にする。scope・認証・秘密情報・証跡のガードはどれも同じ。未知の値は入力エラー。`--resume` は元の run と同じ profile が必要 |
| `--execution-profile agent\|exploration_only\|advisor` | `agent` | 実行権限プロファイル。`exploration_only` は許可済みスコープ内の低影響な読み取り探索・観測のみ許可（能動スキャナ・状態変更・任意リクエスト/コマンド禁止）。`advisor` はローカル証跡の参照と助言のみ（ネットワーク送信・ブラウザ起動不可）。`exploration_only`/`advisor` は `features.exploration_only_profile` 有効時のみ起動可（未有効時は安全側に拒否）。詳細は [探索専用プロファイルと権限境界 ADR](docs/exploration-permission-boundary-adr.md) |
| `--exploration-only-profile` / `--no-exploration-only-profile` | `features.exploration_only_profile`（既定: 無効） | 探索専用 / Advisor プロファイルの権限境界機能フラグを CLI から切り替える（ダッシュボードの「探索専用/Advisor 権限境界」トグルと共通） |
| `--report-lang ja\|en` | `output.language` (既定 `ja`) | Agent HTML レポートの出力言語 |
| `--port PORT` | `8765` | モニターポート |
| `--no-monitor`, `--no-open-report` | 無効 | モニター/自動表示を無効化（モニター有効時は `/app#/monitor?scan=<scan_id>` を自動表示） |

> 初期化や実行がハードエラー（LLM プロバイダ不在、`browser-use` 未導入など）で失敗した場合、Agent は「0 findings の正常完了」とは表示せず **FAILED を表示して終了コードを非0** にします（CI で失敗を検知できます）。設定ディレクトリ（`~/.config` 系）が書込み不可のときは起動前に案内を出します（`export XDG_CONFIG_HOME=/書込み可能な場所` で解消。案内は警告で、実行自体は継続し、実際に失敗すれば上記のとおり FAILED になります）。

Agent は認証、全体探索、検査種別ごとの probe、独立再検証、敵対的レビューを別 episode として実行します。探索で発見した各ページ×各指定 check が work queue に残っている、再検証が未完了、レビューが coverage gap を示した、または step 予算を使い切った場合は `COMPLETE` ではなく `PARTIAL`（終了コード 2）です。`agent_state.json`、`agent_steps.jsonl`、`agent_manifest.json` に再開可能な状態と伏字済み証跡を保存します。ツール呼び出しは実行前の提案と実行後の結果を分けて `agent_tool_calls.jsonl` に、各 episode の終了状態と理由（completed / budget_exhausted / loop_detected / auth_failed / error / incomplete）は `agent_manifest.json` の `episode_outcomes` に残します。作業ごとの最後の episode が completed でなければ、完了マーカーが出ていても `COMPLETE` にしません。

通常スキャンと Agent のどちらも、出力先の `reproduction.json` と `reproduce.sh` に再現情報を出します。再現 JSON には前提条件、操作手順、期待挙動、陰性対照、検証状態を含みます。`<REDACTED>` は実行時に認可済みの値へ差し替えてください。

#### URL に書いた秘密は console と成果物に出しません

`scan`・`agent`・`triage`・`batch`・`serve`（通常 / Agent / Hybrid）は、console と出力先のファイルに次を出しません。実際の要求は実値のまま送ります。

| URL を書いた場所 | 伏せる部分 |
| --- | --- |
| すべての URL | userinfo（`user:pass@`） |
| プロキシ、ログイン URL、LLM の接続先、許可エンドポイント、Webhook | userinfo に加え、query と fragment の値 |
| 対象・巡回・除外 URL（サーバー設定の値を使った場合） | userinfo に加え、query と fragment の値 |
| 対象・巡回・除外 URL（CLI や画面で入力した場合） | userinfo と、`token`・`api_key`・`password` など秘密らしい名前の引数だけ。`?id=1` のような引数は再現に使うので残します（`sig` は対象外です） |

- 伏せた場所は `__redacted__` になります。伏せた値を保存ファイルから元へ戻すことはありません。`--resume` は伏せた形どうしを照合して続きから実行し、要求を送る URL は今回指定した URL と今回巡回した URL だけから取ります（差分比較 `--previous-scan` も伏せた形で比べます）。
- 次の場合は、その単位を `--resume` のたびにやり直します: 同じ接続先（scheme・ホスト・ポート）の同じ名前に値が 2 つ以上ある、別の接続先に設定した値が入っている、設定と違う encode で書かれている、秘密らしい名前ではない引数や fragment の値を伏せている。以前の版が保存した checkpoint も、秘密を含む URL の単位はやり直します。
- userinfo や token を替えて `--resume` すると同じ対象とみなします。別のアカウントで検査するときは新しく始めてください。
- 秘密を含む対象では、再開時に保存済みの finding を再送できず未確証（`assumed`）になる件数が増える場合があります（finding は残ります）。
- `--output` に実行前のファイルがあるディレクトリを指定した場合、終了時の確認はスキャンの出力名のファイルだけを扱います。`report.json` などと同じ名前の自分のファイルを実行中にそこへ保存すると書き換わります。
- 秘密だけが違う 2 つの URL は、伏せた後は同じ表示になります。SARIF の fingerprint と差分比較でも区別できません。
- `reproduce.sh` と `reproduction.json` では `${VULIX_SECRET_1}` のような環境変数の参照になります。`reproduce.sh` 冒頭のコメントに従って `export` してから実行してください（URL に書く形の値を入れます）。
- Agent / Hybrid では、browser-use が内部で切り詰めてから渡す文字列（browser-use 自身のログ、画面内検索などのツール結果の抜粋と、それを引用した要約）は伏せ切れず、秘密の一部が残ることがあります。
- 次は対象外です: URL の path に含めた秘密、URL の形でなく単独で現れた値、秘密や引数名の途中に非表示の要素が挟まるリンクの表示文字列、4000 字を超える非表示の文字より後ろにあって CSS が大文字小文字を変えるリンクの秘密、英数字まで percent encode された値（標準の encoder は英数字を変換しません）、スクリーンショット、手動巡回の記録と flow ファイル（再生に使います）、以前のスキャンで保存済みのファイル。実行中に強制終了した場合は、終了時の確認が走らないため、伏せ切れないファイルが残ることがあります。

### `triage` — ペイロード非投入の高速評価

```bash
python3 main.py triage URL [options]
```

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `-d, --depth N` | `2` | クロール深度 |
| `--headless` | `true` | ヘッドレス実行 |
| `--proxy URL` | 空 | HTTP プロキシ |
| `--timeout SECS` | config の `30` | ページタイムアウト |
| `--llm` | `llm.provider` (`ollama`) | 戦略インサイト用 provider。`none` 可 |
| 各 `--*-model` / `--llm-base-url` | config / provider 既定 | モデルと互換 URL |
| `-o, --output FILE` | なし | JSON 保存先 |

環境変数 `WSCAN_LAYA=1`（既定 OFF）が有効で `laya` パッケージ（`requirements-laya.txt`）が利用可能な場合、フィールドごとのリスク評価に Laya 決定モデルの推論結果（`score`・`choice`・`advisory_source="laya"`）を参考情報（shadow 出力）として表示・記録します。shadow 出力は表示と記録にのみ利用され、トリアージ判定やスキャン計画には一切干渉しません。未導入時や推論エラー時は従来の散文 LLM 分析を維持して完全フォールバック（fail-open）し、フォールバック理由を記録します。また外部 LLM 送信バイト数を計測・記録します（shadow 出力時は散文分析を維持するため送信量は削減されず、削減済みとは表示しません）。

### `serve` — ダッシュボード常駐

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `--port PORT` | `8765` | HTTP/WebSocket ポート |
| `--host ADDR` | `0.0.0.0` | バインド先。`WSCAN_HOST` が優先 |
| `--auth-token TOKEN` | 空 | 共有トークン。`WSCAN_AUTH_TOKEN` が優先 |
| `--insecure` | 無効 | 公開 IP への無認証バインドを明示許可。非推奨 |
| `--open-browser / --no-open-browser` | localhost 時のみ自動 | ホスト側ブラウザの起動制御 |

### `setup` — 自然言語設定支援

```bash
python3 main.py setup "ECサイト。管理画面とREST APIあり"
```

`description` は省略時に対話入力します。`--llm`、`--ollama-model`、`--ollama-url`、`--openai-model`、`--llm-base-url` を指定できます。説明からチェック、深さ、追加フラグを選んだ推奨 `scan` コマンドを表示します。
説明に含まれる設定済み資格情報や password/token/Cookie/Authorization、URL の userinfo/query に見える値は、伏せ字にしてから LLM に送信します。伏せ字を検知すると CLI に通知します。ホスト名・パスや技術スタックなど、設定提案に必要な文脈は残します。

### `batch` — 複数ターゲット

```bash
python3 main.py batch TARGETS_YAML [-o DIR] [--report-lang ja|en]
```

ターゲット YAML を順番に実行し、統合サマリーを生成します。出力先の既定は `output/batch_<timestamp>/` です。YAML で `checks` を省略した場合も、CLI やダッシュボードと同じ既定の正本（27 項目）を使用します。従来の軽い実行にしたい場合は YAML に `checks: [sqli, xss, os]` 等を明示してください。

### `record` — 操作フロー記録

```bash
python3 main.py record URL [--output flows/recording.json] [--headless]
```

ブラウザ操作を再生可能な JSON フローとして記録します。画面を操作する場合は `--headless` を付けません。
記録したフローは **ページ単位の前提操作**（例: カート投入してからカート画面を攻撃）として `scan --flows` で再生できます。

```bash
python3 main.py scan URL --flows flows/recording.json [flows/other.json ...]
# 別名: python3 main.py replay URL --flows ...（HAR 再生は --har FILE）
```

**click の記録対象**: ボタン・リンク・`input[type=submit|button|reset]` に加え、`<label>`・`[onclick]`・`[tabindex]`・`role=button|link|menuitem|tab` を持つ独自の操作要素も、**ユーザーの実操作（trusted なクリック）に限り**記録します。スクリプトが発行した `element.click()` / `dispatchEvent` は記録しません。checkbox/radio は状態変更（change）として記録し、file/image input は再生不能のため記録せず警告を出します。canvas や block 要素は相対クリック座標も保存して再生します。再生時、クリックできない（非表示・overlay 等）操作要素は警告して skip し、クリック起因の遷移先へ到達していなければ遷移先を直接開きます（開けなければフロー失敗）。

フローはその最後の `navigate` 先 URL が**クロールで発見したページと一致したとき**、そのページの攻撃直前に再生されます。したがって「ログインして初めて到達できる保護領域」全体を認証させる用途には向きません（未認証クロールが保護ページを発見できないため）。サイト全体の認証には `--cookie` / `--cookie-file` や自動ログインを使ってください。フローで確立した認証をクロール前段に効かせる強化は今後の課題です。

### `manual-crawl` — 手動巡回シード

```bash
python3 main.py manual-crawl URL [--output flows/manual_crawl.json] [--headless] [--proxy URL]
```

訪問 URL、フォーム、Cookie をスキャン用シード JSON に保存します。
ダッシュボードの「手動巡回」（`/app` の Scan Setup「クロール・スコープ」タブ）では、サーバ上の headless Chromium を遠隔操作できます。放置した遠隔ブラウザは自動停止します（[操作と自動停止の条件](docs/dashboard_usage_ja.md#手動巡回と遠隔ブラウザ)）。
リンクが新しいタブを開いた場合も表示・入力対象が自動で切り替わり、閉じると直前の残存タブへ戻ります。

### `import-payloads` — 公開ペイロード取り込み

```bash
python3 main.py import-payloads [options]
```

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `--output FILE` | `<state>/community_payloads.yaml` | 保存先（`<state>` は下記） |
| `--allow-destructive` | 無効 | 既定で除外する破壊的パターンも保持 |
| `--per-type-cap N` | なし | チェック種別ごとの上限 |
| `--check xss,sqli` | 全対応ソース | 取り込む種別を限定 |

> **`<state>`（学習データ・community payloads の置き場）**: `WSCAN_STATE_DIR` > ソース checkout なら従来どおり `config/` > `$XDG_STATE_HOME/vulix` > `~/.local/state/vulix`。`pip install .` 等の読取専用配置でも書込可能。読取は state に無ければインストール内 `config/` の既存ファイルを使う（後方互換）。書込不可なら警告を出して学習/取込のみスキップし、scan は継続する。

取り込み時だけネットワークを使用し、スキャン時は生成済み YAML を読みます。

### `capability-matrix` — 検査 capability の一覧表示

各 scanner が入力経路（carrier: query/form/json/xml/multipart/header/cookie/path/graphql/websocket）
ごとに何を検査できるかの一覧を表示します。`s`=対応（E2E 未接続）、`P`=予定、`U`=非対応。
「このツールがどの入力種別に何を検査できるか／なぜできないか」を確認できます。

```bash
python3 main.py capability-matrix            # Markdown 表で表示
python3 main.py capability-matrix --json     # JSON で出力
python3 main.py capability-matrix -o cap.md  # ファイルへ書き出し
```

| オプション | 既定 | 内容 |
| --- | --- | --- |
| `--json` | 無効 | Markdown ではなく JSON で出力 |
| `--output`, `-o FILE` | 標準出力 | ファイルへ書き出し |

## 7. 設定リファレンス

`config/wscan.yaml` は CLI とダッシュボードの既定値です。明示した CLI/UI 値が優先します。型は YAML 上の型、既定値は現行ファイルの値です。`accounts:` と `notifications:` は `scan` と `serve` が読み込みます（`accounts.list` は `scan` だけ）。YAML に `webhook_url` を書いていた場合は、今回から実際に有効になります。`auto_register: true` も、`scan` CLI、`/monitor` 画面、キーを省いた REST 要求（定期スキャンを含む）では実際に有効になります。`/app` の Setup 画面もこのファイルの値を初期値にします。`scan.exclude_urls` / `scan.exclude_fields` はどの入口でも指定分に足され、画面や API からは外せません。YAML に書いたパスワードと webhook URL は平文で残るため、ファイルの権限に注意してください。アカウントは、なるべく `--accounts-file` で指定してください。

対応欄の「UI」はダッシュボード、「serve」はサーバー起動オプション、「—」は直接対応する CLI/UI がないことを示します。

`scan.exclude_fields` / `scan.exclude_urls` / `scan.target_urls` / `scan.access_urls` を文字列で書くときは 1 行 1 件で、カンマや空白で並べると起動時に止まります（複数は `- ` で始まる一覧で書きます）。

### `scan`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `scan.checks` | list[str] | 省略時は `SCANNERS` 由来の既定 27 項目 | `--checks` / 検査項目（明示指定時はその一覧を優先） |
| `scan.depth` | int | `2` | `--depth` / 基本設定 |
| `scan.max_forms` | int | `50` | `--max-forms` / 基本設定 |
| `scan.timeout` | int | `30` | `--timeout` / 基本設定 |
| `scan.exclude_fields` | list[str] | `[]` | `--exclude`, `--exclude-file` / スコープ・除外 |
| `scan.exclude_urls` | list[str] | `[]` | `--exclude-urls-file` / スコープ・除外 |
| `scan.target_urls` | list[str] | `[]` | `--target-url`, `--target-urls-file` / スコープ・除外 |
| `scan.access_urls` | list[str] | `[]` | `--access-url`, `--access-urls-file` / スコープ・除外 |
| `scan.manual_crawl_file` | str | `""` | `--manual-crawl` / 手動巡回 |
| `scan.state_profile` | enum | `unrestricted` | `--state-profile` / 状態変更プロファイル |
| `scan.allow_state_changing_probes` | bool | `false`（現行ファイルではコメントアウト） | `--allow-state-changing-probes` / ダッシュボード「状態変更プローブ許可」 |
| `scan.request_delay` | float | `0.5` | `--delay` / 基本設定 |
| `scan.navigation_retries` | int | `2` | `--navigation-retries` / 基本設定 |

`scan.allow_state_changing_probes` は YAML でも有効なキーです（`config/wscan.yaml` の `scan:` 配下に `allow_state_changing_probes: true` を書くと読み込まれます。既定は `false`）。状態変更し得る権限昇格・SPAプローブが許可されるため、本番環境では `true` にしないでください。具体的には、権限昇格プローブに加えて、SPA 自動有効化時のクリック探索と、SPA 観測で取得した非 GET ボディ（状態変更リクエスト）の再送も解禁されます。`features.sasori_crawl` が有効な場合は、Sasori クローラからの `POST`/`PUT`/`PATCH`/`DELETE` も許可されます。検証環境で明示的に許可する場合は `--allow-state-changing-probes` またはダッシュボードの機能フラグでも指定できます。

### `browser`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `browser.headless` | bool | `false` | `--headless` / 基本設定 |
| `browser.proxy` | str | `""` | `--proxy` / 基本設定 |
| `browser.tls_client_cert` | str | `""` | `--tls-client-cert` / 基本設定 |
| `browser.tls_client_key` | str | `""` | `--tls-client-key` / 基本設定 |
| `browser.tls_client_pfx` | str | `""` | `--tls-client-pfx` / 基本設定 |
| `browser.tls_client_cert_password` | str | `""` | `--tls-client-cert-password` / 基本設定 |
| `browser.tls_ca_cert` | str | `""` | `--tls-ca-cert` / 基本設定 |
| `browser.tls_verify` | bool | `false` | `--tls-verify` / 基本設定 |
| `browser.header_scope_enforce` | bool | `true` | `WSCAN_HEADER_SCOPE_ENFORCE=0` で無効化 |
| `browser.popup_header_intercept` | bool | `false` | `--popup-header-intercept` / `WSCAN_POPUP_HEADER_INTERCEPT=1` |
| `browser.sasori_required` | bool | `false` | `--sasori-required` / ダッシュボード「Sasori 必須」 |
| `browser.sasori_dir` | str | `""` | オペレーター専用（YAML / `WSCAN_SASORI_DIR`。ダッシュボード・API からは設定不可） |

### `llm`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `llm.provider` | str | `ollama` | `--llm` / LLM設定 |
| `llm.timeout_seconds` | float | `30` | `--llm-timeout` / LLM one-shot 応答上限（HTTP `--timeout` とは別） |
| `llm.stream_timeout_seconds` | float | `90` | `--llm-stream-timeout` / LLM streaming（planner・適応変異）応答上限 |
| `llm.max_retries` | int | `2` | — |
| `llm.ollama_model` | str | `llama3` | `--ollama-model` / LLM設定 |
| `llm.ollama_url` | str | `http://localhost:11434` | Agent/Setup の `--ollama-url` / Agent・Hybrid設定 |
| `llm.openai_model` | str | `gpt-4o-mini` | `--openai-model` / LLM設定 |
| `llm.openai_base_url` | str | `""` | `--llm-base-url` / LLM設定（OpenAI互換時） |
| `llm.gemini_model` | str | `gemini-2.0-flash` | `--gemini-model` / LLM設定 |
| `llm.send_policy` | str | `local_only` | `--llm-send-policy` / LLM設定（`disabled` / `local_only` / `external_explicit`）。環境変数 `WSCAN_LLM_SEND_POLICY` が優先 |
| `llm.allow_external_llm` | bool | `false` | `--allow-external-llm` / LLM設定（外部 LLM の明示 ON） |
| `llm.allowed_endpoints` | list[str] | `[]` | `--allowed-llm-endpoints` / LLM設定（許可エンドポイント一覧） |
| `llm.models` | map[str,str] | `{}` | `--planner-model`, `--payload-model`, `--adaptive-model`, `--triage-model`, `--report-model` / LLM設定 |
| `llm.connections` | list[map] | `[]` | 複数 LLM 接続プロファイル（`id` / `provider` / `base_url` / `model` / `api_key_env` / `enabled` / `rpm` / `tpm` / `price` / `budget`）。未指定時は既存単一設定から暗黙の `default` を構築 |
| `llm.role_connections` | map[str,str] | `{}` | 役割ごとの接続プロファイル割当（`{role: connection_id}`）。Setup の AI タブで実効値を読み取り専用表示 |
| `llm.fallback_connections` | list[str] | `[]` | 全役割の既定のフォールバック候補（接続 ID の順）。Setup の AI タブに読み取り専用表示 |
| `llm.role_fallbacks` | map[str,list] | `{}` | 役割別の候補順。空リストは「切り替えない」、キーが無ければ `fallback_connections` を継承 |
| `llm.on_llm_exhausted` | str | `continue` | 候補が尽きたときの動作（`continue` / `pause` / `stop`） |
| `llm.budget` | map | 上限なし | 1 回の検査の LLM 上限（`tokens` / `cost_usd`）。[予算・レート・使用量](#予算レート使用量) |
| `llm.runtime.*` | map | `enabled: true` 他 | 非同期 LLM ランタイムのキュー・並列数・RPM/トークン/コスト/時間予算・`model_budgets`（詳細は [導入・運用ガイド](docs/exploration-and-advisor-guide_ja.md#予算と停止制御)） |

`llm.models` のキーは `planner`、`payload`、`adaptive`、`triage`、`report` です。未指定なら provider のモデルを使います。複数接続を使う場合は `llm.connections` と `llm.role_connections` を `config/wscan.yaml` に設定します（解決の優先順は `role_connections` → `models` → `default` 接続。`role_connections` で割り当てた接続に `model` が指定されている場合は `llm.models[role]` より接続側の `model` が優先され、接続側が `model` 未指定のときのみ `llm.models[role]` を使います。また `llm.connections` に `id: default` を明示すると、ダッシュボード上の単一 provider 選択より `config/wscan.yaml` の `default` 接続が優先されます。`api_key_env` は OpenAI 互換接続でのみ環境変数名を指定し、API キー本体は書かないでください）。

```yaml
llm:
  provider: ollama
  ollama_model: llama3
  connections:
    - id: default
      provider: ollama
      base_url: http://localhost:11434
      model: llama3
    - id: fast_compat
      provider: openai_compatible
      base_url: http://127.0.0.1:8080/v1
      model: local-coder
      api_key_env: WSCAN_LLM_API_KEY
  role_connections:
    planner: fast_compat
    payload: default
  fallback_connections: [fast_compat]
  role_fallbacks:
    report: []          # report は切り替えない
  on_llm_exhausted: continue
```

#### 接続のフォールバック

主接続が使えないとき、`llm.fallback_connections`（役割別は `llm.role_fallbacks`）に**書いた接続へだけ**、順に 1 度ずつ切り替えます。環境変数に別の API キーがあるだけでは切り替わりません。通常・Hybrid・Agent の各モードで同じ設定を使います。

- **切り替える場合**: 再試行を使い切った一時エラー、恒久エラー（認証失敗・モデル不在など）、接続不能、送信ポリシーによる宛先の拒否。
- **切り替えない場合**: 内容の安全判定による拒否（本文の無い `content_filter` / `refusal`、400 の `content_filter` / `invalid_prompt` など。拒否された内容は別の宛先へ送らず、観測情報に `llm_content_refusal:<役割>` を残します）、内容を分類できず送れない場合、空応答。
- **送信先の制御**: 候補ごとに `send_policy` / `allow_external_llm` / `allowed_endpoints` を適用し直し、機密最小化も元のプロンプトからやり直します。API キーはその候補のものだけを使います。`api_key_env` の無い候補に環境変数の既定キーを渡すのは、`default` 接続と宛先・キーが同じ場合だけです。それ以外の宛先へキーが必要な候補には `api_key_env` を指定してください。
- **Agent モード**: 起動前に主接続へ接続できない・拒否される場合に候補を選ぶだけで、実行中は切り替えません（対応 provider は Claude・OpenAI（互換含む）・Ollama）。探索画面（workspace exploration）の Agent は切り替えに対応しません。
- **`on_llm_exhausted`**: `pause` は操作画面で再開か中止を選びます。`--no-monitor`・定期スキャン・操作画面が接続していない場合は `stop` として扱い、警告を出します。一時停止中に全画面が切断し、60 秒以内に再接続が無い場合も `stop` にします。利用者が一時停止している間に候補が尽きた場合も、その呼び出しは再開か中止まで待ちます。判断を待った時間は欄の時間予算に数えません。どちらも 1 スキャンにつき 1 回だけ働きます。
- **停止後の再開**: `stop` は、payload を生成し終えて送信中の検査を送り切ってから止まります（利用者の中止は直ちに止めます）。送り切った検査は完了として記録し、`--resume` で再送しません。payload の生成が終わる前に止まった検査と、適応検査の生成で止まった検査は、LLM を直して `--resume` すると実行されます。生成が終わった後は、最初の送信の前にエラーになった場合も、送信の有無を区別できないため再送せず未完のままにします。利用者の中止などで送信の途中に切れた検査は、二重送信を避けるため再開しても再送せず、未完のまま観測情報に残します。`--resume` では、保存型 XSS の確認など検査済みの単位の外にある送信が一部繰り返されることがあります。
- **予算**: `llm.runtime` の予算は、試す接続の model ごとに確保し、足りない候補は飛ばします。
- **記録**: `llm_calls.jsonl` に試した接続 ID と切り替え元・理由の種別、実行結果の観測情報に `llm_fallback:<元>-><先>:<理由>` を組ごとに 1 度残します。

現在の制限: ウィザードの自動設定とスクリーンショットの画像解析は切り替えに対応しません。`batch` は接続プロファイルを使わないため候補は適用されません（`on_llm_exhausted` は有効です）。

#### 予算・レート・使用量

接続ごとのレートと上限、1 回の検査の上限を設定できます。何も保存していなければ、既定の送信内容と成果物を維持します。serve の値は `/app` の Settings にある「LLM」画面で編集でき、CLI/YAML/環境変数は従来どおり各入口で指定します。

```yaml
llm:
  budget: {tokens: 200000, cost_usd: 1.5}      # 1 回の検査の上限
  connections:
    - id: default
      provider: openai
      model: gpt-4o-mini
      rpm: 30                                   # 1 分あたりの要求数
      tpm: 40000                                # 1 分あたりの token 数
      price: {input: 0.00015, output: 0.0006}   # 1k token あたりの USD
      budget: {tokens: 1000000, cost_usd: 10}   # この接続の上限
```

- **検査の上限の優先順位**: 要求/CLI（`--llm-budget-tokens` / `--llm-budget-cost-usd`、`/api/v1/scan` の `llm_budget_tokens` / `llm_budget_cost_usd`）> 環境変数（`WSCAN_LLM_BUDGET_TOKENS` / `WSCAN_LLM_BUDGET_COST_USD`）> `llm.budget` > API で保存した値。`tokens` と `cost_usd` は別々に比べます。
- **保存 API**: `POST /api/v1/settings/llm/limits` に `{"budget": {"tokens": 200000}, "revision": 0}` を送ります（解除は `"budget": null`、`revision` は `GET /api/v1/settings/llm` の `limits.revision`）。接続の `rpm` などは接続の作成・更新 API で指定します。上限の解除と引き上げには `warnings` が返ります。
- **入力上限**: LLM 接続の「詳細」で `input_limit`（正の整数、見積 token）を指定できます。空欄は従来どおりです。入力は既存と同じ文字数÷4の切上げで見積もり、確認済み `context_window` の入力＋出力上限も独立に守ります。上限超過は切り詰めず `context_exceeded` として送信を止め、通常・Hybrid の決定論経路では既存の切り替え先を試します。Agent は実行中には切り替えません。Agent はメッセージと schema を JSON 化して同じ関数で見積もり、要素抽出・judge・会話圧縮にも適用します。画像は予算の予約と同じ固定値（Claude は 1 枚 5,000、OpenAI 互換と Ollama は 1 枚 50,000 token）で数えます。これより小さい `input_limit` では、画面の画像を含む Agent の要求は送れません。未知の型だけは `context_input_unmeasurable` で送信しません。上限のない接続の動作は変わりません。
- **種類別の再試行**: 同じ「詳細」で `retry_limits` の `rate_limit`（429）、`server_error`（5xx・過負荷）、`connection_error`（接続・タイムアウト、408）を 0〜10 回で指定できます。空欄の種類どうしの再試行合計を `max_retries` と比べ、指定した種類は独立に数えます。Retry-After を尊重し、送信ごとに予算を予約します。通常・Agent・逐次表示に適用し、逐次表示は本文受信前だけ再試行します。逐次表示は、種類を 1 つも指定しないと 429 / 529 だけを再試行します。1 つでも指定すると、空欄の種類の一時障害（5xx・接続など）も `max_retries` まで再試行します（逐次表示全体の時間切れは `connection_error` を指定したときだけです）。拒否・恒久エラーは再試行しません。Agent も同じ種類判定と回数バケットを使い、種類別の指定がないときは従来どおりです。全体では `max_retries` と指定した種類別回数の合計が再試行の上限となり、SDK 内部の再試行は増やしません。 保存 API・YAML の `llm.connections` でも同じキーを指定でき、未指定の旧保存ファイルも読めます。

![LLM input and retry controls](docs/images/settings-llm-controls.png)
- **レート (`rpm` / `tpm`)**: 枠が空くまで待ってから送ります。ほかに使える切り替え先があるときは、5 秒を超える待ちなら切り替えます。無ければ空くまで待ちます（全部がレート待ちなら最も早く空く接続を待ちます）。待った時間は欄の時間予算と要求の timeout に数えません。1 要求の見積りだけで `tpm` を超える場合は、待たずにその送信を止め、必要な値を表示します（`tpm` を上げずに `--resume` しても進みません）。
- **上限に達したとき**: 接続の上限なら切り替え先へ移り、検査の上限なら切り替えません（どちらも尽きれば `on_llm_exhausted` が働きます）。既定ペイロードと決定論の検査は続けます。LLM の結果が必要な単位は未完のまま残り、上限を上げて `--resume` すると実行します。レポートと実行結果の観測情報に、予算で未実施だった利用を出します。
- **費用の上限と単価**: 費用の上限があるのに、使う可能性のある接続（切り替え先を含む）の `price` が無いと検査を始めません。loopback の Ollama は 0 として扱います。`price` の 0（無料）と未指定（不明）は区別します。
- **数え方と保証の範囲**: 要求数は実測です。token と費用は応答の usage を使い、usage の無い応答・エラー応答・途中切断は見積りで数えます（接続できなかった送信は数えません）。送る前の予約は、入力を UTF-8 の byte 数、出力を出力上限で見積もるため、残りが少ないときは実際の使用量より早く止まります。出力上限を付けない経路（Gemini の逐次表示と設定ウィザード）は、token か費用の上限があるとき 4096 を付けて送ります。
- **範囲は 1 プロセス内**: 接続の使用量はプロセスの起動から数えます（CLI は実行ごと、`serve` は再起動まで。接続を編集しても 0 に戻りません）。別プロセスとは共有せず、日次・月次の予算はありません。検査の使用量は checkpoint に保存して `--resume` へ持ち越します（`--no-checkpoint` では持ち越しません）。checkpoint へ保存できない間は、検査の上限を使う LLM の送信を止めます。
- **対象**: 接続のレートと同時実行は、検査・対話・助言が同じ計数を使います。対話・助言は検査の上限には数えません。`triage` は接続の上限だけが効き、単価や上限が理由で分析できないときは結果にその理由を出します。Agent と Hybrid の偵察にも上限が効き、Hybrid は偵察と後半の検査で使用量を共有します。`batch` は `llm.budget` を対象ごとに適用し、保存した値は使いません。
- **Agent の予算停止**: 実行中は別のモデルへ切り替えません。上限で止まると `llm_budget_exhausted:<範囲>` を返し、既存の Finding は未確証のまま保存します。純 Agent は `continue` でも終了し、CLI は非 0 で終了します。Hybrid は `continue` なら決定論の検査へ進み、`stop` なら終了します。`pause` は操作者の判断を一度だけ待ち、同じ上限で再開しても送信を繰り返しません。操作者がいなければ待たずに終了します。検査上限の使用量は Agent の `agent_state.json` にも保存し、`agent --resume --output DIR` で引き継ぎます。CLI の `--llm-budget-tokens` / `--llm-budget-cost-usd` で上限を上げられます。
- **Agent の見積り**: 本文と tool/schema を byte 数で数え、画像は base64 の長さによらず Claude は1枚5,000、その他は50,000 token を予約します。実測 usage があれば精算します。token または費用の上限があるときだけ、未指定の最大出力を 8192 に設定します。レート待ちは browser-use の1手・モデル呼び出し・要素抽出・判定の時間制限に数えず、中止は待機中にも有効です。
- 値が不正な `rpm` / `tpm` / `price` / `budget` を設定ファイルに書いた接続には送信しません（警告を出します）。

### `monitor`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `monitor.enabled` | bool | `true` | `scan --no-monitor` |
| `monitor.port` | int | `8765` | `--port` / 表示のみ |
| `monitor.host` | str | `0.0.0.0` | `serve --host` |
| `monitor.auth_token` | str | `""` | `serve --auth-token` |
| `monitor.retention_days` | number | `0` | ポータル / Settings 保持ポリシー / `WSCAN_RETENTION_DAYS` |
| `monitor.retention_max_scans` | int | `0` | ポータル / Settings 保持ポリシー / `WSCAN_RETENTION_MAX_SCANS` |
| `monitor.retention_max_bytes` | int | `0` | Settings 保持ポリシー / `WSCAN_RETENTION_MAX_BYTES` |
| `monitor.ws_queue_limit` | int | `256` | Settings 保持・配信バッファ / `WSCAN_WS_QUEUE_LIMIT` |
| `monitor.event_history_limit` | int | `1000` | Settings 保持・配信バッファ / `WSCAN_EVENT_HISTORY_LIMIT` |
| `monitor.ws_send_timeout_seconds` | number | `2.0` | WebSocket 1 フレーム送信タイムアウト秒 |
| `monitor.allowed_target_hosts` | list[str] | `[]` | serve の対象制限 / `WSCAN_ALLOWED_HOSTS` |
| `monitor.denied_target_hosts` | list[str] | `[]` | serve の拒否対象 / `WSCAN_DENIED_HOSTS` |
| `monitor.scan_timeout_minutes` | number | `0` | watchdog / `WSCAN_SCAN_TIMEOUT_MIN` |
| `monitor.trust_proxy` | bool | `false` | `WSCAN_TRUST_PROXY=1` |
| `monitor.allowed_ws_origins` | list[str] | `[]` | 追加で信頼する Origin（トークン未設定時はそのホスト名も許可） / `WSCAN_ALLOWED_WS_ORIGINS` |

`allowed_target_hosts` から `trust_proxy`・`allowed_ws_origins` までの 5 項目は、`serve` の Settings 画面の「サーバー設定」でも保存できます（`component_intel`、MFA メールのコード、`assessment_memory` の共有も同じ）。順序は環境変数 > 設定ファイル > 画面の保存で、指定された制限は厳しくする方向だけ保存できます。詳細は [ダッシュボード操作ガイド](docs/dashboard_usage_ja.md#サーバー設定) を参照してください。

`0` は保持日数・件数・合計バイト数・watchdog の制限なしです。`ws_queue_limit` と `event_history_limit` は UI 配信キャッシュのみを制限し、永続証跡（`http_requests.jsonl`・findings・`checkpoint.json`）は別管理されます。遅い WebSocket クライアントはコード `1013` で切断され、再接続時に直前の `seq` からの差分取得（`/api/v1/monitor/events` / `/ws?since_seq=...`）または最新 `scan_snapshot` の取り直しで回復します。Monitor 画面の Event Log 上部には取りこぼし件数・未解析件数・鮮度（最終受信時刻）・保留件数が表示され（0 件は検査完了や安全を意味しません）、詳細と長時間稼働の許容基準は [ダッシュボード操作ガイド](docs/dashboard_usage_ja.md) を参照してください。`denied_target_hosts` は `allowed_target_hosts` より優先します。`trust_proxy=true` は信頼できるリバースプロキシ配下でのみ使用してください。

### `planner` / `auth`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `planner.enabled` | bool | `true` | `--no-planner` / 機能フラグ |
| `planner.interactive` | bool | `false` | `--interactive-plan` / 機能フラグ |
| `auth.login_url` | str | `""` | `--login-url` / 認証・Cookie |
| `auth.login_user_field` | str | `username` | `--login-user-field` / 認証・Cookie |
| `auth.login_pass_field` | str | `password` | `--login-pass-field` / 認証・Cookie |
| `auth.login_success_indicator` | str | `""` | `--login-success` / 認証・Cookie |
| `auth.auth_user` | str | `""` | `--auth-user` / 認証・Cookie |
| `auth.auth_pass` | str | `""` | `--auth-pass` / 認証・Cookie |
| `auth.mfa_type` | str | `""` | `--mfa-type` / 認証・Cookie |
| `auth.mfa_field` | str | `""` | `--mfa-field` / 認証・Cookie |

平文パスワードを YAML に保存しないでください。ダッシュボードから送った秘匿フィールド（`auth_pass` だけでなくログインユーザー名 `auth_user`、Cookie、認証ヘッダ値など）は `scan_config.json` と WebSocket の `scan_started` で伏字化されます。追加アカウント（`accounts[]`）のユーザー名・パスワードや、シナリオ（flow）の入力値（ログイン欄のユーザー名・メールアドレス等を含む）も同じ基準で伏字化され、入力欄名・セレクタ・URL などの識別子は残ります。履歴や保存した `scan_config.json` からシナリオ（flow）を復元すると、資格情報の値は伏字のままなので再入力が必要です。そのため画面へは秘匿値を配信せず、認証欄が空のままスキャンを開始した場合はサーバー側の設定値（`config/wscan.yaml` など）が使われます。ユーザー名を変えたいときは画面の認証欄へ明示的に入力してください。設定ファイルの URL が画面の初期値として入るのは `/monitor` だけで、対象の欄はプロキシ、ログイン URL、LLM のベース URL、除外 URL です（対象 URL と巡回 URL の欄には入りません。`/app` の Setup はこれらを設定値で埋めず、空のまま開始するとサーバー設定の URL は使いません）。初期値と workspace の移行プレビューでは、scheme・ホスト・ポート・パスだけを表示し、userinfo と query・fragment は中身に関係なく丸ごと `__redacted__` にします（例: `https://host/path?__redacted__`）。違う URL が同じ表示になる場合は `__redacted1__`、`__redacted2__` のように番号で区別します。authority の区切りが判断できない URL（パスや query に `@` があるものを含む）は全体を伏せます。query・fragment にカンマ区切りで別の URL が続く値も全体を伏せます。初期値を書き換えずに開始すれば、サーバー側の設定値がそのまま使われます。伏せた URL の一部を書き換えるなどして、設定の値と一意に対応しない伏字が残ると開始を拒否するので、資格情報を含む URL 全体を入力し直してください。サーバーの設定を変えて再起動した場合は、画面を読み込み直してから開始してください。スキャン中の出力では、これらの URL の引数を 1 個ずつ `name=__redacted__` の形でも伏せます（他の引数や順序が書き換わっても伏せるため。値だけが単独で現れる場合は伏せられません）。保存済みスキャン設定の伏せた除外 URL は、探索では userinfo・query・fragment を落とした範囲ごと除外し、範囲が分からない場合は探索を開始できません。手動ペイロードの送り先に指定した伏せた表示が複数の URL に当たる場合は、送らずに理由を表示します。

### `features`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `features.dom_xss` | bool | `false` | `--dom-xss` / 検査項目・機能フラグ（`dom_xss` は既定 27 項目に含まれるため、`false` でも既定では実行される。外すには `--checks` で明示指定） |
| `features.ai_analysis` | bool | `true` | `--no-ai-analysis` / 機能フラグ |
| `features.waf_detection` | bool | `true` | `--no-waf-detection` / 機能フラグ |
| `features.payload_learning` | bool | `true` | `--no-payload-learning` / 機能フラグ |
| `features.payload_evolution` | bool | `true` | YAML（LLM不要の文脈適応 wave） |
| `features.payload_mutation` | bool | `true` | YAML（LLM不要の変異 wave） |
| `features.community_payloads` | bool | `true` | `--community-payloads/--no-community-payloads` |
| `features.sitemap_crawl` | bool | `true` | `--no-sitemap-crawl` / 機能フラグ |
| `features.cvss_scores` | bool | `true` | YAML（レポート表示） |
| `features.skip_registration` | bool | `true` | `--include-registration` / 機能フラグ |
| `features.open_report` | bool | `true` | `--no-open-report` / 機能フラグ |
| `features.auto_config` | bool | `false` | `--auto-config/--no-auto-config` |
| `features.spa_crawl` | bool | `false` | `--spa-crawl` / 機能フラグ |
| `features.auto_spa_crawl` | bool | `true` | `--no-auto-spa` / 「SPA自動有効化（検出時）」 |
| `features.interactive_crawl_review` | bool | `false` | ダッシュボードの巡回レビュー |
| `features.passive_observation` | bool | `false` | `--passive-observation` / 「常時受動観測」（純粋受動・fail-closed） |
| `features.component_intel` | bool | `false` | 「EOL コンポーネント検査」（opt-in） |
| `features.agent_jit_context` | bool | `false` | `agent --jit-context` / 「Agent JIT コンテキスト」 |
| `features.agent_experience_memory` | bool | `false` | `agent --experience-memory` / 「Agent 経験記憶」 |
| `features.agent_grounding_tools` | bool | `true` | `agent --grounding-tools/--no-grounding-tools` / 「Agent 決定論確認ツール」 |
| `features.exploration_only_profile` | bool | `false` | `agent --exploration-only-profile` / 「探索専用/Advisor 権限境界」（opt-in） |
| `features.sasori_crawl` | bool | `false` | `--sasori-crawl` / ダッシュボード「Sasori ブラウザクロール」・探索方式 `sasori_crawler`（任意・MIT License `Copyright (c) 2024 Karthik UJ`）。ローカル制御プロキシ経由で、既定では `GET`/`HEAD`/`OPTIONS`（`scan.allow_state_changing_probes` 有効時を除く）・除外 URL・スコープを強制し、HTTPS 対象は TLS 復号未実装のため `https_target_unsupported` で利用不可 |

### `workspace` / `assessment_memory`

| キー | 型 | 既定値 | 内容 |
| --- | --- | --- | --- |
| `workspace.default_view` | str | `observe` | 初期作業ビュー（`observe` / `explore` / `inspect` / `review`） |
| `workspace.default_assistance` | str | `manual` | 初期支援方式（`manual` / `rule_based` / `ai_assisted`） |
| `workspace.copilot_default_open` | bool | `false` | 右側読取専用コパイロットを初期状態で開くか |
| `workspace.preserve_legacy_modes` | bool | `true` | 旧 Normal / Agent / Hybrid の設定・履歴・出自を保持するか |
| `assessment_memory.share_generalized` | bool | `false` | 明示レビュー済みの一般化情報だけを `/shared` 候補にするか |

### `learning` / `ctf` / `output`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `learning.file` | str | `""` | `--learning-file` |
| `ctf.enabled` | bool | `false` | `--ctf` / 機能フラグ |
| `ctf.flag_pattern` | str | `""` | `--ctf-flag-format` |
| `output.dir` | str | `""` | `--output` |
| `output.language` | str | `ja` | レポート言語 (`ja` / `en`)、CLI は `--report-lang` |
| `output.payloads_file` | str | `""` | `--payloads` |

### `accounts` / `notifications`

| キー | 型 | 既定値 | 対応 CLI / UI |
| --- | --- | --- | --- |
| `accounts.auto_register` | bool | `false` | `--auto-register` / `/monitor`・`/app` の「アカウント自動登録」 |
| `accounts.auto_register_count` | int | `2` | `--auto-register-count` / `/monitor`・`/app` の自動登録数 |
| `accounts.list` | list[{username, password, role}] | `[]` | `--accounts`, `--accounts-file`（指定時は YAML の list を使わない） |
| `notifications.webhook_url` | str | `""` | `--notify-webhook` / ポータルの通知設定 |
| `notifications.min_severity` | enum | `high` | `--notify-severity` / ポータルの通知設定 |

serve（ダッシュボード）では `accounts.list` を使わない。理由: 任意のログイン URL へ資格情報を送れてしまうため。定期スキャンと preflight も同じです。

`auto_register` と `auto_register_count` の YAML の値が既定値として効くのは、`scan` CLI、`/monitor` 画面、キーを省いた REST 要求（定期スキャンを含む）です。`/app` の Setup 画面では、画面の値が使われます。

通知は、ポータルで保存した値が無いときだけ YAML の値を使います。YAML に書いた URL を無効にするには、通知設定の `enabled: false` を使います。

## 8. LLM アーキテクチャ

### provider と必要な設定

| provider | 用途・接続 | 認証 |
| --- | --- | --- |
| `ollama` | ローカル `/api/generate` | 通常不要 |
| `claude` | Anthropic API | `ANTHROPIC_API_KEY` |
| `openai` | 公式 OpenAI chat completions | `OPENAI_API_KEY` |
| `openai_compatible` | tsuzumi 2、Azure AI Foundry、vLLM、LiteLLM、LM Studio 等 | `WSCAN_LLM_API_KEY`、なければ `OPENAI_API_KEY` |
| `gemini` | Google `generateContent` | `GEMINI_API_KEY` |
| `none` | LLM を呼ばない | 不要 |

OpenAI 互換のベース URL は `--llm-base-url`、`llm.openai_base_url`、ダッシュボード、`WSCAN_LLM_BASE_URL`（または `OPENAI_BASE_URL`）で指定します。公式 `openai` と互換 provider を分離し、長時間の `serve` プロセスで互換 URL が別スキャンの公式 OpenAI 呼び出しへ漏れないよう、エンジンごとに明示的に保持します。

```bash
export WSCAN_LLM_BASE_URL="https://your-host/v1"
export WSCAN_LLM_API_KEY="<api-key>"
python3 main.py scan https://example.com \
  --llm openai_compatible --openai-model tsuzumi-2 --headless
```

### LLM 送信前の機密最小化と送信ポリシー

外部・ローカル接続を問わず、全 LLM 送信経路は共通の送信前サニタイズとポリシー検証を通ります（通常/Agent/Hybrid の各モードに適用）。

- **送信ポリシー（既定 `local_only`）**: `disabled`（LLM 完全無効）、`local_only`（ローカル loopback のみ許可）、`external_explicit`（`allow_external_llm` を明示 ON にした場合のみ外部 LLM を許可）から検査ごとに選択できます。`allowed_endpoints` を指定すると一致する送信先のみ許可し、不正な設定や通信障害時は fail closed します（通常の手動/決定論検査は継続します）。
- **機密最小化と参照 ID**: `Cookie` / `Set-Cookie` / `Authorization` / CSRF トークン / 資格情報 / PII（メールアドレス・電話番号・カード番号・秘密鍵など）を送信境界で検出し除去またはマスキングします。原文はスキャン単位で分離されたローカル証跡にのみ保持し、LLM へは安全な参照 ID のみを渡します。機密判断不能なバイナリや高エントロピー塊は送信を保留します。
- **非信頼データの分離と監査**: DOM / HTTP / ノート / ツール出力は非信頼データとして指示から分離し provenance を付与します。`llm_calls.jsonl` には送信先・送信カテゴリ・マスク件数のみを記録し、生シークレットは残しません。ダッシュボード設定 API（`/api/v1/settings/llm/test`・`/api/v1/settings/llm/models`）から接続テストとモデル候補取得を行えます。判定に使う送信ポリシー・外部許可・許可エンドポイントはサーバー側の設定（config / CLI / serve 既定）が正で、リクエスト本文の値はそれを狭める方向にしか効きません（外部許可や許可リストの拡張は無効）。サーバー保存の API キーは、設定済みの base URL と完全に一致する送信先にだけ付き、本文で別の URL を指定した場合はキー無しで到達確認します。

- **送信直前の検査**: LLM への要求（推論、到達確認、モデル一覧、Agent）は、送る直前に接続の宛先・操作（chat completions、`/api/generate` など実装している操作だけ）・送信ポリシー・認証ヘッダを照合します。合わない要求は送らず、レポートの `llm_denied:<理由>:<役割>` に残して、候補があれば次の接続へ切り替えます（`--resume` で未完の検査を再実行できます）。リダイレクトは追いません。
  - `ANTHROPIC_BASE_URL` で中継先を使う場合は、送信ポリシーの判定・到達確認・実際の送信のすべてが中継先になります。`allowed_endpoints` には中継先を指定してください。Claude は中継先がループバックでも外部として扱い、`local_only` では送りません（`external_explicit` と `allow_external_llm` が必要です）。
  - `allowed_endpoints` に推論のパスだけ（例 `http://localhost:11434/api/generate`）を指定した場合、到達確認（`/api/tags`）は送らずに推論へ進みます。
  - SDK 内部の自動再試行は使いません（自動設定の Claude 呼び出しは SDK 既定のままです）。Agent モードは一時的な失敗（下記と同じ分類）を `llm.max_retries` 回まで試し直し、`Retry-After` を尊重します。逐次（streaming）の呼び出しは試し直しません。
- **LLM の Web 検索**: 「LLM Web 閲覧」を ON にしても、`external_explicit` かつ `allow_external_llm` のときだけ外部へ検索を送ります。それ以外は送らず、`llm_web_tools_blocked:<理由>` に残します。取得先は `https` の公開 IP に限り、リダイレクトは追いません。
- **依存ライブラリ自身の通信は止めています**: Agent が使う browser-use の利用統計・版確認・拡張機能のダウンロード・価格表の取得・クラウド同期は、利用者の環境変数に関係なく無効です。

### `llm_client` による一元化

ペイロード、adaptive、レポート分析、修正提案などの生テキスト LLM 呼び出しは共通クライアントを使います。`llm.timeout_seconds` は1回のタイムアウト、`llm.max_retries` は初回の後に行う最大リトライ回数です。役割別モデルは呼び出し前に切り替えます。

一時失敗として再試行するのは、HTTP `408/429/500/502/503/504/529`、接続・読み書き・タイムアウト・プロトコルエラー、Anthropic の接続/タイムアウトラッパー、成功ステータスでも一時的に壊れたレスポンス形式です。`Retry-After` を尊重し、なければ指数バックオフします。認証失敗などの恒久エラーは繰り返しません。

### fallback

- payload: 手キュレーションの `default_payloads.yaml`、生成済み community、LLM 不要の evolution/mutation を継続します。
- planner: LLM 応答が利用できなければヒューリスティック計画へ戻ります。
- remediation: LLM 生成に失敗した場合は脆弱性種別ごとの静的修正テンプレートを使います。
- Gemini: 共通クライアントから remediation を生成でき、利用不可時は同じ静的 fallback へ戻ります。
- adaptive: 一時失敗と恒久的な provider 不達を区別します。詳細は次の「長時間スキャン・見逃し防止」を参照してください。

## 9. Finding の読み方

Finding は「検出した」という一点だけでなく、出自、再現状態、確信度、証拠種別を分けて読みます。

| フィールド | 値 | 読み方 |
| --- | --- | --- |
| `source` | `scanner` / `agent` | 決定論スキャナ由来か Agent の独自解釈か |
| `verified` | bool | `verification_state` から派生する読み取り専用値。`reproduced` のときだけ `true` |
| `verification_state` | `reproduced` / `assumed` / `unreproduced` / `skipped` / 空 | 2回目の検証結果。空は旧 Finding で、従来どおり `reproduced/assumed` と表示 |
| `confidence` | `confirmed` / `likely` / `tentative` | 証拠の強さ。重要度 `severity` とは別軸 |
| `evidence_type` | 例: `xss_dialog`, `sqli_error` | どの構造化シグナルで判定したか |
| `agent_verified` | bool | Agent Finding を決定論的にも再現確認できたか |

HTML レポートでは、`source=agent` の Finding を次のバッジで区別します。

- `🤖 Agent発見（LLM独自解釈・未確証）`: Agent の仮説。未確証でも独自性を保つためレポートから消しません。
- `🤖 Agent発見（LLM独自解釈）` + `✅ 決定論的にも再現確認済み`: `agent_verified=true` の Agent Finding。
- バッジなし: 通常の決定論スキャナ由来。

通常スキャナの再検証表示は、`reproduced`（再現済み）、`〜 推定（再検証未実行）`（検証不能だが検出を残す）、`⚠ 要確認`（非再現または検証 skip）に分かれます。`assumed` は Finding を消しませんが、再現済みを意味しません。

通常層（確実性重視）のレポートでは、`verified=true` を **確証 (confirmed)** として主件数・重大度別件数に数え、それ以外を **未確証 (hypothesis)** の別枠に表示します。Finding 一覧と証拠は未確証も含めて全件を保持します。SARIF も全 result を出力しますが、未確証の `level` は `note` です。

Agent Finding は変換時に `source=agent`、`verified=false` となります。`severity` が高くても、Agent 未確証バッジがあれば証拠、Request/Response、再現手順を人手で確認してください。逆に通常 Finding でも `verification_state=assumed`、`confidence=tentative`、`verified=false` のいずれかなら確証済みとは扱いません。

SARIF の `result.properties` にも `source`、`agent_verified`、`verified`、`confidence` を保存し、fingerprint に `source` を含めます。

### Agent 認証主張の検証ラベル (Ground-Truth Auth Verification)

Agent モードで認証ステップ（`AgentRole.AUTHENTICATOR`）を実行した場合、LLM の自己申告（`AUTH COMPLETE` 等）のみを信頼せず、決定論的グラウンドトゥルースを検証します。

1. **セッション成果物の新規獲得**: ログイン前後に認証 Cookie または トークン（localStorage/sessionStorage）が獲得されたか
2. **ログインページ離脱**: 現在 URL がログインページから遷移したか
3. **ログインフォーム非残存**: ログインフォームや認証失敗文言が本文に残っていないか

- 3条件を全て満たす場合: `auth_verification_status: verified` として記録します。
- 1つでも欠ける場合: `auth_verification_status: unverified_auth_claim`（カバレッジ注記 `auth:login_not_verified`）としてレポートやコンソールへ誠実に記録・表示します。
- Agent が自律的に発見した脆弱性 Finding やその severity は消去・降格せず、ありのまま保持します。

## 10. Hybrid フロー

![Hybrid モード設定](docs/images/dashboard-hybrid.png)

```text
Phase 1: Agent recon
  ├─ discovered_urls
  ├─ Agent Finding (source=agent)
  └─ browser session cookies (in-memory handoff)
             │ handoff
             ▼
Phase 2: deterministic scan
  ├─ crawl (Phase 1 の発見 URL を seed_urls に追加、セッション Cookie を継承・検証)
  ├─ plan
  ├─ attack
  └─ report (通常 Finding + Agent Finding)
```

1. Agent Browser が対象を探索し、ターゲット URL を先頭に訪問 URL の重複を除いて収集します。
2. 探索中に Agent が脆弱性仮説を申告した場合、標準 `Finding` へ変換して URL と一緒に引き渡します。
3. 通常エンジンは発見 URL を巡回シードとして、選択された決定論スキャナを実行します。Phase 2 にログイン情報がある場合は決定論的自動ログインの成功確認を優先します。Phase 2 に直接の認証情報がなく Phase 1 のセッション Cookie が引き継がれた場合は、同一オリジン・スコープ限定で Cookie をシードし、保護リソースの決定論的検証に合格した場合のみ認証済みカバレッジを記録します（検証できない場合は未確証として扱います）。
4. レポート生成前に Agent Finding を通常 Finding へ追加し、出自ラベル付きで併記します。

Phase 1 が失敗した場合、ダッシュボードは警告を出し、URL シードと Agent Finding なしで通常スキャンを続行します。Hybrid は「Agent は偵察のみ」ではありませんが、Agent Finding 自体が自動的に決定論的確証へ変わるわけでもありません。

## 11. 長時間スキャン・見逃し防止

### checkpoint / resume

通常スキャンは既定で `output/<timestamp>/checkpoint.json` に進捗と既出 Finding を保存します。通常攻撃は `(URL × フィールド × フォーム位置 × チェック種別)` の単位で完了を記録し、例外で終わった単位は未完了のまま残します。

フィールド時間枠により途中で打ち切られた unit は完了として記録しません。resume で 2 回まで再試行し、なお同じ unit が時間枠を使い切る場合も「未完」の記録を残してその unit だけを以後の run で明示的に除外します。これにより送達されなかった検査を成功扱いにせず、同じ先頭 check による後続 check の永久停止を防ぎます。打ち切られた check はレポートの scan matrix / coverage で `partial`（実行途中・未完了）と表示し、`tested` としては扱いません（Finding が出ている行は陽性証拠として残します）。observability / scan matrix に `field_budget_retry_exhausted` がある場合は、その未完 unit を別途調査してください。

```bash
python3 main.py scan https://example.com \
  --allowed-hours "Mon-Fri 22:00-06:00" \
  --forbidden-hours "Mon-Fri 09:00-18:00"

python3 main.py scan https://example.com \
  --resume output/20260721_010203
```

`--resume` はターゲットとチェック構成の互換性を確認し、完了単位を飛ばして残りだけを実行します。`--no-checkpoint` で保存を無効化できます。

### adaptive のチェック種別単位回収

adaptive LLM ラウンドはフィールド全体を一括完了にせず、`field × check_type` ごとに checkpoint を記録します。一部のチェックで payload 生成、ブラウザ操作、スキャナ実行が一時失敗しても、成功済みチェックは保持し、失敗したチェックだけを `--resume` で再試行します。空/空白の LLM 応答も一時失敗として未完了にします。

途中まで送った適応検査を再開すると、送信済みの攻撃値と確認用の probe は送り直しません。未送信の値が残る単位では、判定の比較に使う無害な基準値を送り直します。回数は 1 回で、SQLi の真偽値判定（`1 AND 1=1` などの組）が残る単位だけは、ページの自然な変動を測るために 2 回です（POST フォームではその回数だけ POST が増えます）。残りが無い単位は何も送らずに完了にします。

一方、スキャン中に一度行う可用性確認で provider 自体が恒久的に利用できないと判断した場合は、adaptive を fallback 完了として記録します。これにより、決定論ペイロードでスキャンを完了させつつ、到達不能な LLM を resume のたびに無限再試行しません。

### セッションと時間帯

長時間スキャンでは認証切れを 401、ログインフォーム残存などの強いシグナルから検出し、既定で再ログインします。`--logged-in-marker` で精度を補強し、不要なら `--no-relogin` を指定します。許可/禁止時間帯では攻撃を待機し、再開可能な checkpoint を維持します。

時間帯は CLI の `--allowed-hours` / `--forbidden-hours` に加え、ダッシュボードの「基本設定」からも1行1件で指定できます（例: `Mon-Fri 22:00-06:00`）。空欄なら時間帯ゲートは無効です。

## 12. 出力・連携

代表的な出力:

```text
output/<timestamp>/
├── report.html
├── report_executive.html
├── report_developer.html
├── report.sarif
├── evidence.json
├── reproduction.json
├── reproduce.sh
├── scan_config.json
├── checkpoint.json
├── remediation_plan.md
├── remediation_tasks.json
├── ai_analysis.md
├── ai_finding_fixes.json
├── http_requests.jsonl
├── payloads.jsonl
├── llm_calls.jsonl      # LLM 呼び出しの監査（provider/role/所要時間/失敗種別/prompt 版名/入力証跡・出力の hash・本文なし）
├── scope_blocks.jsonl   # 送信前に止めたスコープ外宛先（宛先は伏字化）
└── screenshots/
```

| 出力 | 用途 |
| --- | --- |
| `report.html` | 自己完結型 HTML。確証と未確証を別件数で表示し、Finding 一覧・証拠・Agent バッジ、実行条件、**カバレッジ表＋観測性メトリクス**（到達/未到達 URL と理由、試行結果、403/429 ブロック、劣化・脱落した probe/wave、in-scope scanner × carrier の **capability matrix**）を保持します。0 confirmed が「安全」を意味するとは限らないため、未確証と検査できなかった範囲も確認します |
| `report_executive.html` | 管理層向けサマリー |
| `report_developer.html` | 開発者向け詳細・修正観点 |
| `evidence.json` | Finding と証跡の機械可読 JSON |
| `reproduction.json`, `reproduce.sh` | 再現情報とコマンド |
| `report.sarif` | SARIF 2.1.0。全 Finding を result 化し、未確証は `level: note`。`properties.source` 等を含む |
| `remediation_plan.md`, `remediation_tasks.json` | 修正計画とタスク |
| `http_requests.jsonl`, `payloads.jsonl` | 通信・投入ペイロード監査ログ。秘匿ヘッダ等はマスク |
| `scope_blocks.jsonl` | 送信前に止めたスコープ外宛先と理由・送信元の操作（redirect/navigation/fetch 等）。宛先の秘匿値は伏字 |
| `probe_attempts.jsonl`, `probe_attempts_manifest.json` | 相関付きの送信・観測・判定と、計画した検査単位ごとの証跡完了状態 |
| `scan_config.json` | 実行設定スナップショット。秘匿値は伏字 |

通常・Agent・Hybrid で共有するログの自由テキスト秘匿化は、Digest / AWS SigV4 の認証値、URL エンコードされた認証ヘッダ、カンマ区切りの複数認証値も対象とします。

確実性を重視する通常層では、HTML レポートの Observability の直後に Coverage を表示します。`reached`、`attempts`、`by_status`、HTTP 403/429、未到達 URL と理由を Finding と分けて確認し、0 findings の場合も検査範囲と通信ブロックの有無を合わせて判断してください。これらは記録・集計用で、既存の検出判定やスキャン挙動は変更しません。

通常スキャンの共通 Playwright query/form と direct HTTPX JSON 送信は、明示的な baseline・control・attack の役割と実リクエスト ID を記録します。フォーム送信時にブラウザの HTML5 制約検証（`type="url"`、`required`、`pattern`、`maxlength` 等）によってプローブ送信が阻止された場合、同一プローブを `noValidate` / 型制約緩和（一時的 `type="text"` 化）により 1 回自動再試行します。実際にリクエストがペイロードを搬送して送信された場合のみ送達と確定し、クライアント側バリデーション起因の偽陰性を防ぎます（ファイル入力は除外）。SQLi の通常判定と XSS の dialog/reflection・等価性比較では、その ID と比較対象から判定を追跡できます。manifest の `logical_requests` はこの共通経路の送信試行数で、応答フックや判定行の数ではありません。通常のページ検査では、DOM-XSS の query/form と静的 JS 解析について flow・snapshot・観測・検証・復旧の親子関係も同じ台帳へ記録します。非 HTTP 行は送信件数に加算せず、未取得の外部 JS や欠落した親証跡は未完了として扱います。`clickjacking` と `security_headers` は共有 HTTP 応答の入力 hash と実行した各ヘッダ判定を記録し、後者の既存再検証も元判定と相関します。詳細と未対応経路は [Evidence completion](docs/evidence-completion.md) を参照してください。0 Finding・HTTP 成功・checkpoint 完了だけでは証跡完了や安全を意味しません。

GraphQL の発見 POST/GET、既存の schema・batch・DoS・注入検査も実送信と本文 hash に相関します。二段 DoS は両方の応答を参照し、再検証は元 Finding の判定・注入先・送信内容との一致を必要とします。秘密を含み得る query/variables と本文は台帳に保存せず、通信互換ログには応答済み要求の metadata を追加します。不正 JSON・曖昧なエラー・相関欠落を安全な陰性や再現成功として扱いません。

WebSocket の接続観測・切断・XSS/SQLi/OS/SSTI 注入試行も、実メッセージ送信・受信 frame の hash/長さと terminal envelope に相関します。再検証は元の同一スキャン判定・注入先・送信内容と一致するメモリ内コンテキストを必要とし、resume 後の欠落時は unexecutable として扱います。フレーム本文や機微 URL/トークンは台帳に保存せず、open 失敗・send 失敗・timeout・切断・不正データは安全な陰性や再現成功として扱いません。

メールヘッダインジェクション（`mail_header`）の OOB 確証も、9 種の改行バイパス変種ごとの実 HTTP 送信、受信観測、および OOB 受信箱判定と相関します。外部への無用な再送信を防ぐため Phase 4.5 再検証は行わず、単一試行での確証 Finding は発火した変種トークンにのみ帰属させます。台帳記録失敗時は Finding 自体と OOB 観測を保持したまま未確証（assumed/likely）とし、証跡のない確証偽称を防止します。ポーリング期限切れ（空メールボックス）は timeout として扱い、安全な陰性（no_match）に倒しません。生の RFC822 本文、生トークン、認証情報は台帳に永続化しません。

### Webhook

```bash
python3 main.py scan https://example.com \
  --notify-webhook https://hooks.example.invalid/... \
  --notify-severity high
```

確証済み Finding（`verified=true`）が通知重大度以上のときだけ Slack Incoming Webhook または汎用 JSON POST エンドポイントへ通知します。未確証はレポートに残りますが Finding 通知は送りません。通知失敗でスキャン本体は停止しません。serve の通知設定はポータルから管理します。

スキャン終了通知は終端状態に応じて `done`（完了）、`incomplete`（不完全）、`aborted`（中断）、`failed`（失敗）を区別します。不完全・中断・失敗は成功を示す緑色や「完了」ラベルでは通知せず、利用可能な伏字済み理由も添えます。CLI の `scan` は正常完了で終了コード 0、失敗で 1、不完全または中断で 2 を返します（監視画面を表示した場合は、結果確認後に終了するときにこのコードが返ります）。`batch` も各対象の終端状態を集計し、不完全な対象があれば 2、失敗があれば 1 を返します。

### REST / WebSocket

`serve` は `/api/v1/scan`、`/api/v1/scan/status`、`/api/v1/scan/findings`、`/api/v1/scan/results`、`/api/v1/scans`、認証必須の `/api/v1/upload`、スケジュール・履歴・手動巡回 API と `/ws` を提供します。トークン設定時は Bearer 認証が必要です。`/health` は稼働確認に使えます。

`POST /api/v1/scan` が返す `scan_id` は、その検査の出力ディレクトリ名です（例: `20261225_065547`、Agent は `agent_20261225_065547`）。画面のイベント、`/api/v1/scan/status`、`/api/v1/scans/{scan_id}/...` は同じ値を使います。`output_dir` に出力先の直下のフォルダを指定した場合は、その名前になります。名前が半角英数字と `.` `_` `-`（128 文字まで）でない場合（空白や日本語を含むなど）は、指定したフォルダへ出力したまま、`scan_id` は日時の形で決めます。同じ `serve` で別のフォルダの `scan_id` に使った値と同じ名前を指定した場合も同じです。

このリリースから、スキャン終了を表す公開 REST API と WebSocket の status は `error` ではなく `failed` を返します（`terminal_outcome.status` と同じ値です）。連携先は `failed` を失敗として判定してください。旧サーバーとの移行期間は、後方互換性のため `error` も失敗として受け付けると、どちらのバージョンにも対応できます。

### batch

`batch` は YAML に定義した複数 URL を順次実行し、個別成果物と統合サマリーを `output/batch_<timestamp>/` に保存します。

## 13. 認証・MFA・スコープ・TLS

通常モードでは、公開HTML shellを使うSPAでも、ログイン中に観測したスコープ内の安全なGET APIで匿名時の拒否と認証後の成功を比較して認証を確認します。並列ワーカーは独立したブラウザコンテキストで検査しますが、初期ログインのセッションは複製されるため、サーバー側の失効は複数ワーカーに影響し得ます。攻撃応答が401のときは、認証を確認済みの保護URLを同じセッションで一度GETし、失効と入力拒否を区別します。失効・確認不能・未送達の欄は未完了として記録し、checkpointの完了対象から外します。同じ単位の再試行は既定で2回までで、上限後の再開では理由付きの未完了としてスキップします。再検査する場合は認証を回復して新規スキャンを開始してください。観測したAPIへのアクセスが401/403でも、それだけではログイン失敗とせず、独立した成功証拠が揃った場合のログイン成功と保護アクセス未証明（unknown）を区別します。

### Cookie / ログイン / 権限昇格

```bash
python3 main.py scan https://example.com \
  --login-url https://example.com/login \
  --auth-user ops --auth-pass 'p@ss' \
  --login-user-field username --login-pass-field password \
  --login-success dashboard
```

ログイン成否は URL 変化だけでなく、ログインフォーム残存、失敗メッセージ、MFA 画面残留も確認します。Cookie を直接渡す場合は `--cookie` / `--cookie-file`、垂直権限昇格は `--low-priv-cookies` / `--low-priv-cookie-file`、複数アカウントは `--accounts` / `--accounts-file` を使用します。

`--allow-state-changing-probes` は POST/PUT/PATCH 等の状態変更を伴う可能性があります。変更してよい検証環境に限って有効にしてください。

通常層の注入検査では、状態変更プロファイルをダッシュボードまたは `--state-profile` で選べます。既定の `unrestricted` は既存の検出力と挙動を維持し、POST を含む全フォームを送信します。`controlled-write` は通常の POST 注入を続けながら、action・送信ボタン・URL に delete/remove/purchase/pay/transfer/send/logout などの破壊語がある操作を除外します。`read-only` は POST/PUT/PATCH/DELETE を送らず、GET/URL パラメータの検査だけを続けます。除外は Finding ではなく Observability の `state_change_skipped:<check>` に記録されるため、0 findings を「検査済みで安全」と解釈せず、見逃し範囲と合わせて確認してください。

### MFA

ここは確実性を重視する通常ツール層（`scan`）の認証付きスキャン補助です。脆弱性判定には影響せず、TOTP とメールコードをパスワード送信後の MFA 入力欄へ投入します。

TOTP は `otpauth://` URI、生 Base32、QR 画像のいずれかからネットワークなしで生成できます。`--mfa-totp-*` だけでも TOTP 方式へ自動昇格しますが、方式を明示する場合は次のように指定します。

```bash
export WSCAN_MFA_TOTP_URI='otpauth://totp/Example:ops?secret=<base32-secret>&issuer=Example'

python3 main.py scan https://example.com \
  --login-url https://example.com/login --auth-user ops --auth-pass 'p@ss' \
  --mfa-type totp --mfa-totp-uri "$WSCAN_MFA_TOTP_URI" --mfa-field otp
```

URI の代わりに `--mfa-totp-secret BASE32` または `--mfa-totp-qr code.png` も使えます。QR 読み取りには `qr` extra が必要です（checkout のルートで `python3 -m pip install '.[qr]'`）。シークレットや URI は保存されないため、毎回 CLI または `WSCAN_MFA_TOTP_URI` / `WSCAN_MFA_TOTP_SECRET` / `WSCAN_MFA_TOTP_QR` で渡してください。

ダッシュボードの「認証・Cookie」で QR 画像を選ぶと、TOTP 登録情報として検証し、発行者・アカウント・桁数・周期・アルゴリズムを表示します。成功時は Base32 シークレット（マスク表示）と生成条件を自動入力し、前の URI / QR パスを解除します。画像はこの読取機能では保存されず、シークレットは設定 export・ブラウザ保存・イベント履歴にも残りません。読取中や失敗後は、画像を選び直すか URI / Base32 / サーバ側パスを入力してからスキャンを開始してください。MFAを使わない場合は「無効」に切り替えられます。「読取済み」は登録情報が有効という意味で、対象システムへのログイン成功は実行時に確認します。

ログイン欄の name/id が一致しない場合、autocomplete・入力型・フォーム内の配置から候補を自動検出します。実画面で一意・可視・編集可能な欄だけに入力します。OTP 欄を指定したい場合は「OTP入力欄の CSS selector」、CLI の `--mfa-selector 'input[name="x1"]'`、または `WSCAN_MFA_SELECTOR` を使えます。明示 selector が見つからない場合に別の欄へ迂回して入力することはありません。

手動で選ぶには「手動巡回」で遠隔ブラウザを起動し、ログイン操作で OTP 画面へ進んで「OTP欄を指定」を押し、入力欄そのものをクリックします。選択した selector が認証設定へ反映されます。TOTP URI・Base32・QR のいずれかを設定してから遠隔ブラウザを起動した場合は、欄の指定と同時に現在コードを入力します。期限切れ時は「TOTPを再入力」で同じ selector へ新しいコードを入力できます。生成コードは API レスポンスやイベント履歴には含めません。複数の欄に1桁ずつ分割された OTP、iframe 内の欄など、自動で一意に特定できない画面では手動ログインで Cookie を取得してください。

従来の外部 MCP による TOTP 取得も引き続き利用できます。

```bash
# TOTP
export WSCAN_MFA_TOTP_COMMAND="node"
export WSCAN_MFA_TOTP_ARGS="/opt/mcp-totp-authenticator/dist/index.js"
export WSCAN_MFA_TOTP_LABEL="ops@example.com"
export TOTP_SECRET_1="<base32-secret>"
export TOTP_LABEL_1="ops@example.com"

python3 main.py scan https://example.com \
  --login-url https://example.com/login --auth-user ops --auth-pass 'p@ss' \
  --mfa-type totp --mfa-field otp
```

登録済みメールアカウントを使う場合、`WSCAN_MFA_EMAIL_ACCOUNT` と `mcp-email-server` 側の `account_name` を一致させます。

```bash
export WSCAN_MFA_EMAIL_COMMAND="uvx"
export WSCAN_MFA_EMAIL_ARGS="mcp-email-server@latest stdio"
export WSCAN_MFA_EMAIL_ACCOUNT="ops"
export MCP_EMAIL_SERVER_ACCOUNT_NAME="ops"
export MCP_EMAIL_SERVER_EMAIL_ADDRESS="otp@example.com"
export MCP_EMAIL_SERVER_PASSWORD="<app-password>"
export MCP_EMAIL_SERVER_IMAP_HOST="imap.example.com"

python3 main.py scan https://example.com \
  --login-url https://example.com/login --auth-user ops --auth-pass 'p@ss' \
  --mfa-type email
```

動的 IMAP は `--mfa-email-address`、`--mfa-email-imap-host`、`--mfa-email-imap-port`、`--mfa-email-imap-user` で指定し、パスワードは `WSCAN_MFA_EMAIL_IMAP_PASSWORD` を推奨します。メールは一覧取得後に本文を取得し、ポーリング開始後の新着からコードを抽出します。

### Bearer 認証

通常ツール層（`scan`）で Cognito などの静的 Bearer トークンを使う場合、`--bearer` は Authorization ヘッダ指定の近道です。ブラウザ巡回と httpx の全リクエストに同じヘッダを送ります。

```bash
export WSCAN_BEARER='<token>'
python3 main.py scan https://api.example.com --bearer "$WSCAN_BEARER"
```

環境変数は `WSCAN_BEARER` を使います（`--header "Authorization: Bearer <token>"` でも指定可、`--header`/`--header-file` の Authorization を優先）。トークンはローカルへ保存されないため、毎回 CLI または環境変数で渡してください。

> ⚠️ serve の保護トークン `WSCAN_AUTH_TOKEN` は**ダッシュボード/API を守る control-plane 用**で、スキャン対象へ送る Bearer とは別物です。`--bearer` はこれを参照しません（管理トークンが検査対象へ漏れるのを防ぐため）。対象用トークンは必ず `WSCAN_BEARER` か `--bearer` で渡してください。

> ℹ️ **Hybrid/Agent モードの認証連携・Bearer/カスタムヘッダ**: 対応済みです。CLI の `agent` は `--bearer`、`-H/--header`、`--header-file` を Agent ブラウザへ渡し、ダッシュボードの Agent と Hybrid Phase 1 は「認証・Cookie」の Bearer/カスタムヘッダ、TOTP シークレット、保存済みストレージ状態（storage_state）、およびスコープリストを引き継ぎます。Hybrid Phase 2 も同じ実効ヘッダを通常スキャンへ適用し、Phase 1 偵察で確立されたセッション Cookie はスコープ検証と保護リソース判定を経て Phase 2 に安全にハンドオフされます。明示した `Authorization` は Bearer 欄より優先されます。動的な `--header-refresh-cmd` は通常ツール層専用です。

既定のスコープ制御が有効な通常ツール層で `--header-refresh-cmd` を使うスキャンは、後から届く認証ヘッダが Service Worker 経由のリクエストから抜けるのを防ぐため、初期ヘッダが空でも Service Worker を無効化します。

### スコープ

- `target`: 巡回・攻撃してよい URL/オリジン/プレフィックス。
- `access`: ログインや外部 IdP のため到達してよいが攻撃してはいけない範囲。
- `exclude`: 削除、送信、決済、ログアウトなど避ける URL とフィールド。
- serve: `monitor.allowed_target_hosts` / `denied_target_hosts` でダッシュボード利用者が指定できるホスト自体を制限。

### TLS

PEM の cert/key は Playwright と httpx に使います。PFX/PKCS#12 は Playwright ブラウザアクセス用です。`--tls-ca-cert` と `--tls-verify` は httpx の直接リクエストでサーバ証明書を検証します。ブラウザ側は互換性維持のため HTTPS エラーを許容しながらクライアント証明書を提示します。

## 14. 高度機能

### API ファースト

```bash
python3 main.py scan https://api.example.com \
  --api-spec openapi.yaml \
  -H "Authorization: Bearer <token>" \
  --checks sqli xss mass_assignment graphql
```

OpenAPI 2.0/3.x、Swagger JSON/YAML、Postman Collection から URL、共通ヘッダ、JSON 操作を読み、フォームを辿れない API/SPA バックエンドを直接検査します。パスパラメータはサンプル値で具体化し、クエリはスキーマの既定値で補います。利用者が `-H` で渡した Authorization 等は spec の例示値より優先します。

### CMS / sitemap / SPA / JS

- `cms`: CMS の種類、バージョン、既知露出、危険な設定を確認します。
- sitemap/robots: 既定で未リンク URL のシードにします。`--no-sitemap-crawl` で無効化します。
- SPA: Angular / React / Next.js / Vue / Nuxt の固有マーカーを初回ページで検出すると、通常層の SPA クロールを既定で自動有効化します。一般的なページ構成だけでは有効化しない保守的判定です。`--no-auto-spa` で opt-out でき、明示 `--spa-crawl` は常に優先されます。(1) `history.pushState` フックとクリック探索で動的ルートを収集、(2) **描画確定待ち**（`networkidle` 上限付き＋ルート要素の描画完了）で `<app-root>` が空のまま抽出されるのを防止、(3) **描画中に観測した同一スコープの GET API/XHR エンドポイント**（クエリ付き。例: `/rest/products/search?q=`）を攻撃対象に自動追加し、URL パラメータとして注入検査します。観測した JSON ボディの POST も収穫し、JSON の葉を SQLi スキャナで検査します。JSON の構造化値を使った NoSQL 注入検査と、HTML/XHTML 応答に限った XSS 反射検査にも対応します（JSON 応答の反射は XSS として扱いません）。API 仕様がある場合は `--api-spec` を併用すると、画面から観測できないバックエンドも直接検査できます。
- 読み込んだ JS/JSON 資産からリンク候補を抽出する際、minified JS の正規表現リテラルや式片（`/(?:` `/16*(…` 等）を誤ってルートとして拾わないようフィルタします。無駄なクロールとプランナー LLM の浪費を抑え、実ルートへの到達性を保ちます。
- `js_static`: インライン/外部 JavaScript の危険な source-to-sink フローを静的確認します。

### flow / 手動巡回 / HAR / プロキシエクスポート

- `record`: navigate、fill、click、wait 等を JSON フローへ記録します。
- `manual-crawl`: 可視ブラウザで訪問 URL、フォーム、Cookie を JSON に保存します。
- ダッシュボード手動巡回: 可視ブラウザ、CDP スクリーンキャストによる遠隔操作、URL リスト取り込みの3方式です。
- HAR / API 仕様ファイル取り込み: `/app` の Scan Setup（「クロール・スコープ」詳細設定）からファイルアップロードまたはパス指定で利用できます（通常・Hybrid モード対応）。CLI からは `--har` / `--api-spec` で指定できます。取り込む URL・JSON 操作・`api_seed_urls` は対象範囲内だけに制限し、除外 URL にも従います。認証ヘッダは攻撃対象と同じ origin（スキーム・ホスト・ポート）から取ったものだけ、HAR の Cookie は攻撃対象か訪問先と同じ origin で domain が範囲内のものだけを採ります（ログイン URL を除外していても、そこで取れた資格情報は使います）。除外した件数と理由を記録し、取り込んだヘッダは利用者が指定したヘッダを上書きしません。対象の origin が複数ある場合は取り込んだヘッダがすべての対象へ送られ、同名のヘッダは後勝ちになります（`--header` と同じ扱い）。
- Proxy エクスポート取り込み: OWASP ZAP (JSON/HAR) または Burp Suite (XML) のエクスポートから、スコープ内のリクエストを抽出して通常スキャンのシードと JSON 操作（`mass_assignment` 等）に加えます。ダッシュボードの「スコープ・除外」設定からのファイル指定が基本で、CLI（`--proxy-export PATH`）は自動化向けの補助入口です。通常モードの機能として動作し、Cookie や Authorization などの秘匿情報は安全に伏字化・除外されます。

### ペイロード・WAF・レート制御

通常スキャンの注入系は、既定+community、LLM 不要の文脈適応 evolution、LLM 不要の mutation、LLM adaptive を加算的に使います。WAF 名を検出すると adaptive の回避ヒントへ反映します。`--max-payloads` は標準掃射を制限し、`--delay`、`--concurrency`、`--navigation-retries` で負荷と速度を調整します。

`--fast` はベストエフォートの高速プリセットです。初回の負荷確認には便利ですが、網羅性を優先する最終診断ではチェック、深さ、ペイロード上限を明示してください。

## 15. トラブルシューティング

### 対象へ接続できない

対象 URL、VPN、DNS、プロキシ、クライアント証明書、CA を確認します。社内 CA を検証する場合は `--tls-ca-cert` と `--tls-verify`、通信を観察する場合は `--proxy http://127.0.0.1:8080` を使います。

### 認証付きプロキシ

通常・Hybrid のブラウザは、認証付きの `--proxy` を手元（`127.0.0.1`）の中継を通して使います。上流プロキシのユーザー名とパスワードはブラウザへ渡さないため、検査対象の認証要求（401）へ送られることはありません。ブラウザに渡すのは実行ごとの使い捨ての資格情報で、401 を返す対象にはこの値が届くことがありますが、手元の中継以外では使えず、実行が終わると無効です。

- 対応する認証は Basic だけです。Digest / NTLM だけを受け付けるプロキシは使えません（console とレポートの observability に `proxy_error:auth_scheme_unsupported` が出ます。資格情報の誤りは `proxy_error:auth_rejected`）。平文 HTTP の 407 は応答画面がそのまま出るため、対象自身が `Proxy-Authenticate` 付きの 407 を返しても同じ note が出ます。
- `https://` のプロキシは証明書を検証します。ブラウザの接続は `scan` の `--tls-ca-cert` の CA で検証します（`proxy_error:tls_verification_failed`）。`--tls-verify` の有無にかかわらず検証します。
- httpx で直接送る検査は、プロキシの証明書の検証に `--tls-ca-cert` を使いません。社内 CA は環境変数 `SSL_CERT_FILE` にも指定してください。`SSL_CERT_FILE` は既定の CA を置き換える（中継や LLM API などの HTTPS 接続に効く）ため、必要な公開 CA も含むファイルにします。
- `--tls-ca-cert` は `scan` だけの指定で、`triage` / `record` / 手動巡回は OS と Python の既定の CA を使います。中継は Python の既定の CA を使うため、OS の証明書ストアにだけ入れた社内 CA は使えないことがあります。

### ログイン後の画面を検査できない

`--login-success` / `--logged-in-marker`、フィールド名、Cookie の domain/path/expiry を確認します。ダッシュボードの Event Log でログインフォーム残存、MFA、`Session expired` を確認してください。

### Agent / Hybrid が開始できない

`requirements-agent.txt`、API キー、provider とモデル、Ollama の疎通を確認します。Gemini は通常スキャン・triage・remediation では使えますが、現行の Agent CLI provider 選択肢には含まれません。

### LLM が不安定

`llm.timeout_seconds` と `llm.max_retries` を調整します。通常スキャンは fallback で完了できます。adaptive の一時失敗は checkpoint に未完として残るため、同じターゲット/チェック構成で `--resume` します。

### 検出が少ない

`--checks`、Depth、Max Forms、`--max-payloads`、SPA、sitemap、手動巡回、HAR、API spec、認証スコープを確認します。`--fast` や除外指定、低すぎる時間制限が原因でないか確認してください。

### 負荷を抑えたい

Depth、Max Forms、Max Payloads、Concurrency を下げ、Delay を増やします。状態変更プローブを有効にせず、ステージングで小さいスコープから開始してください。

### 詳細ログと切り分け

`output/<timestamp>/http_requests.jsonl`、`payloads.jsonl`、`checkpoint.json`、Event Log を確認します。追加の症状別手順は [トラブルシューティング](docs/troubleshooting_ja.md) を参照してください。

## 16. 免責・ライセンス

### 安全に利用するために

- Vulix を使う際は、対象環境へのアクセス権限を確認し、適用される法令や契約を守ることを推奨します。
- スキャンによって対象データの変更やサービスへの影響が生じる場合があります。許可された範囲を確認し、影響を把握したうえで利用してください。
- 自動検出には誤検知と見逃しがあります。特に Agent 未確証 Finding は、人手で証拠と再現性を確認してください。

### ライセンス

本ソフトウェアは MIT License の下で提供されます。全文はリポジトリ直下の [LICENSE](LICENSE) を参照してください。無保証で提供されます。
コントリビューションの手順は [CONTRIBUTING.md](CONTRIBUTING.md)、脆弱性の報告方法は [SECURITY.md](SECURITY.md) を参照してください。

### 設計参考元

Knowledge / Task の二重グラフ投影、探索と能動検査の分離、および証跡に基づく読取専用 Advisor の概念設計では **ARTEX** および **FURTEX** を設計参考元としています。これらの実行基盤や攻撃機能の移植はなく、すべて Vulix 独自の MIT ライセンス実装であり、不要な外部依存は追加していません。

`directory_artifacts` は `--checks directory_artifacts` または全 check 選択で有効になる加算的検査です。観測済み URL の親ディレクトリ、リンク・リダイレクト先と、観測済みファイル由来の `.bak`・`.old`・`.orig`・`~`・`.swp`・ZIP/TAR バックアップを同一 origin・許可 scope 内だけで GET 検査します。固定 wordlist の総当たりは追加しません。候補は origin ごとに最大 200 件、応答本文は最大 1 MB です。

Apache/nginx/IIS/Python の autoindex は見出し・親リンク・列・ファイル entry を組み合わせて分類します。単独 signal は tentative な証拠として保持し、再取得時の複合 signal と非存在リソースの control 比較を経て確定します。soft-404 の同一本文は抑止し、取得失敗や候補上限は安全とみなさず観測ログへ残します。`candidate_planned` / `candidate_executed` / `candidate_skipped` / `candidate_error` の scan notes は observability summary に集約されます。

`sourceMappingURL`、派生 `.js.map` と inline JSON map を解析し、内部パスまたは `sourcesContent` の公開を検知します。内容は有効な `secret_leak` scanner にも渡しますが、artifact finding の証拠本文は秘密保護のため保存しません。ブラウザ E2E benchmark は未計測で、純粋関数と HTTP fixture の脆弱・安全ツインで検証します。

### Advisor の提案カード

`/app` の Crawl → Task View に、Check Catalog と取得済みの Coverage・証跡を参照する
提案カードと Finding の結果レビューを表示します。観測と検査完了は別表示で、証跡不足は質問、
時刻不明・24時間を超えた観測は保留になります。採用・保留・棄却・再分析には担当と理由を入力します。
採用してもスキャンは起動せず、Finding の確証状態も変わりません。Scanner 設定へのリンクから、
人間が別途設定・実行します。LLM 未設定時も決定論の候補と理由を表示します。
詳細は [Advisor カード](docs/advisor-cards.md) を参照してください。

右側の Advisor パネルでは幅の変更、証跡を添付した質問、手動再分析、提案レビュー、Assessment memory へのノート保存ができます。通知は現在の Assessment の受動アラートと分析結果をまとめ、既読・通知元・重要度・頻度を設定できます。探索ビューと Scan Setup の探索開始面では 5 方式を併用選択し、許可範囲・セッション状態・予算を確認してから開始します。手動観測のみなら追加通信はありません。


### 正常入力値の管理（ダッシュボード・API・CLI）

基本の操作面はダッシュボードです。`/app#/settings` の「正常入力値の管理」から既定値・規則・名前付きプロファイルを管理し、Scan Setup では検査ごとのプロファイル選択と個別指定だけを行います。

- **Settings > 正常入力値の管理**:
  - 既定値一覧の検索・標準値/現在値/差分表示、個別リセット・全既定値リセット（規則とプロファイルは削除しません）。比較用・権限検査・自動登録の値は理由付きの読み取り専用表示です。
  - 有効/無効・用途（`baseline` / `crawl`）・一致条件・上書き可否（`overwrite`）・生成方式（`fixed` / `sequence` / `uuid` / `random` / `datetime` / `boundary_min` / `boundary_max` / `env`）を備えた順序付き規則の編集と並び替え。
  - 名前付きプロファイルの作成・複製・編集・削除・有効化。
  - 下書きに対する試し引き（Preview: 出所・採用規則・一致規則・未採用/不明理由を表示）。
  - 明示的な保存操作（`revision` 競合時は 409 を表示して下書きを保持し、自動上書きしません）。
  - 専用 JSON 書き出し・読み込み（検証 → 差分確認 → 確定/キャンセル。ID・順序・型を往復保持し、環境変数の実値は含めません）。
- **Scan Setup（検査ごとの指定）**:
  - プロファイル選択と個別指定（`NAME=VALUE`）だけを指定できます（案件の既定へは保存しません）。
  - プロファイル未指定時は「組み込みのみ」ではなく、保存済みの有効プロファイルを継承します（現在の有効プロファイル ID と出所を画面に表示）。未知の明示プロファイル ID は黙って継承せず拒否します。
  - 再開時はチェックポイントの開始時スナップショットを読み取り専用で固定表示し、保存設定の変更や再読み込みの影響を受けません。「再開を解除して新しい検査にする」を押した場合のみ新しい選択・種へ切り替わります。
  - 一般の Scan Setup 設定書き出しでは `test_values` / `test_value_profile` / `test_value` を省略し、省略理由を表示します（管理画面の専用書き出しを使用）。一般設定の読み込み時にこれらが欠落している場合は現在の選択を維持します。
- **モード別の振る舞い**:
  - **通常スキャン**: 開始時に確定したスナップショットから決定論的に正常値を供給します。
  - **Agent モード**: 共有解決器を任意の提案ツール（`suggest_test_value`）として利用でき、Agent が別の値や攻撃ペイロードを選ぶ自由を妨げません。`env` 規則は象徴参照（`{kind: "environment", name: "WSCAN_TV_..."}` と `binding_id`）のみを返し、文脈拘束入力（`input_bound_test_value`）が実 URL・欄・form action/method・規則一致を検証したときだけ実値を入力します。
  - **Hybrid モード**: 実行開始時に一度だけ設定・プロファイル・個別指定・種・開始時刻を確定して送信前にスナップショット保存し、Phase 1（Agent 偵察）と Phase 2（通常スキャン）および再開で同一ランタイム／スナップショットを共有します。

API（serve 専用）は `/api/v1/settings/test-values`（GET / PUT、`revision` 競合は 409）、
`/preview`、`/reset`（`{revision, kind}`、kind 省略は全既定値）、`/export`（GET）、
`/import`（`{config}` で検証・差分確認、`{config, revision, confirm: true}` で確定）を提供します。

YAML の `test_values:` にも同じ設定を書けます。要求 > YAML > 保存 > 内蔵の順で、
検査開始時に確定します。CLI（`scan` / `agent`）の個別指定は `--test-value q=sample`（複数可）、
プロファイル選択は `--test-value-profile NAME` です。個別指定 > プロファイルの規則 >
全体の規則 > プロファイルの既定 > 利用者の既定 > 内蔵。同じ層では最初の一致を採用します。

通常の checkbox/radio は巡回時の選択を記録し、兄弟欄の検査前にその選択へ戻します。
認証・トークン欄と検査対象は変更しません。選択記録のない古い checkpoint は現在の選択を使い、
再開時に記録し直しません。選択肢が変わって同定できない場合は一度取り直し、解決しなければ
フォーム変更の理由を記録して送信失敗として扱います。

```yaml
test_values:
  defaults:
    type.email: tester@example.test
  rules:
    - id: customer-name
      purpose: baseline
      match:
        field: {mode: exact, value: customer}
      value: {generator: fixed, value: sample}
```

生成方式は fixed・sequence・uuid・random・datetime・boundary_min・boundary_max・env。
同じ検査の同じ入力では一定で、再開時は checkpoint の設定・種・開始時刻を使います。
保存を変更しても再開中の値は変わりません。巡回時の有効な元値と同じ値は保持し、
上書きする規則には `overwrite: true` を指定します。認証欄・hidden・動的トークンは
規則で上書きできません。比較用・権限検査・自動登録の値は一覧表示だけです。
攻撃ペイロードとは別の設定です。

秘密は固定値にせず `{generator: env, name: WSCAN_TV_SAMPLE}` と参照します。
4〜4096 文字の専用環境変数だけを使用し、値は export や preview・プロンプト・監査ログに返しません。
再開時に環境変数が未設定・変更済みなら停止します。正規表現は fullmatch で 200 文字まで、
対象は 100 文字までです。グループの繰り返し・入れ子・先読み・後方参照等は拒否します。

### 検査値カタログの管理（Settings・API）

`/app#/settings` には、正常入力値とは別の領域として「検査値カタログの管理」カードがあります。
**現時点では管理・検索・履歴・取り込み・書き出しのみ対応しており、保存した検査値や集合はまだ検査（スキャン）には使われません。**

- **項目・組み込み出どころ・集合**:
  - カテゴリ・タグ・用途・適用条件・対象検査・出どころ・互換性状態で検索し、利用者項目の追加・新版作成（旧版を保持）・無効化を行えます。値はすべて文字として描画し、HTML として解釈しません。
  - 組み込みの既定値・コミュニティ値・スキャナ固有の固定集合は件数と参照のみ表示し、本文は複製しません。共通の標準候補列（`sqli` / `xss` / `os` / `path_traversal`）を通らない出どころは集合に入れられない理由を表示します。
  - 集合は標準候補列に対する `append`（後ろへ追加）または `replace`（標準候補列のみ置換。補助 wave は残ります）と順序付き参照で構成します。
  - 秘密参照（`secret_ref`）は既存の環境変数名のみ保存し、実値の入力欄や書き出し・ログ出力は設けません。
- **保存・履歴・競合・破損**:
  - `output/wscan_settings.json` の `payload_catalog` 節へ 0600・原子的・ロック付きで保存します（カタログ本体・取り込みデータ上限 1,000,000 bytes、API 要求本文上限 2,065,536 bytes、履歴最大 20 件・保存全体 8 MB まで）。
  - すべての更新に `revision` を要求し、競合（409）時は画面の下書きを消さずに最新確認・保持・破棄を選べます。過去版の復元は新しい `revision` として保存します。
  - 壊れた節や `.corrupt` 退避ファイルがある場合は自動初期化せず 409 を返し、他の Settings 節と退避ファイルを保ったまま明示的な復旧取り込みだけを受け付けます。
- **API（serve 専用・認証と Origin 保護対象）**:
  - `GET / PUT /api/v1/settings/payload-catalog`（一覧・検索・保存）
  - `GET /api/v1/settings/payload-catalog/history`・`POST /api/v1/settings/payload-catalog/restore`（履歴一覧・復元）
  - `POST /api/v1/settings/payload-catalog/import`（JSON / CSV / Text の下見と、digest・revision・source digest 一致時の確定）
  - `GET /api/v1/settings/payload-catalog/export?format=json|csv|text`（JSON 完全往復、CSV 項目のみ・数式対策付き、Text 1 行 1 値・欠落件数通知）
