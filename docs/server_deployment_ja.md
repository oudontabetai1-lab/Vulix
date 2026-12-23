# サーバーホスティング / イントラネット公開ガイド

Vulix（旧称 WScan）のダッシュボードをサーバー上で常時起動し、社内ネットワーク（イントラネット）の
ブラウザから操作するための手順をまとめます。`serve` モードは常駐型に対応しており、
1 度の起動で何度でもスキャンを実行できます。

> ⚠️ **セキュリティ上の注意**
> WScan は実際に攻撃ペイロードを送信する強力なツールです。ネットワークに公開する場合は
> **必ずアクセストークン（`--auth-token` / `WSCAN_AUTH_TOKEN`）を設定**してください。
> トークン未設定の場合、ポートに到達できる全員がスキャナーを操作できてしまいます。

---

## 1. 概要 — サーバーモードの挙動

`serve` モードは次のように動作します。

- 既定で `0.0.0.0` にバインドし、同一イントラネット内の他端末からアクセス可能。
- アクセストークンを設定するとログイン画面が表示され、未認証アクセスは拒否されます。
  - ブラウザ（`Accept: text/html`）→ `/login` へリダイレクト
  - API / XHR → `401 Unauthorized` (JSON)
- スキャン完了後もサーバーは終了せず、ダッシュボードは次のスキャン入力待ちに戻ります。
- ヘッドレスサーバーではホスト側ブラウザを自動起動しません（`--no-open-browser` 既定）。

### 画面構成（サーバーポータル）

サーバー利用に最適化した 2 画面構成です。

| パス | 画面 | 役割 |
| --- | --- | --- |
| `/` | **ポータル** | スキャン履歴一覧、レポートのブラウザ閲覧 / ダウンロード、成果物の一括 zip ダウンロード・削除、実行中スキャンの状態表示と停止、新規スキャン起動 |
| `/monitor` | **ライブモニター** | スキャン設定フォームと、実行中のリアルタイム進捗（WebSocket）。攻撃プラン確認・手動ペイロード等の高度機能 |

- **レポートはブラウザから直接閲覧できます**（リモートでもサーバー側ファイルパスを開く必要はありません）。
  各スキャンの成果物は `/reports/<scan_id>/report.html` で配信され、関連アセット（スクリーンショット・
  `evidence.json` 等）も同じフォルダから提供されます。
- 履歴はサーバーの `output/`（コンテナでは `/app/output` ボリューム）配下を走査して生成されます。
- 実行中のスキャンはポータルの「停止」または `/monitor` の「中断」から停止でき、部分レポートが保存されます。

#### ポータル / 管理系の主な API

| メソッド・パス | 用途 |
| --- | --- |
| `GET /api/v1/scans` | スキャン履歴（対象・検出数・重大度内訳・状態）の一覧 |
| `GET /reports/{scan_id}/report.html` | レポートをブラウザで閲覧 |
| `GET /api/v1/scans/{scan_id}/download` | 成果物フォルダを zip でダウンロード |
| `DELETE /api/v1/scans/{scan_id}` | スキャン成果物を削除（実行中スキャンは不可） |
| `GET /api/v1/scans/{scan_id}/diff` | 同一対象の前回スキャンとの差分（新規/修正済み/継続） |
| `GET /api/v1/scans/{scan_id}/crawl-graph` | 指定スキャンのクロールグラフ（ノード・エッジ・完全性保証）を取得 |
| `POST /api/v1/scans/prune` | 保持ポリシーを今すぐ適用し古いスキャンを削除（ポータルの「🧹 整理」ボタン） |
| `POST /api/v1/scan/abort` | 実行中スキャンの停止を要求 |
| `GET/POST /api/v1/settings` | 通知(Slack/Webhook)設定の取得・更新（`POST /api/v1/settings/test` でテスト送信） |
| `GET/POST /api/v1/schedules` | 定期スキャンの一覧・登録（`{id}/toggle` で有効切替、`DELETE` で削除） |
| `GET /api/v1/audit` | 管理操作（開始/中断/削除/整理/設定/スケジュール変更）の監査ログ |

`GET /api/v1/scans` のレスポンスには履歴 `scans` に加え、合計使用量と保持ポリシーを示す
`storage`（`total_bytes` / `scan_count` / `retention_days` / `retention_max_scans`）が含まれます。
ポータル上部に使用量と保持設定が表示されます。

### 主なオプション / 環境変数

| 項目 | CLI フラグ | 環境変数 | 既定値 |
| --- | --- | --- | --- |
| バインドアドレス | `--host` | `WSCAN_HOST` | `0.0.0.0` |
| ポート | `--port` | （`config/wscan.yaml` の `port`） | `8765` |
| アクセストークン | `--auth-token` | `WSCAN_AUTH_TOKEN` | （無効） |
| ブラウザ自動起動 | `--open-browser` / `--no-open-browser` | — | localhost バインド時のみ起動 |
| 出力の保持日数 | （`config/wscan.yaml` の `retention_days`） | `WSCAN_RETENTION_DAYS` | `0`（無制限） |
| 出力の保持件数 | （`config/wscan.yaml` の `retention_max_scans`） | `WSCAN_RETENTION_MAX_SCANS` | `0`（無制限） |
| 無認証でグローバル公開を許可 | `--insecure` | — | 無効（グローバルIP＋無トークンは起動拒否） |
| 対象スコープ(許可) | （`config/wscan.yaml` の `allowed_target_hosts`） | `WSCAN_ALLOWED_HOSTS` | 空（無制限） |
| 対象スコープ(拒否) | （`config/wscan.yaml` の `denied_target_hosts`） | `WSCAN_DENIED_HOSTS` | 空 |
| スキャンの上限時間(分) | （`config/wscan.yaml` の `scan_timeout_minutes`） | `WSCAN_SCAN_TIMEOUT_MIN` | `0`（無効） |
| プロキシ配下のIP信頼 | （`config/wscan.yaml` の `trust_proxy`） | `WSCAN_TRUST_PROXY` | `false` |
| 追加の信頼 Origin と許可ホスト | （`config/wscan.yaml` の `allowed_ws_origins`） | `WSCAN_ALLOWED_WS_ORIGINS` | 空（同一オリジン。名前は `localhost` のみ） |

> セキュリティ: 社内イントラネット利用を想定し、ループバックやプライベートIP
> （`192.168.0.0/16` `10.0.0.0/8` `172.16.0.0/12` 等。`0.0.0.0` バインドは実 LAN IP で判定）
> へはトークン無しでも起動できます（警告のみ表示）。一方、**グローバルIP** へトークン無しで
> 起動しようとすると、無認証公開を避けるため**既定で起動を拒否**します（`--auth-token` を
> 設定するか、`--host 127.0.0.1`、どうしても無認証公開する場合のみ `--insecure`）。
> イントラネットでも認証が必要な場合は `--auth-token` を設定してください。
> ログインは IP 単位で連続失敗が続くと一時的にロックアウトします（総当たり対策）。
> `allowed_target_hosts` を設定すると、そのホスト（サブドメイン含む）以外への
> スキャンを拒否し、範囲外/内部資産への誤爆・悪用を防げます。

保持ポリシー（`retention_days` / `retention_max_scans`）を設定すると、serve 起動時と各スキャン完了時に
`output/` 配下の古いスキャン成果物が自動削除されます（実行中スキャンは保護）。0 のときは無制限（既定）。
ディスクを圧迫しがちな長期運用サーバーでの肥大化防止に有効です。

トークンは推測されにくい長い文字列を使ってください。

```bash
openssl rand -hex 16   # 例: トークン生成
```

---

## 2. 直接起動（最小構成）

[README の本体導入手順](../README.md#本体) を済ませ、checkout のルートで実行します。

```bash
export WSCAN_AUTH_TOKEN="$(openssl rand -hex 16)"
echo "Token: $WSCAN_AUTH_TOKEN"   # 利用者に共有

python3 main.py serve --host 0.0.0.0 --port 8765 --no-open-browser
```

起動時のパネルに、バインド先・推定イントラネット URL・認証状態が表示されます。
社内の端末から `http://<サーバーのLAN IP>:8765` を開き、トークンでログインします。
LAN など接続可能な範囲を広げる場合は、`WSCAN_AUTH_TOKEN` による認証に加え、ファイアウォール等で接続元を制限してください。

---

## 3. Docker / docker-compose（推奨）

Chromium と依存ライブラリを同梱したコンテナとして配布できます。既定ではポートをホストの
`127.0.0.1` にのみ公開するため、同じサーバー上のブラウザから `http://127.0.0.1:8765` で接続します。

```bash
# 1) トークンを設定
export WSCAN_AUTH_TOKEN="$(openssl rand -hex 16)"

# 2) ビルド & 起動（バックグラウンド）
docker compose up -d --build

# 3) アクセス（既定はホストの loopback のみ公開）
#    http://127.0.0.1:8765  （トークンでログイン）

# ログ確認 / 停止
docker compose logs -f
docker compose down
```

LAN 上の他端末から接続したい場合は、公開アドレスを `WSCAN_BIND_HOST` で明示します。

```bash
export WSCAN_AUTH_TOKEN="$(openssl rand -hex 16)"
export WSCAN_BIND_HOST=0.0.0.0   # 特定の LAN IP に絞る場合はその IP を指定
docker compose up -d --build
# アクセス: http://<サーバーのLAN IP>:8765  （トークンでログイン）
```

> ⚠️ **公開範囲を広げるときの注意**
> LAN など接続可能な範囲を広げる場合は、`WSCAN_AUTH_TOKEN` による認証と、ファイアウォール等による
> 接続元の制限が必須です。認証トークンを未設定のまま公開すると、ポートに到達できる誰もが
> スキャナーを操作できてしまいます。
>
> Linux の Docker では、公開（publish）したポートへの通信が ufw の規則より先に処理されるため、
> ufw では接続元を制限できません。Docker の `DOCKER-USER` チェーンや、ホスト側の別の手段で
> 接続元を制限してください。
>
> Docker のブリッジネットワークでは、コンテナ内から見える自身の IP がプライベート IP になるため、
> `serve` の「グローバル IP なら無認証での起動を拒否する」判定（`_bind_is_intranet`）はコンテナ内の
> IP で行われ、効きません。公開範囲にかかわらず `WSCAN_AUTH_TOKEN` を必ず設定してください。

- 生成レポートはホストの `./output` に永続化されます。
- `./config/wscan.yaml` を編集すればスキャン既定値を再ビルドなしで変更できます。
- LLM を使う場合は `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY` を
  環境変数として渡してください（`docker-compose.yml` 参照）。
- Chromium 向けに `shm_size: 1gb` を指定済みです。

`docker run` 単体で起動する場合（この例は loopback のみに公開。`docker run -p` の既定は全インタフェース）:

```bash
docker build -t wscan:latest .
docker run -d --name wscan -p 127.0.0.1:8765:8765 --shm-size=1g \
  -e WSCAN_AUTH_TOKEN="$(openssl rand -hex 16)" \
  -v "$(pwd)/output:/app/output" \
  wscan:latest
```

LAN へ公開するときは `-p 0.0.0.0:8765:8765`（または特定の LAN IP）とし、上記と同じく
認証トークンとファイアウォール等の接続元制限を併用してください。

---

## 4. リバースプロキシ / HTTPS

社内で TLS 終端を行うリバースプロキシ（Nginx 等）の背後に置く場合、WebSocket の
アップグレードを通すよう設定してください。ダッシュボードは HTTPS 配信時に自動で
`wss://` へ切り替わります。

```nginx
server {
    listen 443 ssl;
    server_name wscan.intra.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass         http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header   Upgrade $http_upgrade;
        proxy_set_header   Connection "upgrade";
        proxy_set_header   Host $http_host;   # ブラウザが見ているホスト:ポートをそのまま渡す
        proxy_set_header   X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;   # 長時間スキャン中の WS 切断を防ぐ
    }
}
```

プロキシで TLS を終端する場合、WScan 自体は `127.0.0.1` バインドに絞ると安全です
（`--host 127.0.0.1`）。

### WebSocket の接続元（Origin）の確認

`/ws` は認証に加えて、ブラウザが送る `Origin` を確認します。別サイトのページが、利用者の
Cookie を使って接続することを防ぐためです。

| 接続元 | 結果 |
| --- | --- |
| `Origin` のホストと実効ポートが、リクエストの `Host` と同じ | 許可 |
| `monitor.allowed_ws_origins` に指定した Origin | 許可 |
| `Origin` ヘッダなし（CLI などの非ブラウザ） | 許可（認証は従来どおり必要） |
| それ以外（別ホスト、別ポート、`null`、`localhost` と `127.0.0.1` の混在など） | 拒否（HTTP 403） |

WScan が TLS を直接受ける場合（または `X-Forwarded-Proto: https` が信頼された場合）は、
`http://` の Origin を拒否します。`X-Forwarded-Host` は参照しません。

トークン設定時は、リバースプロキシ配下で次のどちらかが必要です。

- 上の例のように `Host` をそのまま渡す（`Host` を書き換えると接続できません）。
- 公開 URL の Origin を指定する。

トークン未設定時は、さらに `Host` の確認（[接続先の名前の確認](#接続先の名前の確認トークン未設定時)）も
行うため、`Host` を転送するだけでは足りません。この場合も公開 URL の Origin を
`monitor.allowed_ws_origins`（`WSCAN_ALLOWED_WS_ORIGINS`）に指定してください。

```yaml
# config/wscan.yaml
monitor:
  allowed_ws_origins: ["https://wscan.intra.example.com"]
```

```bash
export WSCAN_ALLOWED_WS_ORIGINS="https://wscan.intra.example.com"   # 複数は空白/カンマ区切り
```

指定は `scheme://host[:port]` の完全一致で、ワイルドカードは使えません。拒否すると、サーバーの
ログに `Rejected /ws connection from untrusted Origin` と Origin の値が出ます。
この設定は WebSocket だけでなく、下の「状態を変える HTTP 要求の確認」と「接続先の名前の確認」にも
効きます。

### 状態を変える HTTP 要求の確認

POST / PUT / PATCH / DELETE は、認証の有無にかかわらず次の条件で拒否します。

- `Origin` があり、上の表で「拒否」になる（HTTP 403）。
- `Origin` がなく、`Sec-Fetch-Site: cross-site`（HTTP 403）。
- `/api/` で本文があり、`Content-Type` が `application/json` でない（HTTP 415）。
  ファイルアップロードの API は対象外です。

`Origin` も `Sec-Fetch-Site` もない要求（curl / CI）はこれまでどおり通りますが、JSON を送る
ときは `Content-Type: application/json` を指定してください。

`header_refresh_cmd` はシェルでコマンドを実行するため、`serve` では要求から受け付けません
（`scan --header-refresh-cmd` で使ってください）。

### 接続先の名前の確認（トークン未設定時）

認証トークンが無い場合は、要求の `Host` が次のどれかでなければ 403 で拒否します。画面・API・
静的ファイル・レポート・WebSocket のすべてが対象です（DNS rebinding 対策）。

- IP アドレス（`192.168.1.10`、`[::1]` など。ポートは問わない）
- `localhost`
- `monitor.allowed_ws_origins` / `WSCAN_ALLOWED_WS_ORIGINS` に指定した Origin のホスト名
  （この確認では scheme とポートを見ない）
- `serve --host` に指定した名前

`Host` が無い・複数ある・解釈できない場合も拒否します。`X-Forwarded-Host` は参照しません。
`scan` / `agent` / `batch` が起動するダッシュボードにも適用されます。

社内 DNS 名、`hosts` に登録した名前、mDNS 名（`*.local`）、Docker のサービス名などで
**トークンなし**のまま使っていた場合は、次のどちらかで移行してください。

```bash
export WSCAN_AUTH_TOKEN="$(openssl rand -hex 16)"             # 推奨: トークンを設定する
export WSCAN_ALLOWED_WS_ORIGINS="http://scanner.internal:8765" # または許可ホストに足す
```

`config/wscan.yaml` の `monitor.allowed_ws_origins` でも指定できます。`docker compose` で使う場合は
トークンの設定か YAML を使ってください（付属の compose ファイルはこの環境変数をコンテナへ
渡しません）。コンテナのヘルスチェック（`127.0.0.1`）はそのまま通ります。

### 画面・API から指定できるパス

画面や API の要求に含まれるファイルパスは、トークンの有無にかかわらず次の範囲に限ります。
範囲外は、項目名を示して拒否します（黙って無視はしません）。

| 使い方 | 指定できる場所 |
| --- | --- |
| 書き込み（`output_dir`、手動巡回の保存先、`learning_file`） | 出力ディレクトリ `output/` の中。`uploads/`、監査ログ、保存済み設定などサーバー管理のファイルは不可 |
| 読み込み（TLS 証明書・鍵・CA、TOTP の QR 画像、ペイロード、手動巡回 JSON、Proxy エクスポート、`storage_state`、API 仕様、アカウントファイル） | `output/`（アップロード先 `output/uploads/` を含む）の中 |

- 解決した実体の場所で判定します（`..`、絶対パス、シンボリックリンクで範囲外を指せません）。
  `~`、`$`、`%` を含む指定は受け付けません。
- 手動巡回の保存先は拡張子 `.json` が必要です。画面の既定値は `output/flows/manual_crawl.json` に
  変わりました。CLI の `manual-crawl` / `record` が `flows/` に作ったファイルを画面で使うには、
  アップロードするか CLI で指定してください。
- URL 欄（対象 URL、ログイン URL、フローの移動先など）は `http://` / `https://` に限ります。
- CLI の引数と、運用者が `config/wscan.yaml` や環境変数で指定したパスはこれまでどおり使えます
  （要求で別の値に上書きする場合は上の制限が掛かります）。
- 保存済みの定期スキャンや再実行の設定に範囲外のパスが残っていると、実行時に拒否します。
  パスを直して保存し直してください。

移行するには、ファイルをアップロードする（または `output/` の中へ置く）か、CLI / 設定ファイルで
指定してください。Proxy エクスポートは `.json` / `.xml` / `.har` をアップロードするか、`output/` の
中へ置くか、CLI の `--proxy-export` を使ってください。

---

## 5. API / CI からの利用

トークン設定時は、API 呼び出しに `Authorization: Bearer <token>` を付与します。

```bash
TOKEN=xxxxxxxx
BASE=http://wscan.intra.example.com:8765

# スキャン開始
curl -s -X POST "$BASE/api/v1/scan" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"config": {"url": "https://target.intra.example.com", "checks": ["xss","sqli"]}}'

# ステータス / 結果取得
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/scan/status"
curl -s -H "Authorization: Bearer $TOKEN" "$BASE/api/v1/scan/results"
```

このリリースから、スキャン終了 status は REST API と WebSocket の両方で `error` ではなく `failed` を返します。CI や外部連携は `failed` を確認してください。旧サーバーとの移行期間には、`error` も失敗として受け付けることで新旧両方に対応できます。

非ブラウザの WebSocket クライアントは `ws://<host>:<port>/ws?token=<token>` で接続できます。
`/health` のみ認証不要です（コンテナのヘルスチェック用）。

---

## 6. トラブルシュート

| 症状 | 対処 |
| --- | --- |
| 他端末からアクセスできない | `--host 0.0.0.0` で起動しているか、サーバーのファイアウォールで該当ポートが開いているか確認 |
| ログイン後すぐ弾かれる | トークンが一致しているか確認。Cookie をブロックしていないか確認 |
| ログインの送信が 403 になる | プロキシが `Host` を書き換えていないか確認。書き換える場合は公開 URL の Origin を `allowed_ws_origins` に指定 |
| どの画面も 403 で「接続先の名前は許可されていない」と出る | トークンを設定するか、その名前の Origin を `allowed_ws_origins` に指定（[接続先の名前の確認](#接続先の名前の確認トークン未設定時)） |
| スキャン開始などが「画面や API から指定できるのは…」で拒否される | アップロードを使うか、`output/` の中のパス、または CLI / 設定ファイルで指定（[指定できるパス](#画面api-から指定できるパス)） |
| WebSocket が切れる | リバースプロキシの `Upgrade`/`Connection` ヘッダと `proxy_read_timeout` を確認 |
| WebSocket がつながらず再接続を繰り返す (403) | サーバーログに Origin か `Host` の拒否が出ていれば、プロキシの `Host` か `allowed_ws_origins` を確認（[Origin の確認](#websocket-の接続元originの確認)） |
| Chromium が起動しない (Docker) | `--shm-size=1g` を指定しているか確認 |
| ブラウザがサーバー上で開く | `--no-open-browser` を付ける（Docker 起動時は既定で無効） |
