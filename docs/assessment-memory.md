# 検査メモリ API

通常・Agent・Hybrid および共通ワークスペース共通のバックエンド API です。`/app` 右側の常駐 Advisor パネルからノート・証跡参照・レビュー記録の保存に利用できます（導入・利用導線の全体像は [探索専用・Advisor・共通ワークスペース 導入・運用ガイド](exploration-and-advisor-guide_ja.md) を参照）。
検査記録と学習フィードバックを分け、Finding の確証、実行承認、scope は変更しません。

## 認証と階層

serve の `WSCAN_AUTH_TOKEN` または `--auth-token` を設定してください。認証なしではこの API は403です。
Bearer token または既存のログイン Cookie を使います。共有 token は単一 operator の資格情報です。
異なる token は別アカウント領域になります。同じ token を共有した利用者同士の分離はありません。
token を変更すると旧領域は見えなくなるため、再開時は同じ token と state ディレクトリを使ってください。
アカウント識別値と、それを含む内部 actor は API レスポンスや更新履歴の表示データには含めません。
保存先では隔離照合用の識別値を保持するため、state ディレクトリは機密として管理してください。

Project > Assessment > Scan の ID は既存の workspace context と揃えて指定します。
従来の `inspection_id` に相当する ID を `assessment_id` として使います。
API はアカウントをリクエストから受け取らず、認証された operator に固定します。
Scan や参照先の ID は関連を記録するための値であり、スキャン結果を取得・確証するものではありません。

## 操作

基点は `/api/v1/projects/{project_id}/assessments/{assessment_id}/memory` です。

| メソッド・相対パス | 操作 |
| --- | --- |
| GET | 検査内の一覧。`scan_id` / `conversation_id` で絞込み |
| POST | 記録の作成 |
| PATCH `/{id}` | 内容・来歴・参照先・期限の更新。過去の内容と来歴は追記履歴に保持 |
| DELETE `/{id}` | 記録とその履歴の削除 |
| GET `/export` | 本文・添付内容・参照先を除いた記録一覧の JSON エクスポート |
| GET `/feedback` | 人手レビューを既存 ExperienceRecord 形式の advisory 参照として取得 |
| GET `/shared` | 明示レビュー済みの一般化済みテキストだけを共有候補として取得 |

POST の例（認証ヘッダーは省略）:

```json
{"kind":"note","content":"次回確認する点","provenance":"human_edited","scan_id":"scan-one","references":["finding-one"],"retention_seconds":2592000}
```

`kind` は `knowledge`（検査内の累積知識）、`observation`（Scan 必須）、`note`、
`attachment`（テキストまたは参照の記述）、`conversation`（conversation_id 必須）、`review` です。
バイナリアップロードは提供しません。添付のリンク先は自動取得しません。
`provenance` は `ai_generated`、`human_edited`、`rejected`、`false_positive`、`unconfirmed`（既定）。
`scan_id` と `conversation_id` は一度設定すると、変更や空文字への解除はできません。
AI の出力は呼出側が `ai_generated` を指定してください。未確認と確証済みは別です。
認証された API 呼出者がレビューを登録します。AI が自分の出力を承認するための API ではありません。

## 保存・削除・共有

保存は `state_paths.default_state_dir()` 配下の `assessment_memory/` にある既存 FileKnowledgeStore です。
アカウント・Project・Assessment を含む保存キーとレコードの context を両方照合します。
原子的な書込み、削除、保有期限の物理削除は Storage Port に委譲します。
既定期限は30日で、更新すると指定期限（省略時は前回の期間）を更新時から数え直します。
保有期限の上限は5年（365日×5）です。上限を超える指定は拒否します。
期限切れは読取結果から即時除外し、一覧アクセスまたは Storage Port の `prune_expired()` で物理削除します。
履歴は最大100更新、本文は32000文字、参照先は30件です。上限到達時はエラーとなり、過去の履歴を黙って切りません。

既知の秘密・Cookie ヘッダー・URL 資格情報・機微 query を保存前に秘匿化します。
保存と共有判定の両方で既存の LLM プライバシー処理と URL 秘匿化を使います。
NFKC 正規化と最大4回の URL デコード後も検査し、検査上限を超える多重エンコードは
保存時には伏字に、共有時には拒否とします。エンコードされた秘密が見つかった場合も原文全体を伏せます。
任意の自由文の秘密を自動識別しきることはできないため、本文に機密を貼り付けないでください。
エクスポートは本文と履歴・URL を含めず、ID・種類・来歴・作成/更新/期限の日時だけを返します。
フィードバックは本文を複製せず、期限内のレビューを advisory 参照として投影します。
対象は人が明示的に判断した `human_edited`、`rejected`、`false_positive` のレビューだけです。
未確認や AI 生成のレビューは学習フィードバックに含めません。
元レビューの削除・期限切れに連動して消え、確証・承認・scope の変更には利用しません。

`config/wscan.yaml` の `assessment_memory.share_generalized` は既定 `false` です。
共有候補にするには `true` にしたうえで、記録に `share_requested: true`、`reviewed: true`、
`provenance: human_edited`、機密を除去し一般化した `generalized` を明示します。
URL・メール・IP・既知の秘密を含む一般化文は既存 Experience Memory の検査で拒否します。
さらに秘匿化で変化する原文、登録済みの scan 資格情報、WebSocket URL、文中の IPv6 も拒否します。
任意の scheme の URL・userinfo、絶対パス、対象ドメインも一般化文には含められません。
長い高エントロピーの識別子や、key/secret/token/password と区切り・値を持つ表現は
assessment 内の保守的な検査でも伏せます。安全な記述が拒否される場合も、識別子を取り除いて一般化してください。
編集時にレビューと共有指定はリセットされます。再度レビューして明示してください。
`/shared` はこの検査の候補だけを返し、外部送信や他検査への自動配信は行いません。
既存 FileBackend と同様、単一サーバーでの利用を前提とします。
