# Advisor カード

Crawl の Task View のカードは、取得済みの Knowledge View、Check Catalog、Coverage を参照します。
独立した証跡に解決できる ID がない候補は質問になります。COMPLETE は scan の check 単位の
会計であり、各対象の検査完了や安全性を保証しません。対象外、前提不足、判定不能、
観測日時不明、24時間を超えた観測を理由付きで区別します。一覧の上限は100件、通知は発生しません。

カードには Check ID、対象 ID、証跡 ID、前提、不確実性、未確認事項、レビュー状態があります。
Finding レビューには既存 Oracle の判定、誤検知の可能性、反証、追加確認の観点を示します。
Agent の仮説は採用しても未確証のままで、正本は既存 Oracle と人間の判定です。

採用、保留、棄却、再分析には担当と理由が必要です。履歴は scan 出力ディレクトリの
`advisor_reviews.jsonl` に追記し、証跡・観測版・モデル・テンプレート版を残します。
古いカード版からの更新は409で拒否し、新しい観測版に過去の採否は引き継ぎません。
保存先のない live scan は参照のみです。履歴は100イベントを上限に追加を拒否し、削除しません。

再分析だけが既存 LLM runtime に解説ジョブを投入します。既存の LLM 設定と privacy policy を使い、
予算不足・プロバイダ不在は理由付き保留になります。設定は最初の再分析時に読み込まれます。
稼働中の Advisor の LLM 設定を変更する場合は serve を再起動してください。
LLM 出力は証跡 ID と限定されたレビュー観点だけを受理し、自由文、実行用ペイロード、再現コマンド、
送信手段、対象固有の攻撃手順を拒否します。分類・採否・Finding を LLM が変更する経路はありません。

参照 API は `GET /api/v1/scans/{scan_id}/advisor-cards`、レビュー API は
`POST /api/v1/scans/{scan_id}/advisor-cards/{card_id}/review` です。
レビューの JSON は `action`（adopt/hold/reject/reanalyze）、`actor`、`reason`、取得時の `version` を指定します。
現在の scan は `/api/v1/scan/advisor-cards` からも参照できます。既存の API 認証が適用されます。
カードの参照・採用によって対象への通信や自動検査は行いません。
探索専用・Advisor・共通ワークスペース全体の導入・運用手順は [探索専用・Advisor・共通ワークスペース 導入・運用ガイド](exploration-and-advisor-guide_ja.md) を参照してください。
