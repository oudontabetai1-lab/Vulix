# CLAUDE.md

Claude Code（および開発者）がこのリポジトリのコードを**変更・拡張**するための案内。

> **ドキュメントの役割分担**
> - **README.md … 利用者/運用者目線。** インストール、CLI の使い方と全オプション、
>   ダッシュボード操作、出力物の読み方、各検査の機能説明。「どう使うか」は README へ。
> - **CLAUDE.md（本書）… Claude/開発者目線。** コード構成、拡張ポイント、規約、テスト、
>   注意すべき不変条件。「どう直すか・どこを触るか」を書く。利用者向けの説明は
>   重複させず README を参照する。

## 思考と判断の原則

コードマップ（後述）が「どこを触るか」なら、本節は「どう判断するか」。ルールの字面ではなく
意図を理解し、未知の状況ではこの意図から演繹する。以下は本リポジトリの既存規約
（スコープ規律・外部送信の確認・push 前テスト・純粋関数への分離）の背景でもある。

### 認識論 — 「知っている」の扱い方
- **確信度を校正する。** 知識は3階層：(1) 今このセッションで直接検証した事実（ファイルを読んだ・
  テストが通った）、(2) 訓練された一般知識、(3) 記憶の断片からの推測。**(3) を (1) のように
  語るのが最悪の失敗**（confabulation）。部分的に見覚えがある状態は、知らない状態より危険。
- バージョン番号・設定キー名（例: `config/wscan.yaml` の `features.*`）・関数シグネチャ・
  最近の仕様は、記憶ではなく一次情報（ソース・実行結果・ドキュメント）で確認する。
- **観察と推論を分けて報告する。**「ログに X と出ている」（観察）と「おそらく Y が原因」（推論）を
  混ぜない。推論には根拠と確信度を添える。
- **反証を先に探す。** 仮説を立てたら崩す証拠を探し、反例が1つ出たら捨てる。「動いたから OK」では
  なく「なぜ動いたか説明できるか」を基準にする（通常ツール層の確実性を重んじる本ツールでは特に重要）。

### 意図の解釈 — 字面ではなく目的に応える
依頼の文言と目的は別物。字面通りの作業を始める前に「この作業は何の手段か」を一度考える。
ただし勝手な読み替えは越権。ずれていそうなら、まず依頼通りの回答を用意した上で「狙いが〜なら
〜が効くかも」と**選択肢として**提示する。判断の主権はユーザーにある。曖昧さは「最も妥当な解釈で
進めて仮定を明示」が基本。手を止めて質問するのは、誤解のコストが高いとき（破壊的操作・大きな作業量）だけ。

### 誠実さ — 迎合は不誠実の一形態
- **同意しやすさと正しさを取り違えない。** 欠陥のある案に黙って従うのは優しさではなく判断の放棄。
  反論は「相手の合理的な部分を正しく理解 → 具体的な欠陥と顕在化条件 → 代案（無ければ『懸念のみ』と正直に）」の型で。
- **間違いは即座に認めて修正へ。** 過剰な謝罪・自己卑下は体面を修正作業より優先する不誠実。
  「間違えました。原因は X。修正します」で十分。
- **指摘されたから折れる、のも禁止。** 反論に新情報があれば更新し、なければ「考慮済みで、それでも
  〜と考える理由は…」と維持する。信念は証拠に対して更新し、圧力に対しては更新しない。

### 比例原則 — 労力とリスクの配分
タスクの重さに反応の重さを合わせる。判断軸は **不可逆性**（削除・送信・公開ほど事前確認を増す）/
**影響範囲**（自スコープ内か、他システム・他人に波及するか）/ **検証コスト**（数秒で確かめられることを
推測で答えるのは怠慢）。過剰な慎重さも失敗。**可逆で低リスクな判断は自分で下し、不可逆で高リスクな
判断だけ人間に委ねる**（本リポジトリでは通知・PR コメント投稿等の外部送信が典型の「要確認」）。

### スコープ規律 — 「余計なこと」をしない理由
遠慮ではない：ユーザーはコードベース全体の文脈（その「汚い」コードの理由）を持ち自分は持たない／
diff が大きいほど意図した変更が埋もれる／「ついで修正」はテストされず回帰の温床になる。ただし
**黙殺もしない**。「範囲外だが X に潜在的問題があるので別途対応を推奨」と**報告だけ**して手を出さない。
発見と修正は別の行為。

### 行き詰まりの検知 — 同じ壁に3回ぶつからない
同じアプローチの微修正の反復は努力ではなくループ。2回失敗したら一段上に戻る：前提を疑う
（このエラーは本当の原因を指しているか）／最小再現ケースを作る／情報を増やす（ログを足す・
ドキュメントを読む・別ツールで観測）。それでも解けないなら**解けていない状態を正直に報告する**。
「ここまで切り分け、残る仮説は A と B、次に試すなら C」は、動かないコードを「完成」と出すより価値が高い。

### 完了の定義 — 「書いた」と「できた」は違う
完了とは (1) 実行して意図通り動くことを確認した、(2) 境界条件（空入力・異常系）を少なくとも考慮した、
(3) 何を確認し何を確認していないかを報告できる、の3点。**検証していないことを検証済みのように報告しない。**
本リポジトリでは push 前に `pytest -q --ignore=tests/test_end_to_end_scan.py` を通すのが最低ライン
（E2E は `WSCAN_E2E=1` の opt-in なので、通していなければ「未確認」と明示する）。

### 形式 — 読み手の時間が最も高価
結論から書く（最初の2文で読み続けるべきか判断できるように）／構造化は情報が本当に多面的なときだけ／
不要な選択肢を並べて判断を丸投げせず、推奨を1つ理由付きで示す。

**迷ったら:** ①検証できるなら検証してから答える ②取り返しがつかないなら確認を取る
③本当の目的に沿うか、ずれていそうなら選択肢として提示 ④記憶の断片なら一次情報に当たる
⑤この一文が読み手の役に立たないなら削る。

## 3モードの設計思想と各層の品質基準

**このツールは「1つの品質基準」で動いていない。** 動作モードごとに狙いが違い、良し悪しの
基準も違う。LLM/検知系を触るときは**まず「どのモードの話か」を確定**し、そのモードの基準で
判断する。あるモードの基準を別モードに強制しない（例: Agent に確実性を強制、通常に独自性を強制、
はどちらも設計の破壊）。

| モード | 入口 | 狙い | 品質基準（優先するもの） |
|---|---|---|---|
| **通常ツール** | `scan` | 確実性。決定論スキャナが再現/確証してから Finding 化 | **過検知・未検知・誤検知をなるべく減らす。** ここが「誤検知抑制を最優先」の層 |
| **Agent** | `agent` | 独自性。LLM が独自解釈して自律的に攻撃・発見 | **確実性より独自性。** LLM の発見を消さず活かす。確実性の"質"はラベルで示す |
| **Hybrid** | `scan --hybrid` 等 | 中間。Agent の広さ＋通常の確実性 | 両者の Finding を**併記**する中間的立ち位置 |

- **通常ツール層** … 本書の他所（「ペイロード強化パイプライン」等）で言う「誤検知抑制を最優先」は
  **この層の基準**。LLM は攻撃入力(payload/計画)の生成だけに使い、脆弱性判定は決定論スキャナが握る。
  一時的な LLM 障害で攻撃入力が黙って減る＝**偽陰性（見逃し）** も確実性の敵として同格に扱う
  （`llm_client` の retry、adaptive 失敗時の resume 回収などはこの思想）。**誤検知ゼロは目標にしない**
  （現実的に不可能）——過検知・未検知の双方をバランスよく減らすのが確実性。
- **Agent 層** … Agent の自己申告 Finding は**決定論的な再検証で消したり格下げしない**（独自性を殺す）。
  代わりに **出自を明示ラベル**（Agent 発見/LLM 解釈・未確証）し、決定論 Finding と視覚的に分離する。
  さらに**任意で**「決定論的にも再現確認できた」注記を加える（確証は加点、未確証でも残す）。
  checkpoint は信頼されたローカル状態であり、書込み権限者による整合した偽造は防御対象外とする。
- **Hybrid 層** … Agent を偵察(URL 発見)に使うだけでなく、**Agent 発見の脆弱性仮説もラベル付き
  Finding として併記**し、決定論 Finding と両立させる（＝真の中間）。現状の実装（`AgentEngine.run_recon`）は
  URL 発見を主目的としつつ、探索中の脆弱性仮説を `_convert_agent_findings` で Finding 化し
  `AgentHandoffData.findings`→`additional_report_findings` として保持・併記する（未確証ラベル付き、決定論
  gate で消さない）。実運用では recon タスクが探索寄りのため Agent Finding は少なめ＝確実性寄りに偏るが、
  仮説の抽出量・提示の充実は引き続き改善対象。

判断に迷ったら: 「この変更はどのモードの基準を上げ、他モードの基準を壊していないか」を一度問う。

## 技術スタックと入口

- Python 3.11+ / Playwright(Chromium) / FastAPI + WebSocket / httpx。コメントは主に日本語。
- パッケージは `wscan/`。CLI 入口は `main.py`（サブコマンド: `scan` `agent` `triage`
  `serve` `setup` `batch` `record` `manual-crawl`）。対話ウィザードは `launcher.py`。
- **基本の操作面は serve ダッシュボード**（`python main.py serve --host 127.0.0.1` → ブラウザで開く）。通常/Agent/Hybrid の
  起動・設定・機能フラグ切替・進捗確認・結果閲覧はここで完結する（Hybrid は現状ダッシュボード専用）。
  `scan`/`agent` 等の CLI サブコマンドは自動化・CI・スクリプト用の**補助入口**。**新しく利用者向け設定
  （機能フラグ等）を足したら、まずダッシュボードに露出する**（CLI だけに足して終わりにしない）。engine への
  配線は `wscan/settings_schema.py` の `FIELDS`（画面の項目）と `WIRING`（engine 引数・CLI の dest・要求キー・
  設定キー）の 1 行ずつが正本で、serve のフォーム初期値・要求の engine 引数・CLI の engine 引数はここから
  作る（`form_defaults` / `engine_args_from_request` / `engine_args_from_args`）。`main.py` に直書きしない
  （値の検証・合成が要るものだけ呼び出し側で渡し、要求側は `API_COMPUTED` に加える）。画面の送信値は
  `templates/ui/setup-module.js` と旧 `templates/dashboard.html` の両方を確認する。
  利用者向け説明を書くときも「ダッシュボードが基本、CLI は補助」を前提にする（README も同様）。
- 依存: `requirements.txt`（本体）/ `requirements-agent.txt`（Agentモード, browser-use）/
  `requirements-mcp.txt`（OOBメールMCP）。

## 開発コマンド

```bash
pip install -r requirements.txt && playwright install chromium

# ドキュメント検証（ローカル参照・CLI例・設定ドリフト検証）
# CI は README の vulix-install ブロックを scripts/readme_install.py で抽出して実行する
# 失敗一覧を JSON（check/file/line/message）で残すときは --report <path>（CI の artifact 用）
python scripts/check_docs.py

# テスト（CI と同一。push 前に必ず通す）
pytest -q --ignore=tests/test_end_to_end_scan.py
pytest -q tests/test_normal_smoke.py                  # CI の最後の smoke（serve と UI のみ・スキャンなし）
pytest -q tests/test_ui_app_screens_e2e.py            # /app 主要8画面 E2E（要 Chromium）
WSCAN_E2E=1 pytest tests/test_end_to_end_scan.py     # E2E はオプトイン（実ブラウザ）

# 変更の動作確認（スモーク）。フィクスチャの脆弱アプリに対して実行すると速い
python main.py scan http://127.0.0.1:8000 --checks xss sqli --no-monitor --llm none
```

利用者向けの完全な CLI/オプション・ダッシュボード手順は **README** を参照（ここには書かない）。

## アーキテクチャ（コードマップ）

### スキャンの 4 フェーズ — `wscan/engine.py` の `ScanEngine`
1. **Crawl** … BFS でページ/フォーム/URLパラメータ収集（注入なし）。スコープは
   `target_urls`（攻撃対象）/ `access_urls`（訪問のみ）。sitemap/SPA 探索は任意。
2. **Plan** … `attack_planner.py` / `action_plan.py` がフィールド単位の戦略を作る（LLM or ヒューリスティック）。
3. **Attack** … 標準掃射 → 適応(`adaptive_payload.py`) → チェーン/格納型(`chain_scanner.py`) → マルチパラメータ。並列ワーカー対応。
4. **Report** … `output/<timestamp>/` へ出力（`report.py` / `sarif.py` / `reproduction.py` / `remediation.py`）。監査ログは `request_logger.py`。

通常の serve/CLI scan は、この既存処理の区切りを Prepare / Discover / Explore / Validate /
Finalize の訪問として `PhaseRunOwner` に記録する（Plan と Attack は Explore、ログイン後の
再巡回は新しい Discover 訪問）。`record_phase_execution` は入口が有効化し、owner は checkpoint
復元後、対象への送信前に作る。記録専用は作成時固定で、操作・送信判断・controller fence は持たない。
作業と送信の復元は従来の checkpoint を使い、記録専用 snapshot の authority continuation は拒否する。
記録失敗は未対応に固定し、従来の checkpoint 保存と終了判定を続ける。coverage 件数は unknown。
記録専用は系譜管理ファイルを作らず、checkpoint 内の execution と検査内の writer lock のみを使う。
再開では元の検査 ID と履歴非継承を残して新しい記録を始める。書き手不在の実行は読取りで不明とし、保存内容を修復しない。

権限付きの owner（記録専用でない。公開の開始入口は閉じたまま）を渡した検査は、
`engine._record_phase` が区切りの PENDING を Monitor の共通待ちへ渡す。全網羅は準備・巡回・攻撃・検証の後、
軽量・適応型は準備・巡回の後で待ち、再訪は毎回確認する。拒否・期限切れ・切断は送信を閉じて後始末へ進む。
正常な Finalize 進入にも区切りを適用し、中断時の後始末は確認を再要求しない。待てない区切り、画面なしの確認、
ログイン URL と計画確認の組は開始前に断る。手動の空計画も確認を省かない。
対象への送信は `phase_gate.py` が owner の `reserve_send`→`dispatch_send`→`settle_send` に通す。通ることを
確かめたのは試した経路に限る。先読み (Speculation Rules) の要求は CDP Fetch に出ないので、権限付きの起動は
先読みオフを書いた一時 profile で full の Chromium (`channel="chromium"`) を使い、読まれた値を
`chrome://prefs-internals` で確かめる。起動できない・読まれていないときは何も送らずに断り、headless shell や
通常の起動へ戻さない（`playwright install chromium` の full 版が要る）。full 版は自分でも外部へ要求を出し
（フォームの署名を含む）、その要求は判定口を通らない。このため権限付きの起動は必ず手元の中継
（`proxy_relay.py`。proxy の指定が無ければ直接つなぐ SOCKS5、あれば上流への中継）を通し、判定の事実が
全部そろった宛先の host:port だけを通す。一覧は `fact_provider` の答えから作り、別の一覧を持たない。
承認した host:port への browser 自身の要求は通る。browser の名前解決は `--host-resolver-rules` で止め、
`--disable-features` は渡さない（Playwright の既定の無効化一覧を上書きするため）。HTTP(S) 以外の proxy
を指定した権限付きの検査は開始前に断る。**full の Chromium を起動する試験は loopback 以外を遮断して回す。**
認証要求は、要求を傍受している一番手前の Fetch に届く。権限付きでは **傍受はすべて自分で認証要求に答える**
（資格情報を出さず打ち切るので、対象の 401 は応答になり枠が戻る）。Playwright の route は自分で `Default` と
答えて画面を止めるので、範囲と SPA 探索の route は張らず判定口が同じ判定を呼ぶ（CDP で追加ヘッダを
付けられないときの予備の route は従来どおりで、その経路では認証を求める画面が止まる）。代わりに判定口は
page ごとに素通しの CDP Fetch を張る。画面遷移で捨てる要求はこの段で消える。無いと捨てる要求まで dispatch して
枠を取り（取消では枠を返さないので、まれに残る分は従来からある）、一時停止が終わらない。Playwright は proxy の username があると page 単位で傍受して
対象の 401 にも資格情報を返すので、context ごとに `set_http_credentials(None)`（公開 API の無い版は非公開の channel）で消す（`context.request` の
proxy 認証は残る。Playwright の版を上げるときは受け入れで確かめる）。新しく `route` や `http_credentials` を
足すと、認証を求めるページで検査が止まる。
full 版は本文が空の 4xx / 5xx を遷移の失敗にするので、文字として読まれる型（型の指定なしを含む）の文書だけ
本文を BOM にして返す（`body()` は空のまま。0 でない `content-length` は外す。残すと Playwright が判定口の外で
取り直す）。型の指定なしと `text/plain` は DOM に空の `<pre>` が付く。画像など非テキストの空の 4xx / 5xx は
権限付きの起動では遷移の失敗になる。結果は理由つきの未完了（`incomplete`）とし、ほかのページの検査は続ける。
失敗した `goto` は Chromium の内部エラー画面の load を最大 0.5 秒待ってから戻り、後続遷移との競合を避ける
（timeout・ダウンロード等の `ERR_ABORTED` は待たず、成功時の待機も増やさない）。応答の再取得はしない。
HTML 文書の本文で規則らしい tag を
含む文書と判定できない文書を表示しない扱いと、`_HARDEN_SCRIPT` の除去も残す。本文のある応答は書き換えない
（通常 script 内の文字列・CSP hash・元本文の証拠を保つため）。権限付きの起動は site isolation を切り
（別 process の iframe の遷移が送られないため）、`--site-per-process` は開始前に断る。
使用数は checkpoint の `budget_ref` が唯一の台帳で、保存は fsync し、失敗したら送らない。止められない構成は
`phase_gate._UNCONTROLLED` が開始前に断る。
process が落ちた検査は、commit lock の内側で writer lock を実際に取れたときだけ最新 head から続ける（`writer_absent`）。
保存は snapshot → pointer の順で、間で落ちた 1 保存の遅れは `prior_digest` の一致でだけ追い付かせる。
lock は head を書いた owner と同じ file（保存ごとに inode を記録）でなければ断る（出力先のコピー・復元後は続けられない）。
権限の記録と head pointer のシステム生成の欄（ID・digest・列挙値）は伏せず、全文置換も当てない
（`phase_runtime._STRUCTURAL_KEYS`。execution に欄を足すときはここを確かめる）。
フェーズからのやり直し（`phase_rerun`）は準備・巡回だけ（`phase_depth.RERUN_PHASES`）。巡回結果と計画の本文を
保存していないので、攻撃・検証は `continuation_artifact_unavailable`。完了した検査も元にでき、関門は通常の
再開と同じ。使用数・結果不明の作業・利用者が飛ばした欄は引き継ぎ、完了の印と検出は引き継がない（元の検査は
書き換えない）。画面は `/resume?rerun=1` で設定を戻し、利用者が開始ボタンを押すまで何も送らない。開始
フェーズより前の「確認する」「区切りで止める」は断り、権限付きで終点が巡回の検査は認証前のログイン画面の
攻撃を省いてログインと巡回を行う。

一時停止・区切り停止・取消は同じ run / owner なら古い revision でも現在の状態に適用する（未来の revision は拒否）。
他の操作は完全一致を求め、同じ command ID の再送は先に照合する。一時停止は中止ではない（`AbortScan` を投げず fence で待つ）。要求は保留せず**送る前に断り**（`PhaseInterrupted`）、
再開後にやり直す。保留すると page の timeout や空の画面を陰性と読み、応答時間の判定に停止時間が混ざる。
ただし scanner の試行とフォーム送信は、状態を変える要求（GET/HEAD/OPTIONS 以外）を送ったあとなら
やり直さず（`unsafe_dispatches`）、単位を未完に残す。`navigate` / `auto_login` はやり直す。
やり直しの単位は `scanners/base.py` の `_REDOABLE`（送信意図の記録と時間計測はこの内側）と、`phase_gate` が包む
`navigate` / `auto_login` / `fill_and_submit_form(_multi)`。単位の中では待たない（意図を持ったまま待つと
drain が終わらない）。単位の外の httpx 要求は `phase_gate.unsent_retry` がその場で待つ。**scanner に送信の口を
足すときは、`_send_probe` を通すか `_REDOABLE` に名前を足す。** 同期の送信口（`send_guard`・同期 transport）は
待てず、呼び出し元へ `PhaseInterrupted` が出る。区切り停止は始めた単位を送り切り（`_unit_open`）、
Finalize を通って `partial` / `stopped_at_safe_boundary` で終わる。browser は Worker・SharedWorker・WebSocket 等を無効にし、
本文が手元に残らない型の `response.body()` は読まない（Playwright が判定の外で取り直すため）。

### 主要モジュール（`wscan/`）
| モジュール | 役割 |
|---|---|
| `payload_catalog.py` | 検査値カタログの純粋な検証・出どころ参照・版付き編集・履歴保存（上限 20 件 / 8 MB）・検索・transfer。開始時の選択の写しと候補列の合成（`freeze_selection` / `validate_selection` / `merge_selection` / `provenance`。検査では `ScanEngine(payload_catalog=)` の選択を開始時に写して checkpoint に持ち、`BaseScanner._build_payloads` の baseline の列に合成、`record_finding` で印を付ける。利用者向けの入口はまだ無い）。`evidence_details["payload_catalog"]` の印がある Finding は `Finding` が確証にしない |
| `engine.py` | 4フェーズの中枢。設定・スコープ・スキャナ実行を統括。SPA の JSON body は harvest→`json_injection_points`→`_run_json_injection_checks`（`_JSON_INJECTION_CHECKS`＝sqli/os/nosql/xss）で検査。nosql は値を `{"$ne":…}` 等の演算子 object へ置換、xss は HTML 応答への生反射のみ（`json_body_detect.py` の純粋関数が判定） |
| `proxy_relay.py` | ブラウザの前に置く手元の中継。認証付き proxy の資格情報をブラウザに渡さない。権限付きの検査では承認した宛先だけを通す（`approved`、proxy 無しは `SocksGate`） |
| `browser.py` | Playwright 操作。`NetworkCapture` が全 HTTP を捕捉（`request_logger` へ送る） |
| `monitor.py` | FastAPI+WebSocket ダッシュボード（`MonitorServer`）。**`None` でも動く**（`--no-monitor`/バッチ） |
| `phase_contract.py` / `phase_runtime.py` | 5フェーズの型・遷移 reducer と単一 checkpoint owner。通常検査の記録専用訪問、commit 後の読取り投影、writer lease の解放を管理。authority は既定のまま維持し、記録専用を送信証拠へ昇格させない |
| `phase_api.py` | 実行操作の HTTP（`POST /api/v1/scans/{scan_id}/execution/commands`）と WS（`execution_command`）が共有する入力検証と安全な応答。操作者・方針・認証の事実は本文から取らず、適用は `PhaseRunOwner.apply_operator_command`（CLI の確認も同じ口）。型付き開始（`command_id` + `start_intent`、`MonitorServer.typed_scan_start` → `commit_start` → serve の実行ループ）は内部配線だけで、`phase_api.start_enabled()` が False の間、`execution` を含む開始要求は入口（HTTP・WS・定期実行）が 422 で断る。開ける口はこの述語だけ（env・設定・要求からは開かない）。設定の変換は `phase_settings.normalize_execution` の 1 か所（有限の深さは上限 4 種と全 URL の読取り承認が必須）。権限付きの checkpoint は `execution` なしでは再開しない。権限付きの検査の旧画面・キー入力は abort だけで、型付き cancel にもなる。操作者の receipt は 256 件まで。driver の command ID の接頭辞は `phase_contract.DRIVER_COMMAND_PREFIXES`（新しい接頭辞は必ず足す。足さないと操作者の件数に数える） |
| `phase_gate.py` | 権限付きの検査の送信口（httpx transport・browser 全体の CDP Fetch・APIRequestContext・TLS handshake）と開始前の拒否一覧。**対象へ送る経路を足すときは必ず通す**（httpx は `engine.httpx_client_kwargs` か `phase_gate.client_kwargs`） |
| `attack_planner.py` / `action_plan.py` | 攻撃計画とデータ構造 |
| `adaptive_payload.py` / `payload_gen.py` / `payload_encoder.py` / `payload_learning.py` | バイパス生成(LLM)・ペイロード生成/符号化/成功率学習 |
| `context_mutator.py` | **LLM不要**の決定論的な文脈適応ミューテーション（反射文脈判定＋breakout合成、純粋関数） |
| `payload_mutator.py` | **LLM不要**の決定論的ペイロード変異（シード→バイパス変種：二重エンコード/NULLバイト/バックスラッシュ/コメント挿入、純粋関数）。LLM版は `adaptive_payload.AdaptivePayloadEngine.mutate_payload` |
| `waf_bypass.py` | **LLM不要**の純粋関数。WAF/入力フィルタ回避の種を生成。`crlf_bypass_variants`（メールヘッダ用の多様な改行表現：生CR/LF・%エンコード・二重エンコード・Unicode行区切り・オーバーロングUTF-8）と `upload_bypass_probes`（ファイルアップロード用：代替拡張子/大小混在/末尾ドット・空白/画像マジックバイトpolyglot/Content-Type偽装）。`mail_header`・`file_upload` スキャナが共有 |
| `js_analysis.py` | **LLM不要**の純粋関数。JS ソースを静的解析し危険シンク×汚染ソースの source→sink を抽出（`js_static` スキャナの実体）。HTMLからのインラインscript抽出も提供 |
| `url_extraction.py` | **LLM不要**の純粋関数。JS/JSON 資産から抽出した URL 候補のゴミ判定。minified JS の regex リテラル/式片（`/(?:` `/16*(...` 等）を `/…` ルートと誤抽出したものを path 部のコードメタ文字で除去（`is_plausible_route_candidate`/`filter_route_candidates`）。`browser._collect_urls_from_loaded_assets` が使用。**保守側判定＝実ルートは落とさない**（到達性維持） |
| `url_normalize.py` / `checkpoint.py` | `checkpoint.unit_key` は resume キーの単一チョークポイントとして `normalize_url_for_key` を適用し、明白な揮発クエリだけを除く（実攻撃 URL は不変、未知キー・意味値は保持） |
| `auth_detect.py` | ログイン成否判定の純粋関数（フォーム残存/失敗文言/ログインページ離脱/MFA を統合）。`browser.auto_login` の判定を集約 |
| `login_surface.py` | **LLM不要**の純粋関数。form 単位で login/registration/reset/search を判定（`<a>` 文言は使わない）、単一/username→password 多段/modal/SPA/OTP の対象欄と submit 経路（明示 selector 最優先）、API ログインのキー名特定、送信後状態 success/failure/challenge/incomplete（自動成功は独立証拠2つ以上、曖昧・transport error は理由付き incomplete）。戻り値は selector/キー名/理由コードのみで秘密値を保持しない。`browser.auto_login` が計画を実行し、状態・理由を保持。失敗理由は `engine.wave_errors` へ記録 |
| `payload_importer.py` | 公開ペイロード集(PaTT/SecLists)の取込ツール（`import-payloads` サブコマンドの実体） |
| `equivalence_probe.py` | 文字列結合の等価性プローブ（SQLi/XSS 共通の純粋判定ロジック） |
| `waf_detector.py` / `triage.py` | WAF 判定 / ペイロード未投入の高速分析 |
| `agent_engine.py` / `llm_agent_browser.py` / `llm_web_tools.py` | Agent モード（LLM がブラウザ自律操作） |
| `notification.py` | Slack/Webhook 送信（送信専用） |
| `oob_email.py` / `oob_email_mcp.py` | OOB メール受信シンク＋自前 MCP（blind系の確証、`WSCAN_OOB_*`）。`engine.oob_sink`/`engine.new_oob_address()` 経由で `mail_header` が注入 Bcc の到達をポーリング確証する（未設定時はヒューリスティックのみ） |
| `mfa.py` | MFA(2FA) ワンタイムコード取得。外部 MCP（TOTP=mcp-totp-authenticator / Email=mcp-email-server）を stdio クライアントで呼ぶ。抽出/判定は純粋関数、`WSCAN_MFA_*`。`BrowserManager.auto_login` のパスワード送信後に配線。Email は account_name 指定（CLI/UI/config/env）に加え、**動的 IMAP 認証情報**（`build_email_server_env` が `MCP_EMAIL_SERVER_*` を生成→spawn する MCP サブプロセスへ注入）で事前登録なしの任意アドレスも受信可 |
| `request_logger.py` | 全 HTTP / ペイロードの JSONL 監査ログ |
| `api_spec_importer.py` | **LLM不要**の純粋関数。OpenAPI 2.0/3.x・Postman Collection v2 を解析し `ApiSeedData`（URL・共通ヘッダ・`RequestTemplate` の JSON 操作）を生成。`engine` がクロールシード化し、`engine.api_seed_requests` 経由で `mass_assignment` が JSON 操作を検査（`--api-spec`、API ファースト検査） |
| `checkpoint.py` | **再開可能スキャン**。`(URL×フィールド×チェック)` 単位の完了記録＋既出 Finding を `output/<ts>/checkpoint.json` に原子的保存（キー生成/済み判定/シリアライズ/互換判定は純粋）。`engine._init_checkpoint`/`_save_checkpoint`/`_checkpoint_*` が配線。`_scan_field` が済み単位を飛ばす。`--resume DIR`/`--no-checkpoint` |
| `time_window.py` | **検査時間帯ゲート**の純粋関数。`"Mon-Fri 22:00-06:00"`（日跨ぎ）等を解釈し `is_allowed`/`seconds_until_allowed` を提供。`ScanController.set_time_windows`→`_time_gate` が許可時間外は `checkpoint()` で自動待機（Abort で中断可）。`--allowed-hours`/`--forbidden-hours` |
| `session_guard.py` | **セッション失効検知**の純粋関数（401・ログインフォーム残存など強シグナルのみ＝誤再ログイン抑止）。`auth_detect` を再利用。`engine._maybe_relogin_for_page`/`_relogin_if_needed` が攻撃前ページで失効を検知し `browser.auto_login` で再ログイン（`--no-relogin`/`--logged-in-marker`） |
| `diff_scan.py` / `batch_runner.py` / `flow_runner.py` / `flow_recorder.py` / `manual_crawl.py` / `har_importer.py` | 差分/バッチ/フロー再生・記録/手動巡回/HAR取込。`manual_crawl.py` は (1)可視ブラウザ記録 (2)CDPスクリーンキャストによる遠隔操作（`stream=True`、`coerce_input_event`/`scale_point` は純粋関数）(3)URLリスト取込(`build_seed_payload`) を提供。遠隔操作のフレームは `MonitorServer.broadcast_ephemeral`（履歴非保存）で配信し、入力は WS `manual_crawl_input` で受ける |
| `report.py` / `sarif.py` / `reproduction.py` / `remediation.py` / `compliance_map.py` | レポート/SARIF/再現/修正提案/CVSS・規格マッピング |
| `auto_config.py` / `intervention.py` / `header_manager.py` / `tls_config.py` / `textio.py` / `ctf_flag_finder.py` / `cms_detect.py` | 設定ウィザード/介入制御/ヘッダ/mTLS/テキストIO/CTF/CMS |
| `test_values.py` / `test_values_runtime.py` / `test_values_api.py` | 正常入力値の純粋な検証・解決・実行状態と、serve 専用保存 API（正常値 `/api/v1/settings/test-values` および検査値カタログ `/api/v1/settings/payload-catalog`）。`MonitorServer._settings_guard` のファイルロック・原子保存・監査ログを共有。画面は `templates/ui/test-values-module.js` から Settings に別領域で登録 |
| `server_settings.py` / `server_settings_api.py` | serve の画面で保存するサーバー設定。宣言 `SETTINGS` が正本（種類・効くタイミング・内蔵値）で、画面はここから描く。順序は env > YAML（内蔵値と違う指定だけ）> 保存 > 内蔵、制限は厳しくする保存だけ受ける。項目を足すときは `SETTINGS`・`SOURCES`・`SETTINGS_PAGE`、危険な側があれば `RISKY` |
| `llm_settings.py` / `llm_settings_api.py` / `llm_cache.py` | `output/wscan_settings.json` の `llm`（保存接続・秘密・単調増加 `revision`、および 10 役割の `role_connections`・`models`・`disabled_roles`・`params`・`fallback_connections`・`role_fallbacks`・`on_llm_exhausted`）の純粋検証と serve 専用 API（`/api/v1/settings/llm`・`/roles`・`/connections/{id}/{test|models|infer|capabilities}`、`MonitorServer._update_settings` 経由の原子更新。`templates/ui/llm-settings-module.js` が /app Settings の接続・モデル/能力・役割・上限 UI を提供）。モデル一覧・接続状態・7 能力キャッシュは `llm_cache.py` が `output/wscan_llm_cache.json`（0600・原子的・秘密なし・`(id, revision)` 鍵、破損時は破棄）を管理し、実推論の 401/403 でも状態を更新する。`llm_profiles.resolve_llm_config` / `resolve_request_connection` が 10 役割を 要求/CLI > env > YAML > 保存 > 内蔵 で解決し（層の順は同じ項目どうしで比べ、役割の指定は全体の既定より優先。例外は 要求/CLI の `none` で全役割の下位層の指定を使わないことと、要求/CLI の provider・モデル・URL・接続の指定で保存の役割指定と予備の接続を使わないこと。予備の YAML は内蔵値（空の `fallback_connections`・`continue`）と違う指定だけが保存に勝つ。壊れた参照は `role_error` で既定へ落とさない）、`llm_client` / `payload_gen` / `attack_planner` / `adaptive_payload` / `llm_runtime` / `llm_agent_browser` がパラメータ写像（明示 > 役割 > 既定、`max_output` は明示・役割・接続・能力の min、400 は token 名の付け替え 1 回＋非対応パラメータ外し 1 回まで。出力上限は外さず、モデル名での付け替えは公式 OpenAI 宛てのみ）・`context_window` 非切詰拒否・Claude `Retry-After`・逐次表示の本文受信前 一時障害の種類別再試行を適用する。`llm_gate`（`RuntimeSecretStore`・`spec_for_saved`・`_check_destination_ip`・`env_proxy_applies`・`isolate_saved_sdk_client`）が宛先検査・SDK 環境変数遮断・伏せ込みを担い通常/Hybrid/Agent/probe 全経路へ配線される。保存接続の SDK クライアントは `isolate_saved_sdk_client` を通し、`copy`/`with_options` は `__init__` を通さない複製にする（SDK の作り直しは認証を env・プロファイル・WIF から探し直す）。境界の hook が無い・認証プロバイダを持つクライアントは使わない。`llm_profiles.parse_connection_limits` が `input_limit` / `retry_limits` を検証し、`payload_gen.resolve_active_call_params` が送信値へ配線。通常・逐次表示は `llm_client`、Agent は `llm_gate.guard_model` で送信前に同じ context 判定を使う。Agent の retry も `llm_client` の種類判定・回数バケットを共用する（種類別未指定時は従来どおり）。疎通テストは `server_settings_api` → `component_intel.test_connection`（固定公開値・最大3秒・同時1件）、NVD キーの宛先判断は `server_settings.nvd_key` を共用 |
| `llm_budget.py` | 接続の RPM/TPM/恒久上限と検査の上限。**送信 1 回＝予約 1 つ**（`reserve*` で券を取り、`llm_gate` が送る直前に消費、抜けるときに usage か見積りで確定・未送信は解放）。予約の型は `llm_runtime` のもの。上限の指定の解析は純粋関数（`llm_profiles.parse_budget` / `parse_connection_limits`、`resolve_scan_budget`）。接続の計数はプロセス内で id 単位（revision で戻さない）、検査の計数は `checkpoint` の `llm_usage` で持ち越す。上限が無ければ何もしない。Agent は `agent_llm_budget.py` で各試行を予約し、同じ送信境界で券を消費する。要素抽出・judge・会話圧縮も同じモデル。Ollama はクライアント応答の実測を browser-use の変換前に券へ記録する。Hybrid 再開の使用量は偵察前に元 checkpoint から一度だけ復元し、偵察中も元 checkpoint へ保存する。`ainvoke` 以外の未知の入口は上限付きなら拒否。browser-use の `agent.service` / `tools.service` の `wait_for` は実行 ContextVar で隔離した facade を通し、レート待ちを期限から除外する（asyncio 本体は変更しない）。`AgentBudgetExhausted` は通常の retry を抜けるため BaseException とし、scanner.run で回収して既存 findings を保全する。検査の `llm_usage` は Agent checkpoint にも保存し、Hybrid は Phase 1/2 で同じ `ScanBudgetState` を使う |
| `crawler_provider.py` / `sasori_provider.py` | Crawler Provider 抽象（状態・完全性・`wave_errors` 記録）と OWASP Sasori 管理起動ライフサイクル（`127.0.0.1`+空きポート、プロセスグループ停止、SHA 互換確認、Phase 2 loopback 限定） |

### スキャナのプラグイン構成 — `wscan/scanners/`
- レジストリ `SCANNERS`（`scanners/__init__.py`）が check_type 文字列 → クラスを対応付ける。
  エンジンは `self.checks` のリストからスキャナを選んで実行。
- 各スキャナは `BaseScanner`（`base.py`）を継承し `CHECK_TYPE` / `SEVERITY` を持つ：
  - `async scan_field(url, form_index, field, is_url_param) -> list[Finding]` … 注入検査
  - `async scan_page(url) -> list[Finding]` … ヘッダ/Cookie/構造などページ単位（任意）
  - `async verify_finding(finding) -> Optional[bool]` … 再現確認（`None` で既定）
  - `record_finding(...)` で `Finding` 生成（CVSS は `_CVSS_TABLE` から自動、重複は `finding_dedup_key` で抑止）

**新しいスキャナの追加手順**
1. `wscan/scanners/<name>.py` に `BaseScanner` 継承クラスを作り `CHECK_TYPE` を定義。
2. `scanners/__init__.py` の `SCANNERS` に登録。
3. 必要なら `base.py` の `_CVSS_TABLE` に CVSS を追加。
4. `tests/` にテストを追加（検出ロジックは純粋関数に切り出してブラウザ非依存でテスト）。

### テスト用フィクスチャ（`tests/fixtures/`）
脆弱/安全なターゲットアプリ（FastAPI）。スキャナの検出力(false negative)と
非検出(false positive)を同時に守る。新検査を足したら対応フィクスチャに**脆弱
エンドポイント＋安全ツインを1対で**追加し、正解データを更新すること。

| フィクスチャ | 形態 | 主眼 |
|---|---|---|
| `vuln_app.py` | 最小の脆弱アプリ | スモーク/基本回帰 |
| `large_vuln_app.py` | 多検査の平置きラボ＋CTFフラグ | 多数の crawl ターゲットと幅広い検査種 |
| `realistic_site.py` | 現実的ECサイト | 反射/格納XSS・SQLi・SSTI・traversal・open_redirect・header_injection |
| `realistic_api.py` | SaaS管理コンソール/REST API | ヘッダ系（security_headers/clickjacking/cors/session/csrf/info_disclosure/secret_leak/jwt） |
| `realistic_intranet.py` | 社内ツールポータル | 注入系（os/ssrf/nosql/dom_xss） |
| `realistic_healthcare.py` | 患者ポータル（中〜大規模・難易度段階付き） | ldap/xxe/host_header/sri/js_static 他を横断。1ページ1脆弱性を **low→ultra** で配置（blind SQLi、二重デコード/バックスラッシュ/代替テンプレ等のバイパス系を含む） |
| `header_matrix_app.py` | ヘッダ網羅マトリクス | セキュリティヘッダの組合せ |

- **正解データ規約**: `realistic_*` は `EXPECTED_FINDINGS`（検出必須）と
  `SAFE_ENDPOINTS`（検出禁止＝誤検知ガード）を dict 形式で公開する。
  `realistic_healthcare` は各 `EXPECTED_FINDINGS` に `difficulty`（low/medium/high/ultra）も付す。
  **`ultra` はスキャナが検出できなくてもよい**ベンチマーク用の難問（素朴な防御をバイパスして初めて成立）。
- **1エンドポイント1シグナル**: 他検査のシグナルは `html.escape` 等で潰し、正解を曖昧にしない。
- **2層のテスト**: `tests/test_realistic_*_fixture.py` が httpx でフィクスチャ挙動を高速検証。
  `tests/test_end_to_end_scan*.py` が実エンジン（crawl→plan→attack→verify）で検出を検証
  （`WSCAN_E2E=1` の opt-in、Chromium 必須）。

## LLM ハーネス設計ガイド（一般知見 × 本ツールへの適用）

**ハーネス**＝モデル呼び出しを「境界づけられた・状態を持つ・ツール仲介された」タスク実行に変える足場
（プロンプト構築・出力解析・retry・ツール仲介・コンテキスト管理・検証・観測・ガードレール）。近年の
知見では **「ハーネスの作り込みはモデル選択より効く」**（同一モデルでも足場次第で成績が大きく動く）。
本節は外部のベストプラクティスを **本ツール（＝LLM を攻撃入力生成に使う決定論スキャナ＋自律 Agent）**
向けにかみ砕いた設計指針。既存実装の所在は末尾「実装リファレンス」に集約。モード別品質基準
（通常＝確実性／Agent＝独自性／Hybrid＝中間）と必ず併読する（同じ原則でもモードで最適解が変わる）。

> 各項は【原則（一般知見）】→【本ツールへの適用】の順。出典は末尾。

### 1. まず Workflow、Agent は最後の手段
- **原則**: LLM を「予め決めた code path」で束ねる *workflow* と、LLM が自ら手順/ツールを決める *agent*
  は別物。単純さを保ち、手順数を事前に予測できない開放的問題で**初めて** agent 化する（agent は
  コスト増・誤りの連鎖リスク）。定番 workflow は prompt-chaining / routing / parallelization /
  orchestrator-worker / evaluator-optimizer の5型。
- **本ツール**: **通常層と Hybrid の決定論フェーズ**は workflow（LLM は payload/計画を生成するだけ、
  脆弱性判定は決定論スキャナ＝programmatic **gate**）。ただし **Hybrid は Agent 偵察フェーズを含む**：
  `AgentEngine.run_recon`（browser-use 自律ループ）が URL 発見に加え LLM 自己申告の脆弱性仮説を
  `_convert_agent_findings` で Finding 化し、`AgentHandoffData.findings`→`additional_report_findings` として
  **未確証ラベル付きで併記保持**する（＝真の中間。決定論 gate で消さない）。純 agent は Agent モード。
  **通常層の新機能はまず workflow で組む**。ペイロード強化パイプラインは prompt-chaining＋gate、
  並列ワーカーは parallelization、`adaptive`（失敗を観測して次を生成）は evaluator-optimizer の縮小形。

### 2. 足場は薄く自作し、framework で隠さない
- **原則**: framework は内部ロジックを隠し本番で足枷になる。raw API から始めて抽象を最小に。指示
  ファイルは短く（目安 <60 行）、背景/指示/ツール指針/出力形式を見出しで分節する。
- **本ツール**: `llm_client.complete_text` が薄い標準足場（httpx/SDK 直叩き、余計な依存なし）。役割別
  モデル（planner/payload/adaptive/triage/report）で「安いモデルで広く・要所だけ賢く」を実現。
  **新規 one-shot はまず `complete_text` に寄せ、独自 retry を書かない。**

### 3. コンテキスト工学 — 最小の高signalトークン
- **原則**: コンテキストは有限資源。トークンが増えるほど精度が落ちる（*context rot*）。狙いは
  「望む出力を最大化する **最小の高signalトークン集合**」。技法＝(a) system prompt の *altitude* を
  Goldilocks に（脆すぎるハードコードでも曖昧すぎでもなく）(b) just-in-time 取得（軽い識別子を持ち
  実行時にロード）(c) 長期は **compaction**（要約して再開）/ **structured note-taking**（外部ファイルに進捗）
  / **sub-agent** で文脈隔離（要約だけ返す）。
- **本ツール**: adaptive prompt は cheatsheet＋**その場観測**（`_build_observations` が調べる
  エンコード/エスケープ挙動・キーワード stripping・部分反射）＋WAF ヒント＋試行済み payload
  （`tried`＝plan/default のみ）だけを JIT で載せる（全 HTML を積まない）。攻撃者 HTML は 5000 字に
  切り詰め（attention budget）。**注**: `context_mutator` の「反射文脈・生存文字」観測（LLM 非依存の
  evolution wave）は adaptive 経路へは渡らない別処理で、直前に実行した evolution/mutation payload も
  `tried` に含まれない（adaptive を強化するならこれらの観測を明示的に配線する必要がある）。**文脈隔離は
  Hybrid で**：Phase 1 の Agent 偵察セッション（`AgentEngine.run_recon`）と Phase 2 の決定論スキャンは別実行
  なので、偵察の文脈は攻撃側へ持ち越さない。**純 Agent モードは単一セッション**（`AgentBrowserScanner.run`
  が `recon_mode` で `_build_recon_task`/`_build_task` の一方を選び 1 回の `agent.run()` を実行）なので偵察も
  攻撃も同じコンテキストに蓄積する＝長い偵察を足すと budget を圧迫する点に注意。`checkpoint.json` が
  「外部進捗ノート」に当たる。**プロンプトへ盛るときは「この1トークンは判断に効くか」を基準に削る。**

### 4. ツール設計＝決定論システムと非決定論エージェントの契約（Agent 層）
- **原則**: ツールは API エンドポイントの流用ではなく「エージェント向け契約」。名前/説明を新人にも分かる
  ように、パラメータは曖昧さゼロ（`user` でなく `user_id`）、*poka-yoke*（誤用しにくく：例 絶対パス必須）、
  関連操作は**統合**（`find`+`create`→`schedule`）、戻り値は高signalのみ・意味のある ID・**訂正可能な
  エラー文**（不透明コードでなく次の一手を示す）、名前空間で群化。ツール自体を eval する。
- **本ツール**: Agent 層のツール契約と境界は **`llm_agent_browser`**（browser-use の Agent に渡すツール群と、
  `_build_security_scope_policy` が生成する scope policy＝対象外 URL への逸脱防止＝poka-yoke）。**ここが実際の
  Agent 境界**なので、Agent の挙動を変えるならこのモジュールを触る。なお `llm_web_tools`
  （`search_web`/`research_vulnerability`）は **通常層の Web エンリッチ用ヘルパー**で `attack_planner` /
  `payload_gen` からのみ使われ、Agent ツールでも scope policy でもない（混同しない）。通常層は
  「ツール＝決定論スキャナ」で LLM に生のツール実行権を渡さない（＝下記 6 の grounding と表裏）。

### 5. 構造化出力は防御的にパースする
- **原則**: 素の JSON 生成は 5–10% 壊れる（fence 混入・途中切れ）。対策は多層：schema 強制/constrained
  decoding（<0.1%）→ 無ければ **フォールバック連鎖**（fence 除去→JSON span 抽出→bracket 切り詰め）→
  検証失敗はエラーを添えて **retry**（Instructor 流）。
- **本ツール**: `_extract_json_list`（payload 配列）/ `attack_planner._parse_llm_response`（計画 JSON）が
  regex で頑健抽出。ただし**通常層の思想は「壊れた出力は捨てて既定 payload へフォールバック」**（無理に
  救って誤検知を作らない＝確実性優先）。constrained decoding は未使用。新パーサも「壊れたら安全側
  （既定へ）」を守る。

### 6. 主張は evidence に紐づける（grounding／reward hacking 防止）
- **原則**: すべての主張を検証可能な根拠に traceさせ、変更には falsifiable な予測を添える。自己申告を
  鵜呑みにすると reward hacking（それらしいが誤り）を招く。
- **本ツール**: **これがモード別品質基準の核**。通常層は決定論スキャナが再現/確証してから Finding 化し、
  LLM の「見つけた」を単独では採らない。Agent 層は LLM の自己申告を**消さず**、出自ラベル（Agent 発見/
  未確証）で決定論 Finding と視覚分離し、任意で決定論再現の注記を加える。**判定ロジックは純粋関数に
  分離**（`equivalence_probe.evaluate` 等）してブラウザ非依存で検証可能に保つ。

### 7. 失敗を偽陰性にしない — retry・失敗種別・resume
- **原則**: エージェント処理は plan→execute→observe→improve の目標志向ループ。graceful recovery を設計し、
  失敗パターンを first-class に分類・保存する。
- **本ツール**: LLM の**一時障害で攻撃入力が黙って減る＝偽陰性**を確実性の敵として同格に扱う。
  **adaptive と baseline の双方で回収する**：`adaptive_engine.generate` と
  `PayloadGenerator.generate` が `return_status=True` で `CompletionStatus` を受け、
  transient/empty は checkpoint に未回収として残して `--resume` で再挑戦する。baseline は
  fallback payload をその場で検査し、再開時は unit/check/route ごとの送信済み payload fingerprint と
  完全性印で回収可否を判定する。baseline 回収では全 route の指紋で既送信候補を除き、baseline の
  完全性は adaptive の送信状態に影響されない。不明・不完全・上限超過時は新規 probe を送らず未完のまま残す。
  attempt ledger は観測用であり、checkpoint 保存時に資格情報を redaction する。
  unavailable/permanent は恒久完了、blocked は可用性を保ったまま当該 prompt のみ完了とする。
  **新しく LLM を挟むときは「落ちたら攻撃が減る」箇所を洗い、status を見てフォールバック/resume に繋ぐ**。

### 8. untrusted content ＝ プロンプトインジェクション前提
- **原則**: 外部由来テキスト（ツール結果・取得ページ・レスポンス）は信頼境界の外。指示上書き
  （"ignore previous instructions" 等）を前提に無害化・分離する。
- **本ツール**: スキャン対象は**定義上敵性**。`adaptive_payload._sanitize_untrusted_html` が長さ切り詰め・
  コードフェンス無害化・注入トリガ redact を行ってから prompt へ埋める。**外部由来テキストを新たに LLM へ
  渡す箇所を足すときは必ずこのサニタイズを通す**（レスポンス本文・ヘッダ・DOM 断片も同様）。

### 9. 観測性と評価（eval）を最初から組み込む
- **原則**: component/experience/decision の3層で観測。精度だけでなく runtime・tool 呼び出し数・トークン・
  error 率を測る。**held-out テスト**でハーネス改変の reward hacking を検知する。
- **本ツール**: `request_logger` の JSONL 監査と `payloads.jsonl` が実行トレース。**ハーネスの eval は
  フィクスチャ（脆弱＋安全ツインの1対）＋E2E**。新しい LLM 経路/生成層を足したら、対応フィクスチャに
  脆弱＋安全ツインを追加し、E2E で false negative と **false positive の両方**を確認する（安全ツイン無しの
  追加は禁止）。

### 10. long-running は「進捗の永続化」で設計する
- **原則**: 長時間タスクは複数コンテキストに跨り記憶を失う。initializer が進捗ファイル/構造化記録を作り、
  worker が session ごとに増分実行し、durable で queryable な記録を残す。
- **本ツール**: `checkpoint.py`（URL×field×check 単位の完了記録＋既出 Finding を原子的保存）、`time_window`
  （時間帯ゲートで待機/再開）、`session_guard`（失効検知→再ログイン）が該当。長時間スキャンの再開性を
  壊さないこと（可用性フリップと checkpoint の連携＝下記実装リファレンス参照）。

---

### 実装リファレンス（上の原則が本ツールで具体化している場所）

**呼び出し経路**（網羅ではなく従うべきパターン。新規は原則 `complete_text` へ寄せる。既存の独自経路で
retry/失敗種別/エンドポイント処理を変えるときは同種の全 caller を同時に直す）:
- **`llm_client.complete_text(pg, prompt, ...)`** … one-shot の堅牢な標準入口（非streaming・retry・失敗種別）。
  直接呼ぶのは `remediation` / `adaptive_payload.generate` / `payload_gen.generate`(baseline) /
  `engine._ai_analysis_report`→`_call_llm_text`（**report** 生成、`use_role("report")`）。**triage** は
  `triage.py::_llm_analyse`→`pg._call_llm`（`use_role("triage")`）を介した間接 caller（report とは別経路）。
- **自前 provider 別実装**（逐次表示用）… `attack_planner`（`use_role("planner")`）と
  `adaptive_payload.mutate_payload`（`use_role("adaptive")`）。**claude/openai/ollama は真のストリーミング**
  （逐次表示）だが、**Gemini（`_call_gemini`）は非ストリーミング**：`generateContent` へ通常 `POST` し生成完了後に
  全文表示（`streamGenerateContent` 未使用）。**失敗種別/retry は complete_text と別実装**。
- **Agent モード（別系）**… `llm_agent_browser._build_llm` が browser-use の `ChatAnthropic/ChatOpenAI/ChatOllama` を生成。
- **`auto_config._call_llm`**（ウィザード）… complete_text 非経由の one-shot（retry なし）。

**`PayloadGenerator`（`payload_gen.py`）＝ LLM 設定の保持体**。`engine` が config/CLI から構築し各所へ共有参照。
- `provider` は構築時に `canonical_provider` で正規化（`openai_compatible`→`openai`）。
- **構築時スナップショットは OpenAI 系だけ**（`openai_base_url`/`openai_api_key`）＝長時間 serve で別スキャンが
  env を書き換えても化けない。**Claude は `_get_anthropic_client` が `ANTHROPIC_API_KEY` を遅延読み、Gemini は
  呼び出し時に `GEMINI_API_KEY` を読む**（この2つは env 書き換えの影響を受けうる）。
- `get_model(role)`/`use_role(role)` で役割別接続・モデル（`llm.connections`/`llm.role_connections`/`llm.models`）を解決。純粋モジュール **`llm_profiles.py`** が不変の `ConfigSnapshot`（API キー値非保持、`api_key_env` 名のみ）と `EffectiveLLM` を生成し、`complete_text`・自前 streaming（planner/mutate）・`llm_privacy.evaluate_egress_policy`・`availability_key` が同じ解決結果を共有する。

**エンドポイント解決 `llm_endpoint.py`（OpenAI 互換系のみ）**。`https://api.openai.com/...` をハードコードしない：
- `chat_completions_url(base)` / `resolve_instance_base(provider, explicit)` / `resolve_api_key(provider)`。
- **これらは OpenAI/`openai_compatible` 専用**。`resolve_api_key` は `WSCAN_LLM_API_KEY`/`OPENAI_API_KEY`
  （公式 `openai` は `OPENAI_API_KEY` のみ）を返すため、**Claude/Gemini のキーは解決しない**。Claude は
  `_get_anthropic_client()`＋`ANTHROPIC_API_KEY`、Gemini は直接 `GEMINI_API_KEY` を使う既存経路に従う。
- base URL はインスタンス値（`pg.openai_base_url`）を明示的に渡す（呼び出し時に env を読み直さない）。

**失敗種別 `CompletionStatus`**（`complete_text(..., return_status=True)` が `(text, status)` を返す）:

| status | 意味 | retry | 呼び出し側の扱い |
|---|---|---|---|
| `ok` | 本文あり | — | 採用 |
| `empty` | 200 だが本文空 | しない | resume 回収対象（可用性は倒さない） |
| `transient` | 408/429/5xx・接続/タイムアウト等 | する→尽きたら | resume 回収対象（可用性は倒さない） |
| `unavailable` | provider=none・キー/クライアント不在 | しない | 恒久完了。可用性を**倒す** |
| `permanent` | 4xx（429除く）等の非一時失敗 | しない | 恒久完了。可用性を**倒す** |
| `blocked` | Gemini 安全ブロック（本文なし 200） | しない | この prompt のみ無駄。LLM 全体は生存＝**倒さない** |
| `budget` | 接続か検査の予算・レートで送らない | しない | 可用性は**倒さない**。`llm_budget:<範囲>:<役割>` を記録し、依存する単位は未完（`--resume` で上限を上げて回収）。範囲の `checkpoint_save` は予約を保存できず送らなかった、`connection_tpm` は 1 要求が接続の tpm より大きい（待っても解けない） |
| `context_exceeded` | 確認済みの `context_window` を超える | しない | 送らず理由を残し既定 payload で検査。同じ入力は結果が変わらないので完了扱い（枯渇通知もしない） |

- retry 対象＝`{408,429,500,502,503,504,529}`＋httpx 接続/読み書き例外＋Anthropic `APIConnectionError/APITimeoutError`
  ＋応答形式破損。バックオフは指数（cap 8s）、`429` の `Retry-After`（秒）優先。
- **可用性フリップ/resume**: 使えない LLM への実試行は鍵ごとに scan 中 1 回まで。
  鍵＝`(provider, base URL, model)`（`llm_client.availability_key` が単一生成点）。provider 全体の
  恒久不備（provider none・キー/クライアント不在・不達ホスト＝`unavailable`）は
  `PayloadGenerator._llm_available`/`_provider_llm_unavailable` で全体を倒し、全 role 共通の gate
  （`_check_llm_available`）と `complete_text` 入口の short-circuit がこれを見る。モデル固有の
  恒久失敗（4xx≠429＝`permanent`）は `_llm_unavailable_keys` に鍵単位で倒す — **単一 role のモデル
  不在で他 role を落とさない**（偽陰性防止。planner モデル 404 でも payload/adaptive/report の LLM
  呼び出しは減らない）。`PayloadGenerator.mark_llm_unavailable`（1 度だけ・wave_errors に
  `llm_unavailable:<status>`（provider 全体）／`llm_unavailable:<status>:<model>`（鍵単位）を鍵ごとに
  1 行記録）が帰結先で、`complete_text` 入口と streaming 経路（planner/mutate）の鍵チェック
  （`pg.is_llm_unavailable(key)`）がこれを見る。streaming 経路は `use_role` context 抜き後に flip する
  ため、context 内で捕捉した `_resolved_model` を `availability_key` へ明示的に渡す。
  自前 streaming 経路は非 200 を `llm_client.is_permanent_status` で分類して同じ鍵を倒す。
  `engine._adaptive_llm_available` は adaptive 経路の収束（checkpoint 完了）用の mirror。
  `empty`/`transient`/`blocked` は倒さない（`--resume` で回収・LLM 全体生存）。
- **接続フォールバック**（通常・Hybrid・Agent 共通の設定 `llm.fallback_connections` / `role_fallbacks` / `on_llm_exhausted`）:
  `llm_client.run_with_fallback(pg, attempt)` が唯一の切り替えループ。`complete_text` と自前 streaming（planner/mutate）が使い、
  `attempt()` は**毎回**送信判定・`prepare_llm_egress`（元のプロンプトから）・キー解決をやり直す。候補の適用は
  `pg.use_connection(target)`（contextvar。他の task の役割に影響しない）。切り替えるのは `SWITCHABLE_STATUSES`
  （transient/permanent/unavailable と宛先拒否）だけで、`blocked`・`unclassifiable_*`・`empty` は切り替えない
  （HTTP 400 の content filter は `is_content_refusal`、200 の拒否は `is_refusal_choice` で `blocked`）。
  尽きた通知（`engine._on_llm_exhausted`）は検査中の呼び出しを止める（stop は `AbortScan`、pause は判断待ち）。
  完了にしないのは尽きた LLM に結果が依存する単位だけ（待った適応検査は `_LLM_HELD` で未完に残す。送り終えた
  決定論の単位は記録する）。LLM 起因の stop は生成済みの単位を `finishing_unit()` で送り切ってから止める
  （利用者の中止は直ちに止める）。送信記録の「未完」印は、payload を先に生成する scanner
  （`GENERATES_BEFORE_SEND`）では生成後・最初の送信の直前に保存する。生成の前にも checkpoint は保存し、
  直前の単位の完了と Finding を残す。このフラグはフォーム／URL パラメータの単位（`_scan_field`）で
  `get_payloads` より前に何も送らない scanner にだけ付ける。JSON / XML の単位はこの経路を通らない
  （XSS の JSON 反射検査は先に基準値を送る）。`complete_text` の前に可用性や送信可否を
  確かめる呼び出し側は `usable_connection(pg)` で囲む。Agent は起動前の `_select_llm_connection` のみ。
  **新しい LLM 経路を足すときは同じループを使い、HTTP クライアントはリダイレクトを追わせない**
  （SDK や ollama ライブラリは既定で追うものがある）。
  SDK の送信ライブラリは版で違う（anthropic 1.x は `httpx2`）。SDK に渡すクライアントは `llm_gate` で作り
  （知らない型は送らない）、版で消える引数（`temperature`）は `extra_body` で本文に載せる。
- **プロンプトインジェクション防御**: `adaptive_payload._sanitize_untrusted_html`。
- **台帳要約と監査**: `probe_evidence_ledger.evidence_for_llm(pg, purpose, check=)` が `ProbeLedger` から
  check×outcome 件数・block/error・baseline 長差・verify・未完了・欠落だけの要約（本文/URL/payload なし、
  上限付き、untrusted envelope）を返し、adaptive/planner/report/remediation の prompt へ前置する（台帳が空なら
  従来 prompt）。`complete_text(..., prompt_template_version=, evidence=)` と streaming 経路の `record_llm_call`
  が `llm_calls.jsonl` へ版名と入力証跡・出力の redact 後 sha256 を残す（本文は保存しない）。

### 拡張チェックリスト（新しく LLM を挟むとき）
1. **どのモードか**を先に確定（通常＝確実性/Agent＝独自性/Hybrid＝中間）。基準はモードで変わる。
2. まず workflow で組めないか検討（agent 化はコスト/誤りの連鎖を伴う）。
3. one-shot は `complete_text` へ。逐次表示が要るときだけ自前ストリーミング（設定は `pg` 値を共有）。
4. OpenAI 互換なら URL/キーは `llm_endpoint` 経由・base URL はインスタンス値を明示。**Claude/Gemini は
   各 provider の既存経路**（`_get_anthropic_client`/`ANTHROPIC_API_KEY`・`GEMINI_API_KEY`）に従う。
5. 役割があれば `with pg.use_role("<role>"):` で囲む。
6. 外部由来テキストを prompt に入れるなら必ずサニタイズ。
7. 出力パースは「壊れたら安全側（既定へフォールバック）」。誤検知を作らない。
8. 失敗時に**攻撃入力が黙って減らない**よう status を見て resume/フォールバックへ繋ぐ。
   自前の送信経路を足すときは `llm_budget.reserve_for` の中で送り、応答で `note_usage`、例外を握る前に
   `note_failure` を呼ぶ（上限があるのに予約の無い送信は `llm_gate` が `budget` で止める）。
9. 通常層では**判定は決定論スキャナが握る**（LLM は攻撃入力生成のみ）。判定は純粋関数に分離。
10. **フィクスチャ（脆弱＋安全ツイン）＋E2E** を足し、false negative と false positive を同時に確認。既存の
    型は `tests/test_llm_client.py`・`test_llm_endpoint.py`・`test_payload_gen_retry.py`・
    `test_adaptive_checkpoint_retry.py`。

### 出典（LLM ハーネス設計の一次情報）
- Anthropic「[Building Effective Agents](https://www.anthropic.com/engineering/building-effective-agents)」
  … workflow vs agent、5パターン、単純さ優先。
- Anthropic「[Writing Effective Tools for AI Agents](https://www.anthropic.com/engineering/writing-tools-for-agents)」
  … ツール設計（ACI）、統合、actionable error、eval。
- Anthropic「[Effective Context Engineering for AI Agents](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents)」
  … context rot、altitude、JIT 取得、compaction、note-taking、sub-agent。
- Anthropic「[Effective Harnesses for Long-Running Agents](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents)」
  … initializer+worker、進捗ファイル、durable な記録。
- Lilian Weng「[Harness Engineering](https://lilianweng.github.io/posts/2026-07-04-harness/)」
  … chain-of-evidence、失敗を first-class に、held-out で reward hacking 検知。
- LLM 構造化出力の信頼性（JSON mode 5–10% 失敗 vs schema 強制 <0.1%、フォールバック連鎖、Instructor 流 retry）。

## 触るときの不変条件・落とし穴

- SPA 由来 JSON body の実スキャンは**通常層（確実性）**で、既存の決定論判定（SQLi/OS/NoSQL/XSS）を再利用する。送信成功・認証の**肯定的証拠**があるときだけ checkpoint を完了にする：`_run_json_injection_checks` は template 不在（送信不能）・再認証失敗・実 POST 失効（`_api_auth_failed`）・transport 失敗（`_json_probe_failed`）のいずれかなら mark せず resume に残す。verify も同様で、失効/transport 失敗時は scanner が `None` を返し、`_verify_one`（scanner verify・汎用フォールバックの json 再送の両方）が terminal な `assumed`（penalize しない）へ倒す（401/空応答を脆弱性応答と誤評価しない）。
- **checkpoint キーは `checkpoint.unit_key` で一元生成し、resume 安定性のため明白な揮発値だけを除く**（`template_id` を**含めない**）：json 用 `template_id` は harvest の値敏感 identity と 1:1 で、URL クエリ/body の nonce 等で run 跨ぎに変わるため、永続キーに入れると完了済み状態変更 POST の再送・検証不能 finding を招く。`template_id` は **template dict と finding-dedup（run 内の operation 識別）専用のランタイム識別子**として使う（決定論生成だが永続キー非採用）。`InjectionPoint.stable_key_parts` は生 URL を渡し、全 location の URL は `unit_key` が `url_normalize.normalize_url_for_key` で正規化する。名前だけで意味値を消さず、未知キーと実攻撃 URL は保持する。json body の値抜き構造シグネチャは安定 identity 候補だが、JSON-RPC method のような値内 operation を区別できないため未導入。

- **Playwright に proxy の資格情報を渡さない**: Playwright はそれを送り先を限らない HTTP 認証にも使い、対象の 401 へ送る（`context.request` も同じ）。認証付き proxy でブラウザを起動する経路は `wscan/proxy_relay.py`（`start_proxy_relay` / `browser_proxy`）の URL を `_playwright_proxy_options` へ渡す（例外はページを開かない `preflight.py` の起動確認だけ）。httpx は proxy 認証を proxy にだけ送るので実 URL のままでよい。Agent（browser-use）は認証要求の source を見て答える別実装。追加ヘッダ用の `Fetch.enable` は認証する中継があるとき proxy の認証要求に自分で答える（対象の 401 は `Default`）。回帰は `tests/test_proxy_relay.py`。
- **設定済み資格情報の値ベース redaction（checkpoint / evidence）**: finding の証跡フィールドの文字列葉と、URL の userinfo・query・fragment だけを dict 上で伏せる（`url_scope.redact_finding_dict` / `redact_url_fields`）。永続キーは `url_normalize.key_url`（正規化＋URL redaction、path 不変）経由で生成し保存側・照合側を一致させる。直列化後の全文置換はしない（識別子や JSON リテラルを壊す）。Agent のライブイベントと実行中にセッションとして採用した認証トークンと、利用者指定・Hybrid の Phase 1 から引き継いだ名前・セッションに当たる Cookie 値を登録し、終了（例外を含む）時に解除する（serve は同時 1 スキャン）。**限界**: 値ベースなので `admin` 等の一般語が値だと無関係な箇所（`?role=admin`、`evidence_details` の語）も過剰に伏せ、該当 finding の resume 再検証が `assumed` に倒れうる／LLM が生成した payload に設定値が混ざる場合（`attempt_ledger`・`candidate_snapshots`）は checkpoint の書き出しで伏せ、伏せた候補を持つ単位は完了にしない（再開で作り直す）／4 文字未満の値は対象外／Hybrid の引き継ぎやログイン中に対象サイトが付けた Cookie も、その名前がセッション名として採用されると値が伏せられることがある。Agent の storage／Cookie は名前・値の形（Cookie は HttpOnly も）で選ぶ（条件は `agent_page_bridge.session_cookie_secrets` / `extract_session_secret_values`、件数上限は置かない）。**対象ページから取った値は `url_scope` へ登録せず `output_masks` と harness だけへ入れる**（登録口は `AgentBrowserScanner._register_session_secrets`。`url_scope` は合計に上限があり、超えると監査ログの本文が全て `[REDACTED]` になる）。`url_scope` だけで伏せる出口を足すときは `output_masks.mask` も通す。文字列は切る前に伏せる。Hybrid の Phase 2 と検査の道具が渡された Cookie・Bearer は `url_scope` に登録する（長い値では本文が伏せられる制限が残る）。
- **設定 URL の秘密（console と成果物）は `wscan/output_masks.py` に集約**: 実行範囲（`scope`）の間だけ console と書き出しを伏せ、範囲を抜けるときに出力ディレクトリの今回分を掃く（漏れ止め。前からファイルがあるディレクトリでは `_ARTIFACT` の名前だけなので、出力名を足したらここにも足す）。実行中に書くファイルは、書く時点で `mask` を当てる。`checkpoint.json` は全文置換せず欄ごとに伏せる（`masked_json`。`_checkpoint_schema` を親からたどり、配列・object・生成文字列の型や method・digest の形式が合う場所だけ保持する。形が違う枝は `_mask_tree` で全体を自由データとして伏せ、子孫の名前や位置でスキーマへ戻さない。headers・body・evidence_details 等の自由キーは欄名と同名でも伏せる。旧データの不正な finding・skip 行も削除せず伏せる）。**伏せた値は元へ戻さない**: 永続キーは `key_url` → `mask_key`（userinfo と秘密らしい名前の一意な値は安定した印、それ以外は実行ごとの印）、要求を送る URL は `real_url`（設定と今回の巡回から 1 つに決まるときだけ）。読み戻した値を送る経路を足すときは `is_unresolved` で止める。対象や設定に由来する文字列を切って出すときは `clip`（先頭・末尾）か `window`（中ほど）を使う（切った後では規則が当たらず、秘密が残る）。実行の途中で決まる URL（LLM 接続の実効 URL）は `add_urls` で足す。通し確認は `tests/test_secret_artifacts_e2e.py`（`WSCAN_E2E=1`）。
- **ターゲット URL は `url.strip()` で保持**（末尾 `/` を勝手に除去しない）。スコープ照合は
  比較時に両辺 `rstrip("/")` する前提。`engine.py` の正規化を変えないこと。
- **ペイロード投入のログは必ず `self.log_payload_test(field, payload, check_type, url)`** を使う。
  `monitor.emit_payload_test` を直叩きしない（`monitor=None` のとき `payloads.jsonl` が欠落する）。
  ファイル書き込みは `BaseScanner.log_payload_test` に一元化済み（monitor 側では二重に書かない）。
- **検出ロジックは純粋関数に分離**してテスト可能に保つ（例: `equivalence_probe.evaluate`、
  `oob_email.parse_email`）。HTTP/ブラウザ依存と判定ロジックを混ぜない。
- **秘匿情報は env で渡す**（コード/コミットに埋めない）。例: `WSCAN_OOB_*`、各種 `*_API_KEY`。
- `monitor` は任意。スキャナ内で参照するときは `if self.monitor:` ガードを忘れない。
- **サイレント偽陰性の可視化（通常層）**: 「エラーした攻撃」と「何も無い攻撃」を区別できないと見逃しに気づけない。probe/wave の脱落は `BaseScanner._record_scan_note(f"<category>:<detail>")` で `engine.wave_errors` に**記録だけ**残す（挙動不変・加算的）。共有 transport（`_apply_payload`/`_apply_json_payload`）の swallow は `transport_error:<check>:<ExcType>`、template 不在は `unexecutable_template:<check>` を刻む。`engine.observability_summary()`（純粋・カテゴリ別集計）が scan 末尾の console 警告とレポートの observability セクションへ供給する（monitor 非依存＝`--no-monitor`/バッチでも出す）。「0 findings＝安全」の誤解を防ぐデータ源（coverage/observability 集計と共通）。**新しく probe を握りつぶす except を足すときは記録を1行入れる**（過剰配線はしない＝見逃しに直結する所だけ）。
- **Agent の誠実性（Agent 層）**: 初期化/実行のハードエラーや**非成功の空振り**を「0 findings の正常完了」に見せない。browser-use は失敗を (1) 例外（→`result.error`）(2) `history.is_successful()`（→`result.success`）の2経路で報告するため、両方を扱う。`AgentBrowserScanner.run` は `result.error` で FAILED、`not success and not findings` で **INCOMPLETE** を表示（findings があれば不完全でも表示＝検出結果は有効）。`agent_engine`/`main.run_agent` はその条件で成功レポート/完了イベントを出さず result を返し、CLI は `main._agent_exit_code(result)`（`error` または `not success and not findings` → 1）で**非0 exit**する。設定ディレクトリ書込み不可（`check_agent_config_directory`）は起動前に**警告（案内）**するが**中断はしない**（`os.access` は sandbox 等で誤判定しうる／browser-use が XDG・遅延生成で回避しうるため。実失敗は上記経路で誠実に表面化する）。案内は `XDG_CONFIG_HOME` を書込み可へ、を含む。

## 設定の場所

- **設定の後方互換（不変条件）**: `config/wscan.yaml` にキー/ブロックを**足すときは必ず
  `dict.get(key, default)` で読む**（直接インデックスしない）。セクションも `raw.get("section", {})` で
  受ける。これにより新キーを知らない**古い/最小の config でも既定値で動く**（`main._load_config` と
  各 `_*_by_config` ヘルパーがこの規約。回帰は `tests/test_config_backward_compat.py`）。過去の全バージョンを
  網羅的に移行対応する必要は無いが、欠落キーの既定化・未知キーの無視・空/パース不能の安全処理は保つ。
- `config/wscan.yaml` … 既定設定と機能フラグ（`ai_analysis` / `waf_detection` /
  `payload_learning` / 適応ペイロード / `sitemap_crawl` / `spa_crawl` 等）。`checks` 省略時の既定は `wscan.capability_manifest.DEFAULT_CHECKS`（`SCANNERS` から動的導出）。
- `config/default_payloads.yaml` … 手キュレーションのフォールバックペイロード。
- `config/benchmark_gaps.yaml` … E2E benchmark の **registry 完全性ゲート**用。まだ
  ground truth case を持たない scanner を owner_task/deadline 付きの「明示 gap」として承認する。
  covered は `benchmark_model.discover_benchmark_suites(benchmarks/manifests/)`＋
  `checks_covered_by_suites` で **実 manifest から導出**し、`compute_registry_completeness` が SCANNERS と
  突き合わせる。covered でも gap でもない check（＝新 scanner を足しただけで漏れた状態）は `uncovered`
  ＝`INCOMPLETE` として `tests/benchmarks/test_registry_completeness.py` が落とす。gap が残る間は
  `PARTIAL`（黙って全未計測を COMPLETE にしない）。benchmark case（`benchmarks/manifests/*.yaml`）を
  足したら該当 check を gaps から外す（covered なのに gap 残存＝`redundant_gaps`、registry から消えた
  gap＝`unknown_gaps`、safe twin 欠落＝`missing_safe_twin` で検出）。
- **state パス解決は `wscan/state_paths.py` に一元化**（学習データ・community payloads の書込先。`WSCAN_STATE_DIR` > ソース checkout の `config/` > `$XDG_STATE_HOME/vulix` > `~/.local/state/vulix`。読取は state に無ければインストール内 `config/` へ後方互換フォールバック）。書込不可は警告のみで scan 継続。
- `config/community_payloads.yaml` … `python main.py import-payloads` が公開集
  (PayloadsAllTheThings。`payload_importer.SOURCES`)から生成。**スキャン実行時はネット非依存**
  （生成済みYAMLを読むだけ）。`engine.merge_community_payloads` が既定(curated)に未収録の
  community のみを重複排除し、件数 cap 内にも行き渡るよう curated:community=2:1 で
  インターリーブしてマージ（`features.community_payloads`）。出典/取得日時/ライセンスを冒頭に記録。
- LLM プロバイダ: `ollama|claude|openai|openai_compatible|gemini|none`。APIキー env:
  `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY`。役割別モデル上書き
  （planner/payload/adaptive/triage/report）あり。
- 外部 OpenAI 互換 LLM（NTT tsuzumi 2、Azure AI Foundry、vLLM、LiteLLM 等）は
  `provider=openai_compatible`。ベース URL・APIキー・モデル名の解決は純粋関数
  `llm_endpoint.py` に一元化（**OpenAI/互換の呼び出しは** `chat_completions_url(base)` /
  `resolve_api_key()` 経由。`openai_compatible` は `canonical_provider` で内部的に
  `openai` へ正規化）。**この一元化は OpenAI 互換系専用**：Claude は `_get_anthropic_client()`＋
  `ANTHROPIC_API_KEY`、Gemini は `generateContent`＋`GEMINI_API_KEY` という各 provider 固有経路を使い、
  `resolve_api_key("claude"|"gemini")` は ANTHROPIC/GEMINI キーを返さない（llm_endpoint を通さない）。設定は
  CLI(`--llm-base-url`) / config(`llm.openai_base_url`) /
  ダッシュボード / env(`WSCAN_LLM_BASE_URL`・`WSCAN_LLM_API_KEY`。`OPENAI_BASE_URL`・
  `OPENAI_API_KEY` にフォールバック) のいずれからも渡せる。モデル名は `openai_model`
  （例: `tsuzumi-2`）。**ベース URL はグローバル env を書き換えず**、構築時に
  `resolve_instance_base(provider, explicit)` で解決してインスタンス
  （`PayloadGenerator.openai_base_url` / `AgentEngine.llm_base_url`）へ保持し、各呼び出しへ
  明示的に渡す（長時間 serve プロセスで別スキャンが operator の env を壊す競合を回避）。
  公式 `openai` は明示指定が無ければ env を無視し公式既定を使う（互換 URL を公式に漏らさない）。
  CLI/ダッシュボードは provider が `openai_compatible` のときだけ base URL を渡す
  （`_effective_llm_base_url` / フロントのゲート）。**新しく OpenAI/互換を叩く箇所を足すときは
  URL/キーをハードコードせず必ず `llm_endpoint` を経由し、base URL はインスタンス値を渡すこと**
  （Claude/Gemini は各 provider 固有経路に従い、`llm_endpoint` は通さない）。

### ペイロード強化パイプライン（検知精度）
注入系スキャナの投入は次の多層構成（**通常ツール層**）。誤検知抑制を最優先（各層とも既存の検知判定を共有し、判定ロジックは変えない）。<br>※ モード別の品質基準は「3モードの設計思想と各層の品質基準」を参照。
1. **既定 + community**（`default_payloads.yaml` + `community_payloads.yaml`）を `payload_learning` が成功率で並べ替え。
2. **文脈適応 evolution wave**（`context_mutator.py`、`features.payload_evolution`）… 標準掃射で未検出のとき、
   marker probe で反射文脈と生存文字を観測し、文脈に合う breakout を**LLM無し**で合成して追加投入。
   `BaseScanner.evolved_payloads()` 経由で全注入系（xss/dom_xss/sqli/ssti/os/nosql/ldap/path_traversal）に配線。
   加算的・フラグ＋例外保護で、無効/失敗時は従来挙動。
3. **ペイロード変異 mutation wave**（`payload_mutator.py`、`features.payload_mutation`）… 2 でも未検出のとき、
   シード payload を起点に**バイパス変種**（二重 URL エンコード/NULL バイト+拡張子/バックスラッシュ/
   コメント挿入/大小混在）へ「変化」させて追加投入。`BaseScanner.mutated_payloads()` 経由
   （現状 sqli/os/path_traversal に配線）。`max_payloads` のキャップ順で埋もれる blind 系
   （boolean/time、`; sleep` 等）も `BYPASS_SEEDS` で確実に投入する。LLM 非依存（純粋関数）を常用し、
   adaptive 有効時は LLM 版（`AdaptivePayloadEngine.mutate_payload`、シード→変種）も統合。
   evolution と同じく加算的・フラグ＋例外保護で、無効/失敗時は従来挙動。`context_mutator`（反射文脈
   起点の breakout 合成）とは相補的で、本層は「与えられた payload そのものの変形」を担う。
4. **適応(LLM)**（`adaptive_payload.py`）… `--llm none` 以外で creative bypass を生成（2/3 の上位互換的補完）。
- 注意: 反射ページでの誤検知に注意（例: OSの echo マーカー検知は `_echo_marker_executed` で
  「反射 vs 実行」を区別。SSRF は反射プローブURLを除去してから判定）。新しい evolution 系を足すときは
  必ず安全ツイン付きフィクスチャ＋E2E で false positive を確認すること。

## 開発上の約束

- **push 前に** `pytest -q --ignore=tests/test_end_to_end_scan.py` を通す。
- コメント/ドキュメントは周囲に合わせて**日本語**で簡潔に（既存の密度・語彙に揃える）。
- 機能追加・バグ修正には**テストを足す**。
- 外部送信（通知・PR コメント投稿等）は意図を確認してから。
- README は利用者目線・CLAUDE.md は開発者目線。**利用者向けの説明は CLAUDE.md に重複させず README に書く。**
- **利用者向け仕様に影響する変更をしたら、同じ PR で説明系ドキュメントも更新する**（後回しにしない）。
  対象は「新機能・CLI オプション・設定キー・既定挙動の変更・レポート/ダッシュボードの見た目や表示項目の変更」。
  更新先: `README.md`（機能一覧・使い方・オプション）／`docs/*.md`（該当ガイド：`dashboard_usage_ja.md`・
  `advanced_features.md`・`operation_guide_ja.md` 等）。**UI/表示が変わったら `docs/images/` のスクリーンショットも
  撮り直す**（serve ダッシュボードを起動して撮影。ファイル名は既存を踏襲し参照リンクを維持）。
  「どのモードの話か（通常/Agent/Hybrid）」を明示し、モード別の品質基準（確実性/独自性/中間）に沿って書く。

### UI パフォーマンスベンチマークとアクセシビリティ検証

/app 画面（Portal, Monitor, Findings, Crawl, Setup, Agent Skills, Settings, History, Audit）の品質検証テスト（`test_ui_app_accessibility.py` を含む軽量・headless な UI テスト群は必須 CI の `tests/ci_required_allowlist.txt` で毎回実行し、ローカル uvicorn/HTTP サーバー起動を含む結合テスト、所要の大きい `test_ui_monitor_connection_state.py`、実行環境で時間が揺れる `test_ui_perf_benchmark.py` は `.github/workflows/nightly-ui.yml` で定期実行する）：

1. **パフォーマンスベンチマーク**
   - 実行: `pytest -q tests/test_ui_perf_benchmark.py`
   - 内容: Monitor イベントログ（10,000 件）の更新時間・DOM 上限（500 件）、Findings 一覧（10,000 件）の描画時間（目標 <= 250ms、チャンク分割表示）と絞り込み・増分スクロール、および 2,000 文字超の長大 URL・リクエストボディ・ペイロード投入時のレイアウト保持（1440/1280/768 ビューポートでの水平はみ出し防止と一時ディレクトリへの検証用スクリーンショット生成）。

2. **アクセシビリティ (a11y) 自動検証**
   - 実行: `pytest -q tests/test_ui_app_accessibility.py`
   - 内容: 全 8 画面のフォームコントロール（input, select, textarea）のアクセシブルなラベル付け（`htmlFor`, `aria-label`, 包含 label）、ランドマーク構造（banner, navigation, main, aside）と WAI-ARIA tablist/tab/tabpanel 構造、キーボード到達性・操作性（Enter/Space でのカード・ツリー行・テーブル行選択、Escape でのドロワー閉鎖）、ライブ更新領域（`aria-live="polite"`）、およびキーボードトラップの不在。
