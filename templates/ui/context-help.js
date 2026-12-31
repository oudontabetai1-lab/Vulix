/* Typed non-check context help metadata and shared accessible popover. */
(function (global) {
  'use strict';

  const HELP_METADATA_VERSION = '1.0';
  const SCREENS = new Set(['portal', 'setup', 'monitor', 'findings', 'crawl_traffic', 'skills_settings', 'shell']);
  const PRIORITIES = new Set(['P1', 'P2', 'P3']);
  const CAPABILITY_STATES = new Set(['available', 'unavailable', 'unsupported', 'not_implemented', 'prerequisite_missing']);
  const SENSITIVE_KEY = /(?:token|secret|password|cookie|authorization|api[_-]?key)/i;
  const SAFE_DOC_URL = /^(?:https:\/\/|\/(?!\/))[^\s"'<>]*$/i;

  const ITEMS = [
    ['portal.scan_id', 'portal', 'P1', 'Current scan identity', 'Scan identifiers keep live and saved views attached to one execution.'],
    ['portal.progress_denominator', 'portal', 'P1', 'Progress denominator', 'Progress is measured against the work known to the current plan.'],
    ['portal.confirmed_vs_total_findings', 'portal', 'P1', 'Confirmed vs total findings', 'Total findings include items still awaiting verification.'],
    ['portal.latest_vs_history', 'portal', 'P1', 'Latest vs history', 'Latest is the current result; history contains prior saved scans.'],
    ['setup.scan_mode', 'setup', 'P1', 'Scan mode', 'Normal, Agent, and Hybrid modes have different execution and evidence expectations.'],
    ['setup.scope_and_exclusions', 'setup', 'P1', 'Scope and exclusions', 'Scope defines where active tests may run and which areas remain access-only.'],
    ['setup.auth_configured_vs_authenticated', 'setup', 'P1', 'Configured vs authenticated', 'Configured credentials are inputs; authenticated means the target accepted them.'],
    ['setup.preflight_readiness', 'setup', 'P1', 'Preflight readiness', 'Readiness reports whether prerequisites are known before execution starts.'],
    ['setup.concurrency_and_limits', 'setup', 'P1', 'Concurrency and limits', 'Limits balance completion time, target load, and scan budget.'],
    ['monitor.scan_state_vs_ws_state', 'monitor', 'P1', 'Scan state vs connection state', 'Backend execution and dashboard WebSocket state are independent.'],
    ['monitor.eta_uncertainty', 'monitor', 'P1', 'ETA uncertainty', 'An ETA is an estimate and can change as the plan and throughput change.'],
    ['monitor.pause_resume_stop', 'monitor', 'P1', 'Pause, resume, and stop', 'Controls affect execution lifecycle and do not imply that a connection is healthy.'],
    ['monitor.partial_or_unexecuted', 'monitor', 'P1', 'Partial or unexecuted work', 'Unexecuted work is not evidence that the target is safe.'],
    ['findings.severity_confidence_verification', 'findings', 'P1', 'Severity, confidence, and verification', 'These are separate dimensions and should not be read as interchangeable.'],
    ['findings.hypothesis_vs_confirmed', 'findings', 'P1', 'Hypothesis vs confirmed', 'Agent hypotheses remain visible while confirmed findings have reproducible evidence.'],
    ['findings.reverify_and_evidence', 'findings', 'P1', 'Reverify and evidence', 'Reverification adds current evidence and can change the displayed verification state.'],
    ['crawl.scope_and_auth_boundary', 'crawl_traffic', 'P1', 'Crawl scope and auth boundary', 'Crawl reachability and authentication boundaries determine what can be observed.'],
    ['traffic.empty_vs_failed_capture', 'crawl_traffic', 'P1', 'Empty vs failed capture', 'No captured traffic is different from a capture that failed to execute.'],
    ['skills.available_enabled_executed', 'skills_settings', 'P1', 'Available, enabled, and executed', 'A skill may be declared available without being enabled or run.'],
    ['settings.secret_scope_and_audit', 'skills_settings', 'P1', 'Secret scope and audit', 'Secrets are scoped to execution and are redacted from explanatory UI.'],
    ['shell.navigation_groups', 'shell', 'P1', 'Navigation groups', 'Navigation groups organize views without changing scan scope.'],
    ['shell.active_scan_context', 'shell', 'P1', 'Active scan context', 'The shell context identifies which scan the current view describes.'],
    ['setup.exploration_only_profile', 'setup', 'P2', 'Exploration-only profile', 'Opt-in read-only exploration boundary (GET/HEAD/OPTIONS within approved scope); active scanning remains an explicit human action.'],
    ['setup.passive_observation', 'setup', 'P2', 'Passive observation', 'Passively records in-scope traffic with zero additional target requests; disabled by default (fail-closed).'],
    ['shell.workspace_views_and_assistance', 'shell', 'P2', 'Workspace views and assistance', 'Observe, explore, inspect, and review views are independent of manual, rule-based, and AI assistance and never sum permissions.'],
    ['shell.advisor_readonly', 'shell', 'P2', 'Read-only Advisor', 'Advisor cards, context chat, and notifications read local evidence only with zero target network traffic and never start scans.'],
  ];

  const LOCALE_OVERRIDES = {
    'portal.scan_id': {
      ja: {
        label: 'Scan ID（実行の識別子）',
        short_description: '各 Scan / Run を一意に識別し、ライブ監視と保存済み画面を同じ実行結果に結び付けます。',
        purpose: '複数の Scan 履歴やライブ実行が混在する環境で、現在参照している Findings・Crawl・Traffic がどの Run に属するかを示します。',
        effect_or_scope: 'Portal および各詳細画面のコンテキスト選択に適用されます。Scan ID を切り替えても新たな Scan は開始されません。',
        prerequisites: '実行中または保存済みの Scan 履歴が 1 件以上存在すること。',
        risk_and_caveats: '別の Scan ID を開いたまま最新結果と誤認しないよう、対象 URL と実行日時も併せて確認してください。',
        status_meanings: 'ID 表示あり: 該当 Scan / Run の結果を参照中。未表示または「—」: Scan が未選択、または保存済み履歴がまだありません。',
      },
      en: {
        label: 'Scan ID (execution identity)',
        short_description: 'Uniquely identifies each Scan / Run so live and saved views stay attached to the same execution.',
        purpose: 'Shows which Run owns the currently displayed Findings, Crawl, and Traffic data when multiple saved or live scans exist.',
        effect_or_scope: 'Applies to Portal and detail-view context selection. Switching the selected Scan ID never starts a new scan.',
        prerequisites: 'At least one active or saved scan must exist.',
        risk_and_caveats: 'Check the target URL and timestamp alongside the Scan ID so an older Run is not mistaken for the latest result.',
        status_meanings: 'ID shown: viewing that Scan / Run. Empty or "—": no scan is selected or no saved history exists yet.',
      },
    },
    'portal.progress_denominator': {
      ja: {
        label: '進捗の分母（Fields Tested）',
        short_description: '進捗表示（current/total）の分母は、現時点で計画・把握している対象数に基づく目安であり、実行中に変動し得ます。',
        purpose: 'Monitor ヘッダーの Fields Tested や進捗バーで表示される分母の意味と、固定の全体数ではない点を説明します。',
        effect_or_scope: 'Monitor ヘッダーの進捗カウンタ（`current/total`）および進捗率表示に適用されます。',
        prerequisites: 'Scan の進捗イベントが到着しており、現在のフェーズで対象数が集計されていること。',
        risk_and_caveats: '巡回による新規ページ・入力点の発見やモード差によって分母は増減し得るため、100% 未満や分母未表示を完了・安全とみなさないでください。',
        status_meanings: 'current/total: 現時点で報告された総数を分母として表示（変動し得る）。分母省略（current のみ）: 総数が 0 または未確定。「―%」: 進捗率がまだ算出されていません。',
      },
      en: {
        label: 'Progress denominator (Fields Tested)',
        short_description: 'The progress denominator (current/total) reflects the count currently known to the active plan and can change during execution.',
        purpose: 'Clarifies what the denominator in the Monitor Fields Tested counter and progress bar represents, and that it is not a fixed total of the entire target.',
        effect_or_scope: 'Applies to the Monitor header progress counter (`current/total`) and percentage display.',
        prerequisites: 'Progress events must have been reported for the active phase.',
        risk_and_caveats: 'Because newly discovered pages or inputs can increase the denominator, neither a missing denominator nor a partial count indicates completion or safety.',
        status_meanings: 'current/total: total reported for the current plan (may change). current only: total is 0 or not yet determined. "―%": percentage not yet calculated.',
      },
    },
    'portal.confirmed_vs_total_findings': {
      ja: {
        label: '確定（confirmed）と総 Findings 件数',
        short_description: '総 Findings 件数には、再現・確証前の仮説や未検証（tentative / unverified）の項目も含まれます。',
        purpose: '確定済み（confirmed）件数と総 Findings 件数の違いを示し、トリアージの優先度判断を助けます。',
        effect_or_scope: 'Portal サマリー、履歴一覧、Monitor ヘッダーの Findings 件数表示に適用されます。',
        prerequisites: '対象の Scan 結果が読み込まれていること。',
        risk_and_caveats: 'confirmed が 0 件でも未検証の仮説が残っている場合があります。また、Findings 0 件は未検査やエラーがないことを意味しません。',
        status_meanings: 'confirmed: 再現・確証条件を満たした Findings 件数。total（総件数）: confirmed に加え、tentative や仮説（hyp）を含む全件数。',
      },
      en: {
        label: 'Confirmed vs total Findings',
        short_description: 'Total Findings include tentative or unverified items awaiting confirmation alongside confirmed findings.',
        purpose: 'Distinguishes confirmed finding counts from total Findings so operators can prioritize triage accurately.',
        effect_or_scope: 'Applies to Findings counters on Portal summaries, history lists, and the Monitor header.',
        prerequisites: 'Scan results must be loaded for the selected Run.',
        risk_and_caveats: 'Zero confirmed findings may still leave unverified hypotheses, and zero total Findings does not prove complete coverage or target safety.',
        status_meanings: 'confirmed: Findings backed by confirmation criteria. total: all recorded Findings including tentative entries and hypotheses (hyp).',
      },
    },
    'portal.latest_vs_history': {
      ja: {
        label: '最新結果と履歴（History）',
        short_description: '最新結果は現在または直近の Scan / Run を示し、履歴（History）は過去の保存済み Scan 一覧を示します。',
        purpose: '直近の実行状況と過去 Run のアーカイブを区別し、比較や再確認の基準を明確にします。',
        effect_or_scope: 'Portal の最新結果カードおよび履歴一覧テーブルに適用されます。',
        prerequisites: '出力ディレクトリに保存済み Scan が存在するか、実行中の Scan があること。',
        risk_and_caveats: '履歴の Scan を開いても過去の保存データを参照するだけであり、対象サイトへの再通信や再スキャンは行われません。',
        status_meanings: '最新（Latest）: 実行中または直近の Scan。履歴（History）: 過去に完了・中断（aborted / incomplete）・エラーで保存された Scan 一覧。',
      },
      en: {
        label: 'Latest result vs history',
        short_description: 'Latest shows the active or most recent Scan / Run, while History lists previously saved scans.',
        purpose: 'Separates the most recent run summary from archived past runs for clear comparison and review.',
        effect_or_scope: 'Applies to the Portal latest summary and the saved scan history table.',
        prerequisites: 'At least one active or saved scan in the output directory.',
        risk_and_caveats: 'Opening a historical scan reads saved local artifacts only; it does not resend traffic or restart scanning.',
        status_meanings: 'Latest: currently running or most recent Scan. History: previously saved scans (done, aborted, incomplete, or error).',
      },
    },
    'setup.scan_mode': {
      ja: {
        label: 'Scan モード（Normal / Agent / Hybrid）',
        short_description: 'Normal・Agent・Hybrid では、Checks の実行方式、LLM の利用有無、および証跡・仮説の扱いが異なります。',
        purpose: '検査目的に応じて、決定的な Checks 中心か、AI エージェント探索を含むかを選択するための基準を示します。',
        effect_or_scope: 'Scan Setup で有効になる Checks 項目、LLM 設定欄、実行パイプラインに適用されます。',
        prerequisites: 'Agent または Hybrid を選ぶ場合は、利用可能な LLM プロバイダ設定が必要です。',
        risk_and_caveats: 'Agent 由来の検出には確認待ちの仮説が含まれる場合があります。共通ワークスペースでは Hybrid は新規の独立選択肢から外れ、旧モード移行で互換性を維持します。',
        status_meanings: 'normal: 決定的なスキャナ Checks 中心（LLM 不要）。agent: AI エージェントによる探索・検証。hybrid: Normal と Agent の併用。',
      },
      en: {
        label: 'Scan mode (Normal / Agent / Hybrid)',
        short_description: 'Normal, Agent, and Hybrid modes differ in how Checks run, whether an LLM is used, and how evidence and hypotheses are produced.',
        purpose: 'Helps operators choose between deterministic Checks, AI-driven exploration, or a combined workflow.',
        effect_or_scope: 'Applies to available Checks, LLM configuration fields, and the execution pipeline in Scan Setup.',
        prerequisites: 'Agent and Hybrid modes require a configured LLM provider.',
        risk_and_caveats: 'Agent output may include hypotheses awaiting confirmation. In the common workspace bar, Hybrid is retired as a new standalone option and preserved via legacy mode migration.',
        status_meanings: 'normal: deterministic scanner Checks without requiring an LLM. agent: AI agent-driven exploration and testing. hybrid: combines Normal and Agent.',
      },
    },
    'setup.scope_and_exclusions': {
      ja: {
        label: '検査スコープと除外設定',
        short_description: 'スコープは active 検査を許可する対象範囲を定義し、除外設定は検査や操作を避けるパス・URL を指定します。',
        purpose: '許可された検証対象のみへリクエストを限定し、破壊的操作や対象外ホストへの送信を防ぎます。',
        effect_or_scope: '巡回、Checks 実行、探索専用プロファイルおよび受動観測のスコープ判定に適用されます。',
        prerequisites: '対象 URL および除外パターン（ログアウトや削除エンドポイント等）を事前に確認してください。',
        risk_and_caveats: '除外されたパスやスコープ外の領域は未検査のまま残るため、Findings がなくても安全の証明にはなりません。',
        status_meanings: 'スコープ内（in-scope）: 許可範囲の対象。除外（excluded / out_of_scope）: active 検査や記録の対象外として保護された領域。',
      },
      en: {
        label: 'Scope and exclusions',
        short_description: 'Scope defines where active testing is allowed, while exclusions protect specific paths or URLs from testing.',
        purpose: 'Keeps traffic within approved boundaries and prevents unintended requests to destructive or out-of-scope endpoints.',
        effect_or_scope: 'Applies to crawling, Checks execution, exploration-only boundaries, and passive observation scope filtering.',
        prerequisites: 'Verify the target URL and any exclusion patterns (such as logout or delete endpoints) before starting.',
        risk_and_caveats: 'Excluded and out-of-scope paths remain untested and must not be treated as safe simply because no Findings appear.',
        status_meanings: 'in-scope: permitted target boundary. excluded / out_of_scope: skipped and left untested by active checks.',
      },
    },
    'setup.auth_configured_vs_authenticated': {
      ja: {
        label: '認証の「設定済み（configured）」と「認証済み（authenticated）」',
        short_description: '設定済み（configured）は認証情報・手順が入力された状態であり、認証済み（authenticated）は対象サイトで認証が受理された状態です。',
        purpose: '認証設定を入力しただけでログイン成功と誤認するのを防ぎ、認証境界の確認を促します。',
        effect_or_scope: 'Scan Setup の認証設定（Cookie / Header / ログインフロー / MFA 等）および事前チェックに適用されます。',
        prerequisites: 'ログインが必要な対象では、認証情報またはセッション手順を設定した上で事前チェックや巡回結果を確認してください。',
        risk_and_caveats: '認証が失敗・失効したまま実行すると、未認証ページのみが検査され認証後の画面が未検査になる恐れがあります。',
        status_meanings: 'configured: 認証入力が設定済み（対象での成否は未確定）。authenticated: 対象サイトが認証を受理し、認証済みコンテキストで確認できた状態。',
      },
      en: {
        label: 'Configured vs authenticated',
        short_description: 'Configured means credentials or auth steps were entered; authenticated means the target actually accepted them.',
        purpose: 'Prevents mistaking entered auth settings for a verified logged-in session.',
        effect_or_scope: 'Applies to Scan Setup authentication settings (cookies, headers, login flows, MFA) and preflight checks.',
        prerequisites: 'For authenticated targets, configure credentials or login steps and confirm session acceptance via preflight or crawl results.',
        risk_and_caveats: 'If authentication fails or expires, only unauthenticated surfaces may be scanned while protected views remain untested.',
        status_meanings: 'configured: auth inputs are present but not yet verified. authenticated: the target accepted the credentials or session.',
      },
    },
    'setup.preflight_readiness': {
      ja: {
        label: '事前チェック（Preflight）の準備状態',
        short_description: 'Scan 開始前に、対象到達性・設定・前提条件がどこまで確認できているかを状態別に示します。',
        purpose: '未確認・警告・失敗を曖昧にせず、開始前に解消すべき前提条件を明示します。',
        effect_or_scope: 'Scan Setup の Preflight チェック項目および総合判定バッジに適用されます。',
        prerequisites: '対象 URL や必要な認証・LLM 設定を入力してから Preflight を実行してください。',
        risk_and_caveats: '未確認（not_checked）、警告（warning）、不明（unknown）は準備 OK ではありません。前提未充足のまま開始すると部分完了や失敗の原因になります。',
        status_meanings: 'pass（✓ OK / 準備OK）: 確認済み。warning（警告）: 一部注意または未確認あり。fail（✗ 失敗）: 解消が必要。not_checked（未確認） / not_applicable（非該当） / unknown（不明）。',
      },
      en: {
        label: 'Preflight readiness',
        short_description: 'Reports how much of target reachability, configuration, and prerequisites has been verified before starting a scan.',
        purpose: 'Surfaces unresolved prerequisites clearly without treating unchecked or uncertain states as ready.',
        effect_or_scope: 'Applies to individual Preflight checks and the overall readiness verdict in Scan Setup.',
        prerequisites: 'Enter the target URL and any required auth or LLM settings before running Preflight.',
        risk_and_caveats: 'not_checked, warning, and unknown are never equivalent to pass; starting with unresolved prerequisites may cause partial or failed runs.',
        status_meanings: 'pass: verified ready. warning: caveats or unchecked items remain. fail: must be resolved. not_checked / not_applicable / unknown: not verified as ready.',
      },
    },
    'setup.concurrency_and_limits': {
      ja: {
        label: '並列数と上限設定',
        short_description: '並列度・最大ページ数・タイムアウト・予算上限は、所要時間、対象への負荷、網羅範囲のバランスを制御します。',
        purpose: '対象環境への過度な負荷や長時間化を防ぎつつ、許容範囲内で Scan を収束させます。',
        effect_or_scope: 'Scan Setup のパフォーマンス・制限設定および実行時の予算管理に適用されます。',
        prerequisites: '対象環境の許容負荷と検証時間に合わせた上限値を設定してください。',
        risk_and_caveats: '並列数を上げすぎると対象側でレート制限やエラーが発生し得ます。上限に達して停止した場合、未到達領域は未検査として残ります。',
        status_meanings: '設定値内: 上限の範囲で実行。上限到達（budget_exhausted / incomplete）: 制限により途中で打ち切られ、残余は未検査です。',
      },
      en: {
        label: 'Concurrency and limits',
        short_description: 'Concurrency, page caps, timeouts, and budget limits balance runtime, target load, and coverage.',
        purpose: 'Keeps scans within acceptable load and time bounds for the target environment.',
        effect_or_scope: 'Applies to Scan Setup resource/limit fields and runtime budget enforcement.',
        prerequisites: 'Choose limits appropriate for the target capacity and testing window.',
        risk_and_caveats: 'Excessive concurrency can trigger rate limits or errors; stopping at a limit leaves remaining surfaces untested.',
        status_meanings: 'Within limits: running normally. Limit reached (budget_exhausted / incomplete): stopped early with remaining work untested.',
      },
    },
    'monitor.scan_state_vs_ws_state': {
      ja: {
        label: '実行状態と接続状態',
        short_description: 'バックエンドの Scan 実行状態と、ダッシュボードの WebSocket 接続状態は独立しています。',
        purpose: 'Scan の実行状態（running / done / aborted / error / incomplete）と、ブラウザ〜サーバ間のリアルタイム接続状態（connected / reconnecting / disconnected / 再ログインが必要 / unknown）を分けて示します。',
        effect_or_scope: 'ヘッダーの実行状態バッジと接続状態バッジに適用されます。一時的なネットワーク切断（disconnected）が発生しても、バックエンドの Scan は中断されずに継続するため、完了と誤認するのを防ぎます。',
        prerequisites: '現在の Scan コンテキストに表示される実行状態と接続状態の両方を確認してください。',
        risk_and_caveats: 'disconnected 状態の間はダッシュボードの表示メトリクスが一時停止しますが、バックエンドの Scan は継続しています。再接続成功時に最新スナップショットへ自動的に同期されます。',
        status_meanings: '実行状態: running / done / aborted / error / incomplete。接続状態: connected / reconnecting / disconnected / 再ログインが必要 / unknown。unknown は一度も接続できていない状態、再ログインが必要は認証が失効して再接続を止めた状態です。',
      },
      en: {
        label: 'Scan state vs connection state',
        short_description: 'Backend Scan execution state and dashboard WebSocket connection state are independent.',
        purpose: 'Separates backend Scan execution status (running / done / aborted / error / incomplete) from frontend WebSocket connection state (connected / reconnecting / disconnected / login required / unknown).',
        effect_or_scope: 'Applies to the scan header execution and connection badges. Temporary network loss (disconnected) does not interrupt backend scan execution, preventing operators from mistaking disconnects for scan completion.',
        prerequisites: 'Check both the execution state badge and the connection state badge in the current scan context.',
        risk_and_caveats: 'Displayed metrics pause while disconnected even though backend scanning continues; metrics automatically resynchronize with the latest snapshot once the WebSocket reconnects.',
        status_meanings: 'Execution: running / done / aborted / error / incomplete. Connection: connected / reconnecting / disconnected / login required / unknown. unknown means never connected; login required means authentication expired and reconnecting has stopped.',
      },
    },
    'monitor.eta_uncertainty': {
      ja: {
        label: 'ETA（残り時間目安）の不確実性',
        short_description: 'ETA は現時点の進捗速度に基づく推定値であり、巡回結果や応答速度の変化によって変動します。',
        purpose: '残り時間や完了予定時刻の目安を示すとともに、確定値ではないことを明示します。',
        effect_or_scope: 'ヘッダーおよび Monitor の ETA 表示に適用されます。',
        prerequisites: 'Scan が実行中であり、進捗サンプルが十分に得られていること。',
        risk_and_caveats: '新しいページや入力点が追加された場合や対象応答が遅くなった場合、ETA は大きく増減することがあります。',
        status_meanings: '算出中… / ETA算出中（十分なサンプルを収集中）または時間表示: 現在のスループットからの概算。「—」: 一時停止中・完了済み・待機中、または算出に必要なデータ不足で表示なし。',
      },
      en: {
        label: 'ETA uncertainty',
        short_description: 'ETA is an estimate based on current throughput and changes as the plan and target response times shift.',
        purpose: 'Gives a rough remaining-time indicator while making clear it is not a guaranteed completion time.',
        effect_or_scope: 'Applies to ETA badges in the scan header and Monitor.',
        prerequisites: 'A scan must be running with enough progress samples to estimate throughput.',
        risk_and_caveats: 'Newly discovered pages, extra inputs, or slower target responses can significantly increase or shift the estimate.',
        status_meanings: 'Calculating ("算出中…" / "ETA算出中") or time shown: approximate projection from current throughput. "—": paused, finished, idle, or insufficient samples to compute ETA.',
      },
    },
    'monitor.pause_resume_stop': {
      ja: {
        label: '一時停止・再開・中断の介入操作',
        short_description: '介入ボタンは実行中 Scan のライフサイクル（一時停止・再開・スキップ・中断）を操作します。',
        purpose: '運用状況に応じて Scan を一時停止・再開・スキップ・中断するための操作範囲を示します。',
        effect_or_scope: 'Monitor の介入バー（一時停止・再開・フィールド/ページスキップ・中断）に適用されます。',
        prerequisites: '実行中の Scan が存在し、サーバとの制御チャネルが利用可能であること。',
        risk_and_caveats: '介入ボタンが表示されていても WebSocket 接続の健全性を保証するものではありません。中断（abort）した場合は部分結果のみが保存されます。',
        status_meanings: '実行中: 一時停止・スキップ・中断が可能。一時停止中: 再開または中断が可能。待機中・終了済み: 介入対象なし。',
      },
      en: {
        label: 'Pause, resume, and stop controls',
        short_description: 'Intervention controls manage the lifecycle of an active scan (pause, resume, skip, and abort).',
        purpose: 'Explains how operators can pause, resume, skip items, or stop an active scan when needed.',
        effect_or_scope: 'Applies to the Monitor intervention bar (pause, resume, skip field/page, and abort).',
        prerequisites: 'An active scan must be running with a reachable control channel.',
        risk_and_caveats: 'Visible controls do not imply a healthy WebSocket connection. Aborting stops execution and saves only partial results.',
        status_meanings: 'Running: pause, skip, and abort are applicable. Paused: resume or abort. Idle/finished: no active run to intervene in.',
      },
    },
    'monitor.partial_or_unexecuted': {
      ja: {
        label: '部分完了・未検査と配信健全性',
        short_description: '未検査の対象やイベントの取りこぼし・未解析がある場合、Findings 0 件であっても対象が安全とは判断できません。',
        purpose: 'Monitor の配信健全性（取りこぼし・未解析・鮮度・保留）と、中断・部分完了による未検査領域の存在を可視化します。',
        effect_or_scope: 'Monitor の配信健全性バー（`#monitorDeliveryHealth`）および未検査・中断注記に適用されます。',
        prerequisites: 'Monitor が表示されており、配信健全性または実行結果のサマリーが取得されていること。',
        risk_and_caveats: '取りこぼし・未解析・保留が残っている状態や、aborted / incomplete で終了した Scan の結果を「脆弱性なし」と解釈しないでください。',
        status_meanings: '取りこぼし / 未解析 / 鮮度 / 保留: ライブ配信の欠落・遅延指標。aborted / incomplete / エラー件数: 未検査の対象が残った状態を示します。',
      },
      en: {
        label: 'Partial or unexecuted work and delivery health',
        short_description: 'When targets go untested or events are dropped or unparsed, zero Findings does not mean the target is safe.',
        purpose: 'Surfaces Monitor delivery health (dropped, unparsed, freshness, pending) alongside aborted or incomplete scan gaps.',
        effect_or_scope: 'Applies to the Monitor delivery health bar (`#monitorDeliveryHealth`) and partial/unexecuted notices.',
        prerequisites: 'Monitor must be open with delivery health or run summary data available.',
        risk_and_caveats: 'Do not interpret zero Findings as proof of safety when events were dropped/unparsed or when a scan ended as aborted or incomplete.',
        status_meanings: 'dropped / unparsed / freshness / pending: live event delivery indicators. aborted / incomplete / error count: portions of the target were not tested.',
      },
    },
    'findings.severity_confidence_verification': {
      ja: {
        label: '重要度（Severity）・確信度（Confidence）・検証状態（Verification）',
        short_description: '重要度・確信度・検証状態はそれぞれ独立した評価軸であり、互いに置き換えて読むことはできません。',
        purpose: '影響の大きさ（Severity）、検出根拠の確からしさ（Confidence）、再現確認の結果（Verification）を混同せずに判断できるようにします。',
        effect_or_scope: 'Findings 一覧カードおよび詳細ペインのバッジ・メタ情報に適用されます。',
        prerequisites: '確認対象の Finding が選択されていること。',
        risk_and_caveats: '高 Severity でも未再現（not reproduced / tentative）の場合があります。逆に低 Severity でも再現済み（reproduced）の事実として記録されます。',
        status_meanings: 'Severity: critical / high / medium / low / info。Confidence: confirmed / tentative 等。Verification: reproduced（再現済み） / assumed（推定） / not reproduced（未再現） / not tested（未検査） / unknown（未確定） / not verified（未確証）。Monitor カードでは skipped (needs review) も表示されます。',
      },
      en: {
        label: 'Severity, confidence, and verification',
        short_description: 'Severity, confidence, and verification are independent dimensions and must not be read as interchangeable.',
        purpose: 'Separates impact (Severity), detection certainty (Confidence), and reproduction status (Verification) during triage.',
        effect_or_scope: 'Applies to Finding badges and metadata in the Findings list and detail pane.',
        prerequisites: 'A Finding must be selected for inspection.',
        risk_and_caveats: 'A high-severity item may still be tentative or not reproduced, while a low-severity item may already be reproduced.',
        status_meanings: 'Severity: critical / high / medium / low / info. Confidence: confirmed / tentative. Verification: reproduced / assumed / not reproduced / not tested (untested) / unknown (indeterminate) / not verified (unconfirmed). Monitor cards may also show skipped (needs review).',
      },
    },
    'findings.hypothesis_vs_confirmed': {
      ja: {
        label: '仮説（Hypothesis）と確定（Confirmed）の違い',
        short_description: 'Agent の仮説や推定（assumed / tentative）は確認待ちとして表示され、確定（confirmed / verified）は再現証跡を伴います。',
        purpose: '未確証の仮説を見落とさずに残しつつ、確証済みの Findings と明確に区別します。',
        effect_or_scope: 'Findings の検証バッジ、出自（scanner / agent）表示、およびフィルタに適用されます。',
        prerequisites: 'Findings 詳細ペインで検証状態と出自（provenance）を併せて確認してください。',
        risk_and_caveats: '仮説をそのまま確定脆弱性として報告せず、証跡や再現手順を確認してから判断してください。',
        status_meanings: '仮説（hypothesis / tentative / assumed）: 再現・確証前の候補。確定（confirmed / verified / reproduced）: 再現証跡や確証条件を満たした Findings。',
      },
      en: {
        label: 'Hypothesis vs confirmed Findings',
        short_description: 'Agent hypotheses and tentative/assumed items remain visible as unconfirmed candidates, while confirmed Findings have reproducible evidence.',
        purpose: 'Keeps unverified hypotheses visible without confusing them with confirmed findings.',
        effect_or_scope: 'Applies to Findings verification badges, provenance labels (scanner / agent), and filters.',
        prerequisites: 'Inspect both verification state and provenance in the Findings detail pane.',
        risk_and_caveats: 'Do not report hypotheses as confirmed vulnerabilities without reviewing the evidence and reproduction steps.',
        status_meanings: 'Hypothesis (tentative / assumed): candidate awaiting confirmation. Confirmed (confirmed / verified / reproduced): backed by confirmation evidence.',
      },
    },
    'findings.reverify_and_evidence': {
      ja: {
        label: '再検証（Re-verify）と証跡（Evidence）',
        short_description: '再検証は現在の対象に対して証跡を再取得し、表示される検証状態を更新し得ます（未対応環境では無効化表示）。',
        purpose: '保存済み証跡の確認と、対応環境での再検証操作が検証状態に与える影響を示します。',
        effect_or_scope: 'Findings 詳細ペインの証跡表示および再検証アクション領域に適用されます。',
        prerequisites: '再検証を実行するには、対応するバックエンド機能と許可スコープが利用可能である必要があります。',
        risk_and_caveats: '過去の証跡は取得時点の応答を示すものであり、修正後の現状を保証しません。未提供・利用不可時はボタンが無効化されます。',
        status_meanings: '利用可能（available）: 再検証を実行し証跡を追加可能。利用不可（unavailable / not_implemented）: 現バージョンまたは現在条件では実行不可のため無効化表示。',
      },
      en: {
        label: 'Reverification and evidence',
        short_description: 'Reverification gathers fresh evidence against the target and may update the displayed verification state (disabled when unavailable).',
        purpose: 'Clarifies how saved evidence relates to live reverification and when reverification actions are disabled.',
        effect_or_scope: 'Applies to the evidence panel and reverification controls in the Findings detail pane.',
        prerequisites: 'Reverification requires backend support and an approved target scope.',
        risk_and_caveats: 'Saved evidence reflects the response at capture time and does not guarantee current state after fixes. Controls stay disabled when unavailable or not implemented.',
        status_meanings: 'available: reverification can run and append fresh evidence. unavailable / not_implemented: disabled with reason shown.',
      },
    },
    'crawl.scope_and_auth_boundary': {
      ja: {
        label: '巡回スコープ・認証境界と完全性',
        short_description: '巡回の到達範囲はスコープ設定と認証境界に左右され、完全性バッジが取得範囲の網羅度を示します。',
        purpose: 'Crawl グラフに現れるノードが「到達できた範囲」であり、サイト全体とは限らないことを示します。',
        effect_or_scope: 'Crawl 画面の完全性バッジ、ノード詳細、および認証・スコープ境界表示に適用されます。',
        prerequisites: '選択した Scan の巡回データが読み込まれていること。',
        risk_and_caveats: '未認証や権限不足・除外設定で到達できなかった画面はグラフに出ません。partial や unknown を網羅完了とみなさないでください。',
        status_meanings: 'complete: 計画された巡回が完了。partial: 制限・エラー・境界により一部未到達。unknown / 取得失敗: 完全性を判定できないかデータ取得に失敗。',
      },
      en: {
        label: 'Crawl scope, auth boundary, and completeness',
        short_description: 'Crawl reachability depends on scope and authentication boundaries, and the completeness badge indicates how complete the observed graph is.',
        purpose: 'Clarifies that the Crawl graph shows what was actually reachable rather than necessarily the entire site.',
        effect_or_scope: 'Applies to the Crawl completeness badge, node details, and scope/auth boundary indicators.',
        prerequisites: 'Crawl data must be loaded for the selected scan.',
        risk_and_caveats: 'Pages blocked by auth boundaries, exclusions, or limits do not appear; never treat partial or unknown as full coverage.',
        status_meanings: 'complete: planned crawl finished. partial: some areas were not reached due to limits or boundaries. unknown / fetch failed: completeness could not be determined.',
      },
    },
    'traffic.empty_vs_failed_capture': {
      ja: {
        label: '通信 0 件と取得失敗・欠損の違い',
        short_description: '記録された通信が 0 件であることと、取得失敗（unavailable）や一部欠損・切詰めは明確に区別されます。',
        purpose: '通信一覧が空または不完全なときに、通信が発生しなかったのか取得できなかったのかを見分けられるようにします。',
        effect_or_scope: 'Traffic 画面の件数・取得状態バッジおよび各行の Source / capture_status 表示に適用されます。',
        prerequisites: '選択した Scan の `http_requests.jsonl` が参照可能であること。',
        risk_and_caveats: '取得失敗（unavailable）や一部欠損（partial / truncated / omitted / unsupported）がある状態で、通信が問題なかったと結論づけないでください。',
        status_meanings: 'captured（取得済み） / partial（一部欠損） / truncated（切詰め） / omitted（省略） / unsupported（未対応プロトコル） / unavailable（取得失敗・利用不可）。',
      },
      en: {
        label: 'Empty vs failed or partial capture',
        short_description: 'Zero recorded requests is distinct from a failed capture (unavailable) or partial/truncated records.',
        purpose: 'Helps operators distinguish genuinely empty traffic from missing, truncated, or unreadable capture data.',
        effect_or_scope: 'Applies to the Traffic count/status badge and per-row capture_status indicators.',
        prerequisites: 'The selected scan must have an accessible `http_requests.jsonl` log.',
        risk_and_caveats: 'Do not treat unavailable, partial, truncated, omitted, or unsupported capture states as clean or complete traffic.',
        status_meanings: 'captured: recorded normally. partial / truncated / omitted: incomplete payload or metadata. unsupported: protocol not supported. unavailable: traffic data could not be loaded.',
      },
    },
    'skills.available_enabled_executed': {
      ja: {
        label: 'Skill の「利用可能・有効・実行済み」の違い',
        short_description: 'Skill が利用可能（available）と宣言されていても、有効化（enabled）や実際に実行済み（executed）とは限りません。',
        purpose: '環境に同梱・認識されている Skill と、今回の Run で有効化・実行された Skill を混同しないようにします。',
        effect_or_scope: 'Agent Skills 画面の機能一覧・同梱 Skill 一覧・実行記録セクションに適用されます。',
        prerequisites: 'サーバから機能・Skill メタデータが取得できていること。',
        risk_and_caveats: '利用可能表示のみを見て検査が実行されたと誤認しないでください。実行記録がない場合は未実行または取得不可（unavailable）として表示されます。',
        status_meanings: '利用可能（available）: 実行条件を満たし選択可能。利用不可（unavailable）: 前提未充足・未対応・情報取得不可。有効・実行済みかは各 Run の実行記録で確認します。',
      },
      en: {
        label: 'Available, enabled, and executed Skills',
        short_description: 'A Skill declared as available is not necessarily enabled or executed in the current run.',
        purpose: 'Prevents confusing installed/available Skills with Skills that were actually enabled and executed.',
        effect_or_scope: 'Applies to capability lists, bundled Skills, and execution history on the Agent Skills screen.',
        prerequisites: 'Skill and capability metadata must be loaded from the server.',
        risk_and_caveats: 'Do not assume an available Skill ran; absence of an execution record is shown explicitly as unavailable rather than invented.',
        status_meanings: 'available: present and usable. unavailable: prerequisites missing, unsupported, or metadata could not be loaded. Check run records to confirm execution.',
      },
    },
    'settings.secret_scope_and_audit': {
      ja: {
        label: '機密情報のスコープと監査ログ',
        short_description: '認証トークン・パスワード・Cookie・API キー等の機密値は実行用途に限定され、説明 UI やエクスポートでは伏字化されます。',
        purpose: '機密情報が画面表示・コンテキストヘルプ・設定エクスポートへ露出しない保護境界と監査記録の役割を示します。',
        effect_or_scope: 'Settings 画面の設定表示・エクスポート、Audit ログ、および全画面の動的値表示に適用されます。',
        prerequisites: '機密情報を扱う操作は必要なスコープと権限を確認した上で実行してください。',
        risk_and_caveats: '画面上で伏字（`<redacted>` / `[redacted]`）になっていても、未マスクの値を手動でメモや外部共有へ貼り付けないよう注意してください。',
        status_meanings: 'マスク済み（`<redacted>` / `[redacted]`）: 機密キー・認証ヘッダを自動伏字化。監査ログ: 実行・設定変更等の操作履歴を記録。',
      },
      en: {
        label: 'Secret scope and audit',
        short_description: 'Secrets such as tokens, passwords, cookies, and API keys are scoped to execution and redacted from explanatory UI and exports.',
        purpose: 'Clarifies the redaction boundary protecting secrets in UI views, context help, exports, and audit records.',
        effect_or_scope: 'Applies to Settings views, config exports, Audit logs, and runtime values across all screens.',
        prerequisites: 'Verify scope and authorization before configuring or exporting sensitive settings.',
        risk_and_caveats: 'Even though UI fields redact secrets (`<redacted>` / `[redacted]`), avoid copying raw credentials into notes or external channels.',
        status_meanings: 'Redacted (`<redacted>` / `[redacted]`): sensitive keys and auth headers are masked. Audit log: records operational actions for traceability.',
      },
    },
    'shell.navigation_groups': {
      ja: {
        label: 'ナビゲーション構成',
        short_description: '左ナビゲーションは画面（Portal / Setup / Monitor / Findings / Crawl / Traffic 等）を切り替えるだけで、Scan スコープは変更しません。',
        purpose: '準備・実行監視・結果確認・設定管理の各画面の役割分担を示します。',
        effect_or_scope: '統合画面（`/app`）のサイドナビゲーション全体に適用されます。',
        prerequisites: 'なし（どの画面からも安全に切り替えられます）。',
        risk_and_caveats: '画面を移動しても実行中の Scan は停止せず、新たな Scan も開始されません。',
        status_meanings: '選択中（active）: 現在表示している画面。他項目への移動は表示切替のみで権限や対象を変更しません。',
      },
      en: {
        label: 'Navigation groups',
        short_description: 'Navigation groups switch between views (Portal, Setup, Monitor, Findings, Crawl, Traffic, etc.) without changing scan scope.',
        purpose: 'Explains how setup, live monitoring, analysis, and settings screens are organized.',
        effect_or_scope: 'Applies to the main sidebar navigation across `/app`.',
        prerequisites: 'None; views can be switched safely at any time.',
        risk_and_caveats: 'Switching views never stops an active scan and never starts a new scan.',
        status_meanings: 'Active: currently displayed view. Selecting another item only changes the view without altering scope or permissions.',
      },
    },
    'shell.active_scan_context': {
      ja: {
        label: '現在の Scan コンテキスト',
        short_description: 'ヘッダーの Scan コンテキストは、いま開いている画面がどの Scan / Run を対象に表示しているかを示します。',
        purpose: '複数画面を行き来しても、参照中の Scan ID・対象・実行状態を見失わないようにします。',
        effect_or_scope: '`/app` 共通ヘッダーのコンテキスト表示に適用されます。',
        prerequisites: '実行中または選択済みの Scan があること。',
        risk_and_caveats: '古い Scan が選択された状態で最新実行の結果と混同しないよう、Scan ID と実行状態バッジを確認してください。',
        status_meanings: 'コンテキスト表示中: 対象 Scan ID と状態を参照中。未選択: 対象 Scan が未指定または履歴が空です。',
      },
      en: {
        label: 'Active Scan context',
        short_description: 'The header Scan context identifies which Scan / Run the current view is displaying.',
        purpose: 'Keeps the active Scan ID, target, and execution state visible while moving across screens.',
        effect_or_scope: 'Applies to the common `/app` header context bar.',
        prerequisites: 'An active or selected scan must be present.',
        risk_and_caveats: 'Check the Scan ID and execution state badge so a saved run is not mistaken for a live scan.',
        status_meanings: 'Context shown: linked to that Scan ID and state. Unselected: no scan chosen or no history available.',
      },
    },
    'setup.exploration_only_profile': {
      ja: {
        label: '探索専用プロファイル（Exploration-only）',
        short_description: '許可スコープ内で読取専用メソッド（GET / HEAD / OPTIONS）のみを使うオプトイン境界です。active 検査は別途の明示操作が必要です。',
        purpose: '脆弱性攻撃（active Checks）を行わずに画面構造や入力点を把握したい場合の安全な探索境界を提供します。',
        effect_or_scope: 'Scan Setup の探索専用トグルおよび対応する探索モード実行時の通信許可範囲に適用されます。',
        prerequisites: '対象スコープが承認済みであり、探索専用プロファイルを利用できるモードであること。',
        risk_and_caveats: '既定では無効（オプトイン）です。探索専用で得た情報は構造把握用であり、脆弱性の有無を網羅検証したものではありません。',
        status_meanings: 'OFF（既定）: 通常のモード設定に従う。ON: 許可スコープ内の GET / HEAD / OPTIONS のみに制限し、active 検査は実行しません。',
      },
      en: {
        label: 'Exploration-only profile',
        short_description: 'An opt-in read-only boundary (GET / HEAD / OPTIONS within approved scope); active scanning remains a separate explicit action.',
        purpose: 'Provides a safe boundary for mapping structure and inputs without running active vulnerability checks.',
        effect_or_scope: 'Applies to the Scan Setup exploration-only toggle and request permission filtering during exploration.',
        prerequisites: 'Target scope must be approved and the selected mode must support the exploration-only profile.',
        risk_and_caveats: 'Disabled by default (opt-in). Exploration-only runs map structure and do not perform active vulnerability verification.',
        status_meanings: 'OFF (default): standard mode behavior. ON: restricted to GET / HEAD / OPTIONS within approved scope with no active checks.',
      },
    },
    'setup.passive_observation': {
      ja: {
        label: '常時受動観測（Passive observation）',
        short_description: '許可スコープ内の通信を追加リクエストなしで受動記録します。既定では無効（fail-closed）です。',
        purpose: '対象サイトへ余分なトラフィックを送らずに、観測済みの通信や受動アラートを蓄積・整理します。',
        effect_or_scope: 'Scan Setup の受動観測トグルおよび観測パイプラインの記録対象に適用されます。',
        prerequisites: '許可スコープが設定されており、明示的に受動観測を有効化すること。',
        risk_and_caveats: '既定は OFF（fail-closed）です。受動観測は能動的な検証を行わないため、受動アラート 0 件でも安全を意味しません。',
        status_meanings: 'OFF（既定・fail-closed）: 受動記録を停止。ON: 許可スコープ内の通信のみを追加送信ゼロで記録します。',
      },
      en: {
        label: 'Passive observation',
        short_description: 'Passively records in-scope traffic with zero additional target requests; disabled by default (fail-closed).',
        purpose: 'Collects observed traffic and passive alerts without sending extra requests to the target.',
        effect_or_scope: 'Applies to the Scan Setup passive observation toggle and the passive observation pipeline.',
        prerequisites: 'An approved scope must be configured and passive observation explicitly enabled.',
        risk_and_caveats: 'Off by default (fail-closed). Because no active probes are sent, zero passive alerts never implies the target is safe.',
        status_meanings: 'OFF (default, fail-closed): passive recording disabled. ON: records in-scope traffic with zero additional target egress.',
      },
    },
    'shell.workspace_views_and_assistance': {
      ja: {
        label: '作業ビューと支援方式',
        short_description: '4 つの作業ビュー（観測・探索・検査・レビュー）と支援方式（手動・ルールベース・AI 支援）は独立しており、権限を合算（拡大）しません。',
        purpose: '現在の作業段階と支援レベルを分離して選び、安全な権限境界と旧モード移行を両立します。',
        effect_or_scope: '`/app` 上部の共通ワークスペースバーの作業ビュー・支援方式セレクタに適用されます。',
        prerequisites: '権限を上げる変更では明示確認とサーバ側スコープ再検証が必要です。',
        risk_and_caveats: 'ビューを切り替えるだけでは開始・再開・再送を起こしません。利用できない組み合わせは理由を表示し、権限を合算しません。',
        status_meanings: '作業ビュー: 観測（追加通信なし） / 探索 / 検査 / レビュー（追加通信なし）。支援方式: 手動 / ルールベース / AI 支援。利用不可の組み合わせは理由を表示。',
      },
      en: {
        label: 'Workspace views and assistance',
        short_description: 'The four workspace views (observe, explore, inspect, review) are independent of assistance modes (manual, rule-based, AI) and never sum permissions.',
        purpose: 'Separates the current workflow stage from assistance level while preserving strict permission boundaries and legacy mode compatibility.',
        effect_or_scope: 'Applies to the common workspace bar view and assistance selectors at the top of `/app`.',
        prerequisites: 'Privilege-increasing transitions require explicit confirmation and server-side scope revalidation.',
        risk_and_caveats: 'Switching views never starts, resumes, or resends traffic. Unsupported combinations display a reason and never combine permissions.',
        status_meanings: 'Views: observe (zero egress) / explore / inspect / review (zero egress). Assistance: manual / rule-based / AI. Unavailable combinations show their reason.',
      },
    },
    'shell.advisor_readonly': {
      ja: {
        label: '読取専用 Advisor',
        short_description: 'Advisor カード・コンテキストチャット・通知はローカル証跡のみを参照し、対象サイトへの送信や Scan 開始を一切行いません。',
        purpose: '保存済み証跡に基づく整理・相談・通知確認を、対象へ影響を与えずに安全に行えることを示します。',
        effect_or_scope: '共通ヘッダーの Advisor 開閉および右側の読取専用 Advisor パネル全体に適用されます。',
        prerequisites: '現在の Assessment に保存済みの観測・巡回・Findings 等のローカル証跡があること（チャットは LLM 設定時のみ応答）。',
        risk_and_caveats: 'Advisor の提案やチャット回答はローカル証跡に基づく補助情報であり、確定的な検証結果の代わりにはなりません。',
        status_meanings: '読取専用（read-only）: 対象サイトへのネットワーク送信ゼロ・Scan 自動開始なし。LLM 未設定時はチャットのみ利用不可理由を表示します。',
      },
      en: {
        label: 'Read-only Advisor',
        short_description: 'Advisor cards, context chat, and notifications read local evidence only with zero target network traffic and never start scans.',
        purpose: 'Confirms that operators can review cards, notes, notifications, and context chat without affecting the target.',
        effect_or_scope: 'Applies to the Advisor toggle in the header and the entire right-hand read-only Advisor panel.',
        prerequisites: 'Local evidence in the current Assessment (context chat additionally requires a configured LLM).',
        risk_and_caveats: 'Advisor suggestions are assistive summaries over local evidence and do not replace verified findings.',
        status_meanings: 'Read-only: zero target network egress and never starts scans. When no LLM is configured, chat shows an unavailable reason.',
      },
    },
  };

  function localeEntry(id, label, description, lang) {
    const cleanDesc = String(description || '').replace(/[.。]+$/, '');
    const suffix = lang === 'en' ? '.' : '。';
    const base = {
      label,
      short_description: cleanDesc + suffix,
      purpose: cleanDesc + suffix,
      effect_or_scope: lang === 'en' ? 'Applies only to the current view and execution context.' : '現在の画面と実行コンテキストに適用されます。',
      prerequisites: lang === 'en' ? 'Use the current scan context and its declared runtime status.' : '現在の Scan コンテキストと実行時ステータスを確認してください。',
      risk_and_caveats: lang === 'en' ? 'Unavailable or incomplete state must not be interpreted as safe.' : '利用不可または未完了の状態を安全と解釈しないでください。',
      status_meanings: lang === 'en' ? 'available means usable; other states explain why it is not ready.' : 'available は利用可能、それ以外は利用できない理由を示します。',
      related_help_ids: [],
      docs_url: '/docs/ui-context-help-inventory.md',
    };
    const override = LOCALE_OVERRIDES[id] && LOCALE_OVERRIDES[id][lang];
    return override ? Object.assign(base, override) : base;
  }

  const HELP_METADATA = Object.freeze(ITEMS.reduce((out, [id, screen, priority, label, description]) => {
    out[id] = Object.freeze({
      help_id: id,
      screen,
      target_key: id,
      priority,
      placement_reason: 'Place beside the corresponding non-check label, status, or control.',
      locales: {
        ja: localeEntry(id, label, description, 'ja'),
        en: localeEntry(id, label, description, 'en'),
      },
    });
    return out;
  }, {}));

  const FALLBACK = {
    ja: { label: '説明準備中', short_description: 'この項目の説明は準備中です。' },
    en: { label: 'Help details are being prepared', short_description: 'Help details are being prepared.' },
  };

  function redact(value, key, seen) {
    if (key && SENSITIVE_KEY.test(String(key))) return '[redacted]';
    if (typeof value === 'string' && /(?:bearer\s+|basic\s+)/i.test(value)) return '[redacted]';
    if (!value || typeof value !== 'object') return value;
    const visited = seen || new WeakSet();
    if (visited.has(value)) return '[Circular]';
    visited.add(value);
    if (Array.isArray(value)) return value.map(item => redact(item, '', visited));
    const clean = Object.create(null);
    Object.keys(value).forEach(name => {
      if (name === '__proto__' || name === 'constructor' || name === 'prototype') return;
      Object.defineProperty(clean, name, {
        value: redact(value[name], name, visited),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    });
    return clean;
  }

  function localeFor(locale) {
    return String(locale || 'ja').toLowerCase().startsWith('en') ? 'en' : 'ja';
  }

  function validDocsUrl(url) {
    return url === undefined || url === null || (typeof url === 'string' && SAFE_DOC_URL.test(url));
  }

  function validateHelpRegistry(registry, options) {
    const source = registry || HELP_METADATA;
    const errors = [];
    const entries = Array.isArray(source) ? source : Object.values(source);
    const ids = new Set();
    const scannerIds = new Set((options && options.scannerCheckIds) || []);
    entries.forEach(entry => {
      if (!entry || typeof entry !== 'object') { errors.push('invalid_entry'); return; }
      if (ids.has(entry.help_id)) errors.push('duplicate_help_id:' + entry.help_id);
      ids.add(entry.help_id);
      if (!SCREENS.has(entry.screen)) errors.push('invalid_screen:' + entry.help_id);
      if (!PRIORITIES.has(entry.priority)) errors.push('invalid_priority:' + entry.help_id);
      if (!entry.placement_reason) errors.push('missing_placement_reason:' + entry.help_id);
      if (scannerIds.has(entry.help_id) || scannerIds.has(entry.target_key)) errors.push('scanner_overlap:' + entry.help_id);
      ['ja', 'en'].forEach(lang => {
        const loc = entry.locales && entry.locales[lang];
        if (!loc || !loc.label || !loc.short_description || !loc.purpose || !loc.effect_or_scope ||
            !loc.prerequisites || !loc.risk_and_caveats || !loc.status_meanings) errors.push('invalid_locale:' + entry.help_id + ':' + lang);
        if (loc && !validDocsUrl(loc.docs_url)) errors.push('unsafe_docs_url:' + entry.help_id + ':' + lang);
      });
    });
    entries.forEach(entry => {
      const related = entry && entry.locales && entry.locales.ja && entry.locales.ja.related_help_ids;
      (Array.isArray(related) ? related : []).forEach(id => { if (!ids.has(id)) errors.push('broken_related_help_id:' + id); });
    });
    return errors;
  }

  function resolveContextHelp(helpId, options) {
    const opts = options || {};
    const locale = localeFor(opts.locale);
    const entry = HELP_METADATA[helpId];
    const staticCopy = entry && entry.locales[locale] ? entry.locales[locale] : FALLBACK[locale];
    const runtime = {
      capabilityStatus: CAPABILITY_STATES.has(opts.capabilityStatus) ? opts.capabilityStatus : 'unavailable',
      unavailableReason: redact(opts.unavailableReason, 'reason') || '',
      effectiveValue: redact(opts.effectiveValue, 'effectiveValue'),
      mode: redact(opts.mode, 'mode'),
      state: redact(opts.runtimeState || {}, 'runtimeState'),
    };
    return {
      help_id: entry ? entry.help_id : String(helpId || ''),
      screen: entry ? entry.screen : 'shell',
      target_key: entry ? entry.target_key : String(helpId || ''),
      priority: entry ? entry.priority : 'P3',
      label: staticCopy.label,
      short_description: staticCopy.short_description,
      purpose: staticCopy.purpose,
      effect_or_scope: staticCopy.effect_or_scope,
      prerequisites: staticCopy.prerequisites,
      risk_and_caveats: staticCopy.risk_and_caveats,
      status_meanings: staticCopy.status_meanings,
      related_help_ids: staticCopy.related_help_ids || [],
      docs_url: validDocsUrl(staticCopy.docs_url) ? staticCopy.docs_url : undefined,
      runtime,
      isFallback: !entry,
    };
  }

  function element(doc, tag, text) {
    const node = doc.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function createContextHelpTrigger(doc, helpId, options) {
    const opts = options || {};
    const button = element(doc, 'button', 'i');
    button.type = 'button';
    button.className = 'context-help-trigger';
    button.setAttribute('aria-label', (resolveContextHelp(helpId, opts).label || 'Help') + ' の説明');
    button.setAttribute('data-context-help-id', helpId);
    button.title = resolveContextHelp(helpId, opts).short_description;
    button.addEventListener('click', event => {
      event.preventDefault();
      event.stopPropagation();
      if (typeof button._openContextHelp === 'function') button._openContextHelp(true);
    });
    button.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        event.stopPropagation();
        if (typeof button._openContextHelp === 'function') button._openContextHelp(true);
      }
    });
    button.addEventListener('mouseenter', () => {
      if (typeof button._openContextHelp === 'function') button._openContextHelp(false);
    });
    button.addEventListener('focus', () => {
      if (button._suppressNextFocusHelp) {
        button._suppressNextFocusHelp = false;
        return;
      }
      if (typeof button._openContextHelp === 'function') button._openContextHelp(false);
    });
    return button;
  }

  function positionPopover(trigger, popover, doc) {
    if (!trigger || !popover || !popover.style ||
        typeof trigger.getBoundingClientRect !== 'function' ||
        typeof popover.getBoundingClientRect !== 'function') {
      return;
    }
    const anchor = trigger.getBoundingClientRect();
    const box = popover.getBoundingClientRect();
    const viewportWidth = (global && global.innerWidth) || (doc.documentElement && doc.documentElement.clientWidth) || 1024;
    const viewportHeight = (global && global.innerHeight) || (doc.documentElement && doc.documentElement.clientHeight) || 768;
    const margin = 8;
    let left = anchor.left;
    if (left + box.width > viewportWidth - margin) {
      left = viewportWidth - box.width - margin;
    }
    if (left < margin) left = margin;
    const belowSpace = viewportHeight - anchor.bottom - 6;
    let top;
    if (belowSpace < box.height && anchor.top - box.height - 6 >= margin) {
      top = Math.min(anchor.top - box.height - 6, viewportHeight - box.height - margin);
    } else {
      top = Math.min(anchor.bottom + 6, viewportHeight - box.height - margin);
    }
    if (top < margin) top = margin;
    popover.style.position = 'fixed';
    popover.style.left = `${Math.round(left)}px`;
    popover.style.top = `${Math.round(top)}px`;
  }

  function attachContextHelp(root, helpIdOrOptions, maybeOptions) {
    if (!root) return [];
    const singleTarget = typeof helpIdOrOptions === 'string';
    const options = singleTarget ? (maybeOptions || {}) : (helpIdOrOptions || {});
    const doc = root.ownerDocument || (typeof document !== 'undefined' ? document : null);
    if (!doc) return [];
    const buttons = [];
    const closeCurrent = () => {
      if (doc.__vulixContextHelpClose) doc.__vulixContextHelpClose();
    };
    const attachOne = (host, explicitId) => {
      if (!host) return;
      const id = explicitId || host.getAttribute('data-context-help');
      if (!id) return;
      // label 内に trigger/popover を入れない（クリックでチェックボックス等が切り替わるのを防ぐ）
      const labelAncestor = (typeof host.closest === 'function') ? host.closest('label') : null;
      const anchor = (labelAncestor && labelAncestor.parentNode) ? labelAncestor : host;
      const sibling = anchor.nextSibling;
      if (sibling && sibling.className === 'context-help-trigger' &&
          sibling.getAttribute('data-context-help-for') === id) {
        buttons.push(sibling);
        return;
      }
      const parent = anchor.parentElement || anchor.parentNode;
      const existing = parent && parent.querySelector
        ? parent.querySelector(`[data-context-help-for="${id}"]`)
        : null;
      if (existing && (existing.parentNode === parent || existing.previousSibling === anchor)) {
        buttons.push(existing);
        return;
      }
      const trigger = createContextHelpTrigger(doc, id, options);
      trigger.setAttribute('data-context-help-for', id);
      const open = pinned => {
        closeCurrent();
        const context = resolveContextHelp(id, options);
        const dialogId = 'context-help-' + Math.random().toString(36).slice(2);
        const popover = element(doc, 'aside');
        popover.className = 'context-help-popover';
        popover.id = dialogId;
        popover.setAttribute('role', pinned ? 'dialog' : 'tooltip');
        popover.setAttribute('aria-label', context.label);
        const heading = element(doc, 'h3', context.label);
        const summary = element(doc, 'p', context.short_description);
        popover.append(heading, summary);
        let closeBtn = null;
        if (pinned) {
          [['purpose', context.purpose], ['effect_or_scope', context.effect_or_scope], ['prerequisites', context.prerequisites],
            ['risk_and_caveats', context.risk_and_caveats], ['status_meanings', context.status_meanings]].forEach(([key, value]) => {
            const section = element(doc, 'section');
            section.append(element(doc, 'strong', key), element(doc, 'p', value));
            popover.appendChild(section);
          });
          const close = element(doc, 'button', options.locale === 'en' ? 'Close' : '閉じる');
          close.type = 'button';
          close.className = 'context-help-close';
          close.addEventListener('click', event => { event.preventDefault(); event.stopPropagation(); closePopover(true); });
          popover.appendChild(close);
          closeBtn = close;
        }
        const rawParent = anchor.parentElement || doc.body;
        const labelParent = (rawParent && typeof rawParent.closest === 'function') ? rawParent.closest('label') : null;
        // body へ出すことで opacity/transform 等で切られた親の stacking context に閉じ込められないようにする
        const hostParent = doc.body || (labelParent && labelParent.parentElement) || rawParent;
        hostParent.appendChild(popover);
        positionPopover(trigger, popover, doc);
        trigger.setAttribute('aria-controls', dialogId);
        trigger.setAttribute('aria-describedby', dialogId);
        trigger.setAttribute('aria-expanded', 'true');
        if (pinned && closeBtn && typeof closeBtn.focus === 'function') {
          closeBtn.focus();
        }
        let closed = false;
        const win = doc.defaultView || (global && typeof global.addEventListener === 'function' ? global : null);
        const triggerRoot = (typeof trigger.getRootNode === 'function') ? trigger.getRootNode() : doc;
        const HOVER_CLOSE_DELAY_MS = 150;
        let hoverCloseTimer = null;
        const clearHoverCloseTimer = () => {
          if (hoverCloseTimer !== null) {
            const clearFn = (win && typeof win.clearTimeout === 'function') ? win.clearTimeout.bind(win) : clearTimeout;
            clearFn(hoverCloseTimer);
            hoverCloseTimer = null;
          }
        };
        const scheduleHoverClose = () => {
          clearHoverCloseTimer();
          const setFn = (win && typeof win.setTimeout === 'function') ? win.setTimeout.bind(win) : setTimeout;
          hoverCloseTimer = setFn(() => {
            hoverCloseTimer = null;
            closePopover(false);
          }, HOVER_CLOSE_DELAY_MS);
        };
        const isTriggerVisible = () => {
          if (trigger.isConnected === false) return false;
          if (typeof trigger.getClientRects === 'function' && trigger.getClientRects().length === 0) return false;
          return true;
        };
        const reposition = () => {
          if (closed) return;
          if (!isTriggerVisible()) {
            closePopover(false);
            return;
          }
          positionPopover(trigger, popover, doc);
        };
        const onHashChange = () => closePopover(false);
        const onTooltipBlur = () => closePopover(false);
        const onPopoverMouseEnter = () => clearHoverCloseTimer();
        const onPopoverMouseLeave = () => scheduleHoverClose();
        const closePopover = (restoreFocus) => {
          if (closed) return;
          closed = true;
          clearHoverCloseTimer();
          if (popover.remove) popover.remove();
          doc.removeEventListener('pointerdown', outside);
          doc.removeEventListener('keydown', onKeyDown);
          doc.removeEventListener('scroll', reposition, true);
          if (triggerRoot && triggerRoot !== doc && typeof triggerRoot.removeEventListener === 'function') {
            triggerRoot.removeEventListener('scroll', reposition, true);
          }
          if (win && typeof win.removeEventListener === 'function') {
            win.removeEventListener('resize', reposition);
            win.removeEventListener('hashchange', onHashChange);
          }
          if (!pinned) {
            if (typeof trigger.removeEventListener === 'function') {
              trigger.removeEventListener('mouseleave', scheduleHoverClose);
              trigger.removeEventListener('mouseenter', clearHoverCloseTimer);
              trigger.removeEventListener('blur', onTooltipBlur);
            }
            if (typeof popover.removeEventListener === 'function') {
              popover.removeEventListener('mouseenter', onPopoverMouseEnter);
              popover.removeEventListener('mouseleave', onPopoverMouseLeave);
            }
          }
          trigger.setAttribute('aria-expanded', 'false');
          if (restoreFocus && typeof trigger.focus === 'function') {
            const activeEl = (triggerRoot && 'activeElement' in triggerRoot)
              ? triggerRoot.activeElement
              : doc.activeElement;
            if (activeEl !== trigger) {
              trigger._suppressNextFocusHelp = true;
              trigger.focus();
            }
          }
          if (doc.__vulixContextHelpClose === closePopover) doc.__vulixContextHelpClose = null;
        };
        const outside = event => {
          const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
          if (!popover.contains(event.target) && !path.includes(trigger)) closePopover(false);
        };
        const onKeyDown = event => {
          if (event.key === 'Escape') {
            closePopover(true);
            return;
          }
          if (pinned && event.key === 'Tab') {
            const focusables = typeof popover.querySelectorAll === 'function'
              ? Array.from(popover.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
                  .filter(el => !el.disabled)
              : (closeBtn ? [closeBtn] : []);
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            const active = doc.activeElement;
            if (!focusables.length || (event.shiftKey ? active === first : active === last) || !popover.contains(active)) {
              event.preventDefault();
              closePopover(true);
            }
          }
        };
        doc.addEventListener('pointerdown', outside);
        doc.addEventListener('keydown', onKeyDown);
        doc.addEventListener('scroll', reposition, true);
        if (triggerRoot && triggerRoot !== doc && typeof triggerRoot.addEventListener === 'function') {
          triggerRoot.addEventListener('scroll', reposition, true);
        }
        if (win && typeof win.addEventListener === 'function') {
          win.addEventListener('resize', reposition);
          win.addEventListener('hashchange', onHashChange);
        }
        if (!pinned) {
          if (typeof trigger.addEventListener === 'function') {
            trigger.addEventListener('mouseleave', scheduleHoverClose);
            trigger.addEventListener('mouseenter', clearHoverCloseTimer);
            trigger.addEventListener('blur', onTooltipBlur);
          }
          if (typeof popover.addEventListener === 'function') {
            popover.addEventListener('mouseenter', onPopoverMouseEnter);
            popover.addEventListener('mouseleave', onPopoverMouseLeave);
          }
        }
        popover.closeContextHelp = closePopover;
        doc.__vulixContextHelpClose = closePopover;
      };
      trigger._openContextHelp = open;
      if (anchor.parentNode && anchor.parentNode.insertBefore) {
        anchor.parentNode.insertBefore(trigger, anchor.nextSibling);
      } else if (anchor.appendChild) {
        anchor.appendChild(trigger);
      }
      buttons.push(trigger);
    };
    if (singleTarget) {
      attachOne(root, helpIdOrOptions);
    } else {
      if (root.matches && root.matches('[data-context-help]')) attachOne(root);
      root.querySelectorAll('[data-context-help]').forEach(host => attachOne(host));
    }
    return buttons;
  }

  const exported = {
    HELP_METADATA_VERSION, HELP_METADATA, validateHelpRegistry, resolveContextHelp,
    createContextHelpTrigger, attachContextHelp, redact,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
  global.VulixContextHelp = exported;
})(typeof window !== 'undefined' ? window : globalThis);
