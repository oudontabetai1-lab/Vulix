/* 通常モードの実行設定・確認・操作。サーバーが対応済みの深さを宣言したときだけ画面を作る。
 * command ID・読み取りの承認・identity はこのタブの変数だけに持つ（保存・書き出し・URL に入れない）。 */
(function (global) {
  'use strict';

  const TEXT = {
    // 深さ・フェーズ・状態
    quick: ['軽量', 'Quick'], adaptive: ['適応型', 'Adaptive'], full: ['全網羅', 'Full'],
    prepare: ['準備', 'Prepare'], discover: ['巡回', 'Discover'], explore: ['攻撃', 'Explore'],
    validate: ['検証', 'Validate'], finalize: ['仕上げ', 'Finalize'],
    auto: ['自動で進む', 'Continue automatically'], confirm: ['確認を待つ', 'Wait for confirmation'], stop: ['ここで止める', 'Stop here'],
    queued: ['開始待ち', 'Queued'], running: ['実行中', 'Running'], paused: ['一時停止', 'Paused'],
    waiting_for_human: ['確認待ち', 'Waiting for you'], waiting_for_agent: ['エージェント待ち', 'Waiting for agent'],
    stopping: ['停止処理中（送信済みの完了待ち）', 'Stopping (draining sent requests)'],
    completed: ['完了', 'Completed'], partial: ['一部完了', 'Partial'], canceled: ['取消', 'Canceled'], failed: ['失敗', 'Failed'],
    // 理由コード
    stop_at_safe_boundary: ['境界での停止を受理', 'Stop at boundary accepted'],
    stopped_at_safe_boundary: ['境界で停止しました', 'Stopped at a safe boundary'],
    planned_boundary_stop: ['指定した区切りで停止しました', 'Stopped at the planned boundary'],
    planned_depth_stop: ['選んだ深さの範囲を終えました', 'Finished the selected depth'],
    full_coverage_satisfied: ['全範囲を確認しました', 'Full coverage satisfied'],
    execution_finished_coverage_unknown: ['終了（網羅は未確認）', 'Finished, coverage unknown'],
    operator_cancel: ['取消の操作', 'Canceled by operator'], driver_aborted: ['中止されました', 'Aborted'],
    driver_failed: ['実行に失敗しました', 'Run failed'], driver_incomplete: ['未完了で終了しました', 'Ended incomplete'],
    approval_expired: ['確認の期限が切れたか、無効になりました', 'Confirmation expired or became invalid'],
    approval_refused: ['確認が拒否されました', 'Confirmation refused'],
    approval_required: ['新しい承認が必要です', 'A new approval is required'],
    budget_exhausted: ['上限に達しました', 'Limit reached'], budget_unknown: ['残りの上限が不明です', 'Remaining budget unknown'],
    budget_limits_mismatch: ['上限が元の検査と違います', 'Limits differ from the source scan'],
    phase_concurrency_wait_timeout: ['同時実行の枠を待って時間切れになりました', 'Timed out waiting for a concurrency slot'],
    phase_document_not_judged: ['判定できない文書のため表示しませんでした', 'Document could not be judged'],
    phase_navigation_failed: ['ページ遷移に失敗しました', 'Navigation failed'],
    persistence_failed: ['状態を保存できないため送信を閉じました', 'State could not be saved; sending closed'],
    phase_storage_unavailable: ['状態を保存できません', 'Phase storage unavailable'],
    stale_revision: ['状態が更新されたため適用されていません。内容を確認して操作し直してください', 'State changed; not applied. Review and retry'],
    identity_mismatch: ['別の検査・古い画面の操作です', 'Command belongs to another run'],
    command_id_conflict: ['同じ ID で別の内容が送られました', 'Command ID reused with a different body'],
    command_capacity_exhausted: ['操作の回数の上限に達しました', 'Command limit reached'],
    invalid_transition: ['今の状態では使えない操作です', 'Not allowed in the current state'],
    phase_changed: ['フェーズが変わったので送っていません。今のフェーズを確かめて押し直してください', 'The phase changed, so nothing was sent. Check the current phase and press again'],
    invalid_command: ['操作の形式が不正です', 'Invalid command'],
    invalid_start_intent: ['開始の指定が不正です', 'Invalid start settings'],
    confirm_boundary_unsupported: ['この確認は待てないため開始できません', 'The scan cannot wait for this confirmation'],
    invalid_spec: ['設定が不正です', 'Invalid setting'],
    read_approval_required: ['読み取り先の承認をやり直してください', 'Approve the read list again'],
    scan_already_running: ['別の検査が実行中です', 'Another scan is running'],
    scan_not_found: ['検査が見つかりません', 'Scan not found'],
    unsupported_execution_contract: ['この指定は使えません', 'Unsupported execution settings'],
    continuation_artifact_unavailable: ['続きから始められる成果物がありません', 'No artifact to continue from'],
    auth_revalidation_required: ['認証の確認が必要です', 'Authentication must be revalidated'],
    scope_changed: ['対象範囲が変わっています', 'Scope changed'], policy_changed: ['方針が変わっています', 'Policy changed'],
    artifact_stale: ['前提の成果物が古くなっています', 'Prerequisite artifacts are stale'],
    depth_bounds_required: ['この深さには有限の上限が必要です', 'This depth requires finite limits'],
    // 上限
    target_requests: ['要求数', 'Requests'], active_seconds: ['稼働秒数', 'Active seconds'],
    work_steps: ['作業数', 'Work steps'], concurrency: ['同時数', 'Concurrency'],
    llm_tokens: ['LLM トークン', 'LLM tokens'], llm_cost_usd: ['LLM 費用 (USD)', 'LLM cost (USD)'],
    // 操作
    pause: ['一時停止', 'Pause'], resume: ['再開', 'Resume'], cancel: ['取消', 'Cancel'],
    stop_at_safe_boundary: ['ここで止める', 'Stop here now'],
    finish_current_phase_then_boundary: ['このフェーズの承認済みの作業を終えてから止める', 'Finish approved work in this phase, then stop'],
    confirm_boundary: ['承認', 'Approve'], refuse_boundary: ['拒否', 'Refuse'],
    'continue_with_depth:adaptive': ['適応型で深く続ける', 'Continue as Adaptive'],
    'continue_with_depth:full': ['全網羅で深く続ける', 'Continue as Full'],
  };
  const LIMITS = ['target_requests', 'active_seconds', 'work_steps', 'concurrency'];
  const RERUN_PHASES = ['prepare', 'discover'];
  const TERMINAL = ['completed', 'partial', 'canceled', 'failed'];
  // 送信を減らす操作だけは、実行中に revision が進んで断られたら取り直して送り直す。
  const LEGACY = ['interventionBar', 'crawlReviewOverlay', 'planModalOverlay', 'manualPayloadPanel'];

  const english = (doc) => String(doc.documentElement?.lang || 'ja').toLowerCase().startsWith('en');
  // 未知の理由コードはそのまま見せる。
  const label = (code, en) => (TEXT[code] || TEXT[String(code).split(':')[0]] || [code, code])[en ? 1 : 0];
  // 秒や費用は小数 2 桁まで。値が無いときは null のまま（0 にしない）。
  const known = (value) => (value === null || value === undefined ? null : Math.round(value * 100) / 100);

  // LAN の http は secure context ではなく randomUUID が無い。
  function newId() {
    const bytes = global.crypto.getRandomValues(new Uint8Array(16));
    return 'ui-' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  /** 後から届いた古い投影で表示を戻さない（同じ実行なら revision は戻らない）。 */
  function isStale(last, next) {
    const key = (v) => JSON.stringify(v.identity);
    return Boolean(last && key(last) === key(next) && next.revision < last.revision);
  }

  /** 開始できない理由の一覧の先頭（無ければ空）。事実は capability と送る予定の設定だけ。 */
  function blockReason(capability, form, payload, en) {
    if (!form.depth) return '';
    const say = (ja, e) => (en ? e : ja);
    const finite = form.depth !== 'full';
    if (payload.agent_mode || payload.hybrid_mode) return say('実行の深さは通常モードだけで使えます。', 'Execution depth is available in Normal mode only.');
    if (!payload.resume_scan_id && !capability.start_phases.includes(form.start_phase)) {
      return say('このフェーズから始めるには、前の検査の成果物が必要です。新しい検査は「準備」から始めます。', 'Starting here needs artifacts from an earlier scan. New scans start at Prepare.');
    }
    if (capability.phases.indexOf(form.start_phase) > capability.phases.indexOf(form.end_phase)) return say('終了フェーズは開始フェーズ以降にしてください。', 'End phase must not precede start phase.');
    // 実際に訪問する区切りの確認だけを選べる。
    const reachesExplore = !finite && capability.phases.indexOf(form.end_phase) >= capability.phases.indexOf('explore');
    const stoppedAfter = Math.min(capability.phases.indexOf(form.end_phase),
      ...capability.boundary_phases.filter((p) => form.boundaries[p] === 'stop').map((p) => capability.phases.indexOf(p)));
    if (capability.boundary_phases.some((p) => form.boundaries[p] === 'confirm' &&
        (!confirmPhases(capability, form.depth).includes(p) || capability.phases.indexOf(p) > stoppedAfter))) return label('confirm_boundary_unsupported', en);
    const reachesPlan = reachesExplore && stoppedAfter >= capability.phases.indexOf('explore');
    if (payload.interactive_crawl_review && !reachesPlan) return say('巡回レビューは、全網羅で「巡回」の後に止めず、「攻撃」以降まで進める場合だけ使えます。', 'Crawl review needs Full depth, no stop after Discover, and an end phase of Explore or later.');
    if ((payload.interactive_plan || payload.execution?.plan_review_required) && (!reachesPlan || String(payload.login_url || '').trim())) return say('計画の確認は、全網羅で「攻撃」以降まで進め、ログイン URL がない場合だけ使えます。', 'Plan review needs Full depth reaching Explore and no login URL.');
    if (String(payload.output_dir || '').trim()) return say('出力先の指定と同時には使えません。空にしてください。', 'Clear the output directory to use execution depth.');
    const filled = LIMITS.filter((k) => form.limits[k] !== '');
    if (filled.length && filled.length < LIMITS.length) return say('上限は 4 つすべて指定するか、すべて空にしてください。', 'Set all four limits or none.');
    if (filled.some((k) => !(Number(form.limits[k]) > 0 && (k === 'active_seconds' || Number.isInteger(Number(form.limits[k])))))) return say('上限は正の数（秒以外は整数）で指定してください。', 'Limits must be positive (integers except seconds).');
    if (!finite) return '';
    if (!filled.length) return say('軽量・適応型は上限 4 つが必須です。', 'Quick and Adaptive require all four limits.');
    if (!capability.finite_checks.some((c) => (payload.checks || []).includes(c))) return say(`この深さが実行できる検査（${capability.finite_checks.join(', ')}）を選んでください。`, `Select a check this depth can run (${capability.finite_checks.join(', ')}).`);
    if (payload.llm !== 'none' && !(payload.llm_budget_tokens && payload.llm_budget_cost_usd)) return say('軽量・適応型は「LLM なし」か、LLM のトークンと費用の両方の上限が必要です。', 'Quick and Adaptive need LLM "none", or both token and cost budgets.');
    return '';
  }

  /** payload に execution を足した設定。深さの指定が無ければ payload をそのまま返す。 */
  function confirmPhases(capability, depth) {
    return capability.confirm_phases_by_depth?.[depth] || (depth === 'full' ? capability.confirm_phases : ['prepare', 'discover']);
  }

  function withExecution(capability, form, payload) {
    if (!form.depth) return payload;
    const boundaries = capability.boundary_phases.map((after) => {
      const action = form.boundaries[after] || 'auto';
      return { after, action };
    });
    const config = { ...payload, execution: { schema_version: 1, depth: form.depth, start_phase: form.start_phase, end_phase: form.end_phase, boundaries } };
    if (LIMITS.every((k) => form.limits[k] !== '')) config.execution_limits = Object.fromEntries(LIMITS.map((k) => [k, Number(form.limits[k])]));
    return config;
  }

  /** 深さ・状態・止まった理由。書き手のいない未終了の記録は、実行中と見せない。 */
  function statusText(view, en) {
    const gone = !view.live && !TERMINAL.includes(view.status);
    const state = gone ? (en ? `Not running (last recorded: ${label(view.status, en)})` : `実行していません（最後の記録: ${label(view.status, en)}）`) : label(view.status, en);
    const cause = view.cause ? `（${label(view.cause, en)}）` : '';
    const why = view.reason_code ? ` — ${label(view.reason_code, en)}${cause}` : '';
    const applied = !gone && view.intent === 'pause' && view.status === 'paused' ? (en ? ' (pause applied)' : '（一時停止を適用済み）') : '';
    return `${label(view.depth, en)} / ${state}${why}${applied}`;
  }

  function el(doc, tag, attrs = {}, ...children) {
    const node = doc.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === 'text') node.textContent = value;
      else if (key === 'onclick' || key === 'onchange') node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value);
    }
    node.append(...children);
    return node;
  }
  const setText = (node, text) => { if (node.textContent !== text) node.textContent = text; };

  async function request(url, body, timeoutMs = 15000) {
    const ctrl = new global.AbortController();
    const timer = global.setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await global.fetch(url, { cache: 'no-store', signal: ctrl.signal,
        ...(body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {}) });
      return { status: res.status, data: await res.json().catch(() => ({})) };
    } catch (_) {
      return { status: 0, data: {} }; // 応答が無い＝届いたかどうかは不明
    } finally {
      global.clearTimeout(timer);
    }
  }

  const STYLE = `
.phase-box{border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin:8px 0;min-width:0;overflow-wrap:anywhere;font-size:.82rem}
.phase-box[hidden],.phase-box [hidden],.phase-legacy-hidden{display:none!important}
.phase-row{display:flex;flex-wrap:wrap;gap:6px 14px;align-items:center;margin:6px 0;min-width:0}
.phase-box label{display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap}
.phase-box select,.phase-box input[type=number]{background:var(--surface2);color:var(--text);border:1px solid var(--border);border-radius:5px;padding:4px 6px;max-width:100%}
.phase-box input[type=number]{width:8em}
.phase-box fieldset{border:1px solid var(--border);border-radius:6px;margin:6px 0;padding:4px 10px;min-width:0}
.phase-box button{background:var(--surface2);color:var(--text);border:1px solid var(--border);border-radius:5px;padding:5px 10px;cursor:pointer;white-space:normal;text-align:left}
.phase-box button:disabled{opacity:.55;cursor:default}
.phase-box ul{margin:4px 0;padding-left:20px}
.phase-box [aria-current=step]{font-weight:700;color:var(--accent)}
.phase-box a{color:var(--accent)}
.phase-confirm{border:2px solid var(--accent);border-radius:8px;padding:8px 10px;margin:6px 0}
.phase-monitor{margin:6px 10px;max-height:45vh;overflow:auto;flex-shrink:0}
.phase-sr{position:absolute;width:1px;height:1px;margin:0;overflow:hidden;clip-path:inset(50%);white-space:nowrap}
`;

  // ─── Setup: 深さ・フェーズ・上限・読み取り先の承認 ──────────────────
  function createStartSection({ document: doc, capability, getPayload, onChange, onAccepted, getRerun = () => '' }) {
    const en = english(doc);
    const say = (ja, e) => (en ? e : ja);
    let approval = null; // { key, token }
    let pending = null; // 応答不明の開始要求 { key, body }
    let busy = false;
    let shown = ''; // 欄の状態が変わらない再描画で、サーバーの拒否理由を消さない。
    let mode = ''; // やり直すフェーズ（空なら新規か続き）
    let entered = ''; // mode と元の検査の組
    let origin = null; // やり直しの元の検査の投影
    let originError = '';

    const select = (id, values, initial) => {
      const node = el(doc, 'select', { id }, ...values.map(([value, text]) => el(doc, 'option', { value, text })));
      node.value = initial;
      return node;
    };
    const phaseOptions = capability.phases.map((p) => [p, label(p, en)]);
    const depth = select('cfgExecDepth', [['', say('指定しない（従来どおり）', 'Not set (as before)')], ...capability.depths.map((d) => [d, label(d, en)])], '');
    const start = select('cfgExecStart', phaseOptions, 'prepare');
    const end = select('cfgExecEnd', phaseOptions, 'finalize');
    const boundaries = Object.fromEntries(capability.boundary_phases.map((phase) => [phase, select(`cfgExecBoundary-${phase}`,
      ['auto', ...(capability.confirm_phases.includes(phase) ? ['confirm'] : []), 'stop'].map((a) => [a, label(a, en)]), 'auto')]));
    const limits = Object.fromEntries(LIMITS.map((key) => [key, el(doc, 'input', { id: `cfgExecMax-${key}`, type: 'number', min: '1' })]));
    const field = (text, control) => el(doc, 'label', {}, text, control);
    const boundaryBox = el(doc, 'fieldset', {}, el(doc, 'legend', { text: say('各フェーズの後の区切り', 'Boundary after each phase') }),
      el(doc, 'div', { class: 'phase-row' }, ...capability.boundary_phases.map((p) => field(label(p, en), boundaries[p]))));
    const summary = el(doc, 'ul', { id: 'cfgExecSummary' });
    const targets = el(doc, 'ul', { id: 'cfgExecReadTargets' });
    const agree = el(doc, 'input', { type: 'checkbox', id: 'cfgExecApprove' });
    const agreeRow = el(doc, 'label', {}, agree, say('上の URL を GET で読むことを承認する', 'I approve reading the URLs above with GET'));
    const preview = el(doc, 'button', { type: 'button', id: 'cfgExecPreview', text: say('読み取り先を確認', 'Show read list'), onclick: showTargets });
    const status = el(doc, 'p', { id: 'cfgExecStatus', role: 'status', 'aria-live': 'polite' });
    const body = el(doc, 'div', {},
      el(doc, 'div', { class: 'phase-row' }, field(say('開始フェーズ', 'Start phase'), start), field(say('終了フェーズ', 'End phase'), end)),
      boundaryBox,
      el(doc, 'fieldset', {}, el(doc, 'legend', { text: say('上限', 'Limits') }),
        el(doc, 'div', { class: 'phase-row' }, ...LIMITS.map((k) => field(label(k, en), limits[k])))),
      summary, el(doc, 'div', { class: 'phase-row' }, preview), targets, agreeRow, status);
    const element = el(doc, 'section', { class: 'phase-box', id: 'setupExecution', 'aria-label': say('実行の深さと区切り', 'Execution depth and boundaries') },
      el(doc, 'style', { text: STYLE }), el(doc, 'div', { class: 'phase-row' }, field(say('実行の深さ', 'Execution depth'), depth)), body);

    const form = () => ({ depth: depth.value, start_phase: start.value, end_phase: end.value,
      boundaries: Object.fromEntries(Object.entries(boundaries).map(([k, v]) => [k, v.value])),
      limits: Object.fromEntries(LIMITS.map((k) => [k, limits[k].value.trim()])) });
    const config = () => withExecution(capability, form(), getPayload());

    function reason() {
      if (mode && !origin) return originError || say('元の検査の記録を読み込んでいます。', 'Loading the source scan.');
      if (mode && Object.entries(origin.budget).some(([k, b]) => k !== 'concurrency' && b.limit != null && b.used >= b.limit)) {
        return say('上限を使い切っているため、やり直せません。', 'The limit is used up, so this scan cannot be redone.');
      }
      if (!depth.value) return '';
      const current = config();
      const blocked = blockReason(capability, form(), current, en);
      if (blocked) return blocked;
      if (depth.value !== 'full' && !(approval && agree.checked && approval.key === JSON.stringify(current))) {
        return say('読み取り先を確認して承認してください（設定を変えると取り直しです）。', 'Show and approve the read list (changing settings resets it).');
      }
      return '';
    }

    function renderSummary() {
      const current = form();
      const payload = getPayload();
      const finite = current.depth !== 'full';
      const skipped = finite
        ? say(`巡回、フォーム・URL パラメータへの送信は行いません。実行しない検査: ${(payload.checks || []).filter((c) => !capability.finite_checks.includes(c)).join(', ') || 'なし'}`,
          `No crawling or form/parameter submission. Checks not run: ${(payload.checks || []).filter((c) => !capability.finite_checks.includes(c)).join(', ') || 'none'}`)
        : say(`実行しないフェーズ: ${capability.phases.slice(capability.phases.indexOf(current.end_phase) + 1).filter((p) => p !== 'finalize').map((p) => label(p, en)).join('、') || 'なし'}`,
          `Phases not run: ${capability.phases.slice(capability.phases.indexOf(current.end_phase) + 1).filter((p) => p !== 'finalize').map((p) => label(p, en)).join(', ') || 'none'}`);
      const gates = say(`承認の境界: ${capability.confirm_phases.filter((p) => current.boundaries[p] === 'confirm').map((p) => `「${label(p, en)}」の後`).join('、') || 'なし'}`,
          `Approval after: ${capability.confirm_phases.filter((p) => current.boundaries[p] === 'confirm').map((p) => label(p, en)).join(', ') || 'none'}`);
      const bounds = LIMITS.map((k) => `${label(k, en)} ${current.limits[k] || say('上限なし', 'unlimited')}`).join(' / ');
      summary.replaceChildren(...[say(`対象: ${payload.url || '未入力'}`, `Target: ${payload.url || 'not set'}`), skipped, say(`上限: ${bounds}`, `Limits: ${bounds}`), gates]
        .map((text) => el(doc, 'li', { text })));
      if (!mode || !origin) return;
      const resend = mode === 'prepare' ? say('準備の区切りだけをやり直します。対象へは何も送りません。', 'Only Prepare is redone. Nothing is sent to the target.')
        : finite ? say('巡回だけをやり直します。承認した読み取り先を GET で送り直し、応答ヘッダを検査します。', 'Only Discover is redone: the approved URLs are read with GET again and their headers checked.')
          : say('巡回だけをやり直します（ログイン URL があればログインも行います）。攻撃と検証は行いません。', 'Only Discover is redone (with login if a login URL is set). No attacks or validation.');
      const left = LIMITS.map((k) => {
        const b = origin.budget[k] || {};
        const rest = b.limit == null ? say('上限なし', 'unlimited') : b.used == null ? say('不明', 'unknown')
          : k === 'concurrency' ? known(b.limit) : known(Math.max(0, b.limit - b.used));
        return `${label(k, en)} ${rest}`;
      }).join(' / ');
      summary.replaceChildren(...[say(`対象: ${payload.url || '未入力'}`, `Target: ${payload.url || 'not set'}`), resend,
        say(`残りの上限: ${left}`, `Remaining: ${left}`),
        finite ? say(`必要な承認: 下の読み取り先の承認。${gates}`, `Approval needed: the read list below. ${gates}`) : gates,
        say('前の検査の記録・レポート・検出は変えません。結果は新しい検査に保存します。使った上限は引き継ぎ、前の検査の完了の印では飛ばしません（飛ばすと指定した欄は飛ばします）。やり直すと、元の検査からは再開できなくなります（記録と結果は残ります）。',
          'The earlier scan is not changed; results are saved as a new scan. Used budget carries over, finished marks do not (skipped fields stay skipped). Once you redo it, the original scan can no longer be resumed (its records and results are kept).')]
        .map((text) => el(doc, 'li', { text })));
    }

    /** やり直しの指定が変わったら、範囲を固定して元の記録を読む。始めるのは開始ボタンだけ。 */
    function enterRerun(next) {
      mode = next;
      origin = approval = pending = null;
      originError = '';
      agree.checked = false;
      targets.replaceChildren();
      start.value = mode || 'prepare';
      end.value = mode || 'finalize';
      depth.value = '';
      for (const [phase, node] of Object.entries(boundaries)) {
        if (mode && phase !== mode) node.value = 'auto';
        node.disabled = Boolean(mode) && phase !== mode;
      }
      depth.disabled = start.disabled = end.disabled = Boolean(mode);
      for (const node of Object.values(limits)) node.disabled = Boolean(mode);  // 上限は元の検査から引き継ぐ
      if (mode) loadSource().then((loaded) => { originError = loaded.error || ''; refresh(); });
    }

    function refresh() {
      const rerun = getRerun();
      const wanted = rerun && `${rerun}:${getPayload().resume_scan_id}`;
      if (wanted !== entered) {
        entered = wanted;
        enterRerun(rerun);
      }
      const finite = Boolean(depth.value) && depth.value !== 'full';
      body.hidden = !(depth.value || mode);
      boundaryBox.hidden = false;
      for (const [phase, node] of Object.entries(boundaries)) {
        for (const option of node.children) {
          if (option.value === 'confirm') option.disabled = !confirmPhases(capability, depth.value).includes(phase)
            || capability.phases.indexOf(phase) > capability.phases.indexOf(end.value);
        }
      }
      if (approval && approval.key !== JSON.stringify(config())) {
        approval = null;
        targets.replaceChildren();
        agree.checked = false;
      }
      preview.hidden = !finite;
      targets.hidden = agreeRow.hidden = !(finite && approval);
      if (depth.value) renderSummary();
      const next = depth.value || mode ? JSON.stringify([config(), reason()]) : '';
      if (next !== shown) {
        shown = next;
        setText(status, reason());
      }
      onChange();
    }

    /** 再開は元の検査の上限を引き継ぐ。続けられないなら理由を返す。 */
    async function loadSource() {
      const id = getPayload().resume_scan_id;
      const rerun = mode;
      if (!id) return { source: null };
      const res = await request(`/api/v1/scans/${encodeURIComponent(id)}/execution`);
      const view = res.data.operator;
      if (rerun && !view?.rerun_phases?.includes(rerun)) return { error: say('この検査はフェーズからやり直せません。', 'This scan cannot be redone from a phase.') };
      if (!rerun && !view?.resumable) return { error: say('この検査は続きから始められません。', 'This scan cannot be continued.') };
      for (const key of LIMITS) if (view.budget[key]?.limit != null) limits[key].value = String(view.budget[key].limit);
      // 読み取りの方針は深さに結び付くので、やり直しは元の深さのまま。
      if (rerun && rerun === mode && id === getPayload().resume_scan_id) { origin = view; depth.value = view.depth; }
      return { source: view.source };
    }

    async function showTargets() {
      const loaded = await loadSource();
      const current = config();
      const blocked = loaded.error || blockReason(capability, form(), current, en);
      if (blocked) return setText(status, blocked);
      preview.disabled = true;
      const res = await request('/api/v1/scan/check', { config: current });
      preview.disabled = false;
      const list = res.data.read_targets;
      if (res.status !== 200 || !Array.isArray(list) || !res.data.read_approval) {
        const code = res.data.execution_error;
        const why = code ? `${label(code, en)}${res.data.execution_field ? ` (${res.data.execution_field})` : ''}` : '';
        return setText(status, say(`読み取り先を作れません。${why}。適応型は「攻撃対象 URL」に追加の URL が必要です。`,
          `No read list. ${why}. Adaptive needs extra target URLs.`));
      }
      offer(current, list, res.data.read_approval);
    }

    function offer(current, list, token) {
      approval = { key: JSON.stringify(current), token };
      agree.checked = false;
      targets.replaceChildren(...list.map((text) => el(doc, 'li', { text })));
      refresh();
    }

    async function send(key, body) {
      pending = { key, body };
      const res = await request('/api/v1/scan', body);
      busy = false;
      if (res.status === 200 && res.data.scan_id) {
        pending = approval = null;
        refresh();
        return onAccepted(res.data.scan_id);
      }
      if (res.status === 0 || res.status >= 500) {
        setText(status, say('応答を確認できません。同じ設定のまま開始を押すと、同じ要求を再送します（二重には始まりません）。', 'No response. Press Start again with the same settings to resend the same request (it will not start twice).'));
        return onChange();
      }
      pending = null;
      const code = res.data.reason_code || '';
      if (code === 'read_approval_required' && res.data.read_approval) {
        const { confirm: _confirmed, ...original } = body.config;
        offer(original, res.data.read_targets || [], res.data.read_approval);
      }
      setText(status, say('開始できません: ', 'Start rejected: ') + [label(code, en), ...(res.data.reasons || []), res.data.error].filter(Boolean).join(' / '));
      onChange();
    }

    async function submit() {
      if (busy) return;
      busy = true;
      onChange();
      // 応答が分からなかった同じ内容は、前の本文のまま送る（再開元も取り直さない。二重に始めない）。
      if (pending && pending.key === JSON.stringify(config()) && !reason()) return send(pending.key, pending.body);
      const loaded = await loadSource();
      const blocked = loaded.error || reason();
      if (blocked) {
        busy = false;
        setText(status, blocked);
        return onChange();
      }
      const current = config();
      const key = JSON.stringify(current);
      const token = depth.value === 'full' ? null : approval.token;
      const cancelled = () => { busy = false; onChange(); };
      const start = (confirmed) => {
        const id = newId();
        const intent = { command_id: id, kind: mode ? 'phase_rerun' : loaded.source ? 'checkpoint_resume' : 'start', config: confirmed, execution: confirmed.execution,
          ...(mode ? { rerun_phase: mode } : {}), ...(loaded.source ? { source: loaded.source } : {}) };
        return send(key, { config: confirmed, command_id: id, start_intent: intent, ...(token ? { read_approval: token } : {}) });
      };
      if (!global.VulixConfirmRisk.checkScan(current, start, cancelled)) cancelled();
    }

    refresh();
    return { element, refresh, submit, active: () => Boolean(depth.value || mode), blocked: () => busy || Boolean(reason()) };
  }

  // ─── Monitor: 進捗・確認・操作 ───────────────────────────────
  function createMonitorPanel(doc, getScanId) {
    const en = english(doc);
    const say = (ja, e) => (en ? e : ja);
    let view = null;
    let receipts = [];
    let sent = []; // このタブが送った操作 { body, scanId, state, entry }

    const status = el(doc, 'p', { id: 'phaseStatus', role: 'status', 'aria-live': 'polite' });
    const phases = el(doc, 'div', { class: 'phase-row', id: 'phaseProgress' });
    const budget = el(doc, 'ul', { id: 'phaseBudget' });
    const question = el(doc, 'p', { id: 'phaseConfirmText' });
    const remaining = el(doc, 'p', { id: 'phaseRemaining' });
    // 隠れた欄の中の live region は読まれないので、常に置く要素で確認の出現を知らせる（残り秒数は入れない）。
    const announce = el(doc, 'p', { id: 'phaseConfirmAnnounce', class: 'phase-sr', 'aria-live': 'polite' });
    const button = (kind, id) => el(doc, 'button', { type: 'button', id: id || `phaseCmd-${kind.replace(':', '-')}`, text: label(kind, en), onclick: () => press(kind) });
    const confirmBox = el(doc, 'div', { class: 'phase-confirm', id: 'phaseConfirm', role: 'group', 'aria-labelledby': 'phaseConfirmText' },
      question, remaining, el(doc, 'div', { class: 'phase-row' }, button('confirm_boundary'), button('refuse_boundary')));
    const kinds = ['pause', 'resume', 'stop_at_safe_boundary', 'finish_current_phase_then_boundary', 'cancel', 'continue_with_depth:adaptive', 'continue_with_depth:full'];
    const buttons = Object.fromEntries(kinds.map((kind) => [kind, button(kind)]));
    const log = el(doc, 'ul', { id: 'phaseCommandLog', 'aria-live': 'polite' });
    // 押しても始めない。範囲・残りの上限・承認を見せる開始画面へ移るだけ。
    const rerunLinks = Object.fromEntries(RERUN_PHASES.map((phase) => [phase,
      el(doc, 'a', { id: `phaseRerun-${phase}`, text: label(phase, en) })]));
    const rerunBox = el(doc, 'div', { class: 'phase-row', id: 'phaseRerun', role: 'group', 'aria-label': say('フェーズからやり直す', 'Redo from a phase') },
      el(doc, 'span', { text: say('このフェーズからやり直す（選んだフェーズだけを実行します）:', 'Redo from this phase (only that phase runs):') }),
      ...Object.values(rerunLinks),
      el(doc, 'span', { text: say('攻撃・検証は、巡回結果と計画を保存していないためやり直せません。', 'Explore and Validate cannot be redone because crawl results and plans are not stored.') }));
    const element = el(doc, 'section', { class: 'phase-box phase-monitor', id: 'phaseControlsPanel', 'aria-label': say('実行の進捗と操作', 'Execution progress and controls') },
      el(doc, 'style', { text: STYLE }), status, phases, budget, announce, confirmBox, el(doc, 'div', { class: 'phase-row' }, ...Object.values(buttons)), rerunBox, log);
    element.hidden = true;

    function toggleLegacy(authority) {
      // 権限付きの検査は旧画面の操作を受け付けないので、出さない。
      for (const id of LEGACY) doc.getElementById(id)?.classList.toggle('phase-legacy-hidden', authority);
    }

    function render() {
      element.hidden = !view;
      toggleLegacy(Boolean(view));
      if (!view) return;
      setText(status, statusText(view, en));
      const shown = ['prepare', 'discover', 'explore', 'validate', 'finalize'];
      if (!phases.children.length) phases.append(...shown.map(() => el(doc, 'span')));
      shown.forEach((phase, index) => {
        const node = phases.children[index];
        const boundary = view.boundaries[phase] && view.boundaries[phase] !== 'auto' ? ` [${label(view.boundaries[phase], en)}]` : '';
        setText(node, `${label(phase, en)} ×${view.visits[phase] || 0}${boundary}`);
        if (phase === view.phase) node.setAttribute('aria-current', 'step');
        else node.removeAttribute('aria-current');
      });
      const unknown = say('不明', 'unknown');
      const lines = Object.entries(view.budget).map(([key, b]) => {
        const limit = known(b.limit) ?? say('なし', 'none');
        const reserved = 'reserved' in b ? say(` / 予約 ${known(b.reserved) ?? unknown}`, ` / reserved ${known(b.reserved) ?? unknown}`) : '';
        return `${label(key, en)}: ${say('使用', 'used')} ${known(b.used) ?? unknown} / ${say('上限', 'limit')} ${limit}${reserved}`;
      });
      while (budget.children.length < lines.length) budget.append(el(doc, 'li'));
      while (budget.children.length > lines.length) budget.lastChild.remove();
      lines.forEach((text, index) => setText(budget.children[index], text));
      const c = view.confirmation;
      confirmBox.hidden = !c;
      if (!c) setText(announce, '');
      if (c) {
        const where = c.from_phase === c.to_phase
          ? say('攻撃を送る前の計画の確認', 'Plan confirmation before sending attacks')
          : say(`「${label(c.from_phase, en)}」の後、「${label(c.to_phase, en)}」へ進む前の確認`, `Confirmation after ${label(c.from_phase, en)}, before ${label(c.to_phase, en)}`);
        const again = c.visit_number > 1 && c.from_phase === 'discover'
          ? say('ログイン後に見つかったページがあるため、もう一度確認します。', 'Pages were found after login, so please confirm again. ') : '';
        setText(question, `${again}${where}（${say(`${c.visit_number} 回目、対象 ${c.pages ?? '不明'} ページ`, `visit ${c.visit_number}, ${c.pages ?? 'unknown'} pages`)}）`);
        setText(announce, say('確認が必要です: ', 'Confirmation needed: ') + question.textContent);
        setText(remaining, say(`期限まで ${c.remaining_seconds} 秒`, `${c.remaining_seconds}s left`));
      }
      for (const kind of kinds) buttons[kind].hidden = !view.commands.includes(kind);
      const rerunnable = !view.live || TERMINAL.includes(view.status) ? view.rerun_phases || [] : [];
      rerunBox.hidden = !rerunnable.length;
      const app = element.ownerDocument?.defaultView?.location.pathname === '/app' ? '' : '/app';
      for (const [phase, node] of Object.entries(rerunLinks)) {
        node.hidden = !rerunnable.includes(phase);
        node.setAttribute('href', `${app}#/setup?resume=${encodeURIComponent(view.identity.scan_id)}&rerun=${phase}`);
      }
      renderLog();
    }

    function renderLog() {
      for (const item of sent) {
        const receipt = receipts.find((r) => r.command_id === item.body?.command_id);
        if (receipt) item.state = receipt.state;
        const states = {
          sending: say('要求を送信中', 'sending'), requested: say('受理（適用待ち）', 'accepted, not yet applied'),
          applied: say('適用済み', 'applied'), rejected: say(`拒否: ${label(item.reason || 'invalid_transition', en)}`, `rejected: ${label(item.reason || 'invalid_transition', en)}`),
          unknown: say('応答不明', 'no response'),
        };
        setText(item.entry.firstChild, `${label(item.name, en)} — ${states[item.state] || item.state}`);
        item.entry.lastChild.hidden = item.state !== 'unknown';
      }
    }

    const fetchView = async (id) => (await request(`/api/v1/scans/${encodeURIComponent(id)}/execution`)).data.operator || null;

    function commandBody(name, latest) {
      const [kind, target] = name.split(':');
      const body = { command_id: newId(), kind, identity: latest.identity, expected_revision: latest.revision };
      const c = latest.confirmation;
      if (kind === 'confirm_boundary' || kind === 'refuse_boundary') Object.assign(body, { phase_visit_id: c.phase_visit_id, confirmation_id: c.confirmation_id });
      if (target || kind === 'finish_current_phase_then_boundary') Object.assign(body, { phase_visit_id: latest.phase_visit_id, expected_plan_revision: latest.plan_revision });
      if (target) body.target_depth = target;
      if (kind === 'finish_current_phase_then_boundary') body.boundary_action = 'stop';
      return body;
    }

    async function transmit(item) {
      item.state = 'sending';
      renderLog();
      const res = await request(`/api/v1/scans/${encodeURIComponent(item.scanId)}/execution/commands`, item.body);
      if (res.status === 200 && res.data.receipt) item.state = res.data.receipt.state;
      else if (res.status === 0 || res.status >= 500) item.state = 'unknown';
      else Object.assign(item, { state: 'rejected', reason: res.data.reason_code });
      renderLog();
    }

    async function press(name) {
      const shown = view;
      if (!shown || sent.some((item) => item.name === name && item.state === 'sending')) return;
      // 検査を切り替えた直後は、表示がまだ前の検査のもの。送らずに表示を入れ替える。
      if (shown.identity.scan_id !== getScanId()) { await poll(); return; }
      const boundary = name === 'confirm_boundary' || name === 'refuse_boundary';
      if (boundary && !shown.confirmation) return;
      if (name === 'cancel' && !global.confirm(say('この検査を取り消しますか？ 取り消した検査は再開できない場合があります。', 'Cancel this scan? A canceled scan may not be resumable.'))) return;
      const item = { name, body: null, scanId: shown.identity.scan_id, state: 'sending' };
      // 再送は同じ body（同じ ID・同じ revision）のまま。自動では送り直さない。
      item.entry = el(doc, 'li', {}, el(doc, 'span'), el(doc, 'button', { type: 'button', text: say('同じ操作を再送', 'Resend'), onclick: () => transmit(item).then(poll) }));
      sent = [...sent.slice(-4), item];
      log.replaceChildren(...sent.map((entry) => entry.entry));
      renderLog();
      // 確認と訪問に束縛された区切り計画だけを取り直す。他は表示中の値で 1 回送る。
      const refetch = boundary || name === 'finish_current_phase_then_boundary';
      {
        // 取れなければ表示中の値で送り、サーバーの判断に任せる。
        const latest = (refetch && await fetchView(item.scanId)) || shown;
        // 見ていた確認・フェーズと違うもの、別の実行には送らない。
        let stale = '';
        if (latest.identity.run_id !== shown.identity.run_id || (boundary && latest.confirmation?.confirmation_id !== shown.confirmation.confirmation_id)) stale = 'stale_revision';
        else if (name === 'finish_current_phase_then_boundary' && latest.phase_visit_id !== shown.phase_visit_id) stale = 'phase_changed';
        if (stale) {
          Object.assign(item, { state: 'rejected', reason: stale });
          renderLog();
          await poll();
          return;
        }
        item.body = commandBody(name, latest);
        await transmit(item);
      }
      await poll();
    }

    async function poll() {
      const id = getScanId();
      if (!id) { view = null; return render(); }
      // 別の検査を開いたら、前の検査の表示と操作を残さない。
      if (view && view.identity.scan_id !== id) { view = null; sent = []; log.replaceChildren(); render(); }
      const res = await request(`/api/v1/scans/${encodeURIComponent(id)}/execution`);
      if (res.status === 0 || res.status >= 500 || id !== getScanId()) return undefined; // 接続断は表示を保つ
      const next = res.data.operator || null;
      if (next && isStale(view, next)) return undefined;
      if (view && (!next || next.identity.run_id !== view.identity.run_id)) { sent = []; log.replaceChildren(); }
      view = next;
      receipts = res.data.receipts || [];
      return render();
    }

    return { element, poll, show(next, list = []) { view = next; receipts = list; render(); } };
  }

  async function mountMonitor(doc, getScanId) {
    const res = await request('/api/v1/settings/schema');
    const host = res.data.execution && doc.getElementById('viewLiveMonitor');
    if (!host) return null;
    const panel = createMonitorPanel(doc, getScanId);
    host.prepend(panel.element);
    const loop = async () => {
      try { await panel.poll(); } finally { global.setTimeout(loop, 1000); }
    };
    loop();
    return panel;
  }

  const api = Object.freeze({ createStartSection, createMonitorPanel, mountMonitor, blockReason, withExecution, isStale, label, statusText, newId });
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.VulixPhaseControls = api;
})(typeof window !== 'undefined' ? window : globalThis);
