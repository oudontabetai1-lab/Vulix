(function (global) {
  'use strict';

  const BASE = '/api/v1/settings/llm';
  const ROLES = [
    ['planner', '計画'], ['payload', 'ペイロード生成'], ['adaptive', '適応自動化'],
    ['triage', 'トリアージ'], ['report', 'レポート'], ['page_analysis', 'ページ分析'],
    ['passive_alert', '受動警告'], ['manual_question', '手動質問'], ['agent', 'Agent 操作'], ['recon', 'Hybrid 偵察'],
  ];
  const CAPABILITIES = [
    ['vision', 'Vision', false], ['tool_calling', 'Tool Calling', false], ['streaming', 'Streaming', false],
    ['structured_output', 'Structured Output', false], ['reasoning_effort', 'Reasoning Effort', false],
    ['context_window', 'Context Window', true], ['max_output_tokens', 'Max Output Tokens', true],
  ];
  const OP_BY_PROVIDER = {
    openai: ['GET /models', 'POST /chat/completions'], openai_compatible: ['GET /models', 'POST /chat/completions'],
    ollama: ['GET /api/tags', 'POST /api/generate', 'POST /api/chat', 'POST /api/show'],
    claude: ['POST /v1/messages', 'GET /v1/models'], gemini: ['POST /v1beta/models/{model}:generateContent'],
  };
  const TEXT = { forbidden: '操作が許可されていません', stale: '再確認が必要',  connected: '接続可能', no_models: 'モデルなし', timeout: '時間切れ', http_error: 'HTTP エラー', network_error: '通信エラー', env: '環境変数', yaml: '設定ファイル', config: '設定ファイル', saved: '画面で保存',
    default: '内蔵', 'built-in': '内蔵', legacy: '従来の指定', role: '役割の指定',
    unknown: '未確認', available: '利用可能', ok: '成功', ready: '利用可能', success: '成功',
    auth_error: '認証エラー', unreachable: '接続できません', empty: 'モデルなし',
    user: '利用者の記録', provider: '接続先の応答', inference: '推論テスト',
    test: '接続テスト', models: 'モデル一覧', infer: '推論テスト' };
  const words = (value, fallback = '未確認') => TEXT[value] || value || fallback;
  const authDefault = (provider) => ({ openai: ['bearer', ''], claude: ['header', 'x-api-key'],
    gemini: ['header', 'x-goog-api-key'] }[provider] || ['none', '']);
  const fixedSource = (source) => /^(env|yaml|config)(:|$)/.test(source || '');

  function element(doc, tag, text, cls) {
    const node = doc.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function field(doc, parent, labelText, value, type, options = {}) {
    const wrap = element(doc, 'label', null, 'ui-form-group llm-setting-field');
    wrap.appendChild(element(doc, 'span', labelText, 'ui-form-label'));
    const input = doc.createElement(type === 'textarea' ? 'textarea' : 'input');
    if (type !== 'textarea') input.type = type || 'text';
    input.className = 'ui-input';
    input.value = value == null ? '' : String(value);
    if (options.placeholder) input.placeholder = options.placeholder;
    if (options.list) input.setAttribute('list', options.list);
    if (options.autocomplete) input.autocomplete = options.autocomplete;
    if (options.min !== undefined) input.min = String(options.min);
    if (options.max !== undefined) input.max = String(options.max);
    if (options.step !== undefined) input.step = String(options.step);
    if (options.readonly) input.readOnly = true;
    wrap.appendChild(input);
    parent.appendChild(wrap);
    return input;
  }

  function selectField(doc, parent, labelText, value, choices) {
    const wrap = element(doc, 'label', null, 'ui-form-group llm-setting-field');
    wrap.appendChild(element(doc, 'span', labelText, 'ui-form-label'));
    const select = element(doc, 'select');
    select.className = 'ui-input';
    choices.forEach(([v, label]) => {
      const option = element(doc, 'option', label); option.value = v; select.appendChild(option);
    });
    select.value = value; if (labelText) select.setAttribute('aria-label', labelText);
    wrap.appendChild(select); parent.appendChild(wrap); return select;
  }

  function checkbox(doc, parent, labelText, checked) {
    const label = element(doc, 'label', null, 'ui-checkbox-label llm-setting-check');
    const input = doc.createElement('input'); input.type = 'checkbox'; input.checked = Boolean(checked);
    label.appendChild(input); label.appendChild(doc.createTextNode(` ${labelText}`)); parent.appendChild(label); return input;
  }

  function make() {
    const doc = global.document;
    const root = element(doc, 'section', null, 'ui-card llm-settings-card');
    root.id = 'llmSettingsCard';
    root.appendChild(element(doc, 'h3', 'LLM 接続・役割・上限', 'ui-card-title'));
    root.appendChild(element(doc, 'p', '接続先・モデル・役割ごとの割り当てを管理します。推論テストは固定文を送信し、利用量と費用が発生します。', 'ui-note'));
    const status = element(doc, 'p', '読み込み中…', 'ui-status'); status.setAttribute('aria-live', 'polite'); root.appendChild(status);
    const tabs = element(doc, 'div', null, 'llm-settings-tabs');
    tabs.setAttribute('role', 'tablist'); tabs.setAttribute('aria-label', 'LLM 設定');
    const panels = {}, buttons = [];
    function activate(index, focus = false) {
      buttons.forEach((button, i) => {
        button.setAttribute('aria-selected', String(i === index)); button.tabIndex = i === index ? 0 : -1;
        panels[button.dataset.panel].hidden = i !== index;
      });
      if (focus) buttons[index].focus();
    }
    [['connections', '接続'], ['roles', 'モデルと役割'], ['limits', '上限と切り替え']].forEach(([id, label], index) => {
      const button = element(doc, 'button', label, 'history-btn'); button.type = 'button';
      button.id = `llm-tab-${id}`; button.dataset.panel = id; button.setAttribute('role', 'tab');
      button.setAttribute('aria-controls', `llm-panel-${id}`);
      const panel = element(doc, 'div', null, 'llm-settings-panel'); panel.dataset.panel = id;
      panel.id = `llm-panel-${id}`; panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', button.id); panel.tabIndex = 0;
      button.addEventListener('click', () => activate(index));
      button.addEventListener('keydown', (event) => {
        const next = { ArrowRight: (index + 1) % 3, ArrowLeft: (index + 2) % 3, Home: 0, End: 2 }[event.key];
        if (next !== undefined) { event.preventDefault(); activate(next, true); }
      });
      buttons.push(button); tabs.appendChild(button); panels[id] = panel; root.appendChild(panel);
    });
    root.insertBefore(tabs, panels.connections); activate(0);
    return { root, status, panels };
  }

  function create(options) {
    const api = options.api.createScope(); // This module owns an isolated cancellation scope.
    const ui = make();
    let gone = false, generation = 0, busy = false, data = null, loadSerial = 0;
    const runningActions = new WeakSet();
    let savedControls = null;
    const setActionRunning = (control, running) => {
      if (running) runningActions.add(control); else runningActions.delete(control);
      if (!gone) control.disabled = busy || runningActions.has(control) || (savedControls?.get(control) ?? false);
    };
    const lockForSave = () => {
      ui.root.querySelectorAll('input, select, textarea, button').forEach((control) => {
        // 接続操作の一時的な無効化を、保存後に戻す固定状態へ混ぜない。
        if (!savedControls.has(control)) savedControls.set(control, control.disabled && !runningActions.has(control));
        control.disabled = true;
      });
    };
    const cleanup = () => { gone = true; generation++; api.cancelAll('LLM settings view left'); ui.root.querySelectorAll('[data-secret]').forEach((x) => { x.value = ''; }); };
    const alive = (g) => !gone && g === generation;
    const setStatus = (text, error = false) => { if (gone) return; ui.status.textContent = text; ui.status.className = error ? 'ui-status error' : 'ui-status'; ui.status.setAttribute('role', error ? 'alert' : 'status'); };
    const request = async (method, path, body) => method === 'GET' ? api.get(`${BASE}${path}`)
      : api.request(`${BASE}${path}`, { method, body });
    const err = (res, fallback) => {
      if (res?.status === 409) return 'ほかで設定が変更されました。入力内容は保持しています。読み直す場合は「再読み込み」を選んでください。';
      if (res?.kind === 'unauthorized') return '操作用の認証が切れました。再認証してください。';
      if (res?.kind === 'network_error') return 'サーバーに接続できません。serve の状態を確認してください。';
      return String(res?.data?.error || res?.errorMessage || fallback);
    };
    const confirmWarnings = async (warnings, trigger, force = false, extra = []) => {
      const lines = [...(warnings || []).map((w) => w.reason || w.message || String(w.key || '設定変更')), ...extra];
      if (!lines.length && !force) return [];
      const body = lines.length ? lines.join('\n') : 'この操作を実行します。';
      if (global.VulixConfirmDialog?.confirm) {
        const ok = await global.VulixConfirmDialog.confirm({ title: '変更内容を確認', body, note: '内容を確認してから保存します。', confirmLabel: '続ける', cancelLabel: 'やめる', triggerEl: trigger });
        return ok ? warnings.map((w) => w.key).filter(Boolean) : null;
      }
      setStatus('確認画面を開けません。画面を読み直して再実行してください。', true); return null;
    };
    async function checkedSave(path, method, payload, trigger, onSuccess, forceConfirm = false) {
      if (busy) return; busy = true; const g = generation;
      savedControls = new Map();
      const triggerText = trigger?.textContent;
      lockForSave();
      setStatus('保存中…');
      try {
        const checked = await request(method, path, { ...payload, check: true });
        if (!alive(g)) return;
        if (!checked.ok) { setStatus(err(checked, '保存前の確認に失敗しました'), true); return; }
        const checkData = checked.data || {};
        const extras = [...(checkData.notices || []), ...(checkData.targets || [])].map((n) => n.reason || String(n));
        if (checkData.will_clear_api_key) extras.push('保存済み API キーを削除します。');
        const confirms = await confirmWarnings(checkData.warnings || [], trigger, forceConfirm, extras);
        if (confirms === null || !alive(g)) { if (alive(g)) setStatus('保存を取り消しました'); return; }
        const saved = await request(method, path, { ...payload, confirm: confirms });
        if (!alive(g)) return;
        if (!saved.ok) { setStatus(err(saved, '保存に失敗しました'), true); return; }
        setStatus('保存しました'); await onSuccess?.(saved.data);
      } catch (_) {
        if (alive(g)) setStatus('サーバーに接続できません。serve の状態を確認してください。', true);
      } finally {
        busy = false;
        if (alive(g)) {
          savedControls.forEach((disabled, control) => { if (control.isConnected) control.disabled = disabled || runningActions.has(control); });
          const focusTarget = trigger?.isConnected ? trigger : [...ui.root.querySelectorAll('button')].find((button) => button.textContent === triggerText);
          (focusTarget || ui.panels.connections.querySelector('button'))?.focus();
        }
        savedControls = null;
      }
    }
    function renderConnections() {
      const panel = ui.panels.connections;
      const drafts = [...panel.querySelectorAll(':scope > .llm-connection-editor, :scope > .llm-model-result')];
      panel.replaceChildren(...drafts);
      const reload = element(doc, 'button', '再読み込み', 'history-btn'); reload.type = 'button'; reload.addEventListener('click', load); panel.appendChild(reload);
      const filter = field(doc, panel, '接続を絞り込む', '', 'search', { placeholder: '名前・種類・モデル・状態' });
      const list = element(doc, 'div', null, 'llm-connection-list'); panel.appendChild(list);
      (data?.connections || []).forEach((c) => {
        const row = element(doc, 'article', null, 'llm-connection-row');
        row.appendChild(element(doc, 'h4', `${c.name || c.id || '読み取れない接続'} · ${c.provider || '不明'}`));
        row.appendChild(element(doc, 'p', `${c.base_url || ''} · ${c.model || 'モデル未設定'} · ${c.enabled ? '有効' : '無効'} · 出所: ${words(c.source)}`));
        const cache = c.cache || {};
        row.appendChild(element(doc, 'p', `状態: ${words(cache.status, c.unreadable ? '読めません' : '未確認')} · 最終確認: ${cache.checked_at || '—'} · 応答: ${cache.latency_ms == null ? '—' : `${cache.latency_ms} ms`} · モデル数: ${cache.model_count ?? '—'} · 認証: ${c.api_key_set ? 'あり' : 'なし'} · エラー: ${cache.error_kind ? '接続・認証・許可する操作を確認してください' : '—'}`));
        const capDetails = element(doc, 'details'); capDetails.appendChild(element(doc, 'summary', 'モデル能力の確認状況'));
        const cachedCaps = cache.capabilities || {};
        if (!Object.keys(cachedCaps).length) capDetails.appendChild(element(doc, 'p', '能力は未確認です。モデル一覧取得後に手入力で記録できます。', 'ui-note'));
        Object.entries(cachedCaps).forEach(([modelName, caps]) => {
          capDetails.appendChild(element(doc, 'h5', modelName));
          CAPABILITIES.forEach(([key, label]) => {
            const cap = caps?.[key] || {};
            const state = cap.state === 'supported' ? '対応' : cap.state === 'unsupported' ? '非対応' : '未確認';
            capDetails.appendChild(element(doc, 'p', `${label}: ${state}${cap.value == null ? '' : ` (${cap.value})`} · 根拠 ${words(cap.source, '未記録')} · ${cap.updated_at || '日時なし'}`));
          });
        });
        row.appendChild(capDetails);
        if (c.error) row.appendChild(element(doc, 'p', `接続を読み取れません。設定を修正するか削除してください: ${c.error}`, 'ui-status error'));
        if (c.unused_reason) row.appendChild(element(doc, 'p', c.unused_reason, 'ui-note'));
        if (c.readonly) row.appendChild(element(doc, 'p', `読み取り専用: ${c.source === 'env' ? '環境変数で管理されています' : '設定ファイル（YAML）で管理されています'}`, 'ui-note'));
        const actions = element(doc, 'div', null, 'ui-actions');
        const destructiveActions = element(doc, 'div', null, 'ui-actions llm-destructive-actions');
        const run = (label, fn) => { const b = element(doc, 'button', label, 'history-btn'); b.type = 'button'; b.addEventListener('click', fn); (label.includes('削除') ? destructiveActions : actions).appendChild(b); return b; };
        if (!c.unreadable) {
          run('接続テスト', (ev) => action(c, 'test', ev.currentTarget));
          run('モデル一覧', (ev) => action(c, 'models', ev.currentTarget));
          run('推論テスト', (ev) => action(c, 'infer', ev.currentTarget));
        }
        if (!c.readonly && !c.unreadable) {
          run('編集', () => editConnection(c)); run('複製', () => duplicateConnection(c));
          run('秘密を削除', (ev) => secretDelete(c, ev.currentTarget));
          run('削除', (ev) => deleteConnection(c, ev.currentTarget));
        } else if (c.unreadable) run('読めない接続を削除', (ev) => cleanupUnreadable(c, ev.currentTarget));
        row.appendChild(actions); if (destructiveActions.childElementCount) row.appendChild(destructiveActions); list.appendChild(row);
      });
      filter.addEventListener('input', () => {
        const needle = filter.value.trim().toLocaleLowerCase();
        list.querySelectorAll('.llm-connection-row').forEach((row) => { row.hidden = !row.textContent.toLocaleLowerCase().includes(needle); });
      });
      if (!(data?.connections || []).length) list.appendChild(element(doc, 'p', '接続はありません。保存済み設定を使う場合は、設定ファイルの値が適用されます。', 'ui-note'));
      const add = element(doc, 'button', '接続を追加', 'history-btn primary'); add.type = 'button'; add.addEventListener('click', () => editConnection(null)); panel.appendChild(add);
      (data?.notices || []).forEach((n) => panel.appendChild(element(doc, 'p', n.reason || '設定を確認できません', 'ui-note')));
    }
    function editConnection(c) {
      const p = ui.panels.connections; const form = element(doc, 'form', null, 'llm-connection-editor'); form.addEventListener('submit', (e) => e.preventDefault());
      const title = element(doc, 'h4', c ? `接続を編集: ${c.name || c.id}` : '接続を追加'); form.appendChild(title);
      const id = field(doc, form, 'ID', c?.id || '', 'text'); id.readOnly = Boolean(c);
      const name = field(doc, form, '名前', c?.name || '', 'text');
      const provider = selectField(doc, form, '種類', c?.provider || 'openai_compatible', [['openai_compatible','OpenAI 互換'],['openai','OpenAI'],['ollama','Ollama'],['claude','Anthropic'],['gemini','Gemini']]);
      const url = field(doc, form, '宛先 URL', c?.base_url || '', 'url');
      const model = field(doc, form, 'モデル', c?.model || '', 'text');
      const enabled = checkbox(doc, form, '有効', c?.enabled !== false);
      const auth = selectField(doc, form, '認証', c?.auth?.type || authDefault(provider.value)[0], [['bearer','Bearer'],['header','カスタムヘッダ'],['none','認証なし']]);
      const authHeader = field(doc, form, '認証ヘッダ名', c?.auth?.header || authDefault(provider.value)[1], 'text');
      const key = field(doc, form, `API キー${c?.api_key_set ? '（保存済み。変更時だけ入力）' : ''}`, '', 'password', { autocomplete: 'new-password' });
      key.name = ''; key.setAttribute('data-secret', '');
      const allowPrivate = checkbox(doc, form, 'プライベート宛先を許可', c?.allow_private);
      const tls = checkbox(doc, form, 'TLS 証明書を検証', c?.tls_verify !== false);
      const details = element(doc, 'details'); details.appendChild(element(doc, 'summary', '詳細'));
      const timeout = field(doc, details, 'timeout 秒', c?.timeout ?? '', 'number', { min: 1, max: 600, step: 'any' });
      const retries = field(doc, details, '再試行', c?.max_retries ?? '', 'number', { min: 0, max: 10, step: 1 });
      const inputLimit = field(doc, details, '入力上限（見積 token・空欄は従来どおり）', c?.input_limit ?? '', 'number', { min: 1, step: 1 });
      const retryKinds = [['rate_limit', '429 レート制限の再試行'], ['server_error', '5xx・過負荷の再試行'], ['connection_error', '接続・タイムアウトの再試行']];
      const retryInputs = retryKinds.map(([key, label]) => [key, field(doc, details, label, c?.retry_limits?.[key] ?? '', 'number', { min: 0, max: 10, step: 1 })]);
      details.appendChild(element(doc, 'p', '空欄の種類どうしの再試行合計を、合計の再試行回数と比べます。Agent にも種類別の再試行回数が適用されます。入力上限は確認済み context window を広げません。Agent の画像は固定 token 見積りで数え、未知の型は送信しません。', 'ui-note'));
      const maxOutput = field(doc, details, '最大出力 token', c?.max_output ?? '', 'number', { min: 1, step: 1 });
      const concurrency = field(doc, details, '同時実行', c?.concurrency ?? '', 'number', { min: 1, max: 64, step: 1 });
      const rpm = field(doc, details, 'RPM', c?.rpm ?? '', 'number', { min: 0, step: 1 });
      const tpm = field(doc, details, 'TPM', c?.tpm ?? '', 'number', { min: 0, step: 1 });
      const budgetTokens = field(doc, details, '接続 token 上限（空欄で上限なし）', c?.budget?.tokens ?? '', 'number', { min: 1, step: 1 });
      const budgetCost = field(doc, details, '接続費用上限 USD（空欄で上限なし）', c?.budget?.cost_usd ?? '', 'number', { min: 0, step: 'any' });
      const priceIn = field(doc, details, '入力単価 USD / 1k token（空欄と 0 は別）', c?.price?.input ?? '', 'number', { min: 0, step: 'any' });
      const priceOut = field(doc, details, '出力単価 USD / 1k token', c?.price?.output ?? '', 'number', { min: 0, step: 'any' });
      const operations = element(doc, 'fieldset'); operations.appendChild(element(doc, 'legend', '許可する操作'));
      const opChecks = [];
      (OP_BY_PROVIDER[provider.value] || []).forEach((op) => opChecks.push([op, checkbox(doc, operations, op, (c?.allow || OP_BY_PROVIDER[provider.value]).includes(op))]));
      provider.addEventListener('change', () => { [auth.value, authHeader.value] = authDefault(provider.value); operations.replaceChildren(element(doc, 'legend', '許可する操作')); opChecks.length = 0; (OP_BY_PROVIDER[provider.value] || []).forEach((op) => opChecks.push([op, checkbox(doc, operations, op, true)])); });
      details.appendChild(operations);
      const hdrs = field(doc, details, `追加ヘッダ（現在の名前: ${(c?.headers || []).join(', ') || 'なし'}。秘密の値は表示しません）`, '', 'textarea', { placeholder: 'X-Header: 値\n保存済みヘッダは空欄なら維持' });
      hdrs.setAttribute('data-secret', ''); hdrs.autocomplete = 'off';
      const clearHdr = checkbox(doc, details, '保存済みの追加ヘッダをすべて削除', false);
      form.appendChild(details);
      const actions = element(doc, 'div', null, 'ui-actions');
      const save = element(doc, 'button', '保存', 'history-btn primary'); save.type = 'button';
      const cancel = element(doc, 'button', '閉じる', 'history-btn'); cancel.type = 'button'; cancel.addEventListener('click', () => { key.value = ''; hdrs.value = ''; form.remove(); });
      save.addEventListener('click', async () => {
        if ((priceIn.value === '') !== (priceOut.value === '')) { setStatus('入力単価と出力単価は両方を入力するか、両方を空欄にしてください。', true); return; }
        const payload = { id: id.value.trim(), name: name.value, provider: provider.value, base_url: url.value, model: model.value, enabled: enabled.checked,
          auth: { type: auth.value, header: authHeader.value }, allow: opChecks.filter(([, x]) => x.checked).map(([op]) => op), allow_private: allowPrivate.checked, tls_verify: tls.checked,
          timeout: timeout.value === '' ? null : Number(timeout.value), max_retries: retries.value === '' ? null : Number(retries.value), max_output: maxOutput.value === '' ? null : Number(maxOutput.value), concurrency: concurrency.value === '' ? null : Number(concurrency.value),
          rpm: rpm.value === '' ? null : Number(rpm.value), tpm: tpm.value === '' ? null : Number(tpm.value),
          budget: budgetTokens.value === '' && budgetCost.value === '' ? null : { tokens: budgetTokens.value === '' ? null : Number(budgetTokens.value), cost_usd: budgetCost.value === '' ? null : Number(budgetCost.value) } };
        if (priceIn.value !== '') payload.price = { input: Number(priceIn.value), output: Number(priceOut.value) };
        else if (c?.price) payload.price = null;
        payload.input_limit = inputLimit.value === '' ? null : Number(inputLimit.value);
        const retryLimits = Object.fromEntries(retryInputs.filter(([, input]) => input.value !== '').map(([key, input]) => [key, Number(input.value)]));
        payload.retry_limits = Object.keys(retryLimits).length ? retryLimits : null;
        if (key.value) payload.api_key = key.value;
        const parsedHeaders = {};
        hdrs.value.split('\n').forEach((line) => { const at = line.indexOf(':'); if (at > 0) parsedHeaders[line.slice(0, at).trim()] = line.slice(at + 1).trim(); });
        if (clearHdr.checked || Object.keys(parsedHeaders).length) payload.headers = parsedHeaders;
        if (c) payload.revision = c.revision;
        const path = c ? `/connections/${encodeURIComponent(c.id)}` : '/connections';
        await checkedSave(path, c ? 'PUT' : 'POST', payload, save, async () => { if (await load()) { key.value = ''; hdrs.value = ''; form.remove(); } });
      });
      actions.append(save, cancel); form.appendChild(actions); p.prepend(form); name.focus();
    }
    async function action(c, kind, button) {
      const g = generation; if (button.disabled || busy) return;
      setActionRunning(button, true);
      try {
        if (kind === 'infer' && await confirmWarnings([], button, true, ['固定文を送信します。利用量と費用が発生します。']) === null) return;
        if (!alive(g)) return;
        setStatus(`${words(kind)} 実行中…`);
        const res = await request('POST', `/connections/${encodeURIComponent(c.id)}/${kind}`, kind === 'infer' ? { model: c.model, capabilities: [] } : {});
        if (!alive(g)) return;
        if ((!res.ok || res.data?.ok === false) && kind !== 'models') {
          setStatus(err(res, `${words(kind)}に失敗しました。宛先・認証・許可する操作を確認してください。`), true); return;
        }
        const result = res.data || {};
        if (kind === 'models') {
          ui.panels.connections.querySelectorAll('.llm-model-result').forEach((node) => node.remove());
          const models = result.models || result.data?.models || [];
          const box = element(doc, 'div', null, 'llm-model-result'); box.appendChild(element(doc, 'h4', `モデル一覧: ${models.length} 件`));
          const names = models.map((x) => typeof x === 'string' ? x : x.id || x.name).filter(Boolean);
          const manual = field(doc, box, 'モデル名（一覧が空・取得失敗・未対応でも入力できます）', c.model || '', 'text', { list: `llm-models-${c.id}` });
          const datalist = element(doc, 'datalist'); datalist.id = `llm-models-${c.id}`; names.forEach((name) => datalist.appendChild(element(doc, 'option')).value = name); box.appendChild(datalist);
          const saveModel = element(doc, 'button', '接続のモデルを保存', 'history-btn'); saveModel.type = 'button'; saveModel.addEventListener('click', () => checkedSave(`/connections/${encodeURIComponent(c.id)}`, 'PUT', { model: manual.value, revision: currentConnection(c).revision }, saveModel, load)); if (!c.readonly) box.appendChild(saveModel); else box.appendChild(element(doc, 'p', 'モデルの変更は環境変数または設定ファイルで行ってください。', 'ui-note'));
          box.appendChild(element(doc, 'p', names.length && c.model && !names.includes(c.model) ? '保存済みモデルは一覧にありません。警告のみで、自動変更しません。' : 'モデル一覧は候補表示です。選択して保存するまで設定は変わりません。', 'ui-note'));
          const caps = element(doc, 'details'); caps.appendChild(element(doc, 'summary', '7 能力を記録'));
          const entries = {};
          CAPABILITIES.forEach(([key, label, numeric]) => {
            const old = c.cache?.capabilities?.[manual.value]?.[key];
            const wrap = element(doc, 'div', null, 'llm-capability-row'); wrap.appendChild(element(doc, 'span', label));
            entries[key] = { state: selectField(doc, wrap, '判定', old?.state || 'unknown', numeric ? [['unknown','未確認'],['supported','対応']] : [['unknown','未確認'],['supported','対応'],['unsupported','非対応']]) };
            if (numeric) entries[key].value = field(doc, wrap, 'token 数', old?.value ?? '', 'number', { min: 1, step: 1 });
            entries[key].note = element(doc, 'span', '', 'ui-note'); wrap.appendChild(entries[key].note);
            caps.appendChild(wrap);
          });
          const updateCapabilities = () => {
            const recorded = currentConnection(c).cache?.capabilities?.[manual.value.trim()] || {};
            Object.entries(entries).forEach(([key, x]) => {
              const value = recorded[key];
              x.state.value = value?.state || 'unknown';
              if (x.value) x.value.value = value?.value ?? '';
              x.note.textContent = `根拠: ${words(value?.source, '未記録')} · 日時: ${value?.updated_at || '—'}`;
            });
          };
          manual.addEventListener('input', updateCapabilities);
          manual.addEventListener('change', updateCapabilities); updateCapabilities();
          const saveCaps = element(doc, 'button', '能力を保存', 'history-btn'); saveCaps.type = 'button'; saveCaps.addEventListener('click', async () => {
            if (saveCaps.disabled || busy) return;
            const at = generation; setActionRunning(saveCaps, true);
            try {
              const values = {}; Object.entries(entries).forEach(([key, x]) => { values[key] = { state: x.state.value }; if (x.value && x.state.value === 'supported') values[key].value = x.value.value === '' ? null : Number(x.value.value); });
              const saved = await request('POST', `/connections/${encodeURIComponent(c.id)}/capabilities`, { revision: currentConnection(c).revision || 0, model: manual.value, capabilities: values });
              if (!alive(at)) return;
              if (!saved.ok) setStatus(err(saved, '能力を保存できません'), true); else { setStatus('能力を保存しました'); await load(); }
            } catch (_) {
              if (alive(at)) setStatus('能力を保存できません。サーバーとの接続を確認してください。', true);
            } finally { setActionRunning(saveCaps, false); }
          }); caps.appendChild(saveCaps); box.appendChild(caps);
          ui.panels.connections.prepend(box);
          if (busy) lockForSave();
        }
        await load({ connectionsOnly: true, quiet: true });
        if (!alive(g)) return;
        if (!res.ok || result.ok === false) setStatus('一覧を取得できませんでした。宛先・認証・許可する操作を確認するか、モデル名を手入力してください。', true);
        else setStatus(`${words(kind)} 完了: ${words(result.status, '成功')}${result.latency_ms == null ? '' : ` · ${result.latency_ms} ms`}`);
      } catch (_) { if (alive(g)) setStatus('サーバーに接続できません。serve の状態を確認して再実行してください。', true); }
      finally { setActionRunning(button, false); }
    }
    function currentConnection(c) {
      return (data?.connections || []).find((item) => item.id === c.id && item.source === c.source) || c;
    }
    function duplicateConnection(c) {
      const form = element(doc, 'form', null, 'llm-connection-editor');
      form.addEventListener('submit', (event) => event.preventDefault());
      form.appendChild(element(doc, 'h4', `接続を複製: ${c.name || c.id}`));
      const id = field(doc, form, '複製後の ID', '', 'text');
      const name = field(doc, form, '複製後の名前', `${c.name || c.id} の複製`, 'text');
      const copy = checkbox(doc, form, '保存済み API キーと追加ヘッダの秘密値も複製する', false);
      const save = element(doc, 'button', '複製を保存', 'history-btn primary'); save.type = 'button';
      save.addEventListener('click', () => checkedSave(`/connections/${encodeURIComponent(c.id)}/duplicate`, 'POST',
        { id: id.value.trim(), name: name.value, copy_secret: copy.checked }, save,
        async () => { if (await load()) form.remove(); }));
      const cancel = element(doc, 'button', '閉じる', 'history-btn'); cancel.type = 'button'; cancel.addEventListener('click', () => form.remove());
      form.append(save, cancel); ui.panels.connections.prepend(form); id.focus();
    }
    async function destructive(c, path, method, payload, button, label) {
      await checkedSave(path, method, payload, button, load, true);
    }
    function deleteConnection(c, b) { return destructive(c, `/connections/${encodeURIComponent(c.id)}`, 'DELETE', { revision: c.revision }, b, '削除'); }
    function secretDelete(c, b) { return destructive(c, `/connections/${encodeURIComponent(c.id)}/secret`, 'DELETE', { revision: c.revision }, b, '秘密を削除'); }
    function cleanupUnreadable(c, b) { return c.id ? destructive(c, `/connections/${encodeURIComponent(c.id)}`, 'DELETE', { revision: 0 }, b, '読めない接続を削除') : destructive(c, '/unreadable', 'DELETE', {}, b, '読めない接続を整理'); }

    function renderRoles() {
      const panel = ui.panels.roles; panel.replaceChildren(); const roles = data?.roles_config || {};
      const table = element(doc, 'table', null, 'ui-data-table'); const head = element(doc, 'tr'); ['役割', '実効接続 / 出所', 'モデル', '状態', 'temperature', '最大出力', 'Reasoning effort', '予備接続'].forEach((x) => head.appendChild(element(doc, 'th', x))); table.appendChild(head);
      const writable = (data?.connections || []).filter((c) => c.active && !c.unreadable);
      const controls = {};
      ROLES.forEach(([role, label]) => {
        const effective = (data?.roles || []).find((x) => x.role === role) || {};
        const tr = element(doc, 'tr'); tr.appendChild(element(doc, 'th', label));
        const assigned = roles.role_connections?.[role] || '';
        const choices = [['','既定の接続'], ...writable.map((c) => [c.id, `${c.name || c.id} (${c.source})`])];
        // 不明・無効な参照も、利用者が変更するまで保存値として保持する。
        if (assigned && !writable.some((c) => c.id === assigned)) choices.push([assigned, `${assigned}（参照できない接続・保持中）`]);
        const td = element(doc, 'td'); const conn = selectField(doc, td, '', assigned, choices); conn.setAttribute('aria-label', `${label} の接続`); td.querySelector('label')?.classList.add('llm-inline-field');
        td.appendChild(element(doc, 'span', `実効: ${effective.connection_id || 'default'} (${words(effective.sources?.connection || effective.source)})`, 'ui-note'));
        const fixed = fixedSource(effective.sources?.connection || effective.source);
        if (fixed) { conn.disabled = true; td.appendChild(element(doc, 'span', '環境変数または YAML で固定されています', 'ui-note')); }
        tr.appendChild(td);
        const m = element(doc, 'td'); const modelInput = field(doc, m, '', roles.models?.[role] || '', 'text'); modelInput.setAttribute('aria-label', `${label} のモデル`);
        m.appendChild(element(doc, 'span', `実効モデル: ${effective.model || '未設定'} (${words(effective.sources?.model)})`, 'ui-note'));
        function lock(input, source, parent) {
          if (!fixedSource(source)) return;
          input.disabled = true; parent.appendChild(element(doc, 'span', `${words(source)}で固定されています。変更は管理元で行ってください。`, 'ui-note'));
        }
        lock(modelInput, effective.sources?.model, m);
        if (effective.error) td.appendChild(element(doc, 'p', `参照エラー: ${effective.error}。接続の割り当てを確認してください。`, 'ui-status error'));
        controls[role] = { connection: conn, model: modelInput }; tr.appendChild(m);
        const disabled = element(doc, 'td'); controls[role].disabled = checkbox(doc, disabled, `${label} を無効`, (roles.disabled_roles || []).includes(role)); tr.appendChild(disabled);
        const params = roles.params?.[role] || {};
        const temp = element(doc, 'td'); controls[role].temp = field(doc, temp, `${label} の temperature`, params.temperature ?? '', 'number', { min: 0, max: 2, step: 'any' }); tr.appendChild(temp);
        const max = element(doc, 'td'); controls[role].max = field(doc, max, `${label} の最大出力`, params.max_output ?? '', 'number', { min: 1, step: 1 }); tr.appendChild(max);
        const reasoning = element(doc, 'td'); controls[role].reasoning = selectField(doc, reasoning, `${label} の Reasoning effort`, params.reasoning_effort || '', [['','未指定'],['low','low'],['medium','medium'],['high','high']]); tr.appendChild(reasoning);
        const fb = element(doc, 'td');
        controls[role].fallbackOverride = checkbox(doc, fb, `${label} の予備接続を個別指定`, Object.prototype.hasOwnProperty.call(roles.role_fallbacks || {}, role));
        controls[role].fallback = field(doc, fb, `${label} の予備接続`, (roles.role_fallbacks?.[role] || []).join(', '), 'text', { placeholder: '接続 ID, 接続 ID' });
        const updateFallback = () => { controls[role].fallback.disabled = !controls[role].fallbackOverride.checked; };
        controls[role].fallbackOverride.addEventListener('change', updateFallback); updateFallback(); tr.appendChild(fb);
        lock(controls[role].disabled, effective.sources?.disabled, disabled);
        [[controls[role].temp, 'temperature', temp], [controls[role].max, 'max_output', max],
          [controls[role].reasoning, 'reasoning_effort', reasoning]].forEach(([input, key, cell]) => {
          lock(input, effective.param_sources?.[key], cell);
          if (effective.params?.[key] != null) cell.appendChild(element(doc, 'span', `実効: ${effective.params[key]} (${words(effective.param_sources?.[key])})`, 'ui-note'));
        });
        panel.appendChild(table); table.appendChild(tr);
      });
      const save = element(doc, 'button', '役割を保存', 'history-btn primary'); save.type = 'button'; save.addEventListener('click', async () => {
        const payload = { revision: roles.revision, role_connections: {}, models: {}, disabled_roles: [], params: {}, role_fallbacks: {} };
        Object.entries(controls).forEach(([role, x]) => { if (x.connection.value) payload.role_connections[role] = x.connection.value; if (x.model.value.trim()) payload.models[role] = x.model.value.trim(); if (x.disabled.checked) payload.disabled_roles.push(role); const p = {}; if (x.temp.value !== '') p.temperature = Number(x.temp.value); if (x.max.value !== '') p.max_output = Number(x.max.value); if (x.reasoning.value) p.reasoning_effort = x.reasoning.value; if (Object.keys(p).length) payload.params[role] = p; if (x.fallbackOverride.checked) payload.role_fallbacks[role] = x.fallback.value.split(',').map((v) => v.trim()).filter(Boolean); });
        await checkedSave('/roles', 'POST', payload, save, load);
      }); panel.appendChild(save);
      panel.appendChild(element(doc, 'p', '出所と実効値は API の roles 表に記録されています。環境変数・YAML の固定値は接続選択欄に変更として保存できません。', 'ui-note'));
      panel.appendChild(element(doc, 'p', '予備接続の「個別指定」を外すと全体の予備接続を継承します。個別指定を選んで空欄にすると、その役割は予備へ切り替えません。参照できない接続の割り当ては、明示的に変更するまで保持します。', 'ui-note'));
    }
    function renderLimits() {
      const p = ui.panels.limits; p.replaceChildren(); const limits = data?.limits || {}; const budget = limits.budget || {};
      const token = field(doc, p, '検査全体の token 上限（空欄で上限なし）', budget.tokens ?? '', 'number', { min: 1, step: 1 });
      const cost = field(doc, p, '検査全体の費用上限 USD（単価未入力の接続がある場合、検査が始まりません）', budget.cost_usd ?? '', 'number', { min: 0, step: 'any' });

      p.appendChild(element(doc, 'p', '件数は実測、token と費用は実測と見積りで管理します（1 プロセス内）。', 'ui-note'));
      const save = element(doc, 'button', '上限を保存', 'history-btn primary'); save.type = 'button'; save.addEventListener('click', async () => {
        const value = {}; if (token.value !== '') value.tokens = Number(token.value); if (cost.value !== '') value.cost_usd = Number(cost.value);
        await checkedSave('/limits', 'POST', { revision: limits.revision, budget: Object.keys(value).length ? value : null }, save, load);
      }); p.appendChild(save);
      const costWarn = element(doc, 'p', '', 'ui-status error'); costWarn.hidden = true;
      const verifyPrice = () => { const missing = (data?.connections || []).some((c) => c.active && (!c.price || c.price.input == null || c.price.output == null)); costWarn.hidden = !(cost.value !== '' && missing); costWarn.textContent = '単価が未入力の有効接続があります。費用上限を設定すると検査が始まらない場合があります。'; };
      cost.addEventListener('input', verifyPrice); verifyPrice(); p.appendChild(costWarn);
      const roles = data?.roles_config || {};
      const fallback = field(doc, p, '全体の予備接続順（ID をカンマ区切り）', (roles.fallback_connections || []).join(', '), 'text');
      const exhausted = selectField(doc, p, '上限到達時', roles.on_llm_exhausted || '', [['','既定の動作を継承'],['continue','続行'],['pause','一時停止'],['stop','停止']]);
      const saveSwitch = element(doc, 'button', '切り替えを保存', 'history-btn primary'); saveSwitch.type = 'button';
      saveSwitch.addEventListener('click', () => checkedSave('/roles', 'POST', { revision: roles.revision,
        fallback_connections: fallback.value.split(',').map((v) => v.trim()).filter(Boolean), on_llm_exhausted: exhausted.value || null }, saveSwitch, load));
      p.appendChild(saveSwitch);
      const refresh = element(doc, 'button', '再読み込み', 'history-btn'); refresh.type = 'button'; refresh.addEventListener('click', load); p.appendChild(refresh);
    }
    async function load(settings = {}) {
      if (gone) return; const g = generation, requestId = ++loadSerial; if (!settings.quiet) setStatus('LLM 設定を読み込み中…');
      const res = await request('GET', '', null); if (!alive(g) || requestId !== loadSerial) return;
      if (!res.ok) { setStatus(err(res, 'LLM 設定を読み込めません'), true); return false; }
      data = res.data || {}; renderConnections(); if (!settings.connectionsOnly) { renderRoles(); renderLimits(); } if (busy) lockForSave(); if (!settings.quiet) setStatus('LLM 設定を読み込みました'); return true;
    }
    ui.root.appendChild(element(doc, 'p', 'API キーと追加ヘッダの秘密値は読み戻さず、入力欄は常に空です。保存済みの秘密は空欄の保存で維持されます。', 'ui-note'));
    options.container.appendChild(ui.root); load();
    return { destroy: cleanup, reload: load, root: ui.root };
  }

  const doc = global.document;
  global.VulixLLMSettingsModule = { create };
})(typeof window !== 'undefined' ? window : globalThis);
