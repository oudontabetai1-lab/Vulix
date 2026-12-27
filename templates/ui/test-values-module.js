/* test-values-module.js — Settings > 正常入力値 (Manager) UI module for Vulix /app shell.
 * Python の schema / resolver / API (/api/v1/settings/test-values) を唯一の正本とし、
 * JS 側へ一致・生成規則や秘密実値を持たない。全ての文字列は DOM textContent で描画する。 */
(function (global) {
  'use strict';

  const BASE = '/api/v1/settings/test-values';
  const MAX_IMPORT_BYTES = 1024 * 1024;
  const MODES = [['exact', '完全一致'], ['partial', '部分一致'], ['regex', '正規表現']];
  const CARRIERS = [['', '（指定なし）'], ['form', 'form'], ['query', 'query'], ['json', 'json'], ['path', 'path']];
  const JSON_TYPES = [
    ['', '（指定なし）'], ['string', 'string'], ['integer', 'integer'], ['number', 'number'],
    ['boolean', 'boolean'], ['object', 'object'], ['array', 'array'], ['null', 'null'],
  ];
  const PURPOSES = [['baseline', 'Baseline（非検査欄・中立）'], ['crawl', 'Crawl（巡回・API 仕様）']];
  const GENERATORS = [
    ['fixed', '固定値 (fixed)'],
    ['sequence', '連番 (sequence)'],
    ['uuid', 'UUID (uuid)'],
    ['random', 'ランダム (random)'],
    ['datetime', '日時 (datetime)'],
    ['boundary_min', '最小境界 (boundary_min)'],
    ['boundary_max', '最大境界 (boundary_max)'],
    ['env', '環境変数参照 (env: WSCAN_TV_*)'],
  ];

  function deepClone(value) {
    return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
  }

  function el(doc, tag, text, cls) {
    const node = doc.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function formatDisplayValue(value) {
    if (value === undefined || value === null) return '';
    if (typeof value === 'string') return value;
    try { return JSON.stringify(value); } catch (_) { return String(value); }
  }

  function parseTypedDefault(rawText, standardValue) {
    if (typeof standardValue === 'string') return { ok: true, value: String(rawText) };
    if (typeof standardValue === 'boolean') {
      const low = String(rawText).trim().toLowerCase();
      if (low === 'true') return { ok: true, value: true };
      if (low === 'false') return { ok: true, value: false };
      return { ok: false, error: '真偽値は true または false を指定してください。' };
    }
    if (typeof standardValue === 'number') {
      const trimmed = String(rawText).trim();
      if (!trimmed) return { ok: false, error: '数値を入力してください。' };
      const num = Number(trimmed);
      if (!Number.isFinite(num)) return { ok: false, error: '有限な数値を入力してください。' };
      if (Number.isInteger(standardValue) && !Number.isInteger(num)) {
        return { ok: false, error: '整数を指定してください。' };
      }
      return { ok: true, value: num };
    }
    try {
      const parsed = JSON.parse(String(rawText));
      if (Array.isArray(standardValue) && !Array.isArray(parsed)) {
        return { ok: false, error: '配列 JSON（例: ["test"]）を指定してください。' };
      }
      if (!Array.isArray(standardValue) && standardValue && typeof standardValue === 'object'
          && (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))) {
        return { ok: false, error: 'オブジェクト JSON（例: {}）を指定してください。' };
      }
      return { ok: true, value: parsed };
    } catch (_) {
      return { ok: false, error: '有効な JSON 形式で入力してください。' };
    }
  }

  function computeSymbolicDiffLines(before, after) {
    const lines = [];
    const b = before || {};
    const a = after || {};
    if ((b.active_profile || '') !== (a.active_profile || '')) {
      lines.push(`有効プロファイル: ${b.active_profile || '（なし）'} → ${a.active_profile || '（なし）'}`);
    }
    const bDefs = b.defaults || {};
    const aDefs = a.defaults || {};
    const defKeys = [...new Set([...Object.keys(bDefs), ...Object.keys(aDefs)])].sort();
    defKeys.forEach((k) => {
      if (JSON.stringify(bDefs[k]) !== JSON.stringify(aDefs[k])) {
        if (!(k in bDefs)) lines.push(`既定値 追加: ${k} = ${formatDisplayValue(aDefs[k])}`);
        else if (!(k in aDefs)) lines.push(`既定値 削除（標準へ戻す）: ${k}`);
        else lines.push(`既定値 変更: ${k}: ${formatDisplayValue(bDefs[k])} → ${formatDisplayValue(aDefs[k])}`);
      }
    });
    const bRules = Array.isArray(b.rules) ? b.rules : [];
    const aRules = Array.isArray(a.rules) ? a.rules : [];
    const bMap = new Map(bRules.map((r) => [r.id, r]));
    const aMap = new Map(aRules.map((r) => [r.id, r]));
    aRules.forEach((r) => {
      if (!bMap.has(r.id)) lines.push(`全体規則 追加: ${r.id}${r.name ? ` (${r.name})` : ''}`);
      else if (JSON.stringify(bMap.get(r.id)) !== JSON.stringify(r)) {
        lines.push(`全体規則 変更: ${r.id}${r.name ? ` (${r.name})` : ''}`);
      }
    });
    bRules.forEach((r) => {
      if (!aMap.has(r.id)) lines.push(`全体規則 削除: ${r.id}`);
    });
    const bOrder = bRules.map((r) => r.id).filter((id) => aMap.has(id));
    const aOrder = aRules.map((r) => r.id).filter((id) => bMap.has(id));
    if (JSON.stringify(bOrder) !== JSON.stringify(aOrder)) {
      lines.push(`全体規則 順序変更: ${bOrder.join(' → ')} ⇒ ${aOrder.join(' → ')}`);
    }
    const bProfs = Array.isArray(b.profiles) ? b.profiles : [];
    const aProfs = Array.isArray(a.profiles) ? a.profiles : [];
    const bPMap = new Map(bProfs.map((p) => [p.id, p]));
    const aPMap = new Map(aProfs.map((p) => [p.id, p]));
    aProfs.forEach((p) => {
      if (!bPMap.has(p.id)) lines.push(`プロファイル 追加: ${p.id} (${p.name})`);
      else if (JSON.stringify(bPMap.get(p.id)) !== JSON.stringify(p)) {
        lines.push(`プロファイル 変更: ${p.id} (${p.name})`);
      }
    });
    bProfs.forEach((p) => {
      if (!aPMap.has(p.id)) lines.push(`プロファイル 削除: ${p.id} (${p.name})`);
    });
    return lines;
  }

  function ruleSummaryText(rule) {
    const m = rule.match || {};
    const parts = [];
    ['field', 'url', 'operation'].forEach((k) => {
      if (m[k] && m[k].value !== undefined) parts.push(`${k}(${m[k].mode})=${m[k].value}`);
    });
    ['method', 'carrier', 'type', 'json_type'].forEach((k) => {
      if (m[k]) parts.push(`${k}=${m[k]}`);
    });
    const val = rule.value || {};
    let genText = val.generator || 'fixed';
    if (val.generator === 'fixed') genText = `fixed: ${formatDisplayValue(val.value)}`;
    else if (val.generator === 'env') genText = `env: ${val.name || ''}`;
    else if (val.generator === 'sequence') genText = `sequence(start=${val.start ?? 1}, step=${val.step ?? 1})`;
    else if (val.generator === 'random') genText = `random(len=${val.length ?? 16})`;
    else if (val.generator === 'datetime') genText = `datetime(offset=${val.offset_seconds ?? 0}s)`;
    return `条件: ${parts.length ? parts.join(', ') : 'すべて'} / 値: ${genText}`;
  }

  function create(options) {
    const doc = options.document || global.document;
    const api = options.api.createScope();
    const container = options.container;

    let gone = false;
    let generation = 0;
    let loadSerial = 0;
    let busy = false;
    let dirty = false;
    let serverData = null; // last GET/PUT/reset/import response {config, builtins, ...}
    let draft = null;      // editable copy of config
    let builtins = [];
    let selectedScope = 'global'; // 'global' or profile id
    let editingRuleIndex = null;
    let pendingImport = null; // { config, diffLines, changed }

    const alive = (g) => !gone && g === generation;

    const root = el(doc, 'section', null, 'ui-card llm-settings-card');
    root.id = 'testValuesCard';
    root.appendChild(el(doc, 'h3', '正常入力値の管理', 'ui-card-title'));
    root.appendChild(el(
      doc, 'p',
      '非検査欄・巡回・API 仕様に使う正常入力値の既定値・規則・プロファイルを管理します。'
      + '環境変数参照は WSCAN_TV_ で始まる変数名のみ保持し、実値は表示・書き出ししません。',
      'ui-note',
    ));

    const status = el(doc, 'p', '読み込み中…', 'ui-status');
    status.id = 'tvStatus';
    status.setAttribute('aria-live', 'polite');
    root.appendChild(status);

    const metaRow = el(doc, 'div', null, 'ui-actions');
    const revBadge = el(doc, 'span', 'revision: -', 'ui-note');
    revBadge.id = 'tvRevisionBadge';
    const dirtyBadge = el(doc, 'span', '', 'ui-note');
    dirtyBadge.id = 'tvDirtyBadge';
    const saveBtn = el(doc, 'button', '変更を保存', 'history-btn');
    saveBtn.type = 'button';
    saveBtn.id = 'tvSaveBtn';
    const reloadBtn = el(doc, 'button', '再読み込み', 'history-btn');
    reloadBtn.type = 'button';
    reloadBtn.id = 'tvReloadBtn';
    metaRow.append(revBadge, dirtyBadge, saveBtn, reloadBtn);
    root.appendChild(metaRow);

    const conflictBar = el(doc, 'div', null, 'ui-card');
    conflictBar.id = 'tvConflictBar';
    conflictBar.hidden = true;
    conflictBar.setAttribute('role', 'alert');
    root.appendChild(conflictBar);

    // Tabs: 既定値 / 規則 / プロファイル / 試し引き / 入出力
    const tabs = el(doc, 'div', null, 'llm-settings-tabs');
    tabs.setAttribute('role', 'tablist');
    tabs.setAttribute('aria-label', '正常入力値設定');
    const tabDefs = [
      ['defaults', '既定値'],
      ['rules', '規則'],
      ['profiles', 'プロファイル'],
      ['preview', '試し引き'],
      ['transfer', '書き出し・読み込み'],
    ];
    const panels = {};
    const tabButtons = [];

    function activateTab(idx, focus) {
      tabButtons.forEach((btn, i) => {
        btn.setAttribute('aria-selected', String(i === idx));
        btn.tabIndex = i === idx ? 0 : -1;
        panels[btn.dataset.panel].hidden = i !== idx;
      });
      if (focus) tabButtons[idx].focus();
    }

    tabDefs.forEach(([id, label], idx) => {
      const btn = el(doc, 'button', label, 'history-btn');
      btn.type = 'button';
      btn.id = `tv-tab-${id}`;
      btn.dataset.panel = id;
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-controls', `tv-panel-${id}`);
      const panel = el(doc, 'div', null, 'llm-settings-panel');
      panel.id = `tv-panel-${id}`;
      panel.dataset.panel = id;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', btn.id);
      btn.addEventListener('click', () => activateTab(idx, false));
      btn.addEventListener('keydown', (ev) => {
        const next = {
          ArrowRight: (idx + 1) % tabDefs.length,
          ArrowLeft: (idx + tabDefs.length - 1) % tabDefs.length,
          Home: 0,
          End: tabDefs.length - 1,
        }[ev.key];
        if (next !== undefined) {
          ev.preventDefault();
          activateTab(next, true);
        }
      });
      tabButtons.push(btn);
      tabs.appendChild(btn);
      panels[id] = panel;
      root.appendChild(panel);
    });
    root.insertBefore(tabs, panels.defaults);
    activateTab(0, false);

    function setStatus(text, isError) {
      if (gone) return;
      status.textContent = text;
      status.className = isError ? 'ui-status error' : 'ui-status';
      status.setAttribute('role', isError ? 'alert' : 'status');
    }

    function updateBadges() {
      if (!draft) return;
      revBadge.textContent = `revision: ${draft.revision ?? 0}`;
      dirtyBadge.textContent = dirty ? '未保存の変更があります' : '保存済み';
    }

    function markDirty() {
      dirty = true;
      updateBadges();
    }

    function apiError(res, fallback) {
      if (res?.status === 409) {
        return '別の操作で設定が更新されました（409 競合）。入力中の変更は保持しています。再読み込みして確認してください。';
      }
      if (res?.kind === 'unauthorized' || res?.status === 401) {
        return '操作用の認証が切れました（401）。再認証してください。';
      }
      if (res?.kind === 'network_error') {
        return 'サーバーに接続できません。serve の状態を確認してください。';
      }
      const raw = res?.data?.error || res?.errorMessage || fallback;
      if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function') {
        return global.VulixSummaryReader.redactErrorText(String(raw));
      }
      return String(raw);
    }

    function currentTargetLayer() {
      if (!draft) return null;
      if (selectedScope === 'global') return draft;
      const prof = (draft.profiles || []).find((p) => p.id === selectedScope);
      if (!prof) {
        selectedScope = 'global';
        return draft;
      }
      return prof;
    }

    function buildScopeSelector(idPrefix) {
      const wrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      wrap.appendChild(el(doc, 'span', '編集対象', 'ui-form-label'));
      const sel = el(doc, 'select', null, 'ui-input');
      sel.id = `${idPrefix}ScopeSelect`;
      const gOpt = el(doc, 'option', '全体（既定・全体規則）');
      gOpt.value = 'global';
      sel.appendChild(gOpt);
      (draft?.profiles || []).forEach((p) => {
        const opt = el(doc, 'option', `プロファイル: ${p.name} (${p.id})`);
        opt.value = p.id;
        sel.appendChild(opt);
      });
      sel.value = selectedScope;
      sel.addEventListener('change', () => {
        selectedScope = sel.value;
        editingRuleIndex = null;
        renderDefaults();
        renderRules();
      });
      wrap.appendChild(sel);
      return wrap;
    }

    // ─── Defaults panel ───────────────────────────────────
    function renderDefaults() {
      const panel = panels.defaults;
      panel.replaceChildren();
      if (!draft) return;

      const controls = el(doc, 'div', null, 'ui-actions');
      controls.appendChild(buildScopeSelector('tvDefaults'));

      const searchWrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      searchWrap.appendChild(el(doc, 'span', '検索（ID・値・用途・理由）', 'ui-form-label'));
      const searchInput = el(doc, 'input', null, 'ui-input');
      searchInput.type = 'search';
      searchInput.id = 'tvDefaultSearch';
      searchInput.placeholder = 'email / Control / fallback...';
      searchWrap.appendChild(searchInput);
      controls.appendChild(searchWrap);

      const resetAllBtn = el(doc, 'button', 'すべての既定値を標準に戻す', 'history-btn');
      resetAllBtn.type = 'button';
      resetAllBtn.id = 'tvResetAllDefaultsBtn';
      resetAllBtn.addEventListener('click', () => resetDefaults(null, resetAllBtn));
      controls.appendChild(resetAllBtn);
      panel.appendChild(controls);

      const layer = currentTargetLayer();
      const layerDefaults = layer.defaults || (layer.defaults = {});

      const table = el(doc, 'table');
      table.id = 'tvDefaultsTable';
      const thead = el(doc, 'thead');
      const hr = el(doc, 'tr');
      ['項目 ID', '用途', '標準値', '現在値', '差分', '操作 / 理由'].forEach((h) => hr.appendChild(el(doc, 'th', h)));
      thead.appendChild(hr);
      table.appendChild(thead);
      const tbody = el(doc, 'tbody');
      table.appendChild(tbody);
      panel.appendChild(table);

      function renderRows() {
        const needle = searchInput.value.trim().toLocaleLowerCase();
        tbody.replaceChildren();
        builtins.forEach((item) => {
          const isOverridden = Object.prototype.hasOwnProperty.call(layerDefaults, item.id);
          const effectiveVal = isOverridden
            ? layerDefaults[item.id]
            : (selectedScope !== 'global' && Object.prototype.hasOwnProperty.call(draft.defaults || {}, item.id)
              ? draft.defaults[item.id]
              : item.standard);
          const searchable = [
            item.id, item.purpose || '', formatDisplayValue(item.standard),
            formatDisplayValue(effectiveVal), item.reason || '',
          ].join(' ').toLocaleLowerCase();
          if (needle && !searchable.includes(needle)) return;

          const tr = el(doc, 'tr');
          tr.dataset.builtinId = item.id;
          tr.appendChild(el(doc, 'td', item.id));
          tr.appendChild(el(doc, 'td', item.purpose || 'Baseline'));
          tr.appendChild(el(doc, 'td', formatDisplayValue(item.standard)));

          const tdVal = el(doc, 'td');
          if (item.editable) {
            const inp = el(doc, 'input', null, 'ui-input');
            inp.type = 'text';
            inp.maxLength = 4096;
            inp.dataset.defaultKey = item.id;
            inp.setAttribute('aria-label', `${item.id} の値`);
            inp.value = formatDisplayValue(effectiveVal);
            const errNote = el(doc, 'span', '', 'ui-status error');
            errNote.hidden = true;
            inp.addEventListener('change', () => {
              const parsed = parseTypedDefault(inp.value, item.standard);
              if (!parsed.ok) {
                errNote.textContent = parsed.error;
                errNote.hidden = false;
                return;
              }
              errNote.hidden = true;
              if (JSON.stringify(parsed.value) === JSON.stringify(item.standard) && selectedScope === 'global') {
                delete layerDefaults[item.id];
              } else {
                layerDefaults[item.id] = parsed.value;
              }
              markDirty();
              // blur 連鎖中に同期 replaceChildren で DOM 除去競合を起こさないよう次マイクロタスクで再描画する。
              Promise.resolve().then(() => { if (!gone) renderRows(); });
            });
            tdVal.append(inp, errNote);
          } else {
            const ro = el(doc, 'span', formatDisplayValue(item.value));
            ro.dataset.readonlyValue = item.id;
            tdVal.appendChild(ro);
          }
          tr.appendChild(tdVal);

          const diffLabel = isOverridden
            ? '変更あり'
            : (selectedScope !== 'global' && Object.prototype.hasOwnProperty.call(draft.defaults || {}, item.id)
              ? '全体から継承'
              : '標準');
          tr.appendChild(el(doc, 'td', diffLabel));

          const tdAction = el(doc, 'td');
          if (!item.editable) {
            tdAction.appendChild(el(doc, 'span', `変更不可: ${item.reason || '組み込み判定値'}`, 'ui-note'));
          } else if (isOverridden) {
            const resetBtn = el(doc, 'button', '標準に戻す', 'history-btn');
            resetBtn.type = 'button';
            resetBtn.dataset.resetKind = item.id;
            resetBtn.addEventListener('click', () => {
              if (selectedScope === 'global' && !dirty) {
                resetDefaults(item.id, resetBtn);
              } else {
                delete layerDefaults[item.id];
                markDirty();
                renderRows();
              }
            });
            tdAction.appendChild(resetBtn);
          } else {
            tdAction.appendChild(el(doc, 'span', '—', 'ui-note'));
          }
          tr.appendChild(tdAction);
          tbody.appendChild(tr);
        });
      }

      searchInput.addEventListener('input', renderRows);
      renderRows();
    }

    async function resetDefaults(kind, triggerBtn) {
      if (busy || !draft) return;
      if (selectedScope !== 'global') {
        const layer = currentTargetLayer();
        if (kind === null) layer.defaults = {};
        else delete (layer.defaults || {})[kind];
        markDirty();
        renderDefaults();
        setStatus('プロファイルの既定値を戻しました。「変更を保存」で確定してください。', false);
        return;
      }
      busy = true;
      const g = generation;
      if (triggerBtn) triggerBtn.disabled = true;
      setStatus('既定値を戻しています…', false);
      try {
        const payload = kind === null
          ? { revision: draft.revision }
          : { revision: draft.revision, kind };
        const res = await api.post(`${BASE}/reset`, payload);
        if (!alive(g)) return;
        if (!res.ok) {
          if (res.status === 409) showConflictBar();
          setStatus(apiError(res, '既定値のリセットに失敗しました。'), true);
          return;
        }
        applyServerData(res.data);
        setStatus(kind === null
          ? 'すべての既定値を標準に戻しました（規則とプロファイルは保持しています）。'
          : `${kind} を標準値に戻しました。`, false);
      } catch (_) {
        if (alive(g)) setStatus('サーバーに接続できません。', true);
      } finally {
        busy = false;
        if (alive(g) && triggerBtn) triggerBtn.disabled = false;
      }
    }

    // ─── Rules panel ──────────────────────────────────────
    function renderRules() {
      const panel = panels.rules;
      panel.replaceChildren();
      if (!draft) return;

      const bar = el(doc, 'div', null, 'ui-actions');
      bar.appendChild(buildScopeSelector('tvRules'));
      const addBtn = el(doc, 'button', '規則を追加', 'history-btn');
      addBtn.type = 'button';
      addBtn.id = 'tvAddRuleBtn';
      addBtn.addEventListener('click', () => {
        editingRuleIndex = -1;
        renderRules();
      });
      bar.appendChild(addBtn);
      panel.appendChild(bar);

      const layer = currentTargetLayer();
      const rulesList = layer.rules || (layer.rules = []);

      if (editingRuleIndex !== null) {
        const existing = editingRuleIndex >= 0 ? rulesList[editingRuleIndex] : null;
        panel.appendChild(buildRuleEditor(existing, (savedRule) => {
          if (editingRuleIndex >= 0) rulesList[editingRuleIndex] = savedRule;
          else rulesList.push(savedRule);
          editingRuleIndex = null;
          markDirty();
          renderRules();
        }, () => {
          editingRuleIndex = null;
          renderRules();
        }));
      }

      const listEl = el(doc, 'div');
      listEl.id = 'tvRulesList';
      if (!rulesList.length) {
        listEl.appendChild(el(doc, 'p', '規則はまだありません。上の「規則を追加」から作成できます。', 'ui-note'));
      }
      rulesList.forEach((rule, index) => {
        const row = el(doc, 'article', null, 'llm-connection-row');
        row.dataset.ruleId = rule.id;
        row.appendChild(el(
          doc, 'h4',
          `#${index + 1} ${rule.id}${rule.name ? ` · ${rule.name}` : ''} [${rule.enabled !== false ? '有効' : '無効'}]`,
        ));
        row.appendChild(el(
          doc, 'p',
          `用途: ${rule.purpose || 'baseline'} · 上書き: ${rule.overwrite ? 'オン' : 'オフ'} · ${ruleSummaryText(rule)}`,
        ));
        const actions = el(doc, 'div', null, 'ui-actions');

        const toggleBtn = el(doc, 'button', rule.enabled !== false ? '無効にする' : '有効にする', 'history-btn');
        toggleBtn.type = 'button';
        toggleBtn.dataset.ruleAction = 'toggle';
        toggleBtn.addEventListener('click', () => {
          rule.enabled = rule.enabled === false;
          markDirty();
          renderRules();
        });

        const upBtn = el(doc, 'button', '上へ', 'history-btn');
        upBtn.type = 'button';
        upBtn.dataset.ruleAction = 'up';
        upBtn.disabled = index === 0;
        upBtn.addEventListener('click', () => {
          if (index <= 0) return;
          [rulesList[index - 1], rulesList[index]] = [rulesList[index], rulesList[index - 1]];
          markDirty();
          renderRules();
        });

        const downBtn = el(doc, 'button', '下へ', 'history-btn');
        downBtn.type = 'button';
        downBtn.dataset.ruleAction = 'down';
        downBtn.disabled = index === rulesList.length - 1;
        downBtn.addEventListener('click', () => {
          if (index >= rulesList.length - 1) return;
          [rulesList[index + 1], rulesList[index]] = [rulesList[index], rulesList[index + 1]];
          markDirty();
          renderRules();
        });

        const editBtn = el(doc, 'button', '編集', 'history-btn');
        editBtn.type = 'button';
        editBtn.dataset.ruleAction = 'edit';
        editBtn.addEventListener('click', () => {
          editingRuleIndex = index;
          renderRules();
        });

        const delBtn = el(doc, 'button', '削除', 'history-btn');
        delBtn.type = 'button';
        delBtn.dataset.ruleAction = 'delete';
        delBtn.addEventListener('click', () => {
          rulesList.splice(index, 1);
          if (editingRuleIndex === index) editingRuleIndex = null;
          markDirty();
          renderRules();
        });

        actions.append(toggleBtn, upBtn, downBtn, editBtn, delBtn);
        row.appendChild(actions);
        listEl.appendChild(row);
      });
      panel.appendChild(listEl);
    }

    function buildRuleEditor(existing, onSave, onCancel) {
      const form = el(doc, 'div', null, 'llm-connection-editor');
      form.id = 'tvRuleEditor';
      form.appendChild(el(doc, 'h4', existing ? `規則を編集: ${existing.id}` : '新しい規則'));

      const makeInput = (labelText, id, val, opts = {}) => {
        const wrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
        wrap.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
        const inp = el(doc, 'input', null, 'ui-input');
        inp.type = opts.type || 'text';
        inp.id = id;
        inp.value = val == null ? '' : String(val);
        if (opts.maxLength) inp.maxLength = opts.maxLength;
        if (opts.placeholder) inp.placeholder = opts.placeholder;
        wrap.appendChild(inp);
        form.appendChild(wrap);
        return inp;
      };
      const makeSelect = (labelText, id, val, choices) => {
        const wrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
        wrap.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
        const sel = el(doc, 'select', null, 'ui-input');
        sel.id = id;
        choices.forEach(([v, lbl]) => {
          const opt = el(doc, 'option', lbl);
          opt.value = v;
          sel.appendChild(opt);
        });
        sel.value = val ?? '';
        wrap.appendChild(sel);
        form.appendChild(wrap);
        return sel;
      };
      const makeCheck = (labelText, id, checked) => {
        const wrap = el(doc, 'label', null, 'ui-checkbox-label llm-setting-check');
        const cb = el(doc, 'input');
        cb.type = 'checkbox';
        cb.id = id;
        cb.checked = Boolean(checked);
        wrap.append(cb, doc.createTextNode(` ${labelText}`));
        form.appendChild(wrap);
        return cb;
      };

      const idIn = makeInput('規則 ID（必須・一意）', 'tvRuleId', existing?.id || '', { maxLength: 128, placeholder: 'rule-email-custom' });
      const nameIn = makeInput('表示名', 'tvRuleName', existing?.name || '', { maxLength: 128, placeholder: 'メール欄の固定値' });
      const enabledCb = makeCheck('有効', 'tvRuleEnabled', existing ? existing.enabled !== false : true);
      const overwriteCb = makeCheck('画面の初期値を上書きする (overwrite)', 'tvRuleOverwrite', existing?.overwrite || false);
      const purposeSel = makeSelect('用途', 'tvRulePurpose', existing?.purpose || 'baseline', PURPOSES);

      const m = existing?.match || {};
      const fieldMode = makeSelect('欄名の一致方式', 'tvRuleMatchFieldMode', m.field?.mode || 'exact', MODES);
      const fieldVal = makeInput('欄名 (field)', 'tvRuleMatchFieldVal', m.field?.value || '', { maxLength: 200, placeholder: 'q' });
      const urlMode = makeSelect('URL の一致方式', 'tvRuleMatchUrlMode', m.url?.mode || 'partial', MODES);
      const urlVal = makeInput('URL (scheme/host/path)', 'tvRuleMatchUrlVal', m.url?.value || '', { maxLength: 200, placeholder: '/contact' });
      const opMode = makeSelect('Operation の一致方式', 'tvRuleMatchOpMode', m.operation?.mode || 'exact', MODES);
      const opVal = makeInput('Operation (operation_id / METHOD path)', 'tvRuleMatchOpVal', m.operation?.value || '', { maxLength: 200 });
      const methodIn = makeInput('HTTP メソッド (method)', 'tvRuleMatchMethod', m.method || '', { maxLength: 32, placeholder: 'POST' });
      const carrierSel = makeSelect('入力経路 (carrier)', 'tvRuleMatchCarrier', m.carrier || '', CARRIERS);
      const typeIn = makeInput('HTML input type', 'tvRuleMatchType', m.type || '', { maxLength: 64, placeholder: 'email' });
      const jsonTypeSel = makeSelect('JSON 型 (json_type)', 'tvRuleMatchJsonType', m.json_type || '', JSON_TYPES);

      const v = existing?.value || { generator: 'fixed', value: '' };
      const genSel = makeSelect('生成方式 (generator)', 'tvRuleGenerator', v.generator || 'fixed', GENERATORS);
      const genBox = el(doc, 'div');
      genBox.id = 'tvRuleGeneratorParams';
      form.appendChild(genBox);

      let genControls = {};
      function renderGenParams() {
        genBox.replaceChildren();
        genControls = {};
        const g = genSel.value;
        const addGenInput = (labelText, id, val, opts = {}) => {
          const wrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
          wrap.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
          const inp = el(doc, 'input', null, 'ui-input');
          inp.type = opts.type || 'text';
          inp.id = id;
          inp.value = val == null ? '' : String(val);
          if (opts.maxLength) inp.maxLength = opts.maxLength;
          if (opts.placeholder) inp.placeholder = opts.placeholder;
          wrap.appendChild(inp);
          genBox.appendChild(wrap);
          return inp;
        };
        if (g === 'fixed') {
          const rawVal = v.generator === 'fixed' ? v.value : '';
          const typeGuess = typeof rawVal === 'boolean' ? 'boolean'
            : typeof rawVal === 'number' ? 'number'
            : (rawVal && typeof rawVal === 'object') ? 'json' : 'string';
          const wrapSel = el(doc, 'label', null, 'ui-form-group llm-setting-field');
          wrapSel.appendChild(el(doc, 'span', '固定値の型', 'ui-form-label'));
          const typeSel = el(doc, 'select', null, 'ui-input');
          typeSel.id = 'tvRuleFixedType';
          [['string', '文字列'], ['number', '数値'], ['boolean', '真偽値'], ['json', 'JSON']].forEach(([tv, tl]) => {
            const o = el(doc, 'option', tl); o.value = tv; typeSel.appendChild(o);
          });
          typeSel.value = typeGuess;
          wrapSel.appendChild(typeSel);
          genBox.appendChild(wrapSel);
          genControls.fixedType = typeSel;
          genControls.fixedValue = addGenInput('固定値 (value)', 'tvRuleFixedValue', formatDisplayValue(rawVal), { maxLength: 4096 });
        } else if (g === 'env') {
          genControls.envName = addGenInput(
            '環境変数名（WSCAN_TV_ プレフィックス必須）',
            'tvRuleEnvName',
            v.generator === 'env' ? (v.name || '') : '',
            { maxLength: 128, placeholder: 'WSCAN_TV_SAMPLE' },
          );
          genBox.appendChild(el(doc, 'p', '環境変数の実値は入力・表示・保存しません。実行時にサーバー環境から読み取ります。', 'ui-note'));
        } else if (g === 'sequence') {
          genControls.start = addGenInput('開始値 (start)', 'tvRuleSeqStart', v.generator === 'sequence' ? (v.start ?? 1) : 1, { type: 'number' });
          genControls.step = addGenInput('増分 (step)', 'tvRuleSeqStep', v.generator === 'sequence' ? (v.step ?? 1) : 1, { type: 'number' });
        } else if (g === 'random') {
          genControls.length = addGenInput('長さ (1-4096)', 'tvRuleRandLen', v.generator === 'random' ? (v.length ?? 16) : 16, { type: 'number' });
          genControls.alphabet = addGenInput(
            '文字集合 (alphabet)', 'tvRuleRandAlpha',
            v.generator === 'random' ? (v.alphabet || 'abcdefghijklmnopqrstuvwxyz0123456789') : 'abcdefghijklmnopqrstuvwxyz0123456789',
            { maxLength: 256 },
          );
        } else if (g === 'datetime') {
          genControls.offset = addGenInput('基準時刻からの秒差 (offset_seconds)', 'tvRuleDtOffset', v.generator === 'datetime' ? (v.offset_seconds ?? 0) : 0, { type: 'number' });
          genControls.format = addGenInput('書式 (format)', 'tvRuleDtFormat', v.generator === 'datetime' ? (v.format || '%Y-%m-%dT%H:%M:%S') : '%Y-%m-%dT%H:%M:%S', { maxLength: 128 });
        } else {
          genBox.appendChild(el(doc, 'p', '追加パラメータは不要です。', 'ui-note'));
        }
      }
      genSel.addEventListener('change', renderGenParams);
      renderGenParams();

      const errBox = el(doc, 'p', '', 'ui-status error');
      errBox.id = 'tvRuleEditorError';
      errBox.hidden = true;
      form.appendChild(errBox);

      const btnRow = el(doc, 'div', null, 'ui-actions');
      const applyBtn = el(doc, 'button', '下書きへ反映', 'history-btn');
      applyBtn.type = 'button';
      applyBtn.id = 'tvRuleApplyBtn';
      applyBtn.addEventListener('click', () => {
        const rid = idIn.value.trim();
        if (!rid) {
          errBox.textContent = '規則 ID は必須です。';
          errBox.hidden = false;
          return;
        }
        const match = {};
        if (fieldVal.value !== '') match.field = { mode: fieldMode.value, value: fieldVal.value };
        if (urlVal.value !== '') match.url = { mode: urlMode.value, value: urlVal.value };
        if (opVal.value !== '') match.operation = { mode: opMode.value, value: opVal.value };
        if (methodIn.value.trim()) match.method = methodIn.value.trim().toUpperCase();
        if (carrierSel.value) match.carrier = carrierSel.value;
        if (typeIn.value.trim()) match.type = typeIn.value.trim();
        if (jsonTypeSel.value) match.json_type = jsonTypeSel.value;

        const g = genSel.value;
        const valueSpec = { generator: g };
        if (g === 'fixed') {
          const ft = genControls.fixedType.value;
          const raw = genControls.fixedValue.value;
          if (ft === 'string') valueSpec.value = raw;
          else if (ft === 'number') {
            const num = Number(raw.trim());
            if (!raw.trim() || !Number.isFinite(num)) {
              errBox.textContent = '固定値の数値が正しくありません。';
              errBox.hidden = false;
              return;
            }
            valueSpec.value = num;
          } else if (ft === 'boolean') {
            const low = raw.trim().toLowerCase();
            if (low !== 'true' && low !== 'false') {
              errBox.textContent = '真偽値は true または false を指定してください。';
              errBox.hidden = false;
              return;
            }
            valueSpec.value = low === 'true';
          } else {
            try { valueSpec.value = JSON.parse(raw); } catch (_) {
              errBox.textContent = '固定値の JSON が正しくありません。';
              errBox.hidden = false;
              return;
            }
          }
        } else if (g === 'env') {
          const envName = genControls.envName.value.trim();
          if (!/^WSCAN_TV_[A-Za-z0-9_]+$/.test(envName)) {
            errBox.textContent = 'WSCAN_TV_ で始まる英数字と _ の環境変数名を指定してください。';
            errBox.hidden = false;
            return;
          }
          valueSpec.name = envName;
        } else if (g === 'sequence') {
          valueSpec.start = parseInt(genControls.start.value, 10) || 0;
          valueSpec.step = parseInt(genControls.step.value, 10) || 1;
        } else if (g === 'random') {
          valueSpec.length = parseInt(genControls.length.value, 10) || 16;
          valueSpec.alphabet = genControls.alphabet.value;
        } else if (g === 'datetime') {
          valueSpec.offset_seconds = parseInt(genControls.offset.value, 10) || 0;
          valueSpec.format = genControls.format.value;
        }

        errBox.hidden = true;
        onSave({
          id: rid,
          name: nameIn.value.trim(),
          enabled: enabledCb.checked,
          purpose: purposeSel.value,
          overwrite: overwriteCb.checked,
          match,
          value: valueSpec,
        });
      });

      const cancelBtn = el(doc, 'button', 'キャンセル', 'history-btn');
      cancelBtn.type = 'button';
      cancelBtn.id = 'tvRuleCancelBtn';
      cancelBtn.addEventListener('click', onCancel);
      btnRow.append(applyBtn, cancelBtn);
      form.appendChild(btnRow);
      return form;
    }

    // ─── Profiles panel ───────────────────────────────────
    function renderProfiles() {
      const panel = panels.profiles;
      panel.replaceChildren();
      if (!draft) return;

      // Active profile selector
      const activeWrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      activeWrap.appendChild(el(doc, 'span', '保存済み有効プロファイル (active_profile)', 'ui-form-label'));
      const activeSel = el(doc, 'select', null, 'ui-input');
      activeSel.id = 'tvActiveProfileSelect';
      const noneOpt = el(doc, 'option', '（プロファイル未選択・全体設定のみ）');
      noneOpt.value = '';
      activeSel.appendChild(noneOpt);
      (draft.profiles || []).forEach((p) => {
        const opt = el(doc, 'option', `${p.name} (${p.id})`);
        opt.value = p.id;
        activeSel.appendChild(opt);
      });
      activeSel.value = draft.active_profile || '';
      activeSel.addEventListener('change', () => {
        draft.active_profile = activeSel.value;
        markDirty();
      });
      activeWrap.appendChild(activeSel);
      panel.appendChild(activeWrap);

      // Create new profile form
      const createBox = el(doc, 'div', null, 'llm-connection-editor');
      createBox.appendChild(el(doc, 'h4', 'プロファイルを作成'));
      const pidWrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      pidWrap.appendChild(el(doc, 'span', 'プロファイル ID', 'ui-form-label'));
      const pidIn = el(doc, 'input', null, 'ui-input');
      pidIn.id = 'tvNewProfileId';
      pidIn.maxLength = 128;
      pidIn.placeholder = 'staging';
      pidWrap.appendChild(pidIn);
      const pnameWrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      pnameWrap.appendChild(el(doc, 'span', 'プロファイル名', 'ui-form-label'));
      const pnameIn = el(doc, 'input', null, 'ui-input');
      pnameIn.id = 'tvNewProfileName';
      pnameIn.maxLength = 128;
      pnameIn.placeholder = 'ステージング環境';
      pnameWrap.appendChild(pnameIn);
      const pErr = el(doc, 'p', '', 'ui-status error');
      pErr.hidden = true;
      const createBtn = el(doc, 'button', '作成', 'history-btn');
      createBtn.type = 'button';
      createBtn.id = 'tvCreateProfileBtn';
      createBtn.addEventListener('click', () => {
        const pid = pidIn.value.trim();
        const pname = pnameIn.value.trim();
        if (!pid || !pname) {
          pErr.textContent = 'プロファイル ID と名前を両方入力してください。';
          pErr.hidden = false;
          return;
        }
        if ((draft.profiles || []).some((p) => p.id === pid)) {
          pErr.textContent = `プロファイル ID「${pid}」は既に存在します。`;
          pErr.hidden = false;
          return;
        }
        pErr.hidden = true;
        draft.profiles.push({ id: pid, name: pname, defaults: {}, rules: [] });
        markDirty();
        renderAll();
      });
      createBox.append(pidWrap, pnameWrap, pErr, createBtn);
      panel.appendChild(createBox);

      // Profile list
      const list = el(doc, 'div');
      list.id = 'tvProfilesList';
      if (!(draft.profiles || []).length) {
        list.appendChild(el(doc, 'p', '名前付きプロファイルはありません。', 'ui-note'));
      }
      (draft.profiles || []).forEach((prof, idx) => {
        const row = el(doc, 'article', null, 'llm-connection-row');
        row.dataset.profileId = prof.id;
        const isActive = draft.active_profile === prof.id;
        row.appendChild(el(doc, 'h4', `${prof.name} (${prof.id})${isActive ? ' · 有効' : ''}`));
        row.appendChild(el(
          doc, 'p',
          `既定値上書き: ${Object.keys(prof.defaults || {}).length} 件 · 規則: ${(prof.rules || []).length} 件`,
        ));

        const nameEditWrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
        nameEditWrap.appendChild(el(doc, 'span', '表示名を変更', 'ui-form-label'));
        const renameIn = el(doc, 'input', null, 'ui-input');
        renameIn.type = 'text';
        renameIn.maxLength = 128;
        renameIn.value = prof.name;
        renameIn.dataset.profileRename = prof.id;
        renameIn.addEventListener('change', () => {
          const nextName = renameIn.value.trim();
          if (nextName && nextName !== prof.name) {
            prof.name = nextName;
            markDirty();
            Promise.resolve().then(() => { if (!gone) renderAll(); });
          }
        });
        nameEditWrap.appendChild(renameIn);
        row.appendChild(nameEditWrap);

        const actions = el(doc, 'div', null, 'ui-actions');
        const editRulesBtn = el(doc, 'button', '既定値・規則を編集', 'history-btn');
        editRulesBtn.type = 'button';
        editRulesBtn.addEventListener('click', () => {
          selectedScope = prof.id;
          renderDefaults();
          renderRules();
          activateTab(1, false);
        });

        const cloneBtn = el(doc, 'button', '複製', 'history-btn');
        cloneBtn.type = 'button';
        cloneBtn.dataset.profileAction = 'clone';
        cloneBtn.addEventListener('click', () => {
          let suffix = 2;
          let cloneId = `${prof.id}_copy`;
          while (draft.profiles.some((p) => p.id === cloneId)) {
            cloneId = `${prof.id}_copy_${suffix++}`;
          }
          draft.profiles.push({
            id: cloneId,
            name: `${prof.name} (複製)`,
            defaults: deepClone(prof.defaults || {}),
            rules: deepClone(prof.rules || []),
          });
          markDirty();
          renderAll();
        });

        const delBtn = el(doc, 'button', '削除', 'history-btn');
        delBtn.type = 'button';
        delBtn.dataset.profileAction = 'delete';
        delBtn.addEventListener('click', () => {
          draft.profiles.splice(idx, 1);
          // 有効プロファイル削除は同じ PUT で active_profile を空にして整合させる。
          if (draft.active_profile === prof.id) draft.active_profile = '';
          if (selectedScope === prof.id) selectedScope = 'global';
          markDirty();
          renderAll();
        });

        actions.append(editRulesBtn, cloneBtn, delBtn);
        row.appendChild(actions);
        list.appendChild(row);
      });
      panel.appendChild(list);
    }

    // ─── Preview panel ────────────────────────────────────
    function renderPreview() {
      const panel = panels.preview;
      panel.replaceChildren();
      if (!draft) return;

      const form = el(doc, 'div', null, 'llm-connection-editor');
      form.appendChild(el(doc, 'h4', '試し引き (Preview)'));
      form.appendChild(el(doc, 'p', '現在の下書き設定で、指定した欄にどの値が選ばれるかと採用・未採用・不明理由を確認します。', 'ui-note'));

      const mk = (labelText, id, val, placeholder) => {
        const w = el(doc, 'label', null, 'ui-form-group llm-setting-field');
        w.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
        const i = el(doc, 'input', null, 'ui-input');
        i.id = id;
        i.value = val;
        if (placeholder) i.placeholder = placeholder;
        w.appendChild(i);
        form.appendChild(w);
        return i;
      };
      const mkSel = (labelText, id, choices) => {
        const w = el(doc, 'label', null, 'ui-form-group llm-setting-field');
        w.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
        const s = el(doc, 'select', null, 'ui-input');
        s.id = id;
        choices.forEach(([v, l]) => { const o = el(doc, 'option', l); o.value = v; s.appendChild(o); });
        w.appendChild(s);
        form.appendChild(w);
        return s;
      };

      const urlIn = mk('URL', 'tvPrevUrl', 'http://127.0.0.1/form', 'https://example.test/form');
      const fieldIn = mk('欄名 (field)', 'tvPrevField', 'q', 'q');
      const typeIn = mk('HTML input type', 'tvPrevType', 'text', 'text / email / password');
      const methodIn = mk('HTTP メソッド（省略可）', 'tvPrevMethod', '', 'GET / POST');
      const carrierSel = mkSel('入力経路（省略可）', 'tvPrevCarrier', CARRIERS);
      const opIn = mk('Operation（省略可）', 'tvPrevOperation', '', 'POST /form');
      const jsonTypeSel = mkSel('JSON 型（省略可）', 'tvPrevJsonType', JSON_TYPES);
      const purposeSel = mkSel('用途', 'tvPrevPurpose', PURPOSES);

      const protLabel = el(doc, 'label', null, 'ui-checkbox-label llm-setting-check');
      const protCb = el(doc, 'input');
      protCb.type = 'checkbox';
      protCb.id = 'tvPrevProtected';
      protLabel.append(protCb, doc.createTextNode(' 保護欄として試す (protected)'));
      form.appendChild(protLabel);

      const runBtn = el(doc, 'button', '試し引きを実行', 'history-btn');
      runBtn.type = 'button';
      runBtn.id = 'tvPreviewBtn';
      const resultBox = el(doc, 'div');
      resultBox.id = 'tvPreviewResult';
      resultBox.setAttribute('aria-live', 'polite');

      runBtn.addEventListener('click', async () => {
        if (busy) return;
        const g = generation;
        runBtn.disabled = true;
        resultBox.replaceChildren(el(doc, 'p', '確認中…', 'ui-note'));
        const context = {
          url: urlIn.value.trim() || 'http://127.0.0.1/',
          field: fieldIn.value.trim(),
          type: typeIn.value.trim() || null,
          method: methodIn.value.trim() ? methodIn.value.trim().toUpperCase() : null,
          carrier: carrierSel.value || null,
          operation: opIn.value.trim() || null,
          json_type: jsonTypeSel.value || null,
          purpose: purposeSel.value || 'baseline',
          protected: protCb.checked,
        };
        try {
          const res = await api.post(`${BASE}/preview`, { config: draft, context });
          if (!alive(g)) return;
          if (!res.ok || !res.data) {
            resultBox.replaceChildren(el(doc, 'p', apiError(res, '試し引きに失敗しました。'), 'ui-status error'));
            return;
          }
          const d = res.data;
          const out = el(doc, 'div', null, 'llm-connection-row');
          out.appendChild(el(doc, 'p', `採用値: ${formatDisplayValue(d.value)}`));
          out.appendChild(el(doc, 'p', `出所 (source): ${d.source || 'builtin'}`));
          out.appendChild(el(doc, 'p', `採用規則 (rule_id): ${d.rule_id || '（なし）'}`));
          out.appendChild(el(doc, 'p', `一致した規則: ${(d.matched || []).length ? d.matched.join(', ') : '（なし）'}`));
          if (d.reason) out.appendChild(el(doc, 'p', `理由: ${d.reason}`, 'ui-status error'));
          const ignored = d.ignored || [];
          if (ignored.length) {
            out.appendChild(el(doc, 'p', `未採用・判定不能の規則 (${ignored.length} 件):`));
            const ul = el(doc, 'ul');
            ignored.forEach((ig) => {
              ul.appendChild(el(doc, 'li', `${ig.id}: ${ig.reason}`));
            });
            out.appendChild(ul);
          } else {
            out.appendChild(el(doc, 'p', '未採用・不明理由の規則: （なし）', 'ui-note'));
          }
          resultBox.replaceChildren(out);
        } catch (_) {
          if (alive(g)) resultBox.replaceChildren(el(doc, 'p', 'サーバーに接続できません。', 'ui-status error'));
        } finally {
          if (alive(g)) runBtn.disabled = false;
        }
      });

      form.append(runBtn, resultBox);
      panel.appendChild(form);
    }

    // ─── Export / Import panel (R10 symbolic round-trip) ──
    function renderTransfer() {
      const panel = panels.transfer;
      panel.replaceChildren();
      if (!draft) return;

      const box = el(doc, 'div', null, 'llm-connection-editor');
      box.appendChild(el(doc, 'h4', '専用 書き出し・読み込み（象徴設定のみ）'));
      box.appendChild(el(
        doc, 'p',
        'プロファイル ID・順序・型・規則・既定値をそのまま往復できます。環境変数の実値は含まれません。',
        'ui-note',
      ));

      const actions = el(doc, 'div', null, 'ui-actions');
      const exportBtn = el(doc, 'button', '設定を書き出す (JSON)', 'history-btn');
      exportBtn.type = 'button';
      exportBtn.id = 'tvExportBtn';
      exportBtn.addEventListener('click', async () => {
        if (busy) return;
        const g = generation;
        exportBtn.disabled = true;
        try {
          const res = await api.get(`${BASE}/export`);
          if (!alive(g)) return;
          if (!res.ok || !res.data) {
            setStatus(apiError(res, '書き出しに失敗しました。'), true);
            return;
          }
          const view = doc.defaultView || global;
          const blob = new view.Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' });
          const link = el(doc, 'a');
          link.href = view.URL.createObjectURL(blob);
          link.download = 'test-values.json';
          doc.body.appendChild(link);
          link.click();
          link.remove();
          view.setTimeout(() => view.URL.revokeObjectURL(link.href), 0);
          setStatus('正常入力値の設定を書き出しました（環境変数の実値は含まれません）。', false);
        } catch (_) {
          if (alive(g)) setStatus('書き出しに失敗しました。', true);
        } finally {
          if (alive(g)) exportBtn.disabled = false;
        }
      });

      const fileLabel = el(doc, 'label', '設定を読み込む (JSON)', 'history-btn');
      const fileIn = el(doc, 'input');
      fileIn.type = 'file';
      fileIn.id = 'tvImportFile';
      fileIn.accept = 'application/json,.json';
      fileLabel.htmlFor = fileIn.id;
      fileIn.addEventListener('change', async () => {
        const file = fileIn.files?.[0];
        fileIn.value = '';
        if (!file) return;
        if (file.size > MAX_IMPORT_BYTES) {
          setStatus('読み込める設定ファイルは 1 MB までです。', true);
          return;
        }
        const g = generation;
        let parsed;
        try {
          parsed = JSON.parse(await file.text());
        } catch (_) {
          if (alive(g)) setStatus('JSON として読めないファイルです。', true);
          return;
        }
        if (!alive(g)) return;
        const res = await api.post(`${BASE}/import`, { config: parsed, confirm: false });
        if (!alive(g)) return;
        if (!res.ok || !res.data?.valid) {
          pendingImport = null;
          setStatus(apiError(res, '読み込みの検証に失敗しました。'), true);
          renderTransfer();
          return;
        }
        pendingImport = {
          config: parsed,
          changed: res.data.changed || {},
          revision: res.data.revision,
          diffLines: computeSymbolicDiffLines(serverData?.config || draft, parsed),
        };
        setStatus('検証に成功しました。差分を確認して「確定して取り込む」を押してください。', false);
        renderTransfer();
      });

      actions.append(exportBtn, fileLabel, fileIn);
      box.appendChild(actions);

      if (pendingImport) {
        const diffBox = el(doc, 'div', null, 'llm-connection-row');
        diffBox.id = 'tvImportDiffBox';
        diffBox.appendChild(el(doc, 'h4', '取り込み前の差分確認'));
        const changedSections = Object.entries(pendingImport.changed)
          .filter(([, v]) => Boolean(v))
          .map(([k]) => k);
        diffBox.appendChild(el(
          doc, 'p',
          changedSections.length ? `変更対象セクション: ${changedSections.join(', ')}` : '現在の保存設定と差分はありません。',
        ));
        if (pendingImport.diffLines.length) {
          const ul = el(doc, 'ul');
          pendingImport.diffLines.forEach((line) => ul.appendChild(el(doc, 'li', line)));
          diffBox.appendChild(ul);
        }
        const confirmRow = el(doc, 'div', null, 'ui-actions');
        const confirmBtn = el(doc, 'button', '確定して取り込む', 'history-btn');
        confirmBtn.type = 'button';
        confirmBtn.id = 'tvImportConfirmBtn';
        confirmBtn.addEventListener('click', async () => {
          if (busy || !pendingImport) return;
          busy = true;
          const g = generation;
          confirmBtn.disabled = true;
          try {
            const res = await api.post(`${BASE}/import`, {
              config: pendingImport.config,
              revision: pendingImport.revision,
              confirm: true,
            });
            if (!alive(g)) return;
            if (!res.ok) {
              if (res.status === 409) showConflictBar();
              setStatus(apiError(res, '取り込みに失敗しました。'), true);
              return;
            }
            pendingImport = null;
            applyServerData(res.data);
            setStatus('設定を取り込みました。', false);
          } catch (_) {
            if (alive(g)) setStatus('サーバーに接続できません。', true);
          } finally {
            busy = false;
            if (alive(g)) confirmBtn.disabled = false;
          }
        });

        const cancelBtn = el(doc, 'button', 'キャンセル', 'history-btn');
        cancelBtn.type = 'button';
        cancelBtn.id = 'tvImportCancelBtn';
        cancelBtn.addEventListener('click', () => {
          pendingImport = null;
          setStatus('取り込みを取り消しました。何も変更していません。', false);
          renderTransfer();
        });
        confirmRow.append(confirmBtn, cancelBtn);
        diffBox.appendChild(confirmRow);
        box.appendChild(diffBox);
      }

      panel.appendChild(box);
    }

    // ─── Conflict bar (409 preserves draft) ───────────────
    function showConflictBar() {
      conflictBar.replaceChildren();
      conflictBar.appendChild(el(
        doc, 'p',
        'サーバー上の設定が別の操作で更新されました。入力中の下書きは消さずに保持しています（自動上書きはしません）。',
      ));
      const row = el(doc, 'div', null, 'ui-actions');
      const fetchLatestBtn = el(doc, 'button', '最新を読み込んで差分を確認', 'history-btn');
      fetchLatestBtn.type = 'button';
      fetchLatestBtn.id = 'tvConflictCheckBtn';
      const diffHolder = el(doc, 'div');
      diffHolder.id = 'tvConflictDiff';
      fetchLatestBtn.addEventListener('click', async () => {
        const g = generation;
        const res = await api.get(BASE);
        if (!alive(g)) return;
        if (!res.ok || !res.data?.config) {
          diffHolder.replaceChildren(el(doc, 'p', apiError(res, '最新設定を取得できませんでした。'), 'ui-status error'));
          return;
        }
        const latest = res.data.config;
        const lines = computeSymbolicDiffLines(latest, draft);
        const list = el(doc, 'ul');
        (lines.length ? lines : ['最新との差分はありません。']).forEach((l) => list.appendChild(el(doc, 'li', l)));
        const adoptRevBtn = el(doc, 'button', `最新 revision (${latest.revision}) へ合わせて下書きを保持`, 'history-btn');
        adoptRevBtn.type = 'button';
        adoptRevBtn.id = 'tvConflictAdoptRevisionBtn';
        adoptRevBtn.addEventListener('click', () => {
          serverData = res.data;
          builtins = res.data.builtins || [];
          draft.revision = latest.revision;
          conflictBar.hidden = true;
          updateBadges();
          setStatus(`最新 revision (${latest.revision}) に合わせました。内容を確認して「変更を保存」を押してください。`, false);
        });
        const discardBtn = el(doc, 'button', '下書きを破棄して最新を読み込む', 'history-btn');
        discardBtn.type = 'button';
        discardBtn.id = 'tvConflictDiscardBtn';
        discardBtn.addEventListener('click', () => {
          applyServerData(res.data);
          setStatus('最新の設定を読み込みました。', false);
        });
        diffHolder.replaceChildren(
          el(doc, 'p', `サーバー最新 revision: ${latest.revision} と下書きの差分:`),
          list,
          adoptRevBtn,
          discardBtn,
        );
      });
      row.appendChild(fetchLatestBtn);
      conflictBar.append(row, diffHolder);
      conflictBar.hidden = false;
    }

    function applyServerData(data) {
      serverData = data;
      builtins = Array.isArray(data?.builtins) ? data.builtins : [];
      draft = deepClone(data?.config || { revision: 0, defaults: {}, active_profile: '', rules: [], profiles: [] });
      dirty = false;
      conflictBar.hidden = true;
      renderAll();
    }

    function renderAll() {
      updateBadges();
      renderDefaults();
      renderRules();
      renderProfiles();
      renderPreview();
      renderTransfer();
    }

    async function load() {
      const myLoad = ++loadSerial;
      const g = generation;
      setStatus('読み込み中…', false);
      try {
        const res = await api.get(BASE);
        if (!alive(g) || myLoad !== loadSerial) return;
        if (!res.ok || !res.data?.config) {
          setStatus(apiError(res, '正常入力値設定を取得できませんでした。'), true);
          return;
        }
        applyServerData(res.data);
        const srcLabel = res.data.effective_source === 'yaml'
          ? '（注意: 設定ファイル config/wscan.yaml の test_values が優先されます）'
          : '';
        setStatus(`読み込み完了${srcLabel}`, false);
      } catch (_) {
        if (alive(g) && myLoad === loadSerial) {
          setStatus('サーバーに接続できません。serve の状態を確認してください。', true);
        }
      }
    }

    async function save() {
      if (busy || !draft) return;
      busy = true;
      const g = generation;
      saveBtn.disabled = true;
      setStatus('保存中…', false);
      try {
        const res = await api.request(BASE, { method: 'PUT', body: draft });
        if (!alive(g)) return;
        if (!res.ok) {
          if (res.status === 409) showConflictBar();
          setStatus(apiError(res, '保存に失敗しました。'), true);
          return;
        }
        applyServerData(res.data);
        setStatus('保存しました。', false);
      } catch (_) {
        if (alive(g)) setStatus('サーバーに接続できません。serve の状態を確認してください。', true);
      } finally {
        busy = false;
        if (alive(g)) saveBtn.disabled = false;
      }
    }

    saveBtn.addEventListener('click', save);
    reloadBtn.addEventListener('click', load);

    if (container) container.appendChild(root);
    load();

    return {
      root,
      reload: load,
      destroy: () => {
        gone = true;
        generation += 1;
        api.cancelAll('Test values settings view destroyed');
        if (root.parentNode) root.parentNode.removeChild(root);
      },
      getDraft: () => deepClone(draft),
    };
  }

  const exported = {
    create,
    computeSymbolicDiffLines,
    parseTypedDefault,
    formatDisplayValue,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
  if (global) {
    global.VulixTestValuesModule = exported;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
