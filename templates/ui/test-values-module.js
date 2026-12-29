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

  // ─── Payload Catalog Manager (separate section in Settings) ──
  const PC_BASE = '/api/v1/settings/payload-catalog';
  const PC_STD_CHECKS = ['sqli', 'xss', 'os', 'path_traversal'];
  const PC_ALL_CHECKS = ['sqli', 'xss', 'os', 'path_traversal', 'ssti', 'header_injection', 'open_redirect', 'ssrf'];
  const PC_CARRIERS = [['', '（指定なし）'], ...['query', 'form', 'json', 'xml', 'header', 'cookie', 'path', 'graphql_arg', 'websocket'].map((v) => [v, v])];
  const PC_VALUE_KINDS = [['', '（指定なし）'], ...['string', 'integer', 'number', 'boolean', 'null', 'object', 'array'].map((v) => [v, v])];
  const PC_TRANSPORTS = [['', '（指定なし）'], ...['browser_form', 'httpx', 'playwright', 'websocket', 'direct_http'].map((v) => [v, v])];
  const PC_COMPAT = { unknown: '互換性不明', unavailable: '利用不可', unsupported: '未対応', inapplicable: '適用外', applicable: '適用可' };
  const PC_SRC_REASON = {
    standard_candidate_source: '共通標準候補列に対応（参照の複製可）',
    nonstandard_source: '共通標準候補列を通らない YAML キーのため集合に入れられません',
    scanner_specific_source: 'スキャナ固有の固定集合のため集合に入れられません（参照のみ）',
    dynamic_or_inline_count_unknown: '動的生成・インライン値を含み件数不明のため集合に入れられません',
    source_count_unknown: '配列形式でないため件数不明（集合に入れられません）',
    source_unavailable: 'ファイルが存在しないため利用できません',
  };

  // ルート遷移で Settings を離れても未保存の下書き・編集中入力をモジュール内メモリで復元する（保存先へは書かない）。
  let savedPayloadSession = null;

  function createPayloadManager(options) {
    const doc = options.document || global.document;
    const win = doc.defaultView || global;
    const api = options.api.createScope();
    const container = options.container;
    let gone = false, generation = 0, loadSerial = 0, activeLoads = 0, busy = false, dirty = false;
    let corruptState = null, serverRevision = 0, draft = null, sources = [], availSecrets = [];
    let compatMap = {}, pageData = { items: [], total: 0, offset: 0, limit: 100, has_more: false };
    let historyItems = [], editingTargetId = null, editorDraft = null, pendingPreview = null;
    let importDraft = { format: 'json', mode: 'replace', check: 'xss', category: 'draft', rawText: '' };
    let filters = { q: '', check: '', category: '', tag: '', purpose: '', source: '', compatibility: '', condition: '', offset: 0, limit: 100 };
    const alive = (g) => !gone && g === generation;
    const hasUnsavedWork = () => Boolean((dirty && draft) || editingTargetId !== null);

    const mkBtn = (text, id, onClick, attrs = {}) => {
      const b = el(doc, 'button', text, 'history-btn');
      b.type = 'button';
      if (id) b.id = id;
      Object.entries(attrs).forEach(([k, v]) => { b.dataset[k] = v; });
      if (onClick) b.addEventListener('click', () => onClick(b));
      return b;
    };
    const mkField = (parent, labelText, id, node) => {
      const wrap = el(doc, 'label', null, 'ui-form-group llm-setting-field');
      wrap.appendChild(el(doc, 'span', labelText, 'ui-form-label'));
      node.id = id;
      wrap.appendChild(node);
      parent.appendChild(wrap);
      return node;
    };
    const mkSelect = (parent, labelText, id, choices, val) => {
      const sel = el(doc, 'select', null, 'ui-input');
      choices.forEach(([v, lbl]) => { const o = el(doc, 'option', lbl); o.value = v; sel.appendChild(o); });
      sel.value = val ?? '';
      return mkField(parent, labelText, id, sel);
    };
    const mkInput = (parent, labelText, id, val, opts = {}) => {
      const inp = el(doc, 'input', null, 'ui-input');
      inp.type = opts.type || 'text';
      inp.value = val == null ? '' : String(val);
      if (opts.placeholder) inp.placeholder = opts.placeholder;
      if (opts.maxLength) inp.maxLength = opts.maxLength;
      return mkField(parent, labelText, id, inp);
    };

    const root = el(doc, 'section', null, 'ui-card llm-settings-card');
    root.id = 'payloadCatalogCard';
    root.appendChild(el(doc, 'h3', '検査値カタログの管理', 'ui-card-title'));
    const notice = el(doc, 'p',
      'この画面で保存した検査値・集合は、現時点では検査（スキャン）にはまだ使われません。管理・検索・履歴・取り込み・書き出しのみ行えます。'
      + '既定集合は共通の標準候補列（sqli / xss / os / path_traversal）を指し、append は後ろに追加、replace は標準候補列だけを置き換えます（補助 wave は残ります）。',
      'ui-note');
    notice.id = 'pcNotAppliedNotice';
    const status = el(doc, 'p', '読み込み中…', 'ui-status');
    status.id = 'pcStatus';
    status.setAttribute('aria-live', 'polite');
    const revBadge = el(doc, 'span', 'revision: -', 'ui-note');
    revBadge.id = 'pcRevisionBadge';
    const dirtyBadge = el(doc, 'span', '', 'ui-note');
    dirtyBadge.id = 'pcDirtyBadge';
    const saveBtn = mkBtn('変更を保存', 'pcSaveBtn', () => save());
    const reloadBtn = mkBtn('再読み込み', 'pcReloadBtn', async () => {
      if (busy) return;
      const g = generation;
      if (!(await confirmDiscardDraft('未保存の下書きを破棄して再読み込みしますか？', '再読み込みすると未保存の変更が失われます。', reloadBtn))) {
        if (alive(g)) setStatus('再読み込みを取り消しました。下書きを保持しています。', false);
        return;
      }
      if (!alive(g) || busy) return;
      load({ forceDiscard: true });
    });
    const metaRow = el(doc, 'div', null, 'ui-actions');
    metaRow.append(revBadge, dirtyBadge, saveBtn, reloadBtn);
    const corruptBar = el(doc, 'div', null, 'ui-card');
    corruptBar.id = 'pcCorruptBar'; corruptBar.hidden = true; corruptBar.style.display = 'none'; corruptBar.setAttribute('role', 'alert');
    const conflictBar = el(doc, 'div', null, 'ui-card');
    conflictBar.id = 'pcConflictBar'; conflictBar.hidden = true; conflictBar.style.display = 'none'; conflictBar.setAttribute('role', 'alert');
    const interactiveArea = el(doc, 'div');
    interactiveArea.id = 'pcInteractiveArea';
    interactiveArea.append(metaRow, corruptBar, conflictBar);
    root.append(notice, status, interactiveArea);

    const tabs = el(doc, 'div', null, 'llm-settings-tabs');
    tabs.id = 'pcTabs'; tabs.setAttribute('role', 'tablist'); tabs.setAttribute('aria-label', '検査値カタログ管理');
    const tabDefs = [['entries', '項目一覧'], ['sources', '組み込み出どころ'], ['sets', '集合と順番'], ['history', '履歴と復元'], ['transfer', '取り込み・書き出し']];
    const panels = {}, tabButtons = [];
    function activateTab(idx, focus) {
      tabButtons.forEach((btn, i) => {
        btn.setAttribute('aria-selected', String(i === idx));
        btn.tabIndex = i === idx ? 0 : -1;
        panels[btn.dataset.panel].hidden = i !== idx;
      });
      if (focus) tabButtons[idx].focus();
      if (tabDefs[idx][0] === 'history' && !corruptState) loadHistory();
    }
    tabDefs.forEach(([id, label], idx) => {
      const btn = mkBtn(label, `pc-tab-${id}`, () => activateTab(idx, false), { panel: id });
      btn.setAttribute('role', 'tab'); btn.setAttribute('aria-controls', `pc-panel-${id}`);
      btn.addEventListener('keydown', (ev) => {
        const next = { ArrowRight: (idx + 1) % 5, ArrowLeft: (idx + 4) % 5, Home: 0, End: 4 }[ev.key];
        if (next !== undefined) { ev.preventDefault(); activateTab(next, true); }
      });
      const panel = el(doc, 'div', null, 'llm-settings-panel');
      panel.id = `pc-panel-${id}`; panel.dataset.panel = id;
      panel.setAttribute('role', 'tabpanel'); panel.setAttribute('aria-labelledby', btn.id);
      tabButtons.push(btn); tabs.appendChild(btn); panels[id] = panel;
    });
    interactiveArea.appendChild(tabs);
    tabDefs.forEach(([id]) => interactiveArea.appendChild(panels[id]));
    activateTab(0, false);

    function setStatus(text, isError) {
      if (gone) return;
      status.textContent = text;
      status.className = isError ? 'ui-status error' : 'ui-status';
      status.setAttribute('role', isError ? 'alert' : 'status');
    }
    function updateBadges() {
      revBadge.textContent = corruptState ? 'revision: 破損状態' : `revision: ${serverRevision}`;
      dirtyBadge.textContent = corruptState ? '復旧待ち' : (dirty ? '未保存の変更があります' : '保存済み');
      saveBtn.disabled = Boolean(busy || corruptState || !draft);
    }
    function canFocusNode(node) {
      return Boolean(node && node.isConnected && !node.disabled && typeof node.focus === 'function'
        && !node.closest('[hidden]') && !node.closest('[inert]'));
    }
    function restoreFocusAfterWrite(prevFocus, prevId, fallbackFn) {
      const active = doc.activeElement;
      if (active && active !== doc.body && active !== doc.documentElement && !interactiveArea.contains(active)) return;
      const activeTab = tabButtons.find((b) => b.getAttribute('aria-selected') === 'true');
      const candidates = [prevFocus, prevId ? doc.getElementById(prevId) : null, fallbackFn ? fallbackFn() : null, activeTab, saveBtn, reloadBtn];
      for (const cand of candidates) {
        if (canFocusNode(cand)) { cand.focus(); return; }
      }
    }
    async function withWriteLock(triggerEl, workFn, fallbackFocusFn) {
      if (busy) return;
      const g = generation;
      const prevFocus = (doc.activeElement && interactiveArea.contains(doc.activeElement)) ? doc.activeElement : (triggerEl || null);
      const prevId = prevFocus && prevFocus.id ? prevFocus.id : null;
      busy = true;
      loadSerial += 1;
      interactiveArea.inert = true;
      interactiveArea.setAttribute('inert', '');
      interactiveArea.setAttribute('aria-busy', 'true');
      updateBadges();
      try {
        await workFn(g);
      } finally {
        busy = false;
        interactiveArea.inert = false;
        interactiveArea.removeAttribute('inert');
        interactiveArea.removeAttribute('aria-busy');
        if (alive(g)) {
          updateBadges();
          restoreFocusAfterWrite(prevFocus, prevId, fallbackFocusFn);
        }
      }
    }
    const markDirty = () => {
      dirty = true;
      loadSerial += 1;
      updateBadges();
      if (status.textContent === '読み込み中…') setStatus('未保存の変更があります。', false);
    };
    async function confirmDiscardDraft(title, body, triggerEl) {
      if (!dirty || !draft) return true;
      if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.confirm === 'function') {
        return Boolean(await global.VulixConfirmDialog.confirm({
          title, body, confirmLabel: '破棄して続ける', cancelLabel: 'やめる',
          danger: true, triggerEl,
        }));
      }
      if (typeof global.confirm === 'function') return Boolean(global.confirm(`${title}\n${body}`));
      return false;
    }
    function apiError(res, fallback) {
      const code = res?.data?.code;
      if (code === 'preview_stale' || code === 'preview_mismatch') {
        return '下見の後に内容・出どころ・版が変わりました。再度「下見を実行」してから確定してください。';
      }
      if (code === 'revision_conflict') {
        return '別の操作で更新されました（409 競合）。入力中の下書きは保持しています。';
      }
      if (res?.kind === 'unauthorized' || res?.status === 401) return '操作用の認証が切れました（401）。再認証してください。';
      if (res?.kind === 'network_error') return 'サーバーに接続できません。serve の状態を確認してください。';
      return String(res?.data?.error || res?.errorMessage || fallback);
    }
    function entryValueSummary(e) {
      if ('literal' in e) return `文字列 (literal): ${e.literal}`;
      if ('secret_ref' in e) return `秘密参照 (secret_ref): ${e.secret_ref}（実値非公開）`;
      if ('source_ref' in e) return `組み込み参照 (${e.source_ref.source}): ${e.source_ref.path}#${e.source_ref.key}[${e.source_ref.ordinal}]`;
      return '—';
    }

    function renderCorruptBar() {
      corruptBar.replaceChildren();
      if (!corruptState) { corruptBar.hidden = true; corruptBar.style.display = 'none'; return; }
      const msg = corruptState.backup_name
        ? `保存設定が破損しています（退避ファイル: ${corruptState.backup_name}）。自動初期化はしません。取り込みタブから復旧してください。`
        : '検査値カタログの保存節が破損しています。自動初期化はしません。他の設定を保ったまま取り込みタブから復旧してください。';
      corruptBar.append(el(doc, 'p', msg), mkBtn('取り込みタブで復旧する', 'pcCorruptRecoverBtn', () => activateTab(4, true)));
      corruptBar.hidden = false; corruptBar.style.display = '';
    }

    function showConflictBar() {
      conflictBar.replaceChildren();
      if (!draft) { conflictBar.hidden = true; conflictBar.style.display = 'none'; return; }
      conflictBar.appendChild(el(doc, 'p', '別の操作で更新されました（409 競合）。入力中の下書きは消さずに保持しています。最新を読み込んで選んでください。'));
      const holder = el(doc, 'div'); holder.id = 'pcConflictDiff';
      const checkBtn = mkBtn('最新を読み込んで差分を確認', 'pcConflictCheckBtn', async () => {
        const g = generation;
        const res = await api.get(PC_BASE);
        if (!alive(g)) return;
        if (!res.ok || !res.data?.current) {
          holder.replaceChildren(el(doc, 'p', apiError(res, '最新を取得できませんでした。'), 'ui-status error'));
          return;
        }
        const latest = res.data;
        const draftSummary = draft
          ? `下書き: 項目 ${draft.entries.length} 件 / 集合 ${draft.sets.length} 件`
          : '下書きなし';
        const sum = el(doc, 'p',
          `サーバー最新 revision ${latest.revision}: 項目 ${latest.current.entries.length} 件 / 集合 ${latest.current.sets.length} 件`
          + ` ｜ ${draftSummary}`);
        const act = el(doc, 'div', null, 'ui-actions');
        act.append(
          mkBtn(`最新 revision (${latest.revision}) へ合わせて下書きを保持`, 'pcConflictAdoptBtn', () => {
            serverRevision = latest.revision; sources = latest.sources || sources;
            availSecrets = latest.available_secret_refs || availSecrets;
            conflictBar.hidden = true; conflictBar.style.display = 'none'; updateBadges();
            setStatus(`最新 revision (${latest.revision}) に合わせました。「変更を保存」で確定してください。`, false);
          }),
          mkBtn('下書きを破棄して最新を読み込む', 'pcConflictDiscardBtn', () => {
            applyServerData(latest); setStatus('最新の設定を読み込みました。', false);
          }),
        );
        holder.replaceChildren(sum, act);
      });
      const row = el(doc, 'div', null, 'ui-actions'); row.appendChild(checkBtn);
      conflictBar.append(row, holder);
      conflictBar.hidden = false; conflictBar.style.display = '';
    }

    function filterLocal() {
      const q = (filters.q || '').trim().toLocaleLowerCase();
      return (draft.entries || []).filter((e) => {
        const c = compatMap[`${e.id}@${e.version}`] || { status: 'unknown', reason_code: 'input_context_missing' };
        const src = 'literal' in e ? 'literal' : 'secret_ref' in e ? 'secret_ref' : (e.source_ref?.source || '');
        if (filters.check && e.check !== filters.check) return false;
        if (filters.category && e.category.toLocaleLowerCase() !== filters.category.trim().toLocaleLowerCase()) return false;
        if (filters.tag && !(e.tags || []).some((t) => t.toLocaleLowerCase() === filters.tag.trim().toLocaleLowerCase())) return false;
        if (filters.purpose && !e.purpose.toLocaleLowerCase().includes(filters.purpose.trim().toLocaleLowerCase())) return false;
        if (filters.source && src !== filters.source) return false;
        if (filters.compatibility && c.status !== filters.compatibility) return false;
        if (filters.condition && !Object.entries(e.conditions || {}).some(([k, v]) => `${k}=${v}`.toLocaleLowerCase().includes(filters.condition.trim().toLocaleLowerCase()))) return false;
        if (q) {
          const hay = [e.id, e.name, e.check, e.category, e.purpose, ...(e.tags || []), e.literal || '', e.secret_ref || '',
            e.source_ref?.source || '', e.source_ref?.path || '', e.source_ref?.key || ''];
          if (!hay.some((s) => String(s).toLocaleLowerCase().includes(q))) return false;
        }
        return true;
      }).map((e) => ({ entry: e, compatibility: compatMap[`${e.id}@${e.version}`] || { status: 'unknown', reason_code: 'input_context_missing' } }));
    }

    function renderEntries() {
      const panel = panels.entries; panel.replaceChildren();
      if (!draft) { panel.appendChild(el(doc, 'p', corruptState ? '破損中のため表示できません。取り込みタブから復旧してください。' : '読み込み中…', 'ui-note')); return; }

      const fbar = el(doc, 'div', null, 'llm-connection-editor');
      fbar.appendChild(el(doc, 'h4', '検索と絞り込み'));
      const qIn = mkInput(fbar, 'キーワード（ID・名前・値・用途）', 'pcFilterQuery', filters.q, { type: 'search', maxLength: 256 });
      const chkSel = mkSelect(fbar, '検査 (check)', 'pcFilterCheck', [['', '（すべて）'], ...PC_ALL_CHECKS.map((c) => [c, c])], filters.check);
      const catIn = mkInput(fbar, 'カテゴリ (category)', 'pcFilterCategory', filters.category, { maxLength: 128 });
      const tagIn = mkInput(fbar, 'タグ (tag)', 'pcFilterTag', filters.tag, { maxLength: 64 });
      const purpIn = mkInput(fbar, '用途 (purpose)', 'pcFilterPurpose', filters.purpose, { maxLength: 256 });
      const srcSel = mkSelect(fbar, '出どころ (source)', 'pcFilterSource', [
        ['', '（すべて）'], ['literal', '利用者文字列'], ['secret_ref', '秘密参照'],
        ['default', '既定 YAML'], ['community', 'コミュニティ YAML'], ['scanner', 'スキャナ固定'],
      ], filters.source);
      const compSel = mkSelect(fbar, '互換性状態', 'pcFilterCompat', [['', '（すべて）'], ...Object.entries(PC_COMPAT)], filters.compatibility);
      const condIn = mkInput(fbar, '適用条件 (carrier/value_kind/transport 等)', 'pcFilterCondition', filters.condition, { maxLength: 256 });
      const fActs = el(doc, 'div', null, 'ui-actions');
      fActs.append(
        mkBtn('検索', 'pcSearchBtn', () => {
          filters = { q: qIn.value, check: chkSel.value, category: catIn.value, tag: tagIn.value,
            purpose: purpIn.value, source: srcSel.value, compatibility: compSel.value, condition: condIn.value, offset: 0, limit: filters.limit };
          if (dirty) renderEntries(); else load();
        }),
        mkBtn('項目を追加', 'pcAddEntryBtn', () => { editingTargetId = ''; editorDraft = initEditorDraft(null); renderEntries(); }),
      );
      fbar.appendChild(fActs); panel.appendChild(fbar);

      if (editingTargetId !== null) {
        const vers = editingTargetId ? draft.entries.filter((e) => e.id === editingTargetId) : [];
        panel.appendChild(buildEntryEditor(vers.length ? vers.reduce((a, b) => (a.version >= b.version ? a : b)) : null));
      }

      const items = dirty ? filterLocal() : (pageData.items || []);
      const total = dirty ? items.length : (pageData.total || 0);
      const pager = el(doc, 'div', null, 'ui-actions');
      const info = el(doc, 'span', `表示: ${items.length} / 全 ${total} 件（下書き総数 ${draft.entries.length} 件）`, 'ui-note');
      info.id = 'pcPageInfo';
      const prevBtn = mkBtn('前へ', 'pcPrevPageBtn', () => { filters.offset = Math.max(0, filters.offset - filters.limit); load(); });
      prevBtn.disabled = dirty || filters.offset <= 0;
      const nextBtn = mkBtn('次へ', 'pcNextPageBtn', () => { filters.offset += filters.limit; load(); });
      nextBtn.disabled = dirty || !pageData.has_more;
      pager.append(info, prevBtn, nextBtn); panel.appendChild(pager);

      const list = el(doc, 'div'); list.id = 'pcEntriesList';
      if (!items.length) list.appendChild(el(doc, 'p', '条件に合う項目はありません。', 'ui-note'));
      items.forEach(({ entry, compatibility }) => {
        const row = el(doc, 'article', null, 'llm-connection-row');
        row.dataset.entryId = entry.id; row.dataset.entryVersion = String(entry.version);
        const cSt = compatibility?.status || 'unknown';
        row.appendChild(el(doc, 'h4', `${entry.id}@v${entry.version} · ${entry.name || '（無題）'} [${entry.enabled ? '有効' : '無効'}]`));
        row.appendChild(el(doc, 'p', entryValueSummary(entry), 'ui-code-wrap'));
        const condTxt = Object.entries(entry.conditions || {}).map(([k, v]) => `${k}=${v}`).join(', ') || 'なし';
        row.appendChild(el(doc, 'p',
          `check: ${entry.check} ｜ category: ${entry.category} ｜ tags: ${(entry.tags || []).join(', ') || '—'}`
          + ` ｜ 用途: ${entry.purpose || '—'} ｜ 条件: ${condTxt}`
          + ` ｜ ${PC_COMPAT[cSt] || cSt} (${compatibility?.reason_code || 'input_context_missing'})`, 'ui-note'));
        const acts = el(doc, 'div', null, 'ui-actions');
        acts.appendChild(mkBtn('新版を作成して編集', '', () => {
          const latest = draft.entries.filter((e) => e.id === entry.id).reduce((a, b) => (a.version >= b.version ? a : b));
          editingTargetId = entry.id; editorDraft = initEditorDraft(latest); renderEntries();
        }, { entryAction: 'edit' }));
        if (entry.enabled) {
          acts.appendChild(mkBtn('無効化（新版）', '', () => {
            const latest = draft.entries.filter((e) => e.id === entry.id).reduce((a, b) => (a.version >= b.version ? a : b));
            draft.entries.push(Object.assign(deepClone(latest), { version: latest.version + 1, enabled: false }));
            markDirty(); renderAll();
          }, { entryAction: 'disable' }));
        }
        row.appendChild(acts); list.appendChild(row);
      });
      panel.appendChild(list);
    }

    function initEditorDraft(existing) {
      const supp = sources.filter((s) => s.supported && s.count > 0);
      const srcIdx = existing?.source_ref
        ? Math.max(0, supp.findIndex((s) => s.source_ref.source === existing.source_ref.source && s.source_ref.key === existing.source_ref.key))
        : 0;
      const cond = existing?.conditions || {};
      return {
        id: existing?.id || '',
        name: existing?.name || '',
        check: existing?.check || 'xss',
        category: existing?.category || 'custom',
        tagsText: (existing?.tags || []).join(', '),
        purpose: existing?.purpose || '',
        enabled: existing ? Boolean(existing.enabled) : true,
        valueKind: existing?.secret_ref ? 'secret_ref' : existing?.source_ref ? 'source_ref' : 'literal',
        literal: existing?.literal || '',
        secretRef: existing?.secret_ref || '',
        sourceIdx: String(srcIdx),
        sourceOrd: String(existing?.source_ref?.ordinal ?? 0),
        carrier: cond.carrier || '',
        value_kind: cond.value_kind || '',
        transport: cond.transport || '',
        operation_id: cond.operation_id || '',
        pointer: cond.pointer || '',
        contract_ref: existing?.contract_ref ? deepClone(existing.contract_ref) : null,
      };
    }

    function buildEntryEditor(existing) {
      if (!editorDraft) editorDraft = initEditorDraft(existing);
      const ed = editorDraft;
      const form = el(doc, 'div', null, 'llm-connection-editor'); form.id = 'pcEntryEditor';
      form.appendChild(el(doc, 'h4', existing ? `新版 (v${existing.version + 1}) を作成: ${existing.id}` : '新しい検査値項目'));
      const idIn = mkInput(form, '項目 ID（英数字・記号 _ . : -）', 'pcEntryId', existing ? existing.id : ed.id, { maxLength: 128, placeholder: 'custom-probe-1' });
      if (existing) idIn.disabled = true;
      const nameIn = mkInput(form, '表示名', 'pcEntryName', ed.name, { maxLength: 256 });
      const chkSel = mkSelect(form, '対象検査 (check)', 'pcEntryCheck', PC_ALL_CHECKS.map((c) => [c, c]), ed.check);
      const catIn = mkInput(form, 'カテゴリ (category)', 'pcEntryCategory', ed.category, { maxLength: 128 });
      const tagsIn = mkInput(form, 'タグ（カンマ区切り・最大 20 個）', 'pcEntryTags', ed.tagsText, { maxLength: 512 });
      const purpIn = mkInput(form, '用途の説明', 'pcEntryPurpose', ed.purpose, { maxLength: 256 });
      const enLabel = el(doc, 'label', null, 'ui-checkbox-label llm-setting-check');
      const enCb = el(doc, 'input'); enCb.type = 'checkbox'; enCb.id = 'pcEntryEnabled'; enCb.checked = Boolean(ed.enabled);
      enLabel.append(enCb, doc.createTextNode(' 有効 (enabled)')); form.appendChild(enLabel);

      idIn.addEventListener('input', () => { ed.id = idIn.value; });
      nameIn.addEventListener('input', () => { ed.name = nameIn.value; });
      chkSel.addEventListener('change', () => { ed.check = chkSel.value; });
      catIn.addEventListener('input', () => { ed.category = catIn.value; });
      tagsIn.addEventListener('input', () => { ed.tagsText = tagsIn.value; });
      purpIn.addEventListener('input', () => { ed.purpose = purpIn.value; });
      enCb.addEventListener('change', () => { ed.enabled = enCb.checked; });

      const valKindSel = mkSelect(form, '値の種類', 'pcEntryValueKind', [
        ['literal', '利用者文字列 (literal)'], ['secret_ref', '既存の秘密参照 (secret_ref)'], ['source_ref', '組み込み出どころ参照 (source_ref)'],
      ], ed.valueKind);
      const valBox = el(doc, 'div'); valBox.id = 'pcEntryValueBox'; form.appendChild(valBox);
      let vc = {};
      function renderValChoice() {
        valBox.replaceChildren(); vc = {};
        if (valKindSel.value === 'literal') {
          vc.literal = mkInput(valBox, '値（UTF-8 最大 4096 bytes・文字として描画）', 'pcEntryLiteral', ed.literal, { maxLength: 4096 });
          vc.literal.addEventListener('input', () => { ed.literal = vc.literal.value; });
        } else if (valKindSel.value === 'secret_ref') {
          const ch = [['', '（参照名を選択）'], ...availSecrets.map((n) => [n, `${n}（設定済み）`])];
          if (ed.secretRef && !availSecrets.includes(ed.secretRef)) ch.push([ed.secretRef, `${ed.secretRef}（未設定）`]);
          vc.secSel = mkSelect(valBox, '既存の環境変数参照（実値は入力しません）', 'pcEntrySecretSelect', ch, ed.secretRef);
          vc.secIn = mkInput(valBox, 'または参照名（WSCAN_TV_* 等）', 'pcEntrySecretRef', ed.secretRef, { maxLength: 128, placeholder: 'WSCAN_TV_SAMPLE' });
          vc.secSel.addEventListener('change', () => { if (vc.secSel.value) { vc.secIn.value = vc.secSel.value; ed.secretRef = vc.secSel.value; } });
          vc.secIn.addEventListener('input', () => { ed.secretRef = vc.secIn.value; });
          valBox.appendChild(el(doc, 'p', '秘密の実値は貼り付けないでください。環境変数名の参照だけを保存します。', 'ui-note'));
        } else {
          vc.supp = sources.filter((s) => s.supported && s.count > 0);
          const ch = vc.supp.map((s, i) => [String(i), `${s.source_ref.source}:${s.source_ref.key} (${s.count} 件)`]);
          vc.srcSel = mkSelect(valBox, '対応する組み込み出どころ', 'pcEntrySourceSelect', ch.length ? ch : [['', '（なし）']], ed.sourceIdx);
          vc.srcOrd = mkInput(valBox, '位置 (ordinal, 0 始まり)', 'pcEntrySourceOrdinal', ed.sourceOrd, { type: 'number' });
          vc.srcSel.addEventListener('change', () => { ed.sourceIdx = vc.srcSel.value; });
          vc.srcOrd.addEventListener('input', () => { ed.sourceOrd = vc.srcOrd.value; });
          valBox.appendChild(el(doc, 'p', '組み込みの本文は複製せず、参照（digest・ordinal）だけを保存します。', 'ui-note'));
        }
      }
      valKindSel.addEventListener('change', () => { ed.valueKind = valKindSel.value; renderValChoice(); });
      renderValChoice();

      const cCarrier = mkSelect(form, '条件: carrier', 'pcCondCarrier', PC_CARRIERS, ed.carrier);
      const cValKind = mkSelect(form, '条件: value_kind', 'pcCondValueKind', PC_VALUE_KINDS, ed.value_kind);
      const cTrans = mkSelect(form, '条件: transport', 'pcCondTransport', PC_TRANSPORTS, ed.transport);
      const cOp = mkInput(form, '条件: operation_id', 'pcCondOp', ed.operation_id, { maxLength: 2048 });
      const cPtr = mkInput(form, '条件: pointer (JSON Pointer)', 'pcCondPointer', ed.pointer, { maxLength: 2048, placeholder: '/field' });
      cCarrier.addEventListener('change', () => { ed.carrier = cCarrier.value; });
      cValKind.addEventListener('change', () => { ed.value_kind = cValKind.value; });
      cTrans.addEventListener('change', () => { ed.transport = cTrans.value; });
      cOp.addEventListener('input', () => { ed.operation_id = cOp.value; });
      cPtr.addEventListener('input', () => { ed.pointer = cPtr.value; });
      const errBox = el(doc, 'p', '', 'ui-status error'); errBox.id = 'pcEntryEditorError'; errBox.hidden = true; form.appendChild(errBox);

      const acts = el(doc, 'div', null, 'ui-actions');
      acts.append(
        mkBtn('下書きへ反映', 'pcEntryApplyBtn', () => {
          const eid = existing ? existing.id : idIn.value.trim();
          const fail = (m) => { errBox.textContent = m; errBox.hidden = false; };
          if (!eid) return fail('項目 ID は必須です。');
          if (!existing && draft.entries.some((e) => e.id === eid)) return fail(`項目 ID「${eid}」は既に存在します。`);
          const conditions = {};
          [['carrier', cCarrier.value], ['value_kind', cValKind.value], ['transport', cTrans.value],
            ['operation_id', cOp.value.trim()], ['pointer', cPtr.value.trim()]].forEach(([k, v]) => { if (v) conditions[k] = v; });
          const next = {
            id: eid, version: existing ? existing.version + 1 : 1, enabled: enCb.checked, name: nameIn.value,
            check: chkSel.value, category: catIn.value.trim() || 'custom',
            tags: tagsIn.value.split(',').map((t) => t.trim()).filter(Boolean), purpose: purpIn.value, conditions,
          };
          if (ed.contract_ref) next.contract_ref = deepClone(ed.contract_ref);
          if (valKindSel.value === 'literal') next.literal = vc.literal.value;
          else if (valKindSel.value === 'secret_ref') {
            const ref = (vc.secIn.value || vc.secSel.value || '').trim();
            if (!ref) return fail('秘密参照名を指定してください。');
            next.secret_ref = ref;
          } else {
            const s = (vc.supp || [])[Number(vc.srcSel.value)], ord = parseInt(vc.srcOrd.value, 10);
            if (!s || !Number.isInteger(ord) || ord < 0 || ord >= s.count) return fail('有効な組み込み出どころと ordinal を指定してください。');
            next.check = s.source_ref.key; next.source_ref = Object.assign({}, s.source_ref, { ordinal: ord });
          }
          draft.entries.push(next); editingTargetId = null; editorDraft = null; markDirty(); renderAll();
        }),
        mkBtn('キャンセル', 'pcEntryCancelBtn', () => { editingTargetId = null; editorDraft = null; renderEntries(); }),
      );
      form.appendChild(acts);
      return form;
    }

    function renderSources() {
      const panel = panels.sources; panel.replaceChildren();
      const supCnt = sources.filter((s) => s.supported).length;
      panel.appendChild(el(doc, 'p',
        `組み込み出どころ一覧（本文は複製せず件数と参照のみ表示）: 標準候補列対応 ${supCnt} 件 / 集合未対応（参照のみ） ${sources.length - supCnt} 件。`, 'ui-note'));
      const wrap = el(doc, 'div', null, 'ui-table-wrap'); wrap.tabIndex = 0; wrap.setAttribute('aria-label', '組み込み出どころ一覧テーブル');
      const table = el(doc, 'table', null, 'ui-table'); table.id = 'pcSourcesTable';
      const hr = el(doc, 'tr');
      ['出どころ', 'パス', 'キー', '件数', '集合への追加可否・理由', '操作'].forEach((h) => hr.appendChild(el(doc, 'th', h)));
      const thead = el(doc, 'thead'); thead.appendChild(hr); table.appendChild(thead);
      const tbody = el(doc, 'tbody');
      sources.forEach((rec) => {
        const s = rec.source_ref, tr = el(doc, 'tr');
        tr.dataset.sourceKey = `${s.source}:${s.path}:${s.key}`;
        tr.append(el(doc, 'td', s.source), el(doc, 'td', s.path, 'ui-code-wrap'), el(doc, 'td', s.key, 'ui-code-wrap'),
          el(doc, 'td', rec.count == null ? '件数不明' : `${rec.count} 件`),
          el(doc, 'td', PC_SRC_REASON[rec.reason_code] || rec.reason_code, 'ui-data-cell'));
        const tdAct = el(doc, 'td');
        if (rec.supported && rec.count > 0 && draft && !corruptState) {
          tdAct.appendChild(mkBtn('参照を複製', '', () => {
            let n = 1, id = `${s.source}-${s.key}-ref-1`;
            while (draft.entries.some((e) => e.id === id)) id = `${s.source}-${s.key}-ref-${++n}`;
            draft.entries.push({ id, version: 1, enabled: true, name: `${s.source} ${s.key} [0]`, check: s.key,
              category: 'builtin-ref', tags: [], purpose: '組み込み参照コピー', conditions: {},
              source_ref: Object.assign({}, s, { ordinal: 0 }) });
            markDirty(); renderAll();
            setStatus(`組み込み参照「${id}」を下書きへ追加しました（本文は複製していません）。`, false);
          }, { copySource: `${s.source}:${s.key}` }));
        } else tdAct.appendChild(el(doc, 'span', '参照のみ', 'ui-note'));
        tr.appendChild(tdAct); tbody.appendChild(tr);
      });
      table.appendChild(tbody); wrap.appendChild(table); panel.appendChild(wrap);
    }

    function renderSets() {
      const panel = panels.sets; panel.replaceChildren();
      if (!draft) { panel.appendChild(el(doc, 'p', corruptState ? '破損中のため集合を編集できません。' : '読み込み中…', 'ui-note')); return; }
      const unsupCnt = sources.filter((s) => !s.supported).length;
      panel.appendChild(el(doc, 'p',
        `集合は共通標準候補列を通る 4 検査（${PC_STD_CHECKS.join(', ')}）のみ作成できます。append は後ろへ追加、replace は標準候補列だけを置き換えます（未対応・補助出どころ ${unsupCnt} 件や補助 wave は残ります）。`, 'ui-note'));

      const selBox = el(doc, 'div', null, 'llm-connection-editor');
      selBox.appendChild(el(doc, 'h4', '検査ごとの選択集合 (active_selection)'));
      PC_STD_CHECKS.forEach((chk) => {
        const ms = (draft.sets || []).filter((s) => s.check === chk);
        const sel = mkSelect(selBox, `${chk} の選択集合`, `pcActiveSet-${chk}`,
          [['', '（未選択・既定）'], ...ms.map((s) => [s.id, `${s.id} (${s.mode}, ${s.refs.length} 件)`])], draft.active_selection[chk] || '');
        sel.addEventListener('change', () => {
          if (sel.value) draft.active_selection[chk] = sel.value; else delete draft.active_selection[chk];
          markDirty();
        });
      });
      panel.appendChild(selBox);

      const cBox = el(doc, 'div', null, 'llm-connection-editor');
      cBox.appendChild(el(doc, 'h4', '集合を作成'));
      const sidIn = mkInput(cBox, '集合 ID', 'pcNewSetId', '', { maxLength: 128, placeholder: 'xss-custom' });
      const schkSel = mkSelect(cBox, '対象検査（標準 4 検査のみ）', 'pcNewSetCheck', PC_STD_CHECKS.map((c) => [c, c]), 'xss');
      const smodeSel = mkSelect(cBox, '適用方式', 'pcNewSetMode', [['append', 'append（後ろへ追加）'], ['replace', 'replace（標準列のみ置換）']], 'append');
      const sErr = el(doc, 'p', '', 'ui-status error'); sErr.hidden = true;
      cBox.append(sErr, mkBtn('集合を追加', 'pcCreateSetBtn', () => {
        const sid = sidIn.value.trim();
        if (!sid || draft.sets.some((s) => s.id === sid)) {
          sErr.textContent = !sid ? '集合 ID は必須です。' : `集合 ID「${sid}」は既に存在します。`;
          sErr.hidden = false; return;
        }
        sErr.hidden = true;
        draft.sets.push({ id: sid, check: schkSel.value, mode: smodeSel.value, refs: [] });
        markDirty(); renderSets();
      }));
      panel.appendChild(cBox);

      const list = el(doc, 'div'); list.id = 'pcSetsList';
      if (!draft.sets.length) list.appendChild(el(doc, 'p', '集合はまだありません。', 'ui-note'));
      draft.sets.forEach((group, gIdx) => {
        const card = el(doc, 'article', null, 'llm-connection-row'); card.dataset.setId = group.id;
        card.appendChild(el(doc, 'h4', `${group.id} · ${group.check} (${group.mode}) · ${group.refs.length} 件`));
        const mSel = mkSelect(card, '適用方式', `pcSetMode-${group.id}`, [['append', 'append'], ['replace', 'replace']], group.mode);
        mSel.addEventListener('change', () => { group.mode = mSel.value; markDirty(); renderSets(); });
        const elig = draft.entries.filter((e) => e.check === group.check && e.source_ref?.source !== 'scanner');
        const addRow = el(doc, 'div', null, 'ui-actions');
        const refSel = mkSelect(addRow, '追加する項目（版固定）', `pcSetAddRef-${group.id}`,
          [['', '（項目を選択）'], ...elig.map((e) => [`${e.id}@${e.version}`, `${e.id}@v${e.version} (${e.name || e.id})`])], '');
        addRow.append(
          mkBtn('集合へ追加', '', () => {
            if (!refSel.value) return;
            const [eid, vs] = refSel.value.split('@'), ver = Number(vs);
            if (!group.refs.some((r) => r.entry_id === eid && r.version === ver)) {
              group.refs.push({ entry_id: eid, version: ver }); markDirty(); renderSets();
            }
          }, { setAction: 'add-ref' }),
          mkBtn('集合を削除', '', () => {
            draft.sets.splice(gIdx, 1);
            if (draft.active_selection[group.check] === group.id) delete draft.active_selection[group.check];
            markDirty(); renderSets();
          }, { setAction: 'delete-set' }),
        );
        card.appendChild(addRow);
        const ol = el(doc, 'ol');
        group.refs.forEach((ref, rIdx) => {
          const li = el(doc, 'li'); li.dataset.refKey = `${ref.entry_id}@${ref.version}`;
          const up = mkBtn('上へ', '', () => { [group.refs[rIdx - 1], group.refs[rIdx]] = [group.refs[rIdx], group.refs[rIdx - 1]]; markDirty(); renderSets(); }, { refAction: 'up' });
          up.disabled = rIdx === 0;
          const dn = mkBtn('下へ', '', () => { [group.refs[rIdx + 1], group.refs[rIdx]] = [group.refs[rIdx], group.refs[rIdx + 1]]; markDirty(); renderSets(); }, { refAction: 'down' });
          dn.disabled = rIdx === group.refs.length - 1;
          const rm = mkBtn('外す', '', () => { group.refs.splice(rIdx, 1); markDirty(); renderSets(); }, { refAction: 'remove' });
          li.append(el(doc, 'span', `#${rIdx + 1} ${ref.entry_id}@v${ref.version} `), up, dn, rm);
          ol.appendChild(li);
        });
        card.appendChild(ol); list.appendChild(card);
      });
      panel.appendChild(list);
    }

    async function loadHistory() {
      const g = generation, res = await api.get(`${PC_BASE}/history`);
      if (alive(g) && res.ok && res.data) {
        const hadFocus = Boolean(doc.activeElement && panels.history.contains(doc.activeElement));
        const focusedRev = hadFocus ? (doc.activeElement.dataset?.restoreRevision || '') : '';
        historyItems = res.data.history || [];
        renderHistory();
        if (hadFocus) {
          const nextBtn = focusedRev ? panels.history.querySelector(`button[data-restore-revision="${focusedRev}"]`) : null;
          if (canFocusNode(nextBtn)) nextBtn.focus();
          else if (canFocusNode(tabButtons[3])) tabButtons[3].focus();
        }
      }
    }

    function renderHistory() {
      const panel = panels.history; panel.replaceChildren();
      panel.appendChild(el(doc, 'p', '直近 20 件の過去版を保持します。復元は過去版を再検証し、新しい revision として保存します。', 'ui-note'));
      const list = el(doc, 'div'); list.id = 'pcHistoryList';
      if (!historyItems.length) list.appendChild(el(doc, 'p', '履歴はまだありません。', 'ui-note'));
      historyItems.forEach((it) => {
        const row = el(doc, 'article', null, 'llm-connection-row'); row.dataset.historyRevision = String(it.revision);
        row.appendChild(el(doc, 'h4', `revision ${it.revision} · ${it.operation}${it.restored_from != null ? ` (restored from rev ${it.restored_from})` : ''}`));
        row.appendChild(el(doc, 'p', `日時: ${it.saved_at} ｜ 操作者: ${it.actor} ｜ 項目 ${it.summary?.entries ?? 0} 件 / 集合 ${it.summary?.sets ?? 0} 件`, 'ui-note'));
        row.appendChild(mkBtn(`revision ${it.revision} を復元`, '', (btn) => restoreRevision(it.revision, btn), { restoreRevision: String(it.revision) }));
        list.appendChild(row);
      });
      panel.appendChild(list);
    }

    async function restoreRevision(targetRev, btn) {
      if (busy || corruptState) return;
      const g = generation;
      if (!(await confirmDiscardDraft('未保存の下書きを破棄して復元しますか？', `revision ${targetRev} を復元すると未保存の変更が失われます。`, btn))) {
        if (alive(g)) setStatus('復元を取り消しました。下書きを保持しています。', false);
        return;
      }
      if (!alive(g) || busy) return;
      await withWriteLock(btn, async (wg) => {
        setStatus(`revision ${targetRev} を復元しています…`, false);
        try {
          const res = await api.post(`${PC_BASE}/restore`, { revision: serverRevision, target_revision: targetRev });
          if (!alive(wg)) return;
          if (!res.ok) {
            if (res.status === 409 && res.data?.code === 'revision_conflict') showConflictBar();
            setStatus(apiError(res, '復元に失敗しました。'), true); return;
          }
          applyServerData(res.data);
          setStatus(`revision ${targetRev} を新しい revision ${res.data.revision} として復元しました。`, false);
          loadHistory();
        } catch (_) { if (alive(wg)) setStatus('サーバーに接続できません。', true); }
      }, () => panels.history.querySelector(`button[data-restore-revision="${targetRev}"]`));
    }

    function renderTransfer() {
      const panel = panels.transfer; panel.replaceChildren();
      const expBox = el(doc, 'div', null, 'llm-connection-editor'); expBox.appendChild(el(doc, 'h4', '書き出し (Export)'));
      const txtOmit = draft ? draft.entries.filter((e) => !('literal' in e) || e.literal === '' || /[\r\n]/.test(e.literal)).length : 0;
      const csvOmit = draft ? draft.sets.length + Object.keys(draft.active_selection || {}).length : 0;
      expBox.appendChild(el(doc, 'p',
        `JSON は完全往復（履歴・秘密実値・組み込み本文は非出力）。CSV は項目のみ（集合・選択 ${csvOmit} 件省略、数式対策あり、完全往復非保証）。Text は 1 行 1 値（非対象 ${txtOmit} 件・メタデータ・集合を省略）。`, 'ui-note'));
      const expRow = el(doc, 'div', null, 'ui-actions');
      [['json', 'JSON を書き出す', 'pcExportJsonBtn', 'application/json', 'payload-catalog.json'],
        ['csv', 'CSV を書き出す', 'pcExportCsvBtn', 'text/csv;charset=utf-8', 'payload-catalog.csv'],
        ['text', 'Text を書き出す', 'pcExportTextBtn', 'text/plain;charset=utf-8', 'payload-catalog.txt'],
      ].forEach(([fmt, lbl, id, mime, fname]) => {
        const b = mkBtn(lbl, id, async (btn) => {
          if (busy) return; const g = generation; btn.disabled = true;
          try {
            const res = await api.get(`${PC_BASE}/export?format=${fmt}`, { decode: 'text' });
            if (!alive(g)) return;
            if (!res.ok) { setStatus(apiError(res, '書き出しに失敗しました。'), true); return; }
            const view = doc.defaultView || global;
            const link = el(doc, 'a');
            link.href = view.URL.createObjectURL(new view.Blob([res.data || ''], { type: mime }));
            link.download = fname; doc.body.appendChild(link); link.click(); link.remove();
            view.setTimeout(() => view.URL.revokeObjectURL(link.href), 0);
            setStatus(`${fmt.toUpperCase()} を書き出しました（省略件数: ${res.headers?.get?.('X-Catalog-Missing') || '0'}）。`, false);
          } catch (_) { if (alive(g)) setStatus('書き出しに失敗しました。', true); }
          finally { if (alive(g)) btn.disabled = Boolean(corruptState); }
        });
        b.disabled = Boolean(corruptState); expRow.appendChild(b);
      });
      expBox.appendChild(expRow); panel.appendChild(expBox);

      const impBox = el(doc, 'div', null, 'llm-connection-editor'); impBox.appendChild(el(doc, 'h4', '取り込み (Import・下見と確認)'));
      const fmtSel = mkSelect(impBox, '形式 (format)', 'pcImportFormat', [['json', 'JSON'], ['csv', 'CSV（項目のみ）'], ['text', 'Text（1 行 1 値）']], importDraft.format);
      const modeSel = mkSelect(impBox, '取り込み方式 (mode)', 'pcImportMode', [['replace', 'replace（全体を置き換え）'], ['append', 'append（既存へ追加）']], importDraft.mode);
      const txtChkSel = mkSelect(impBox, 'Text 用 check', 'pcImportTextCheck', PC_ALL_CHECKS.map((c) => [c, c]), importDraft.check);
      const txtCatIn = mkInput(impBox, 'Text 用 category', 'pcImportTextCategory', importDraft.category, { maxLength: 128 });
      const textArea = el(doc, 'textarea', null, 'ui-input'); textArea.rows = 4; textArea.value = importDraft.rawText;
      mkField(impBox, '取り込み内容（貼り付けまたはファイル選択）', 'pcImportText', textArea);
      const syncImportDraft = () => {
        importDraft = { format: fmtSel.value, mode: modeSel.value, check: txtChkSel.value, category: txtCatIn.value, rawText: textArea.value };
      };
      [fmtSel, modeSel, txtChkSel].forEach((n) => n.addEventListener('change', syncImportDraft));
      [txtCatIn, textArea].forEach((n) => n.addEventListener('input', syncImportDraft));

      const fileLabel = el(doc, 'label', 'ファイルを選択', 'history-btn');
      const fileIn = el(doc, 'input'); fileIn.type = 'file'; fileIn.id = 'pcImportFile';
      fileIn.accept = '.json,.csv,.txt,application/json,text/csv,text/plain'; fileLabel.htmlFor = fileIn.id;
      fileIn.addEventListener('change', async () => {
        const f = fileIn.files?.[0]; fileIn.value = ''; if (!f) return;
        if (f.size > 1_000_000) { setStatus('取り込めるファイルは 1,000,000 bytes までです。', true); return; }
        textArea.value = await f.text(); syncImportDraft();
      });
      const prevBtn = mkBtn('下見を実行 (Preview)', 'pcImportPreviewBtn', async (btn) => {
        if (busy) return; const g = generation; btn.disabled = true; syncImportDraft();
        const payload = { format: fmtSel.value, mode: modeSel.value, data: textArea.value, confirm: false };
        if (payload.format === 'text') { payload.check = txtChkSel.value; payload.category = txtCatIn.value.trim() || 'draft'; }
        try {
          const res = await api.post(`${PC_BASE}/import`, payload);
          if (!alive(g)) return;
          if (!res.ok || !res.data) { pendingPreview = null; setStatus(apiError(res, '下見に失敗しました。'), true); renderTransfer(); return; }
          pendingPreview = Object.assign({}, res.data, { rawText: payload.data, check: payload.check, category: payload.category });
          setStatus(res.data.valid ? '下見に成功しました。確認して確定してください。' : '下見で検証エラーが見つかりました。', !res.data.valid);
          renderTransfer();
        } catch (_) { if (alive(g)) setStatus('サーバーに接続できません。', true); }
        finally { if (alive(g)) btn.disabled = false; }
      });
      const impRow = el(doc, 'div', null, 'ui-actions'); impRow.append(fileLabel, fileIn, prevBtn); impBox.appendChild(impRow);

      if (pendingPreview) {
        const pbox = el(doc, 'div', null, 'llm-connection-row'); pbox.id = 'pcImportPreviewBox';
        pbox.appendChild(el(doc, 'h4', pendingPreview.valid ? '下見結果: 取り込み可能' : '下見結果: エラーあり'));
        pbox.appendChild(el(doc, 'p',
          `件数: ${pendingPreview.count} ｜ 重複: ${pendingPreview.duplicates} ｜ 欠落: ${pendingPreview.missing} ｜ 空行: ${pendingPreview.blank} ｜ 基準 revision: ${pendingPreview.base_revision}`));
        if (pendingPreview.corrupt_recovery) {
          pbox.appendChild(el(doc, 'p', '復旧モード: 壊れた payload_catalog 節を上書きします。他の設定と退避ファイルは保持されます。', 'ui-status error'));
        }
        if ((pendingPreview.next_dropped_revisions || []).length) {
          pbox.appendChild(el(doc, 'p', `履歴上限（20 件）のため古い revision ${pendingPreview.next_dropped_revisions.join(', ')} が落ちます。`, 'ui-note'));
        }
        if ((pendingPreview.errors || []).length) {
          const ul = el(doc, 'ul');
          pendingPreview.errors.forEach((e) => ul.appendChild(el(doc, 'li', `行 ${e.line}: ${e.code}`)));
          pbox.appendChild(ul);
        }
        const cRow = el(doc, 'div', null, 'ui-actions');
        if (pendingPreview.valid) {
          cRow.appendChild(mkBtn('確定して取り込む', 'pcImportConfirmBtn', async (btn) => {
            if (busy || !pendingPreview) return;
            const g = generation;
            if (!(await confirmDiscardDraft('未保存の下書きを破棄して取り込みますか？', '取り込みを確定すると未保存の変更が失われます。', btn))) {
              if (alive(g)) setStatus('取り込みを取り消しました。下書きを保持しています。', false);
              return;
            }
            if (!alive(g) || busy || !pendingPreview) return;
            const body = { format: pendingPreview.format, mode: pendingPreview.mode, data: pendingPreview.rawText,
              confirm: true, revision: pendingPreview.base_revision, digest: pendingPreview.digest,
              source_digest: pendingPreview.source_digest, schema_version: pendingPreview.schema_version,
              recover: Boolean(pendingPreview.corrupt_recovery) };
            if (pendingPreview.format === 'text') { body.check = pendingPreview.check; body.category = pendingPreview.category; }
            await withWriteLock(btn, async (wg) => {
              setStatus('取り込みを確定しています…', false);
              try {
                const res = await api.post(`${PC_BASE}/import`, body);
                if (!alive(wg)) return;
                if (!res.ok) {
                  const code = res.data?.code;
                  if (code === 'preview_stale' || code === 'preview_mismatch') {
                    pendingPreview = null; renderTransfer();
                    setStatus(apiError(res, '下見のやり直しが必要です。'), true); return;
                  }
                  if (res.status === 409 && code === 'revision_conflict') {
                    if (draft) showConflictBar();
                    else { pendingPreview = null; renderTransfer(); }
                  }
                  setStatus(apiError(res, '取り込み確定に失敗しました。'), true); return;
                }
                pendingPreview = null; applyServerData(res.data); setStatus('取り込みを確定しました。', false);
              } catch (_) { if (alive(wg)) setStatus('サーバーに接続できません。', true); }
            }, () => doc.getElementById('pcImportPreviewBtn'));
          }));
        }
        cRow.appendChild(mkBtn('キャンセル', 'pcImportCancelBtn', () => {
          pendingPreview = null; setStatus('取り込みを取り消しました。何も保存していません。', false); renderTransfer();
        }));
        pbox.appendChild(cRow); impBox.appendChild(pbox);
      }
      panel.appendChild(impBox);
    }

    function applyServerData(data) {
      corruptState = null; serverRevision = data.revision ?? 0; draft = deepClone(data.current);
      sources = Array.isArray(data.sources) ? data.sources : [];
      availSecrets = Array.isArray(data.available_secret_refs) ? data.available_secret_refs : [];
      compatMap = data.entry_compatibility || {};
      pageData = data.entries_page || { items: [], total: 0, offset: 0, limit: 100, has_more: false };
      dirty = false; savedPayloadSession = null; conflictBar.hidden = true; conflictBar.style.display = 'none'; renderAll();
    }
    function renderAll() { updateBadges(); renderCorruptBar(); renderEntries(); renderSources(); renderSets(); renderTransfer(); }

    async function load(opts) {
      const myLoad = ++loadSerial, g = generation;
      activeLoads += 1;
      setStatus('読み込み中…', false);
      const qs = new URLSearchParams();
      ['q', 'check', 'category', 'tag', 'purpose', 'source', 'compatibility', 'condition'].forEach((k) => { if (filters[k]) qs.set(k, filters[k]); });
      if (filters.offset) qs.set('offset', String(filters.offset));
      if (filters.limit !== 100) qs.set('limit', String(filters.limit));
      try {
        const res = await api.get(`${PC_BASE}${qs.toString() ? `?${qs}` : ''}`);
        if (!alive(g) || myLoad !== loadSerial || (dirty && !(opts && opts.forceDiscard))) return;
        if (res.status === 409 && res.data?.code === 'catalog_corrupt') {
          corruptState = res.data; draft = null; dirty = false; savedPayloadSession = null;
          conflictBar.hidden = true; conflictBar.style.display = 'none';
          sources = Array.isArray(res.data.sources) ? res.data.sources : [];
          availSecrets = Array.isArray(res.data.available_secret_refs) ? res.data.available_secret_refs : [];
          renderAll(); setStatus(res.data.error || '保存設定が破損しています。', true); return;
        }
        if (!res.ok || !res.data?.current) { setStatus(apiError(res, '検査値カタログを取得できませんでした。'), true); return; }
        applyServerData(res.data); setStatus('読み込み完了（現時点では検査には使われません）', false);
      } catch (_) { if (alive(g) && myLoad === loadSerial) setStatus('サーバーに接続できません。', true); }
      finally {
        activeLoads = Math.max(0, activeLoads - 1);
        if (alive(g) && activeLoads === 0 && status.textContent === '読み込み中…') {
          setStatus(dirty ? '未保存の変更を保持しているため、読み込み結果を適用しませんでした。' : '読み込み完了（現時点では検査には使われません）', false);
        }
      }
    }

    async function save() {
      if (busy || !draft || corruptState) return;
      await withWriteLock(saveBtn, async (g) => {
        setStatus('保存中…', false);
        try {
          const res = await api.request(PC_BASE, { method: 'PUT', body: { revision: serverRevision, current: draft } });
          if (!alive(g)) return;
          if (!res.ok) {
            if (res.status === 409 && res.data?.code === 'revision_conflict') showConflictBar();
            setStatus(apiError(res, '保存に失敗しました。'), true); return;
          }
          applyServerData(res.data); setStatus(`保存しました（revision ${res.data.revision}）。`, false);
        } catch (_) { if (alive(g)) setStatus('サーバーに接続できません。', true); }
      });
    }

    async function reload(opts) {
      if (busy || (opts && opts.skipIfDirty && dirty)) return;
      return load();
    }

    function onBeforeUnload(ev) {
      if (!hasUnsavedWork()) return;
      ev.preventDefault();
      ev.returnValue = '';
    }
    if (win && typeof win.addEventListener === 'function') {
      win.addEventListener('beforeunload', onBeforeUnload);
    }

    if (container) container.appendChild(root);
    if (savedPayloadSession) {
      const restored = savedPayloadSession;
      savedPayloadSession = null;
      dirty = Boolean(restored.dirty);
      serverRevision = restored.serverRevision ?? 0;
      draft = deepClone(restored.draft);
      sources = Array.isArray(restored.sources) ? deepClone(restored.sources) : [];
      availSecrets = Array.isArray(restored.availSecrets) ? deepClone(restored.availSecrets) : [];
      compatMap = restored.compatMap ? deepClone(restored.compatMap) : {};
      pageData = restored.pageData ? deepClone(restored.pageData) : pageData;
      editingTargetId = restored.editingTargetId ?? null;
      editorDraft = restored.editorDraft ? deepClone(restored.editorDraft) : null;
      if (restored.importDraft) importDraft = deepClone(restored.importDraft);
      if (restored.filters) filters = deepClone(restored.filters);
      renderAll();
      setStatus('未保存の下書きと編集中の入力を復元しました（保存前の内容は保持されています）。', false);
    } else {
      load();
    }
    return {
      root, reload, getDraft: () => deepClone(draft), isDirty: () => dirty,
      destroy: () => {
        if (win && typeof win.removeEventListener === 'function') {
          win.removeEventListener('beforeunload', onBeforeUnload);
        }
        if (hasUnsavedWork() && draft) {
          savedPayloadSession = {
            dirty, serverRevision, draft: deepClone(draft),
            sources: deepClone(sources), availSecrets: deepClone(availSecrets),
            compatMap: deepClone(compatMap), pageData: deepClone(pageData),
            editingTargetId, editorDraft: deepClone(editorDraft),
            importDraft: deepClone(importDraft), filters: deepClone(filters),
          };
        } else {
          savedPayloadSession = null;
        }
        gone = true; generation += 1; api.cancelAll('Payload catalog view destroyed'); root.remove();
      },
    };
  }

  const exported = {
    create,
    createPayloadManager,
    computeSymbolicDiffLines,
    parseTypedDefault,
    formatDisplayValue,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
  if (global) {
    global.VulixTestValuesModule = exported;
    global.VulixPayloadCatalogModule = { create: createPayloadManager };
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
