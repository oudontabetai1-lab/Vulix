/* Portal, scan history, and audit views for the opt-in application shell. */
(function (global) {
  'use strict';

  const el = (tag, text, cls) => { const node = document.createElement(tag); if (text !== undefined) node.textContent = text; if (cls) node.className = cls; return node; };
  const setAttr = (node, k, v) => {
    if (typeof node.setAttribute === 'function') node.setAttribute(k, v);
    else {
      node.attributes = node.attributes || {};
      node.attributes[k] = String(v);
    }
  };
  const button = (text, action) => { const node = el('button', text, 'history-btn'); node.type = 'button'; node.addEventListener('click', action); return node; };
  const cell = (row, value, cls) => row.appendChild(el('td', value, cls));
  const knownCount = (value) => typeof value === 'number' && Number.isFinite(value) ? String(value) : '未取得';
  // 履歴の状態ラベルはポータル（history-labels.js）と共有し、生の API 値
  // （scanning 等）をそのまま見せない。
  const historyLabels = global.VulixHistoryLabels;
  const statusLabel = (value) => historyLabels.statusLabel(value);
  const canViewFindings = (scan) => {
    if (!scan || typeof scan !== 'object' || !scan.id) return false;
    if (scan.findings_available === false) return false;
    const status = String(scan.status || '').toLowerCase();
    if (['error', 'failed'].includes(status) && typeof scan.findings_count !== 'number') return false;
    return typeof scan.findings_count === 'number' || ['done', 'scanning', 'aborted', 'incomplete', 'interrupted'].includes(status);
  };
  // REST で取った一覧は取得時点の値。実行中の scan があれば、件数が動くことを添える。
  const fetchedAtNote = (date, running) => {
    const time = date instanceof Date && Number.isFinite(date.getTime()) ? date.toLocaleTimeString('ja-JP', { hour12: false }) : '不明';
    return running ? `${time} 時点の値（実行中の scan は「更新」で再取得）` : `${time} 時点の値`;
  };
  const isRunning = (scan) => Boolean(scan) && ['scanning', 'aborting', 'running', 'paused'].includes(String(scan.status || '').toLowerCase());
  const findingsHref = (scanId) => `#/findings?scan=${encodeURIComponent(String(scanId))}`;
  const findingsLabel = (scan) => {
    const count = knownCount(scan.findings_count);
    if (count === '未取得') return count;
    const note = historyLabels.countsNote(
      Boolean(scan.partial), String(scan.status || '').toLowerCase() === 'scanning');
    return note ? `${count} ${note}` : count;
  };
  const timestamp = (value) => { if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(value)) return '不明'; const date = new Date(value); return Number.isFinite(date.getTime()) ? date.toLocaleString('ja-JP', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }) : '不明'; };
  const validIp = (value) => {
    if (typeof value !== 'string') return '—';
    const ip = value.trim();
    if (/^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/.test(ip)) return ip;
    if (ip.includes(':') && /^[0-9a-fA-F:]{2,39}$/.test(ip)) {
      const colons = (ip.match(/:/g) || []).length;
      if (colons >= 2 && colons <= 7) return ip;
    }
    return '—';
  };
  const auditActions = {
    scan_start: 'スキャン開始', scan_abort: 'スキャン中断', scan_delete: 'スキャン削除',
    scans_prune: '履歴手動整理', workspace_stop: '作業停止',
    schedule_add: '定期追加', schedule_toggle: '定期切替', schedule_delete: '定期削除',
    upload: 'ファイル配置', settings_update: '設定変更', retention_update: '保持設定変更',
    oob_settings_update: 'OOB設定変更', oob_settings_delete: 'OOB設定削除', oob_settings_test: 'OOB接続テスト',
    mfa_email_settings_update: 'MFAメール設定変更', mfa_email_settings_delete: 'MFAメール設定削除', mfa_email_settings_test: 'MFAメール接続テスト',
    server_settings_update: 'サーバー設定変更', server_settings_delete: 'サーバー設定削除',
    llm_connection_create: 'LLM接続追加', llm_connection_update: 'LLM接続変更',
    llm_connection_delete: 'LLM接続削除', llm_connection_duplicate: 'LLM接続複製',
    llm_connection_secret_delete: 'LLM APIキー削除',
    llm_connection_test: 'LLM接続テスト', llm_models_fetch: 'LLMモデル取得',
    context_chat_create: 'チャット作成', context_chat_turn: 'チャット送信', context_chat_delete: 'チャット削除',
  };
  // 許可リストはサーバー側（read_audit）だけが持つ。画面は整形済み detail を
  // textContent で出すだけとし、detail_suppressed が false 以外のときは非表示へ倒す。
  const formatAuditDetail = (entry) => {
    if (!entry || typeof entry !== 'object') return '（詳細なし）';
    if (entry.detail_suppressed === true) return '（詳細非表示）';
    if (entry.detail_suppressed === false) {
      return (typeof entry.detail === 'string' && entry.detail) ? entry.detail : '（詳細なし）';
    }
    return entry.detail ? '（詳細非表示）' : '（詳細なし）';
  };

  function createSummaryModules({ api, surfaceEl, titleEl, contextEl, hideOthers, clearMessage }) {
    const reader = global.VulixSummaryReader.createSummaryReader(api);
    let generation = 0;
    let diffSeq = 0;
    let activeDiffClose = null;
    const closeActiveDiff = (restoreFocus) => {
      const fn = activeDiffClose;
      activeDiffClose = null;
      if (fn) fn(Boolean(restoreFocus));
    };
    const attachHelp = (root) => {
      if (root && global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
        const locale = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'ja';
        global.VulixContextHelp.attachContextHelp(root, { locale });
      }
    };
    const show = (title) => { closeActiveDiff(false); hideOthers(); clearMessage(); surfaceEl.hidden = false; surfaceEl.replaceChildren(); titleEl.textContent = title; contextEl.textContent = ''; };
    function addScanRows(tableBody, scans) {
      if (!scans || !scans.length) { const row = el('tr'); const td = el('td', scans ? 'スキャン履歴はまだありません。' : 'スキャン履歴を取得できません。'); td.colSpan = 5; row.append(td); tableBody.append(row); return; }
      for (const scan of scans) {
        if (!scan || typeof scan !== 'object') continue;
        const row = el('tr');
        cell(row, `${scan.id || '—'} · ${timestamp(scan.started_at)}`);
        const target = el('td', scan.target ? reader.redactDisplayUrl(scan.target) : '—', 'crawl-detail-url'); target.title = target.textContent; row.append(target);
        cell(row, findingsLabel(scan));
        cell(row, statusLabel(scan.status));
        const actions = el('td');
        if (canViewFindings(scan)) {
          const results = el('a', '結果を見る', 'history-btn primary');
          results.href = findingsHref(scan.id);
          setAttr(results, 'aria-label', `Scan ${String(scan.id)} の結果を見る`);
          actions.append(results);
        }
        if (scan.report_available && scan.id) { const report = el('a', 'レポート', 'history-btn'); report.href = `/reports/${encodeURIComponent(scan.id)}/report.html`; report.target = '_blank'; report.rel = 'noopener noreferrer'; actions.append(report); }
        if (scan.id) { const zip = el('a', 'ZIP', 'history-btn'); zip.href = `/api/v1/scans/${encodeURIComponent(scan.id)}/download`; actions.append(zip); }
        if (scan.id) {
          const diffBtn = button('差分', () => showDiff(scan.id, diffBtn));
          setAttr(diffBtn, 'aria-haspopup', 'dialog');
          actions.append(diffBtn);
        }
        row.append(actions); tableBody.append(row);
      }
    }
    async function showDiff(id, triggerEl) {
      closeActiveDiff(false);
      const myGen = generation;
      const myDiffSeq = ++diffSeq;
      const opener = triggerEl || (typeof document !== 'undefined' && document.activeElement) || null;

      // ネイティブ <dialog> + showModal() で背景を inert 化し、Tab / Shift+Tab もダイアログ内に閉じ込める
      const dialog = el('dialog', undefined, 'ui-dialog diff-dialog');
      setAttr(dialog, 'role', 'dialog');
      setAttr(dialog, 'aria-modal', 'true');
      setAttr(dialog, 'aria-labelledby', 'diffDialogTitle');

      const header = el('div', undefined, 'ui-dialog-header');
      const heading = el('h2', '前回スキャンとの差分');
      heading.id = 'diffDialogTitle';
      const headerClose = button('閉じる', () => closeActiveDiff(true));
      setAttr(headerClose, 'aria-label', '差分ダイアログを閉じる');
      header.append(heading, headerClose);

      const body = el('div', undefined, 'ui-dialog-body');
      const loadingMsg = el('p', '差分を読み込み中…', 'ui-status loading');
      setAttr(loadingMsg, 'role', 'status');
      body.append(loadingMsg);

      const footer = el('div', undefined, 'ui-dialog-footer');
      const footerClose = button('閉じる', () => closeActiveDiff(true));
      footer.append(footerClose);

      dialog.append(header, body, footer);
      surfaceEl.append(dialog);

      const getFocusable = () => {
        if (typeof dialog.querySelectorAll !== 'function') return [headerClose, footerClose];
        return Array.from(dialog.querySelectorAll(
          'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )).filter((node) => !node.hidden);
      };

      const onKeyDown = (evt) => {
        if (!evt) return;
        if (evt.key === 'Escape') {
          if (typeof evt.preventDefault === 'function') evt.preventDefault();
          closeActiveDiff(true);
          return;
        }
        if (evt.key === 'Tab') {
          const items = getFocusable();
          if (!items.length) return;
          const active = typeof document !== 'undefined' ? document.activeElement : null;
          const idx = items.indexOf(active);
          if (typeof evt.preventDefault === 'function') evt.preventDefault();
          const nextIdx = evt.shiftKey
            ? (idx <= 0 ? items.length - 1 : idx - 1)
            : (idx < 0 || idx >= items.length - 1 ? 0 : idx + 1);
          if (typeof items[nextIdx].focus === 'function') items[nextIdx].focus();
        }
      };

      dialog.addEventListener('cancel', (evt) => {
        if (evt && typeof evt.preventDefault === 'function') evt.preventDefault();
        closeActiveDiff(true);
      });
      dialog.addEventListener('keydown', onKeyDown);
      dialog.addEventListener('click', (evt) => {
        if (!evt || evt.target !== dialog || typeof dialog.getBoundingClientRect !== 'function') return;
        const rect = dialog.getBoundingClientRect();
        const outside = evt.clientX < rect.left || evt.clientX > rect.right
          || evt.clientY < rect.top || evt.clientY > rect.bottom;
        if (outside) closeActiveDiff(true);
      });

      activeDiffClose = (restoreFocus) => {
        if (typeof dialog.close === 'function' && dialog.open) {
          try { dialog.close(); } catch (_) {}
        }
        if (typeof dialog.remove === 'function') dialog.remove();
        else if (surfaceEl.children && Array.isArray(surfaceEl.children)) {
          const i = surfaceEl.children.indexOf(dialog);
          if (i >= 0) surfaceEl.children.splice(i, 1);
        }
        if (restoreFocus && opener && opener.isConnected !== false && typeof opener.focus === 'function') {
          opener.focus();
        }
      };
      if (typeof dialog.showModal === 'function') {
        try { dialog.showModal(); } catch (_) {}
      }
      if (typeof headerClose.focus === 'function') headerClose.focus();

      let result;
      try {
        result = await api.get(`/api/v1/scans/${encodeURIComponent(id)}/diff`);
      } catch (_) {
        result = { ok: false, status: 0, data: null };
      }
      if (myDiffSeq !== diffSeq || myGen !== generation) return;
      body.replaceChildren();

      if (!result || !result.ok || !result.data) {
        const errBox = el('div', undefined, 'ui-status error diff-dialog-error');
        setAttr(errBox, 'role', 'alert');
        let msg = '差分の取得に失敗しました。';
        if (result && result.status === 404) {
          msg = (result.data && typeof result.data.error === 'string' && result.data.error)
            ? result.data.error
            : '比較対象（同一対象の前回スキャン）が見つかりません。';
        } else if (result && result.status === 401) {
          msg = '認証が必要です。ログインしてから再度お試しください。';
        } else if (result && result.errorMessage) {
          msg = String(result.errorMessage);
        }
        errBox.append(el('p', msg));
        body.append(errBox);
        return;
      }

      const d = result.data;
      if (d.scan_id || d.previous_id || d.target) {
        const meta = el('p',
          [
            d.target ? `対象: ${reader.redactDisplayUrl(d.target)}` : '',
            d.scan_id ? `今回: ${d.scan_id}` : '',
            d.previous_id ? `前回: ${d.previous_id}` : '',
          ].filter(Boolean).join(' · '),
          'diff-dialog-meta');
        body.append(meta);
      }

      const sections = [
        ['new', '新規（今回出現）'],
        ['fixed', '修正済み（前回のみ）'],
        ['persistent', '継続'],
      ];
      const counts = sections.map(([key]) => (Array.isArray(d[key]) ? d[key].length : 0));
      const totalItems = counts.reduce((a, b) => a + b, 0);

      const summaryLine = el('p', `新規: ${counts[0]} 件 · 修正済み: ${counts[1]} 件 · 継続: ${counts[2]} 件`, 'diff-dialog-counts');
      body.append(summaryLine);

      if (totalItems === 0) {
        const emptyBox = el('p', '前回スキャンとの差分はありません（新規 0 件・修正済み 0 件・継続 0 件）。', 'diff-dialog-empty');
        body.append(emptyBox);
        return;
      }

      sections.forEach(([key, label]) => {
        const items = Array.isArray(d[key]) ? d[key] : [];
        const sec = el('div', undefined, 'diff-dialog-section');
        sec.append(el('h3', `${label}: ${items.length} 件`));
        if (!items.length) {
          sec.append(el('p', '該当なし (0 件)', 'ui-muted'));
        } else {
          const ul = el('ul', undefined, 'diff-dialog-list');
          for (const item of items) {
            const text = typeof item === 'string'
              ? item
              : [item.check_type, item.field_name, reader.redactDisplayUrl(item.url || '')].filter(Boolean).join(' · ');
            ul.append(el('li', text));
          }
          sec.append(ul);
        }
        body.append(sec);
      });
    }
    const portal = {
      id: 'portal', title: 'ポータル', route: '#/portal',
      async mount() {
        const current = ++generation; show('ポータル');
        const summary = el('div'); summary.className = 'findings-container'; surfaceEl.append(summary);
        const status = await reader.status();
        if (current !== generation) return;
        const statusCard = el('section', undefined, 'findings-detail-pane');
        const statusHeading = el('h2');
        const statusHeadingLabel = el('span', '現在のスキャン');
        setAttr(statusHeadingLabel, 'data-context-help', 'portal.scan_id');
        statusHeading.append(statusHeadingLabel);
        const statusLine = el('p', status ? `${status.status || '不明'} · ${status.scan_id || '—'}` : '状態を取得できません。');
        const target = el('p', status && status.target ? reader.redactDisplayUrl(status.target) : '');
        statusCard.append(statusHeading, statusLine, target);
        statusCard.append(el('p', fetchedAtNote(new Date(), isRunning(status)), 'summary-fetched-at'));
        const controls = el('div'); controls.append(button('更新', () => portal.mount())); const start = el('a', '新規スキャン', 'history-btn'); start.href = '#/setup'; controls.append(start);
        const monitor = el('a', 'Monitor', 'history-btn'); monitor.href = '#/monitor'; controls.append(monitor);
        if (status && status.status === 'scanning') controls.append(button('停止', async () => { if (global.confirm('実行中のスキャンを停止しますか？現在までの結果で部分レポートが保存されます。')) await api.post('/api/v1/scan/abort'); }));
        statusCard.append(controls); summary.append(statusCard);
        const historyCard = el('section', undefined, 'findings-detail-pane');
        const historyHeading = el('h2');
        const historyHeadingLabel = el('span', 'スキャン履歴');
        setAttr(historyHeadingLabel, 'data-context-help', 'portal.latest_vs_history');
        historyHeading.append(historyHeadingLabel);
        historyCard.append(historyHeading);
        const storage = el('p', 'ストレージ情報を取得できません。'); historyCard.append(storage);
        const table = el('table'); const head = el('thead'); const hr = el('tr');
        const headerHelpIds = { '検出': 'portal.confirmed_vs_total_findings' };
        for (const label of ['ID / 日時', '対象', '検出', '状態', '操作']) {
          const th = el('th');
          if (headerHelpIds[label]) {
            const labelSpan = el('span', label);
            setAttr(labelSpan, 'data-context-help', headerHelpIds[label]);
            th.append(labelSpan);
          } else {
            th.textContent = label;
          }
          hr.append(th);
        }
        head.append(hr); table.append(head);
        const body = el('tbody'); table.append(body); historyCard.append(table); summary.append(historyCard);
        attachHelp(surfaceEl);
        const data = await reader.scans(); if (current !== generation) return;
        const activeAssessment = (global.VulixWorkspace && typeof global.VulixWorkspace.getActiveAssessmentId === 'function')
          ? global.VulixWorkspace.getActiveAssessmentId()
          : 'default';
        if (activeAssessment !== 'default' && status && status.scan_id) {
          const allowedIds = new Set((data && Array.isArray(data.scans) ? data.scans : []).map((s) => s && s.id));
          if (!allowedIds.has(status.scan_id)) {
            statusLine.textContent = 'idle · —';
            target.textContent = '';
          }
        }
        storage.textContent = data && data.storage && typeof data.storage.total_bytes === 'number' ? `使用量 ${data.storage.total_bytes} B` : 'ストレージ情報を取得できません。';
        const prune = button('整理', async () => { if (global.confirm('保持ポリシーを適用して古いスキャンを削除しますか？')) { await api.post('/api/v1/scans/prune', {}); portal.mount(); } });
        prune.hidden = !(data && data.storage && (data.storage.retention_days || data.storage.retention_max_scans)); historyCard.append(prune);
        addScanRows(body, data && data.scans);
        const sched = el('section', undefined, 'findings-detail-pane'); sched.append(el('h2', '定期スキャン'));
        const url = el('input'); url.placeholder = 'https://example.com'; setAttr(url, 'aria-label', '定期スキャン対象URL');
        const checks = el('input'); checks.placeholder = '検査 (空欄で既定)'; setAttr(checks, 'aria-label', '定期スキャン検査項目');
        const depth = el('input'); depth.type = 'number'; depth.min = '1'; depth.max = '10'; depth.value = '2'; setAttr(depth, 'aria-label', '定期スキャン巡回深度');
        const interval = el('input'); interval.type = 'number'; interval.min = '0.1'; interval.step = '0.5'; interval.value = '24'; setAttr(interval, 'aria-label', '定期スキャン実行間隔(時間)');
        const add = button('追加', async () => { const target = url.value.trim(); if (!target) { global.alert('URL を入力してください'); return; } const body = { url: target, depth: parseInt(depth.value, 10) || 2, interval_hours: parseFloat(interval.value) || 24 }; if (checks.value.trim()) body.checks = checks.value.trim(); await api.post('/api/v1/schedules', body); portal.mount(); });
        sched.append(url, checks, depth, interval, add); const list = el('div'); sched.append(list); summary.append(sched);
        const schedules = await reader.schedules(); if (current !== generation) return;
        if (!schedules || !schedules.length) list.append(el('p', schedules ? '登録された定期スキャンはありません。' : '定期スキャンを取得できません。'));
        for (const item of schedules || []) { const line = el('p', `${reader.redactDisplayUrl(item.url || '')} · ${item.interval_hours}h · ${item.enabled ? '有効' : '停止中'}`); line.append(button(item.enabled ? '停止' : '再開', async () => { await api.post(`/api/v1/schedules/${encodeURIComponent(item.id)}/toggle`); portal.mount(); }), button('削除', async () => { if (global.confirm('この定期スキャンを削除しますか？')) { await api.delete(`/api/v1/schedules/${encodeURIComponent(item.id)}`); portal.mount(); } })); list.append(line); }
      }, unmount() { generation++; closeActiveDiff(false); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
    };
    const history = {
      id: 'history', title: 'スキャン履歴', route: '#/history',
      async mount() { const current = ++generation; show('スキャン履歴'); const card = el('section', undefined, 'findings-detail-pane'); const search = el('input'); search.type = 'search'; search.placeholder = '対象 / ID'; setAttr(search, 'aria-label', 'スキャン履歴検索'); const refresh = button('更新', () => history.mount()); const fetched = el('p', '取得中', 'summary-fetched-at'); card.append(search, refresh, fetched); const table = el('table'); const body = el('tbody'); table.append(body); card.append(table); surfaceEl.append(card); const data = await reader.scans(); if (current !== generation) return; const scans = data && data.scans || []; fetched.textContent = fetchedAtNote(new Date(), scans.some(isRunning)); search.addEventListener('input', () => { body.replaceChildren(); addScanRows(body, scans.filter((s) => `${s.id || ''} ${reader.redactDisplayUrl(s.target || '')}`.toLowerCase().includes(search.value.toLowerCase()))); }); addScanRows(body, data && data.scans); },
      unmount() { generation++; closeActiveDiff(false); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
    };
    const audit = {
      id: 'audit', title: '監査ログ', route: '#/audit',
      async mount() {
        const current = ++generation;
        show('監査ログ');
        const card = el('section', undefined, 'findings-detail-pane');
        const refresh = button('更新', () => audit.mount());
        card.append(refresh);
        const table = el('table');
        const head = el('thead');
        const hr = el('tr');
        for (const label of ['日時', '操作', '送信元', '詳細']) hr.append(el('th', label));
        head.append(hr);
        const body = el('tbody');
        table.append(head, body);
        card.append(table);
        surfaceEl.append(card);
        let result;
        try {
          result = await api.get('/api/v1/audit');
        } catch (_) {
          result = { ok: false, status: 0, data: null };
        }
        if (current !== generation) return;
        const entries = result && result.ok && result.data && Array.isArray(result.data.audit)
          ? result.data.audit
          : null;
        if (!entries) {
          const msg = (result && result.status === 401)
            ? '認証が必要です（HTTP 401）。ログインしてから再度確認してください。'
            : '監査ログを取得できません。';
          const errEl = el('p', msg, 'ui-status error');
          setAttr(errEl, 'role', 'alert');
          card.append(errEl);
          return;
        }
        if (!entries.length) {
          card.append(el('p', '記録された管理操作はありません。'));
          return;
        }
        for (const entry of entries) {
          const row = el('tr');
          cell(row, timestamp(entry.ts));
          cell(row, auditActions[entry.action] || 'その他操作');
          cell(row, validIp(entry.ip));
          cell(row, formatAuditDetail(entry), 'audit-detail-cell');
          body.append(row);
        }
      },
      unmount() { generation++; closeActiveDiff(false); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
    };
    return [portal, history, audit];
  }
  global.VulixSummaryModules = { createSummaryModules, knownCount, validIp, canViewFindings, findingsHref, fetchedAtNote, isRunning, formatAuditDetail };
})(typeof window !== 'undefined' ? window : globalThis);
