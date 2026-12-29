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
  const button = (text, action, cls = 'history-btn') => { const node = el('button', text, cls); node.type = 'button'; node.addEventListener('click', action); return node; };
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
  const setStatus = (node, kind, text) => {
    if (!node) return;
    const msg = text ? String(text) : '';
    node.hidden = !msg;
    node.className = msg ? `ui-status ${kind || 'loading'}` : 'ui-status';
    setAttr(node, 'role', kind === 'error' ? 'alert' : 'status');
    node.textContent = msg;
  };
  const redactError = (value) => {
    const text = value == null ? '' : String(value);
    if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function') {
      return global.VulixSummaryReader.redactErrorText(text);
    }
    return text;
  };
  const moveFocusTo = (primary, fallback) => {
    const target = (primary && primary.isConnected !== false && !primary.hidden && typeof primary.focus === 'function')
      ? primary
      : ((fallback && fallback.isConnected !== false && !fallback.hidden && typeof fallback.focus === 'function') ? fallback : null);
    if (!target) return;
    if (typeof target.setAttribute === 'function' && (target.tabIndex === undefined || target.tabIndex < 0)) {
      setAttr(target, 'tabindex', '-1');
    }
    target.focus();
  };
  const getActiveAssessmentId = () => (global.VulixWorkspace && typeof global.VulixWorkspace.getActiveAssessmentId === 'function')
    ? global.VulixWorkspace.getActiveAssessmentId()
    : 'default';
  const apiErrorMessage = (res, fallback) => {
    if (!res) return fallback;
    if (res.status === 401 || (typeof res.isUnauthorized === 'function' && res.isUnauthorized())) {
      return '認証が必要です (HTTP 401)。再ログインしてからお試しください。';
    }
    if (res.data && typeof res.data.error === 'string' && res.data.error.trim()) {
      return redactError(res.data.error.trim());
    }
    if (res.kind === 'network_error') {
      return 'サーバーと通信できませんでした。接続を確認して再試行してください。';
    }
    if (res.status === 409) return '実行中のため操作できませんでした (HTTP 409)。';
    if (res.status === 404) return '対象が見つかりませんでした (HTTP 404)。';
    return redactError(res.errorMessage || fallback);
  };
  const confirmAction = async (options) => {
    if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.confirm === 'function') {
      return Boolean(await global.VulixConfirmDialog.confirm(options));
    }
    if (typeof global.confirm === 'function') {
      const parts = [options.title, options.body, ...(options.items || []), options.note].filter(Boolean);
      return Boolean(global.confirm(parts.join('\n')));
    }
    return false;
  };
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
    server_intel_test: '外部情報API接続テスト',
    llm_connection_create: 'LLM接続追加', llm_connection_update: 'LLM接続変更',
    llm_connection_delete: 'LLM接続削除', llm_connection_duplicate: 'LLM接続複製',
    llm_connection_secret_delete: 'LLM APIキー削除',
    llm_connection_test: 'LLM接続テスト', llm_models_fetch: 'LLMモデル取得',
    llm_infer_test: 'LLM推論テスト', llm_roles_update: 'LLM役割変更',
    llm_limits_update: 'LLM上限変更', llm_capabilities_update: 'LLM能力変更',
    context_chat_create: 'チャット作成', context_chat_turn: 'チャット送信', context_chat_delete: 'チャット削除',
    test_values_save: '正常入力値保存', test_values_reset: '正常入力値初期化', test_values_import: '正常入力値取込',
    payload_catalog_save: '検査値カタログ保存', payload_catalog_import: '検査値カタログ取込',
    payload_catalog_restore: '検査値カタログ復元', payload_catalog_reject: '検査値カタログ要求拒否',
    execution_command: '実行操作',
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
    const redactTarget = (raw) => {
      if (typeof raw !== 'string' || !raw.trim()) return '';
      const shared = global.VulixWorkspaceModule && global.VulixWorkspaceModule.redactTargetDisplayUrl;
      if (typeof shared === 'function') return shared(raw, (s) => reader.redactDisplayUrl(s));
      return reader.redactDisplayUrl(raw);
    };
    let generation = 0;
    let diffSeq = 0;
    let activeDiffClose = null;
    let mountCleanups = [];
    const runMountCleanups = () => {
      const fns = mountCleanups;
      mountCleanups = [];
      fns.forEach((fn) => { try { fn(); } catch (_) {} });
    };
    const onAssessmentChange = (fn) => {
      if (typeof document === 'undefined' || typeof document.getElementById !== 'function') return;
      const sel = document.getElementById('wsAssessmentSelect');
      if (!sel || typeof sel.addEventListener !== 'function') return;
      sel.addEventListener('change', fn);
      mountCleanups.push(() => {
        if (typeof sel.removeEventListener === 'function') sel.removeEventListener('change', fn);
      });
    };
    const closeActiveDiff = (restoreFocus) => {
      const fn = activeDiffClose;
      activeDiffClose = null;
      if (fn) fn(Boolean(restoreFocus));
    };
    const closeDialogs = () => {
      closeActiveDiff(false);
      if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.closeActive === 'function') {
        global.VulixConfirmDialog.closeActive();
      }
    };
    const attachHelp = (root) => {
      if (root && global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
        const locale = (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'ja';
        global.VulixContextHelp.attachContextHelp(root, { locale });
      }
    };
    const show = (title) => { runMountCleanups(); closeDialogs(); hideOthers(); clearMessage(); surfaceEl.hidden = false; surfaceEl.replaceChildren(); titleEl.textContent = title; contextEl.textContent = ''; };
    async function runGuardedAction(cfg) {
      const { lockKey, inFlight, btn, busyText, idleText, statusEl, loadingText, myGen, fallbackError, exec, onSuccess } = cfg;
      if ((inFlight && inFlight.has(lockKey)) || (btn && btn.disabled)) return;
      if (cfg.confirm) {
        const ok = await confirmAction(cfg.confirm);
        if (!ok || (myGen !== undefined && myGen !== generation)) return;
      }
      if (inFlight && inFlight.has(lockKey)) return;
      if (inFlight) inFlight.add(lockKey);
      if (btn) { btn.disabled = true; if (busyText) btn.textContent = busyText; }
      setStatus(statusEl, 'loading', loadingText);
      let succeeded = false;
      try {
        let res;
        try {
          res = await exec();
        } catch (_) {
          res = { ok: false, kind: 'network_error', status: 0, data: null };
        }
        if (myGen !== undefined && myGen !== generation) return;
        if (!res || !res.ok) {
          setStatus(statusEl, 'error', apiErrorMessage(res, fallbackError));
          return;
        }
        succeeded = true;
        await onSuccess(res);
      } finally {
        if (inFlight) inFlight.delete(lockKey);
        if (btn) { btn.disabled = false; if (idleText) btn.textContent = idleText; }
        if (myGen === undefined || myGen === generation) {
          const doc = typeof document !== 'undefined' ? document : null;
          const active = doc && doc.activeElement;
          const focusLost = !active || active === doc.body;
          const btnStillFocused = Boolean(btn && active === btn);
          const btnFocusable = Boolean(btn && btn.isConnected !== false && !btn.disabled && !btn.hidden && typeof btn.focus === 'function');
          if (succeeded) {
            if (cfg.afterFocusEl && (focusLost || (btnStillFocused && (!btnFocusable || cfg.alwaysMoveFocus)))) {
              moveFocusTo(cfg.afterFocusEl, cfg.fallbackFocusEl);
            }
          } else if (focusLost) {
            if (btnFocusable) btn.focus();
            else if (cfg.afterFocusEl || cfg.fallbackFocusEl) moveFocusTo(cfg.afterFocusEl, cfg.fallbackFocusEl);
          }
        }
      }
    }
    function addScanRows(tableBody, scans, opts = {}) {
      const { myGen, statusEl, onDeleted, inFlight, afterFocusEl, fallbackFocusEl } = opts;
      if (!scans || !scans.length) { const row = el('tr'); const td = el('td', scans ? 'スキャン履歴はまだありません。' : 'スキャン履歴を取得できません。'); td.colSpan = 5; row.append(td); tableBody.append(row); return; }
      for (const scan of scans) {
        if (!scan || typeof scan !== 'object') continue;
        const row = el('tr');
        const id = scan.id ? String(scan.id) : '';
        const from = scan.resumed_from ? ` · ${scan.resumed_from} の続き` : '';
        cell(row, `${id || '—'} · ${timestamp(scan.started_at)}${from}`);
        const safeTarget = scan.target ? redactTarget(scan.target) : '—';
        const target = el('td', safeTarget, 'crawl-detail-url'); target.title = target.textContent; row.append(target);
        cell(row, findingsLabel(scan));
        cell(row, statusLabel(scan.status));
        const actionsCell = el('td');
        const actions = el('div', undefined, 'history-row-actions');
        if (canViewFindings(scan)) {
          const results = el('a', '結果を見る', 'history-btn primary');
          results.href = findingsHref(id);
          setAttr(results, 'aria-label', `Scan ${id} の結果を見る`);
          actions.append(results);
        }
        if (scan.report_available && id) {
          const report = el('a', 'レポート', 'history-btn');
          report.href = `/reports/${encodeURIComponent(id)}/report.html`; report.target = '_blank'; report.rel = 'noopener noreferrer';
          setAttr(report, 'aria-label', `Scan ${id} の HTML レポートを開く`);
          actions.append(report);
        }
        if (scan.sarif_available && id) {
          const sarif = el('a', 'SARIF', 'history-btn');
          sarif.href = `/reports/${encodeURIComponent(id)}/report.sarif`; sarif.download = `wscan-${id}.sarif`;
          setAttr(sarif, 'aria-label', `Scan ${id} の SARIF を出力`);
          actions.append(sarif);
        }
        if (scan.json_available && id) {
          const jsonLink = el('a', 'JSON', 'history-btn');
          jsonLink.href = `/reports/${encodeURIComponent(id)}/evidence.json`; jsonLink.download = `wscan-${id}.json`;
          setAttr(jsonLink, 'aria-label', `Scan ${id} の JSON を出力`);
          actions.append(jsonLink);
        }
        if (id) {
          const zip = el('a', 'ZIP', 'history-btn');
          zip.href = `/api/v1/scans/${encodeURIComponent(id)}/download`;
          setAttr(zip, 'aria-label', `Scan ${id} の ZIP をダウンロード`);
          const diffBtn = button('差分', () => showDiff(id, diffBtn));
          setAttr(diffBtn, 'aria-haspopup', 'dialog');
          setAttr(diffBtn, 'aria-label', `Scan ${id} の前回差分を表示`);
          const running = isRunning(scan);
          const delBtn = button('削除', () => {
            if (running) return;
            return runGuardedAction({
              lockKey: `scan-delete:${id}`, inFlight, btn: delBtn, busyText: '削除中…', idleText: '削除',
              statusEl, loadingText: `スキャン ${id} の成果物を削除中…`, myGen,
              fallbackError: '成果物の削除に失敗しました。',
              confirm: {
                title: '検査成果物を削除しますか？',
                items: [
                  `Scan ID: ${id}`,
                  `対象: ${safeTarget}`,
                  '消えるもの: レポート、証跡（evidence.json / SARIF）、再開用の記録（checkpoint.json）など出力フォルダ内のファイル',
                ],
                note: 'この操作は取り消せません。',
                confirmLabel: '削除する', cancelLabel: 'やめる', danger: true, triggerEl: delBtn,
                fallbackFocusEl: fallbackFocusEl || afterFocusEl || statusEl,
              },
              afterFocusEl: afterFocusEl || statusEl,
              fallbackFocusEl: fallbackFocusEl || statusEl,
              alwaysMoveFocus: true,
              exec: () => api.delete(`/api/v1/scans/${encodeURIComponent(id)}`),
              onSuccess: async () => {
                const okMsg = `スキャン ${id} の成果物を削除しました。`;
                setStatus(statusEl, 'success', okMsg);
                if (typeof onDeleted === 'function') {
                  const refreshed = await onDeleted();
                  if (refreshed === false && (myGen === undefined || myGen === generation)) {
                    setStatus(statusEl, 'error', `${okMsg} 一覧を更新できませんでした（表示は古い状態です。「更新」で再取得してください）。`);
                  }
                }
              },
            });
          });
          delBtn.className = 'history-btn history-btn-danger';
          setAttr(delBtn, 'aria-label', `Scan ${id} の成果物を削除`);
          setAttr(delBtn, 'data-scan-delete', id);
          if (running) { delBtn.disabled = true; delBtn.title = '実行中のスキャンは削除できません'; }
          if (typeof scan.resume_blocked === 'string') {
            const resumeBtn = button('再開', () => { global.location.hash = `#/setup?resume=${encodeURIComponent(id)}`; });
            const why = scan.resume_blocked;
            setAttr(resumeBtn, 'aria-label', why ? `Scan ${id} は再開できません: ${why}` : `Scan ${id} を中断したところから再開`);
            setAttr(resumeBtn, 'data-scan-resume', id);
            if (why) { resumeBtn.disabled = true; resumeBtn.title = why; }
            actions.append(resumeBtn);
          }
          actions.append(zip, diffBtn, delBtn);
        }
        actionsCell.append(actions);
        row.append(actionsCell); tableBody.append(row);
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
            ? redactError(result.data.error)
            : '比較対象（同一対象の前回スキャン）が見つかりません。';
        } else if (result && result.status === 401) {
          msg = '認証が必要です。ログインしてから再度お試しください。';
        } else if (result && result.data && typeof result.data.error === 'string' && result.data.error) {
          msg = redactError(result.data.error);
        } else if (result && result.errorMessage) {
          msg = redactError(result.errorMessage);
        }
        errBox.append(el('p', msg));
        body.append(errBox);
        return;
      }

      const d = result.data;
      if (d.scan_id || d.previous_id || d.target) {
        const meta = el('p',
          [
            d.target ? `対象: ${redactTarget(d.target)}` : '',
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
        const mountAssessment = getActiveAssessmentId();
        const inFlight = new Set();
        let scansSeq = 0;
        let schedulesSeq = 0;
        let hasLoadedScans = false;
        let hasLoadedSchedules = false;
        onAssessmentChange(() => { scansSeq += 1; schedulesSeq += 1; });
        const summary = el('div'); summary.className = 'findings-container'; surfaceEl.append(summary);
        const status = await reader.status();
        if (current !== generation || getActiveAssessmentId() !== mountAssessment) return;
        const statusCard = el('section', undefined, 'findings-detail-pane');
        const statusHeading = el('h2');
        const statusHeadingLabel = el('span', '現在のスキャン');
        setAttr(statusHeadingLabel, 'data-context-help', 'portal.scan_id');
        statusHeading.append(statusHeadingLabel);
        const statusLine = el('p', status ? `${status.status || '不明'} · ${status.scan_id || '—'}` : '状態を取得できません。');
        const target = el('p', status && status.target ? redactTarget(status.target) : '');
        statusCard.append(statusHeading, statusLine, target);
        statusCard.append(el('p', fetchedAtNote(new Date(), isRunning(status)), 'summary-fetched-at'));
        const controls = el('div', undefined, 'history-row-actions'); controls.append(button('更新', () => portal.mount())); const start = el('a', '新規スキャン', 'history-btn'); start.href = '#/setup'; controls.append(start);
        const monitor = el('a', 'Monitor', 'history-btn'); monitor.href = '#/monitor'; controls.append(monitor);
        if (status && status.status === 'scanning') controls.append(button('停止', async () => { if (global.confirm('実行中のスキャンを停止しますか？現在までの結果で部分レポートが保存されます。')) await api.post('/api/v1/scan/abort'); }));
        statusCard.append(controls); summary.append(statusCard);

        const historyCard = el('section', undefined, 'findings-detail-pane');
        const historyHeading = el('h2');
        const historyHeadingLabel = el('span', 'スキャン履歴');
        setAttr(historyHeadingLabel, 'data-context-help', 'portal.latest_vs_history');
        historyHeading.append(historyHeadingLabel);
        historyCard.append(historyHeading);
        const storageRow = el('div', undefined, 'history-row-actions');
        const storage = el('p', 'ストレージ情報を取得できません。');
        const historyStatus = el('div', '', 'ui-status');
        historyStatus.hidden = true;
        setAttr(historyStatus, 'data-testid', 'portal-history-status');
        const prune = button('整理', () => runGuardedAction({
          lockKey: 'prune', inFlight, btn: prune, busyText: '整理中…', idleText: '整理', restoreOnSuccess: true,
          statusEl: historyStatus, loadingText: '古いスキャンを整理中…', myGen: current,
          fallbackError: 'スキャンの整理に失敗しました。',
          confirm: {
            title: '古いスキャンを整理しますか？',
            body: '保持ポリシーを超過した古いスキャンの成果物を削除します（実行中のスキャンは保護されます）。',
            note: 'この操作は取り消せません。',
            confirmLabel: '整理を実行', cancelLabel: 'やめる', danger: true, triggerEl: prune,
            fallbackFocusEl: historyHeading,
          },
          afterFocusEl: historyStatus,
          fallbackFocusEl: historyHeading,
          exec: () => api.post('/api/v1/scans/prune', {}),
          onSuccess: async (res) => {
            const count = res.data && typeof res.data.pruned_count === 'number' ? res.data.pruned_count : 0;
            const okMsg = count > 0 ? `保持ポリシーに従って ${count} 件を削除しました。` : '削除対象はありませんでした（0 件）。';
            setStatus(historyStatus, 'success', okMsg);
            const refreshed = await refreshScans();
            if (refreshed === false && current === generation) {
              setStatus(historyStatus, 'error', `${okMsg} 一覧を更新できませんでした（表示は古い状態です。「更新」で再取得してください）。`);
            }
          },
        }));
        setAttr(prune, 'aria-label', '保持ポリシーに従って古いスキャンを整理');
        prune.hidden = true;
        storageRow.append(storage, prune);
        historyCard.append(storageRow);
        historyCard.append(historyStatus);
        const tableWrap = el('div', undefined, 'summary-table-wrap');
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
        const body = el('tbody'); table.append(body); tableWrap.append(table); historyCard.append(tableWrap); summary.append(historyCard);
        attachHelp(surfaceEl);

        const applyScansData = (data) => {
          const activeAssessment = getActiveAssessmentId();
          if (activeAssessment !== 'default' && status && status.scan_id) {
            const allowedIds = new Set((data && Array.isArray(data.scans) ? data.scans : []).map((s) => s && s.id));
            if (!allowedIds.has(status.scan_id)) {
              statusLine.textContent = 'idle · —';
              target.textContent = '';
            }
          }
          storage.textContent = data && data.storage && typeof data.storage.total_bytes === 'number'
            ? `使用量 ${data.storage.total_bytes} B`
            : 'ストレージ情報を取得できません。';
          const st = data && data.storage;
          prune.hidden = !(st && (st.retention_days || st.retention_max_scans || st.retention_max_bytes));
          body.replaceChildren();
          addScanRows(body, data && data.scans, {
            myGen: current, statusEl: historyStatus, onDeleted: refreshScans, inFlight,
            afterFocusEl: historyStatus, fallbackFocusEl: historyHeading,
          });
        };
        const refreshScans = async () => {
          const mySeq = ++scansSeq;
          const myAssessment = getActiveAssessmentId();
          let fresh = null;
          try {
            fresh = await reader.scans();
          } catch (_) {
            fresh = null;
          }
          if (current !== generation || mySeq !== scansSeq || getActiveAssessmentId() !== myAssessment) return 'stale';
          if (!fresh) {
            if (!hasLoadedScans) {
              applyScansData(null);
            } else {
              setAttr(table, 'data-stale', 'true');
              storage.textContent = '使用量 —（一覧の再取得に失敗・古い状態）';
            }
            return false;
          }
          hasLoadedScans = true;
          if (typeof table.removeAttribute === 'function') table.removeAttribute('data-stale');
          applyScansData(fresh);
          return true;
        };

        await refreshScans();
        if (current !== generation) return;

        const sched = el('section', undefined, 'findings-detail-pane');
        const schedHeading = el('h2', '定期スキャン');
        sched.append(schedHeading);
        const schedForm = el('div', undefined, 'summary-schedule-form');
        const url = el('input'); url.placeholder = 'https://example.com'; setAttr(url, 'aria-label', '定期スキャン対象URL');
        const checks = el('input'); checks.placeholder = '検査 (空欄で既定)'; setAttr(checks, 'aria-label', '定期スキャン検査項目');
        const depth = el('input'); depth.type = 'number'; depth.min = '1'; depth.max = '10'; depth.value = '2'; setAttr(depth, 'aria-label', '定期スキャン巡回深度');
        const interval = el('input'); interval.type = 'number'; interval.min = '0.1'; interval.step = '0.5'; interval.value = '24'; setAttr(interval, 'aria-label', '定期スキャン実行間隔(時間)');
        const schedStatus = el('div', '', 'ui-status');
        schedStatus.hidden = true;
        setAttr(schedStatus, 'data-testid', 'portal-schedule-status');
        const list = el('div');

        const renderSchedules = (schedules) => {
          list.replaceChildren();
          if (!schedules || !schedules.length) {
            list.append(el('p', schedules ? '登録された定期スキャンはありません。' : '定期スキャンを取得できません。'));
            return;
          }
          for (const item of schedules) {
            const safeUrl = reader.redactDisplayUrl(item.url || '');
            const line = el('div', undefined, 'summary-schedule-row');
            line.append(el('span', `${safeUrl} · ${item.interval_hours}h · ${item.enabled ? '有効' : '停止中'}`, 'summary-schedule-meta'));
            const toggleLabel = item.enabled ? '停止' : '再開';
            const toggleBtn = button(toggleLabel, () => runGuardedAction({
              lockKey: `sched-toggle:${item.id}`, inFlight, btn: toggleBtn, statusEl: schedStatus,
              loadingText: `定期スキャンを${toggleLabel}中…`, myGen: current,
              fallbackError: `定期スキャンの${toggleLabel}に失敗しました。`,
              afterFocusEl: schedStatus,
              fallbackFocusEl: schedHeading,
              alwaysMoveFocus: true,
              exec: () => api.post(`/api/v1/schedules/${encodeURIComponent(item.id)}/toggle`, {}),
              onSuccess: async (res) => {
                const nextEnabled = res.data && res.data.schedule ? Boolean(res.data.schedule.enabled) : !item.enabled;
                const okMsg = nextEnabled ? '定期スキャンを再開しました。' : '定期スキャンを停止しました。';
                setStatus(schedStatus, 'success', okMsg);
                const refreshed = await refreshSchedules();
                if (refreshed === false && current === generation) {
                  setStatus(schedStatus, 'error', `${okMsg} 一覧を更新できませんでした（表示は古い状態です。「更新」で再取得してください）。`);
                }
              },
            }));
            setAttr(toggleBtn, 'aria-label', `定期スキャン ${safeUrl} を${toggleLabel}`);
            setAttr(toggleBtn, 'data-schedule-toggle', String(item.id));

            const delBtn = button('削除', () => runGuardedAction({
              lockKey: `sched-delete:${item.id}`, inFlight, btn: delBtn, busyText: '削除中…', idleText: '削除',
              statusEl: schedStatus, loadingText: '定期スキャンを削除中…', myGen: current,
              fallbackError: '定期スキャンの削除に失敗しました。',
              confirm: {
                title: '定期スキャンを削除しますか？',
                items: [`対象: ${safeUrl}`, `実行間隔: ${item.interval_hours} 時間`],
                note: 'この操作は取り消せません。',
                confirmLabel: '削除する', cancelLabel: 'やめる', danger: true, triggerEl: delBtn,
                fallbackFocusEl: schedHeading,
              },
              afterFocusEl: schedStatus,
              fallbackFocusEl: schedHeading,
              alwaysMoveFocus: true,
              exec: () => api.delete(`/api/v1/schedules/${encodeURIComponent(item.id)}`),
              onSuccess: async () => {
                const okMsg = '定期スキャンを削除しました。';
                setStatus(schedStatus, 'success', okMsg);
                const refreshed = await refreshSchedules();
                if (refreshed === false && current === generation) {
                  setStatus(schedStatus, 'error', `${okMsg} 一覧を更新できませんでした（表示は古い状態です。「更新」で再取得してください）。`);
                }
              },
            }));
            delBtn.className = 'history-btn history-btn-danger';
            setAttr(delBtn, 'aria-label', `定期スキャン ${safeUrl} を削除`);
            setAttr(delBtn, 'data-schedule-delete', String(item.id));

            line.append(toggleBtn, delBtn);
            list.append(line);
          }
        };
        const refreshSchedules = async () => {
          const mySeq = ++schedulesSeq;
          const myAssessment = getActiveAssessmentId();
          let fresh = null;
          try {
            fresh = await reader.schedules();
          } catch (_) {
            fresh = null;
          }
          if (current !== generation || mySeq !== schedulesSeq || getActiveAssessmentId() !== myAssessment) return 'stale';
          if (!fresh) {
            if (!hasLoadedSchedules) {
              renderSchedules(null);
            } else {
              setAttr(list, 'data-stale', 'true');
            }
            return false;
          }
          hasLoadedSchedules = true;
          if (typeof list.removeAttribute === 'function') list.removeAttribute('data-stale');
          renderSchedules(fresh);
          return true;
        };

        const add = button('追加', () => {
          const targetUrl = url.value.trim();
          if (!targetUrl) { setStatus(schedStatus, 'error', 'URL を入力してください。'); return; }
          const reqBody = { url: targetUrl, depth: parseInt(depth.value, 10) || 2, interval_hours: parseFloat(interval.value) || 24 };
          if (checks.value.trim()) reqBody.checks = checks.value.trim();
          return runGuardedAction({
            lockKey: 'sched-add', inFlight, btn: add, busyText: '追加中…', idleText: '追加', restoreOnSuccess: true,
            statusEl: schedStatus, loadingText: '定期スキャンを追加中…', myGen: current,
            fallbackError: '定期スキャンの追加に失敗しました。',
            afterFocusEl: schedStatus,
            fallbackFocusEl: schedHeading,
            exec: () => api.post('/api/v1/schedules', reqBody),
            onSuccess: async () => {
              url.value = '';
              const okMsg = '定期スキャンを追加しました。';
              setStatus(schedStatus, 'success', okMsg);
              const refreshed = await refreshSchedules();
              if (refreshed === false && current === generation) {
                setStatus(schedStatus, 'error', `${okMsg} 一覧を更新できませんでした（表示は古い状態です。「更新」で再取得してください）。`);
              }
            },
          });
        });
        schedForm.append(url, checks, depth, interval, add);
        sched.append(schedForm, schedStatus, list);
        summary.append(sched);
        await refreshSchedules();
      }, unmount() { generation++; runMountCleanups(); closeDialogs(); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
    };
    const HISTORY_PAGE_SIZE = 25;
    const history = {
      id: 'history', title: 'スキャン履歴', route: '#/history',
      async mount() {
        const current = ++generation; show('スキャン履歴');
        const inFlight = new Set();
        let scansSeq = 0;
        let hasLoaded = false;
        let lastFetchedText = '';
        let displayedOffset = 0;
        let totalScans = 0;
        let hasMore = false;
        let loadingPage = false;
        onAssessmentChange(() => { scansSeq += 1; displayedOffset = 0; loadingPage = false; });
        const card = el('section', undefined, 'findings-detail-pane');
        const controls = el('div', undefined, 'summary-schedule-form');
        const search = el('input'); search.type = 'search'; search.placeholder = '対象 / ID'; setAttr(search, 'aria-label', 'スキャン履歴検索');
        const refresh = button('更新', () => refreshScans(displayedOffset));
        const storage = el('span', '', 'summary-fetched-at');
        const fetched = el('p', '取得中', 'summary-fetched-at');
        const historyStatus = el('div', '', 'ui-status');
        historyStatus.hidden = true;
        setAttr(historyStatus, 'data-testid', 'history-status');
        controls.append(search, refresh, storage);
        card.append(controls, fetched, historyStatus);
        const tableWrap = el('div', undefined, 'summary-table-wrap');
        const table = el('table');
        const head = el('thead');
        const hr = el('tr');
        for (const label of ['ID / 日時', '対象', '検出', '状態', '操作']) hr.append(el('th', label));
        head.append(hr);
        const body = el('tbody');
        table.append(head, body);
        tableWrap.append(table);
        card.append(tableWrap);
        const pagination = el('div', undefined, 'history-pagination');
        setAttr(pagination, 'role', 'navigation');
        setAttr(pagination, 'aria-label', 'スキャン履歴ページ切り替え');
        setAttr(pagination, 'data-testid', 'history-pagination');
        const prevBtn = button('前へ', () => {
          if (loadingPage || displayedOffset <= 0) return;
          const targetOffset = Math.max(0, displayedOffset - HISTORY_PAGE_SIZE);
          refreshScans(targetOffset, { triggerEl: prevBtn, oppositeEl: nextBtn });
        }, 'history-btn history-page-btn');
        setAttr(prevBtn, 'data-testid', 'history-prev');
        prevBtn.disabled = true;
        const nextBtn = button('次へ', () => {
          if (loadingPage || !hasMore) return;
          const targetOffset = displayedOffset + HISTORY_PAGE_SIZE;
          refreshScans(targetOffset, { triggerEl: nextBtn, oppositeEl: prevBtn });
        }, 'history-btn history-page-btn');
        setAttr(nextBtn, 'data-testid', 'history-next');
        nextBtn.disabled = true;
        const pageInfo = el('span', '', 'summary-fetched-at history-page-info');
        setAttr(pageInfo, 'data-testid', 'history-page-info');
        setAttr(pageInfo, 'tabindex', '-1');
        setAttr(pageInfo, 'aria-live', 'polite');
        pagination.append(prevBtn, pageInfo, nextBtn);
        card.append(pagination);
        surfaceEl.append(card);

        let allScans = null;
        const getFilteredScans = () => {
          if (!Array.isArray(allScans)) return [];
          const q = search.value.toLowerCase();
          return q
            ? allScans.filter((s) => `${s.id || ''} ${redactTarget(s.target || '')}`.toLowerCase().includes(q))
            : allScans;
        };
        const updatePaginationControls = (filteredCount) => {
          const totalPages = Math.max(1, Math.ceil(totalScans / HISTORY_PAGE_SIZE));
          const currentPage = Math.min(totalPages, Math.floor(displayedOffset / HISTORY_PAGE_SIZE) + 1);
          const countOnPage = Array.isArray(allScans) ? allScans.length : 0;
          if (allScans === null) {
            pageInfo.textContent = '';
          } else if (totalScans === 0) {
            pageInfo.textContent = '全 0 件';
          } else {
            const start = countOnPage ? displayedOffset + 1 : 0;
            const end = displayedOffset + countOnPage;
            const filterNote = search.value ? `（このページ内の一致: ${filteredCount} / ${countOnPage} 件）` : '';
            pageInfo.textContent = `全 ${totalScans} 件中 ${start}–${end} 件を表示（${currentPage} / ${totalPages} ページ）${filterNote}`;
          }
          prevBtn.disabled = loadingPage || allScans === null || displayedOffset <= 0;
          nextBtn.disabled = loadingPage || allScans === null || !hasMore;
        };
        const shouldRestorePaginationFocus = (triggerEl) => {
          if (typeof document === 'undefined' || !('activeElement' in document)) return true;
          const active = document.activeElement;
          return !active || active === document.body || active === document.documentElement || active === triggerEl;
        };
        const restorePaginationFocus = (focusOpts) => {
          if (!focusOpts || !shouldRestorePaginationFocus(focusOpts.triggerEl)) return;
          const candidates = [focusOpts.triggerEl, focusOpts.oppositeEl, pageInfo, search];
          for (const target of candidates) {
            if (target && !target.disabled && typeof target.focus === 'function') {
              target.focus();
              return;
            }
          }
        };
        const renderFiltered = () => {
          body.replaceChildren();
          if (allScans === null) {
            addScanRows(body, null);
            updatePaginationControls(0);
            return;
          }
          const filtered = getFilteredScans();
          addScanRows(body, filtered, {
            myGen: current, statusEl: historyStatus, onDeleted: () => refreshScans(displayedOffset), inFlight,
            afterFocusEl: historyStatus, fallbackFocusEl: search,
          });
          updatePaginationControls(filtered.length);
        };
        const refreshScans = async (requestedOffset = displayedOffset, options = null) => {
          const targetOffset = Number.isInteger(requestedOffset) && requestedOffset >= 0 ? requestedOffset : 0;
          const clamped = Boolean(options && options.clamped);
          const focusOpts = options && options.triggerEl ? options : null;
          const mySeq = ++scansSeq;
          const myAssessment = getActiveAssessmentId();
          loadingPage = true;
          updatePaginationControls(getFilteredScans().length);
          let data = null;
          try {
            data = await reader.scans({ offset: targetOffset, limit: HISTORY_PAGE_SIZE });
          } catch (_) {
            data = null;
          }
          if (current !== generation || mySeq !== scansSeq || getActiveAssessmentId() !== myAssessment) {
            if (current === generation && mySeq === scansSeq) loadingPage = false;
            return 'stale';
          }
          loadingPage = false;
          if (!data || !Array.isArray(data.scans)) {
            if (!hasLoaded) {
              allScans = null;
              displayedOffset = 0;
              totalScans = 0;
              hasMore = false;
              storage.textContent = '';
              fetched.textContent = '一覧を取得できませんでした（「更新」で再取得してください）。';
              renderFiltered();
            } else {
              setAttr(table, 'data-stale', 'true');
              storage.textContent = '使用量 —（一覧の再取得に失敗・古い状態）';
              fetched.textContent = lastFetchedText
                ? `${lastFetchedText}（再取得失敗・表示は古い状態です）`
                : '一覧を更新できませんでした（表示は古い状態です）。';
              updatePaginationControls(getFilteredScans().length);
            }
            restorePaginationFocus(focusOpts);
            return false;
          }
          const respTotal = typeof data.total === 'number' && data.total >= 0 ? data.total : data.scans.length;
          // 削除などで末尾ページが空になった場合は、1回だけ最後の有効ページへ補正して再取得する。
          if (!clamped && data.scans.length === 0 && respTotal > 0 && targetOffset > 0) {
            const nextOffset = Math.floor((respTotal - 1) / HISTORY_PAGE_SIZE) * HISTORY_PAGE_SIZE;
            if (nextOffset < targetOffset) {
              return refreshScans(nextOffset, { ...(focusOpts || {}), clamped: true });
            }
          }
          hasLoaded = true;
          if (typeof table.removeAttribute === 'function') table.removeAttribute('data-stale');
          displayedOffset = targetOffset;
          allScans = data.scans;
          totalScans = respTotal;
          hasMore = Boolean(data.has_more);
          storage.textContent = data.storage && typeof data.storage.total_bytes === 'number'
            ? `使用量 ${data.storage.total_bytes} B` : '';
          lastFetchedText = fetchedAtNote(new Date(), allScans.some(isRunning));
          fetched.textContent = lastFetchedText;
          renderFiltered();
          restorePaginationFocus(focusOpts);
          return true;
        };
        search.addEventListener('input', renderFiltered);
        await refreshScans(0);
      },
      unmount() { generation++; runMountCleanups(); closeDialogs(); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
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
      unmount() { generation++; runMountCleanups(); closeActiveDiff(false); surfaceEl.hidden = true; surfaceEl.replaceChildren(); },
    };
    return [portal, history, audit];
  }
  global.VulixSummaryModules = { createSummaryModules, auditActions, knownCount, validIp, canViewFindings, findingsHref, fetchedAtNote, isRunning, formatAuditDetail };
})(typeof window !== 'undefined' ? window : globalThis);
