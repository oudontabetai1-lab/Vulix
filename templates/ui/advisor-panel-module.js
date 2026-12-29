/* 保存済み証跡への補助操作。対象への送信・検査開始は持たない。 */
(function (global) {
  'use strict';
  async function render({ api, document: doc, host, assessmentId, scanId, attachItem, isCurrent: isScopeCurrent }) {
    if (!host || !api) return;
    const version = Symbol(); host._advisorRender = version;
    const isCurrent = () => host._advisorRender === version && isScopeCurrent();
    host.replaceChildren();
    const node = (tag, text, parent = host) => {
      const el = doc.createElement(tag); if (text) el.textContent = text;
      if (tag === 'button') el.className = 'history-btn ctx-chat-mini-btn';
      if (tag === 'select') el.className = 'ctx-chat-select';
      if (tag === 'input' || tag === 'textarea') el.className = 'ctx-chat-textarea';
      if (tag === 'label') el.className = 'ctx-chat-field';
      parent.appendChild(el); return el;
    };
    let operationPending = false;
    const button = (text, action, parent) => {
      const el = node('button', text, parent); el.type = 'button';
      el.addEventListener('click', async () => {
        if (operationPending) return;
        operationPending = true;
        el.disabled = true;
        try { await action(); } catch (_) { status.textContent = '操作に失敗しました。権限と接続を確認してください。'; }
        finally { operationPending = false; el.disabled = false; }
      }); return el;
    };
    const status = node('p'); status.setAttribute('role', 'status');
    const scope = { assessment_id: assessmentId, scan_id: scanId };
    const q = new URLSearchParams(scope).toString();
    const desc = await api.get(`/api/v1/workspace/descriptor?${q}`);
    if (!isCurrent()) return;
    if (desc.ok && desc.data) {
      const d = desc.data;
      const redactTarget = (raw) => {
        if (typeof raw !== 'string' || !raw.trim()) return '';
        const shared = global.VulixWorkspaceModule && global.VulixWorkspaceModule.redactTargetDisplayUrl;
        if (typeof shared === 'function') return shared(raw);
        if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactDisplayUrl === 'function') {
          return global.VulixSummaryReader.redactDisplayUrl(raw);
        }
        if (global.VulixFindingsModule && typeof global.VulixFindingsModule.redactDisplayUrl === 'function') {
          return global.VulixFindingsModule.redactDisplayUrl(raw);
        }
        return '[redacted-url]';
      };
      const safeTarget = redactTarget(d.active_target) || '未選択';
      node('p', `Assessment: ${assessmentId} / Scan: ${scanId || 'データなし'} / 対象: ${safeTarget} / 観測: ${d.observation_enabled ? 'ON' : 'OFF'} / 分析: ${(d.analysis_status || {}).label || '不明'}`).className = 'ctx-chat-subtitle';
      const backend = (d.backend_status || {}).direct_request_replay;
      if (backend) node('p', backend.reason).className = 'ctx-chat-subtitle';
    }
    const notes = node('details'); node('summary', 'ノート・証跡を追加', notes);
    const note = node('textarea', '', notes); note.setAttribute('aria-label', '証跡またはノート'); note.maxLength = 4000;
    button('Assessment にノートを保存', async () => {
      if (!isCurrent() || !note.value.trim()) return;
      const r = await api.post(`/api/v1/projects/default/assessments/${encodeURIComponent(assessmentId)}/memory`, {
        scan_id: scanId, kind: 'note', provenance: 'human_edited', content: note.value,
      });
      if (!isCurrent()) return;
      status.textContent = r.ok ? 'ノートを保存しました。' : '保存不可: 権限不足または入力が不正です。';
      if (r.ok) note.value = '';
    }, notes);
    const notices = node('details'); node('summary', '通知（受動アラート・分析結果）', notices);
    const prefs = {};
    for (const [key, title, values] of [
      ['frequency', '通知頻度', [['immediate', '随時'], ['digest', 'まとめて'], ['muted', '通知しない']]],
      ['source_filter', '通知元', [['all', 'すべて'], ['passive_alert', '受動アラート'], ['advisor_analysis', '分析結果']]],
      ['min_severity', '最低重要度', ['all', 'info', 'low', 'medium', 'high', 'critical'].map(v => [v, v])],
    ]) {
      const label = node('label', title, notices); const select = node('select', '', label);
      select.setAttribute('aria-label', title);
      values.forEach(([v, t]) => { const opt = node('option', t, select); opt.value = v; });
      prefs[key] = select;
      select.addEventListener('change', async () => {
        await api.post('/api/v1/workspace/notifications/preferences', { ...scope, [key]: select.value });
        await refreshNotifications();
      });
    }
    const list = node('div', '', notices);
    let loaded = 0;
    async function refreshNotifications(append = false) {
      const offset = append === true ? loaded : 0;
      const r = await api.get(`/api/v1/workspace/notifications?${q}&offset=${offset}`);
      if (!isCurrent()) return;
      if (!append) { list.replaceChildren(); loaded = 0; }
      else list.querySelectorAll('[data-more]').forEach(el => el.remove());
      if (!r.ok) { node('p', '通知を取得できません。', list); return; }
      Object.entries(prefs).forEach(([k, el]) => { el.value = r.data.preferences[k]; });
      const items = r.data.notifications || [];
      loaded = offset + items.length;
      if (!append) {
        node('p', `未読 ${r.data.unread_count}${r.data.unread_count_is_lower_bound ? '+' : ''} 件 / 全 ${r.data.total} 件 / ${r.data.reason || '重複をまとめて表示'}`, list);
      }
      items.forEach(n => {
        const row = node('details', '', list); node('summary', `${n.read ? '既読' : '未読'} ${n.title}`, row);
        node('p', n.summary, row);
        button('根拠を Advisor へ添付', () => isCurrent() && attachItem(n.attach_ref), row);
        button('既読にする', async () => {
          await api.post('/api/v1/workspace/notifications/read', { ...scope, notification_id: n.id });
          await refreshNotifications();
        }, row);
      });
      if (r.data.has_more) {
        const more = node('div', '', list); more.dataset.more = '1';
        node('p', `あと ${r.data.not_shown} 件は未表示です。`, more);
        button(`さらに読み込む`, () => refreshNotifications(true), more);
      } else if (r.data.not_shown > 0) {
        const note = node('p', `上限のため ${r.data.not_shown} 件は表示できません。`, list); note.dataset.more = '1';
      }
    }
    button('通知を更新', () => refreshNotifications(), notices);
    await refreshNotifications();
    if (!isCurrent() || !scanId) return;
    const cards = node('details'); node('summary', '手動分析・再分析・提案レビュー', cards);
    const base = `/api/v1/scans/${encodeURIComponent(scanId)}/advisor-cards`;
    const r = await api.get(base);
    if (!isCurrent()) return;
    if (!r.ok) { node('p', 'データなし、またはレビュー権限不足。', cards); return; }
    if (!(r.data.cards || []).length) node('p', 'データなし: この Scan の提案はまだありません。', cards);
    (r.data.cards || []).forEach(card => {
      const row = node('details', '', cards); node('summary', `${card.check_id} / ${card.review_status}`, row);
      const evidence = node('pre', JSON.stringify(card, null, 2), row); evidence.style.whiteSpace = 'pre-wrap';
      const reason = node('input', '', row); reason.setAttribute('aria-label', '分析・レビュー理由');
      for (const [action, title] of [['reanalyze', '手動分析・再分析'], ['adopt', '採用'], ['hold', '保留'], ['reject', '棄却']]) {
        const btn = button(title, async () => {
          if (!isCurrent()) return;
          const res = await api.post(`${base}/${encodeURIComponent(card.id)}/review`, { action, actor: 'analyst', reason: reason.value, version: card.version });
          if (!isCurrent()) return;
          status.textContent = res.ok ? '提案履歴は保存済み。Assessment memory を保存中です。' : '実行不可: 権限不足または提案が更新されています。';
          if (res.ok) {
            let memory;
            try { memory = await api.post(`/api/v1/projects/default/assessments/${encodeURIComponent(assessmentId)}/memory`, {
              scan_id: scanId, kind: 'review', provenance: 'human_edited', content: `${card.id}: ${action} ${reason.value}`,
            }); } catch (_) { memory = { ok: false }; }
            if (!isCurrent()) return;
            status.textContent = memory && memory.ok ? '分析・レビュー履歴を保存しました。' : '提案履歴は保存済み。Assessment memory 保存に失敗しました。権限と接続を確認してください。';
          }
          if (res.ok) { Object.assign(card, res.data); evidence.textContent = JSON.stringify(res.data, null, 2); }
        }, row); btn.disabled = !r.data.review_available;
      }
    });
  }
  function createNotifications({ api, document: doc, getAssessmentId, open }) {
    const scope = api.createScope();
    const button = doc.getElementById('wsNotificationsBtn');
    let destroyed = false;
    async function refresh() {
      const aid = getAssessmentId();
      const r = await scope.get('/api/v1/workspace/notifications?assessment_id=' + encodeURIComponent(aid));
      if (destroyed || aid !== getAssessmentId() || !r.ok) return;
      button.textContent = r.data.preferences.frequency === 'muted' ? '通知 OFF' : `通知 ${r.data.unread_count}${r.data.unread_count_is_lower_bound ? '+' : ''} 件`;
      button.title = r.data.delivery.summary || 'この Assessment の通知を確認';
    }
    function changed() { button.textContent = '通知'; button.title = ''; refresh(); }
    const assessment = doc.getElementById('wsAssessmentSelect');
    button.addEventListener('click', open);
    if (assessment) assessment.addEventListener('change', changed);
    const timer = global.setInterval(refresh, 30000);
    if (timer && timer.unref) timer.unref();
    refresh();
    return { destroy() { destroyed = true; global.clearInterval(timer); scope.cancelAll(); button.removeEventListener('click', open); if (assessment) assessment.removeEventListener('change', changed); } };
  }
  const exported = { render, createNotifications };
  global.VulixAdvisorPanel = exported;
  if (typeof module !== 'undefined') module.exports = exported;
})(typeof window !== 'undefined' ? window : globalThis);
