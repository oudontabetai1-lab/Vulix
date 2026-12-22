/* 探索専用の開始面。Advisor と検査の実行から分離する。 */
(function (global) {
  'use strict';
  const METHOD_ORDER = ['http_crawler', 'browser_crawler', 'sasori_crawler', 'llm_browser_agent', 'manual_observation'];
  function summarizeSelection(methods) {
    return { zeroAdditionalTx: methods.length > 0 && methods.every(m => m === 'manual_observation'), deterministicAvailableWhenLlmDisabled: true };
  }
  function createExplorationLaunchController(options = {}) {
    const doc = options.document === undefined ? global.document : options.document;
    if (!doc) return { destroy() {} };
    const api = options.api.createScope();
    const host = doc.getElementById('workspaceExploration');
    let destroyed = false, generation = 0;
    function context() {
      return { assessment_id: global.VulixWorkspace ? global.VulixWorkspace.getActiveAssessmentId() : 'default', scan_id: options.getActiveScanId() || '' };
    }
    async function refresh() {
      const version = ++generation, scope = context();
      host.hidden = !/^#\/(crawl|setup)/.test(global.location.hash);
      if (host.hidden) return;
      host.replaceChildren();
      const node = (tag, text, parent = host) => {
        const el = doc.createElement(tag); el.textContent = text || '';
        if (tag === 'button' || tag === 'a') el.className = 'history-btn ctx-chat-mini-btn';
        if (tag === 'label') el.className = 'ctx-chat-field';
        if (tag === 'input') el.className = 'ctx-chat-search';
        parent.appendChild(el); return el;
      };
      const r = await api.get('/api/v1/workspace/exploration/status?' + new URLSearchParams(scope));
      const current = () => !destroyed && generation === version && JSON.stringify(scope) === JSON.stringify(context());
      if (!current()) return;
      if (!r.ok) { node('p', '探索設定を取得できません。'); return; }
      node('h2', '探索専用プロファイル');
      node('p', '手動観測だけなら追加通信なし。LLM 無効でも決定論的な方式は利用できます。検査や Advisor の助言とは別の実行です。');
      const selected = [], budgets = {};
      const messages = node('p'); messages.setAttribute('role', 'status');
      r.data.methods.forEach(m => {
        const row = node('div'), label = node('label', '', row), check = node('input', '', label);
        check.type = 'checkbox'; check.className = ''; check.value = m.id; check.disabled = !m.available;
        label.style.flexDirection = 'row';
        const suffix = m.completeness ? ` (${m.completeness}, ${Number(m.observed_count || 0)}件)` : '';
        label.appendChild(doc.createTextNode(`${m.label} / ${m.state}${suffix} / ${m.reason || m.last_reason || '利用可能'}`));
        selected.push(check);
        const stop = node('button', `${m.label} を停止`, row); stop.type = 'button'; stop.disabled = m.state !== 'running';
        stop.addEventListener('click', async () => {
          await api.post('/api/v1/workspace/exploration/stop', { ...scope, method: m.id });
          if (current()) refresh();
        });
      });
      for (const [key, title] of [['max_steps', '最大ステップ'], ['max_requests', '最大リクエスト'], ['max_duration_seconds', '最大秒数'], ['max_concurrency', '最大同時実行']]) {
        const label = node('label', title), input = node('input', '', label); input.type = 'number'; input.min = '1';
        input.value = r.data.preflight.budget[key]; input.setAttribute('aria-label', title); budgets[key] = input;
      }
      const config = node('a', '既存の探索設定を編集'); config.href = '#/setup';
      const start = node('button', '選択方式の範囲を確認'); start.type = 'button';
      const confirmation = node('div');
      start.addEventListener('click', async () => {
        if (!current()) return;
        const body = { ...scope, methods: selected.filter(c => c.checked).map(c => c.value), budget: Object.fromEntries(Object.entries(budgets).map(([k, el]) => [k, Number(el.value)])) };
        const pre = await api.post('/api/v1/workspace/exploration/start', body);
        if (!current()) return;
        confirmation.replaceChildren();
        if (!pre.data || !pre.data.requires_confirmation) { messages.textContent = (pre.data || {}).error || '開始できません。'; return; }
        const detail = node('pre', JSON.stringify(pre.data.preflight, null, 2), confirmation); detail.style.whiteSpace = 'pre-wrap';
        const confirm = node('button', '許可対象・操作範囲・セッション・予算を確認して開始', confirmation); confirm.type = 'button';
        confirm.addEventListener('click', async () => {
          if (!current()) return;
          confirm.disabled = true;
          const result = await api.post('/api/v1/workspace/exploration/start', { ...body, confirmation_token: pre.data.confirmation_token });
          if (!current()) return;
          if (result.ok) {
            if (global.VulixWorkspace) await global.VulixWorkspace.refresh();
            if (current()) refresh();
          } else { messages.textContent = (result.data || {}).error || '権限確認が失効しました。再確認してください。'; confirmation.replaceChildren(); }
        });
      });
      const graph = node('a', '探索グラフで結果を見る'); graph.href = r.data.graph_link;
      const reload = node('button', '実行状態を更新'); reload.type = 'button'; reload.addEventListener('click', refresh);
    }
    global.addEventListener('hashchange', refresh);
    const assessment = doc.getElementById('wsAssessmentSelect');
    if (assessment) assessment.addEventListener('change', refresh);
    refresh();
    return { refresh, destroy() { destroyed = true; generation++; api.cancelAll(); global.removeEventListener('hashchange', refresh); if (assessment) assessment.removeEventListener('change', refresh); } };
  }
  const exported = { METHOD_ORDER, summarizeSelection, createExplorationLaunchController };
  if (typeof module !== 'undefined') module.exports = exported;
  global.VulixExplorationLaunch = exported;
})(typeof window !== 'undefined' ? window : globalThis);
