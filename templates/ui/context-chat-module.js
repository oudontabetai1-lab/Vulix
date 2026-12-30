/**
 * context-chat-module.js — Advisor-only Context Chat panel for Vulix /app shell.
 *
 * Allows analysts to attach read-only Traffic, Page/Screen, Finding, Passive Alert,
 * Check Catalog, and Scan Summary items within an explicit (Assessment, Scan) scope,
 * inspect Evidence IDs / freshness / missing / omitted status, manage multiple
 * conversations (save, switch, delete, export JSON/Markdown), and jump directly
 * from grounded citations back to Findings / Traffic / Crawl detail screens.
 *
 * INVARIANTS:
 * - Advisor-only: read-only recorded evidence, zero target network transmission,
 *   no tool execution, no reproduction command generation.
 * - Strict Assessment / Scan isolation: switching scope reloads catalog & conversations
 *   for that scope only and rejects cross-scope items.
 * - All untrusted text is rendered via textContent / safe DOM nodes (never raw innerHTML).
 * - Full a11y: labeled form controls, region landmark, WAI-ARIA tablist, keyboard
 *   navigation, Escape close without trap, and aria-live="polite" announcements.
 */
(function (global) {
  'use strict';

  const FRESHNESS_LABELS = Object.freeze({
    fresh: '最新 (fresh)',
    snapshot: 'スナップショット',
    stale: '古い/途中 (stale)',
    missing: '欠損 (missing)',
    static: '静的カタログ',
  });

  const KIND_LABELS = Object.freeze({
    traffic: '通信 (Traffic)',
    page: '画面 (Page)',
    finding: 'Finding',
    alert: '受動アラート',
    check: 'Check Catalog',
    checkpoint: 'Checkpoint',
    report: 'スキャン要約',
  });

  const ADVISOR_STATE_LABELS = Object.freeze({
    ready: 'Advisor 利用可能',
    disabled: 'LLM 無効',
    policy_blocked: '送信ポリシー制限',
    unavailable: 'LLM 利用不可',
    error: 'LLM エラー',
  });

  function clampPanelWidth(width, viewport) {
    return Math.min(Math.max(320, Number(width) || 460), 720, Number(viewport) || 720);
  }

  function safeUiHref(raw) {
    const text = typeof raw === 'string' ? raw.trim() : '';
    if (!text) return '#/portal';
    if (text.startsWith('#/')) return text;
    return '#/portal';
  }

  function freshnessBadgeClass(freshness) {
    const f = String(freshness || 'unknown').toLowerCase();
    if (f === 'fresh') return 'ctx-fresh-fresh';
    if (f === 'snapshot' || f === 'static') return 'ctx-fresh-snapshot';
    if (f === 'stale') return 'ctx-fresh-stale';
    if (f === 'missing') return 'ctx-fresh-missing';
    return 'ctx-fresh-unknown';
  }

  function formatBudgetNotice(resolved) {
    if (!resolved || typeof resolved !== 'object') return '';
    const used = Number(resolved.total_chars) || 0;
    const budget = Number(resolved.budget_chars) || 10000;
    const inc = Number(resolved.included_count) || 0;
    const maxItems = Number(resolved.max_items) || 12;
    const parts = [`送信コンテキスト: ${inc}/${maxItems} 件・${used}/${budget} 文字`];
    if (resolved.omission_notice) {
      parts.push(String(resolved.omission_notice));
    }
    return parts.join(' ／ ');
  }

  function createContextChatController(options = {}) {
    const doc = options.document || global.document;
    const api = options.api || (global.VulixApiClient && global.VulixApiClient.defaultClient);
    const panel = options.panel || (doc && doc.getElementById('contextChatPanel'));
    const toggleBtn = options.toggleBtn || (doc && doc.getElementById('contextChatToggleBtn'));
    const countBadge = options.countBadge || (doc && doc.getElementById('contextChatCountBadge'));
    const getActiveScanId = typeof options.getActiveScanId === 'function' ? options.getActiveScanId : () => '';

    if (!doc || !panel) {
      return {
        open() {},
        close() {},
        toggle() {},
        attachItem() { return Promise.resolve(false); },
        syncActiveScan() {},
        destroy() {},
      };
    }

    const scopeClient = api && typeof api.createScope === 'function' ? api.createScope() : api;
    let isOpen = false;
    let activeTab = 'chat'; // 'chat' | 'context' | 'conversations'
    let advisorStatus = null;
    let scopes = [];
    let currentAssessmentId = 'default';
    let currentScanId = '';
    let scopeVersion = 0;
    let catalog = null;
    let conversations = [];
    let activeConversation = null;
    let resolvedContext = null;
    let catalogKindFilter = 'finding';
    let catalogSearch = '';
    let statusMessage = '';
    let isSending = false;

    const TAB_IDS = ['chat', 'context', 'conversations'];

    function setToggleState(open) {
      isOpen = Boolean(open);
      panel.hidden = !isOpen;
      if (toggleBtn) {
        toggleBtn.setAttribute('aria-expanded', String(isOpen));
      }
    }

    function updateCountBadge() {
      if (!countBadge) return;
      const n = activeConversation && Array.isArray(activeConversation.attached_items)
        ? activeConversation.attached_items.length
        : 0;
      countBadge.textContent = String(n);
      countBadge.hidden = n <= 0;
    }

    function announceStatus(msg) {
      statusMessage = String(msg || '');
      const el = panel.querySelector('#ctxChatStatusRegion');
      if (el) el.textContent = statusMessage;
    }

    function buildShell() {
      panel.replaceChildren();

      // Header
      const hdr = doc.createElement('div');
      hdr.className = 'ctx-chat-header';

      const titleWrap = doc.createElement('div');
      titleWrap.className = 'ctx-chat-title-wrap';
      const heading = doc.createElement('h2');
      heading.className = 'ctx-chat-heading';
      heading.id = 'ctxChatHeading';
      heading.textContent = 'コンテキストチャット（Advisor 専用）';
      const sub = doc.createElement('div');
      sub.className = 'ctx-chat-subtitle';
      sub.textContent = '読取専用コパイロット（全ビュー任意・対象への通信なし・ツール実行なし・LLM無効でも基本操作可）';
      titleWrap.append(heading, sub);

      const closeBtn = doc.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'ctx-chat-close-btn';
      closeBtn.id = 'ctxChatCloseBtn';
      closeBtn.setAttribute('aria-label', 'コンテキストチャットを閉じる');
      closeBtn.textContent = '✕';
      closeBtn.addEventListener('click', () => {
        close();
        if (toggleBtn && typeof toggleBtn.focus === 'function') toggleBtn.focus();
      });

      hdr.append(titleWrap, closeBtn);
      panel.appendChild(hdr);

      const widthLabel = doc.createElement('label');
      widthLabel.textContent = 'パネル幅';
      widthLabel.className = 'ctx-chat-subtitle';
      const width = doc.createElement('input');
      width.type = 'range'; width.min = '320'; width.max = '720'; width.value = '460';
      width.setAttribute('aria-label', 'Advisor パネル幅');
      width.addEventListener('input', () => {
        panel.style.width = `${clampPanelWidth(width.value, global.innerWidth)}px`;
      });
      widthLabel.appendChild(width);
      panel.appendChild(widthLabel);
      const manualLink = doc.createElement('a');
      manualLink.href = '#/setup'; manualLink.textContent = '手動検査の設定へ戻る';
      manualLink.className = 'history-btn ctx-chat-mini-btn';
      panel.appendChild(manualLink);
      const attachScan = doc.createElement('button');
      attachScan.type = 'button'; attachScan.textContent = '現在の Scan 要約を添付';
      attachScan.className = 'history-btn ctx-chat-mini-btn';
      attachScan.addEventListener('click', () => {
        if (!currentScanId) { announceStatus('データなし: Scan を選択してください。'); return; }
        attachItem({ kind: 'report', item_id: currentScanId, scan_id: currentScanId, assessment_id: currentAssessmentId });
      });
      panel.appendChild(attachScan);
      const help = doc.createElement('div'); help.id = 'ctxAdvisorHelp'; help.setAttribute('popover', 'auto');
      const helpTitle = doc.createElement('button'); helpTitle.type = 'button'; helpTitle.textContent = 'Advisor の機能と権限';
      helpTitle.className = 'history-btn ctx-chat-mini-btn'; helpTitle.setAttribute('popovertarget', help.id);
      const helpBody = doc.createElement('p');
      helpBody.textContent = '保存済み証跡を添付して質問できます。ノートとレビューは Assessment memory に保存されます。対象への送信や検査は実行しません。LLM 無効時も根拠の閲覧とノート保存は利用できます。';
      help.append(helpBody); panel.append(helpTitle, help);
      const tools = doc.createElement('section'); tools.id = 'ctxAdvisorTools';
      panel.appendChild(tools);

      // Advisor / LLM status banner
      const statusBanner = doc.createElement('div');
      statusBanner.id = 'ctxChatAdvisorBanner';
      statusBanner.className = 'ctx-chat-advisor-banner ctx-state-unknown';
      statusBanner.dataset.state = 'loading';
      statusBanner.setAttribute('role', 'status');
      statusBanner.setAttribute('aria-live', 'polite');
      statusBanner.textContent = 'Advisor 状態を確認中...';
      panel.appendChild(statusBanner);

      // Scope selector (Assessment + Scan)
      const scopeBar = doc.createElement('div');
      scopeBar.className = 'ctx-chat-scope-bar';

      const assessGroup = doc.createElement('div');
      assessGroup.className = 'ctx-chat-field';
      const assessLabel = doc.createElement('label');
      assessLabel.htmlFor = 'ctxChatAssessmentSelect';
      assessLabel.textContent = 'Assessment';
      const assessSelect = doc.createElement('select');
      assessSelect.id = 'ctxChatAssessmentSelect';
      assessSelect.className = 'ctx-chat-select';
      assessSelect.addEventListener('change', () => {
        scopeVersion += 1;
        currentAssessmentId = assessSelect.value || 'default';
        const matchingScans = scopes.filter((s) => (s.assessment_id || 'default') === currentAssessmentId);
        if (matchingScans.length > 0 && !matchingScans.some((s) => s.scan_id === currentScanId)) {
          currentScanId = matchingScans[0].scan_id;
        }
        activeConversation = null;
        resolvedContext = null;
        loadScopeData();
      });
      assessGroup.append(assessLabel, assessSelect);

      const scanGroup = doc.createElement('div');
      scanGroup.className = 'ctx-chat-field';
      const scanLabel = doc.createElement('label');
      scanLabel.htmlFor = 'ctxChatScanSelect';
      scanLabel.textContent = 'Scan';
      const scanSelect = doc.createElement('select');
      scanSelect.id = 'ctxChatScanSelect';
      scanSelect.className = 'ctx-chat-select';
      scanSelect.addEventListener('change', () => {
        scopeVersion += 1;
        currentScanId = scanSelect.value || '';
        const match = scopes.find((s) => s.scan_id === currentScanId);
        if (match && match.assessment_id) {
          currentAssessmentId = match.assessment_id;
        }
        activeConversation = null;
        resolvedContext = null;
        loadScopeData();
      });
      scanGroup.append(scanLabel, scanSelect);

      scopeBar.append(assessGroup, scanGroup);
      panel.appendChild(scopeBar);

      // WAI-ARIA Tablist
      const tablist = doc.createElement('div');
      tablist.className = 'ctx-chat-tablist';
      tablist.setAttribute('role', 'tablist');
      tablist.setAttribute('aria-label', 'コンテキストチャット切替');

      const tabDefs = [
        { id: 'chat', label: 'チャット' },
        { id: 'context', label: '添付コンテキスト' },
        { id: 'conversations', label: '会話一覧' },
      ];
      tabDefs.forEach((td) => {
        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = 'ctx-chat-tab';
        btn.id = `ctxChatTab-${td.id}`;
        btn.setAttribute('role', 'tab');
        btn.setAttribute('aria-controls', `ctxChatPanel-${td.id}`);
        btn.setAttribute('aria-selected', String(activeTab === td.id));
        btn.tabIndex = activeTab === td.id ? 0 : -1;
        btn.dataset.ctxTab = td.id;
        btn.textContent = td.label;
        btn.addEventListener('click', () => switchTab(td.id));
        btn.addEventListener('keydown', (evt) => {
          const idx = TAB_IDS.indexOf(td.id);
          if (evt.key === 'ArrowRight' || evt.key === 'ArrowLeft') {
            evt.preventDefault();
            const step = evt.key === 'ArrowRight' ? 1 : -1;
            const nextId = TAB_IDS[(idx + step + TAB_IDS.length) % TAB_IDS.length];
            switchTab(nextId);
            const nextBtn = panel.querySelector(`#ctxChatTab-${nextId}`);
            if (nextBtn) nextBtn.focus();
          }
        });
        tablist.appendChild(btn);
      });
      panel.appendChild(tablist);

      // Status live region
      const statusRegion = doc.createElement('div');
      statusRegion.id = 'ctxChatStatusRegion';
      statusRegion.className = 'ctx-chat-status-msg';
      statusRegion.setAttribute('role', 'status');
      statusRegion.setAttribute('aria-live', 'polite');
      panel.appendChild(statusRegion);

      // Tab panels
      const chatTabPanel = doc.createElement('div');
      chatTabPanel.id = 'ctxChatPanel-chat';
      chatTabPanel.className = 'ctx-chat-tabpanel';
      chatTabPanel.setAttribute('role', 'tabpanel');
      chatTabPanel.setAttribute('aria-labelledby', 'ctxChatTab-chat');
      chatTabPanel.hidden = activeTab !== 'chat';

      const ctxTabPanel = doc.createElement('div');
      ctxTabPanel.id = 'ctxChatPanel-context';
      ctxTabPanel.className = 'ctx-chat-tabpanel';
      ctxTabPanel.setAttribute('role', 'tabpanel');
      ctxTabPanel.setAttribute('aria-labelledby', 'ctxChatTab-context');
      ctxTabPanel.hidden = activeTab !== 'context';

      const convsTabPanel = doc.createElement('div');
      convsTabPanel.id = 'ctxChatPanel-conversations';
      convsTabPanel.className = 'ctx-chat-tabpanel';
      convsTabPanel.setAttribute('role', 'tabpanel');
      convsTabPanel.setAttribute('aria-labelledby', 'ctxChatTab-conversations');
      convsTabPanel.hidden = activeTab !== 'conversations';

      panel.append(chatTabPanel, ctxTabPanel, convsTabPanel);
      buildChatTabContent(chatTabPanel);
      buildContextTabContent(ctxTabPanel);
      buildConversationsTabContent(convsTabPanel);
    }

    function switchTab(tabId) {
      if (!TAB_IDS.includes(tabId)) return;
      activeTab = tabId;
      TAB_IDS.forEach((id) => {
        const tab = panel.querySelector(`#ctxChatTab-${id}`);
        const tp = panel.querySelector(`#ctxChatPanel-${id}`);
        const selected = id === tabId;
        if (tab) {
          tab.setAttribute('aria-selected', String(selected));
          tab.tabIndex = selected ? 0 : -1;
          tab.classList.toggle('active', selected);
        }
        if (tp) tp.hidden = !selected;
      });
    }

    function buildChatTabContent(container) {
      container.replaceChildren();

      const attachedBar = doc.createElement('div');
      attachedBar.id = 'ctxChatAttachedSummary';
      attachedBar.className = 'ctx-chat-attached-bar';
      container.appendChild(attachedBar);

      const log = doc.createElement('div');
      log.id = 'ctxChatMessages';
      log.className = 'ctx-chat-messages';
      log.setAttribute('role', 'log');
      log.setAttribute('aria-live', 'polite');
      log.setAttribute('aria-label', 'コンテキストチャット履歴');
      container.appendChild(log);

      const form = doc.createElement('form');
      form.id = 'ctxChatForm';
      form.className = 'ctx-chat-form';

      const qLabel = doc.createElement('label');
      qLabel.htmlFor = 'ctxChatQuestionInput';
      qLabel.className = 'ctx-chat-label';
      qLabel.textContent = '質問（添付コンテキストのみ根拠に回答・再現コマンドは生成しません）';

      const textarea = doc.createElement('textarea');
      textarea.id = 'ctxChatQuestionInput';
      textarea.className = 'ctx-chat-textarea';
      textarea.rows = 3;
      textarea.placeholder = '例: この通信と Finding から観測できる事実と確認すべき事項を整理してください';

      const actions = doc.createElement('div');
      actions.className = 'ctx-chat-form-actions';

      const sendBtn = doc.createElement('button');
      sendBtn.type = 'submit';
      sendBtn.id = 'ctxChatSendBtn';
      sendBtn.className = 'history-btn primary ctx-chat-send-btn';
      sendBtn.textContent = '質問を送信';

      const newBtn = doc.createElement('button');
      newBtn.type = 'button';
      newBtn.className = 'history-btn ctx-chat-secondary-btn';
      newBtn.textContent = '新しい会話';
      newBtn.addEventListener('click', () => createNewConversation());

      actions.append(sendBtn, newBtn);
      form.append(qLabel, textarea, actions);
      form.addEventListener('submit', async (evt) => {
        evt.preventDefault();
        const q = textarea.value.trim();
        if (!q || isSending) return;
        await sendQuestion(q, textarea);
      });

      container.appendChild(form);
    }

    function buildContextTabContent(container) {
      container.replaceChildren();

      const budgetEl = doc.createElement('div');
      budgetEl.id = 'ctxChatBudgetNotice';
      budgetEl.className = 'ctx-chat-budget-notice';
      budgetEl.setAttribute('aria-live', 'polite');
      container.appendChild(budgetEl);

      const attachedTitle = doc.createElement('h3');
      attachedTitle.className = 'ctx-chat-section-title';
      attachedTitle.textContent = '添付中の参照一覧（証跡 ID・鮮度・欠損）';
      const attachedList = doc.createElement('div');
      attachedList.id = 'ctxChatAttachedList';
      attachedList.className = 'ctx-chat-list';
      container.append(attachedTitle, attachedList);

      const pickerTitle = doc.createElement('h3');
      pickerTitle.className = 'ctx-chat-section-title';
      pickerTitle.textContent = 'このスキャンから資料を添付';

      const filterRow = doc.createElement('div');
      filterRow.className = 'ctx-chat-filter-row';

      const kindLabel = doc.createElement('label');
      kindLabel.htmlFor = 'ctxChatKindFilter';
      kindLabel.textContent = '種別';
      const kindSelect = doc.createElement('select');
      kindSelect.id = 'ctxChatKindFilter';
      kindSelect.className = 'ctx-chat-select';
      [
        ['finding', 'Finding'],
        ['traffic', '通信 (Traffic)'],
        ['page', '画面 (Page)'],
        ['alert', '受動アラート'],
        ['check', 'Check Catalog'],
        ['summaries', 'Checkpoint / 要約'],
      ].forEach(([val, lbl]) => {
        const opt = doc.createElement('option');
        opt.value = val;
        opt.textContent = lbl;
        if (val === catalogKindFilter) opt.selected = true;
        kindSelect.appendChild(opt);
      });
      kindSelect.addEventListener('change', () => {
        catalogKindFilter = kindSelect.value;
        renderCatalogPicker();
      });

      const searchLabel = doc.createElement('label');
      searchLabel.htmlFor = 'ctxChatCatalogSearch';
      searchLabel.textContent = '絞り込み';
      const searchInput = doc.createElement('input');
      searchInput.type = 'search';
      searchInput.id = 'ctxChatCatalogSearch';
      searchInput.className = 'ctx-chat-search';
      searchInput.placeholder = 'URL・ID・ルール名で検索';
      searchInput.value = catalogSearch;
      searchInput.addEventListener('input', () => {
        catalogSearch = searchInput.value.trim().toLowerCase();
        renderCatalogPicker();
      });

      filterRow.append(kindLabel, kindSelect, searchLabel, searchInput);

      const catalogList = doc.createElement('div');
      catalogList.id = 'ctxChatCatalogList';
      catalogList.className = 'ctx-chat-list';

      container.append(pickerTitle, filterRow, catalogList);
    }

    function buildConversationsTabContent(container) {
      container.replaceChildren();

      const toolbar = doc.createElement('div');
      toolbar.className = 'ctx-chat-conv-toolbar';
      const createBtn = doc.createElement('button');
      createBtn.type = 'button';
      createBtn.id = 'ctxChatNewConvBtn';
      createBtn.className = 'history-btn primary';
      createBtn.textContent = '＋ 新しい会話を作成';
      createBtn.addEventListener('click', () => createNewConversation());
      toolbar.appendChild(createBtn);

      const list = doc.createElement('div');
      list.id = 'ctxChatConvList';
      list.className = 'ctx-chat-list';

      container.append(toolbar, list);
    }

    function renderAdvisorBanner() {
      const banner = panel.querySelector('#ctxChatAdvisorBanner');
      if (!banner) return;
      banner.replaceChildren();
      if (!advisorStatus) {
        banner.className = 'ctx-chat-advisor-banner ctx-state-unknown';
        banner.dataset.state = 'loading';
        banner.textContent = 'Advisor 状態を確認中...';
        return;
      }
      const st = advisorStatus.state || 'disabled';
      banner.className = `ctx-chat-advisor-banner ctx-state-${st}`;
      banner.dataset.state = st;

      const badge = doc.createElement('span');
      badge.className = 'ctx-chat-state-badge';
      badge.textContent = ADVISOR_STATE_LABELS[st] || st;

      const msg = doc.createElement('span');
      msg.className = 'ctx-chat-state-text';
      msg.textContent = advisorStatus.message || '';

      banner.append(badge, msg);
    }

    function renderScopeSelectors() {
      const assessSelect = panel.querySelector('#ctxChatAssessmentSelect');
      const scanSelect = panel.querySelector('#ctxChatScanSelect');
      if (!assessSelect || !scanSelect) return;

      const assessments = Array.from(new Set(scopes.map((s) => s.assessment_id || 'default')));
      if (!assessments.includes(currentAssessmentId)) {
        assessments.unshift(currentAssessmentId);
      }
      assessSelect.replaceChildren();
      assessments.forEach((aId) => {
        const opt = doc.createElement('option');
        opt.value = aId;
        opt.textContent = aId;
        if (aId === currentAssessmentId) opt.selected = true;
        assessSelect.appendChild(opt);
      });

      const scansForAssessment = scopes.filter((s) => (s.assessment_id || 'default') === currentAssessmentId);
      scanSelect.replaceChildren();
      if (scansForAssessment.length === 0) {
        const opt = doc.createElement('option');
        opt.value = currentScanId || '';
        opt.textContent = currentScanId || '(スキャンなし)';
        scanSelect.appendChild(opt);
      } else {
        scansForAssessment.forEach((sc) => {
          const opt = doc.createElement('option');
          opt.value = sc.scan_id;
          opt.textContent = `${sc.scan_id}${sc.active ? ' (実行中)' : ''} [${sc.status || 'unknown'}]`;
          if (sc.scan_id === currentScanId) opt.selected = true;
          scanSelect.appendChild(opt);
        });
      }
    }

    function renderAttachedViews() {
      updateCountBadge();
      const summaryBar = panel.querySelector('#ctxChatAttachedSummary');
      const attachedList = panel.querySelector('#ctxChatAttachedList');
      const budgetEl = panel.querySelector('#ctxChatBudgetNotice');

      const items = (resolvedContext && Array.isArray(resolvedContext.items))
        ? resolvedContext.items
        : ((activeConversation && Array.isArray(activeConversation.attached_items))
          ? activeConversation.attached_items.map((it) => ({
            evidence_id: `ev:${it.kind}:${it.item_id}`,
            kind: it.kind,
            item_id: it.item_id,
            label: `${it.kind}: ${it.item_id}`,
            freshness: 'snapshot',
            missing: false,
            omitted: false,
          }))
          : []);

      if (budgetEl) {
        budgetEl.textContent = resolvedContext ? formatBudgetNotice(resolvedContext) : 'スキャンを選択すると参照状況が表示されます。';
      }

      if (summaryBar) {
        summaryBar.replaceChildren();
        const label = doc.createElement('div');
        label.className = 'ctx-chat-attached-hdr';
        label.textContent = `添付コンテキスト (${items.length} 件)`;
        summaryBar.appendChild(label);

        if (resolvedContext && resolvedContext.omission_notice) {
          const warn = doc.createElement('div');
          warn.className = 'ctx-chat-omission-warn';
          warn.textContent = resolvedContext.omission_notice;
          summaryBar.appendChild(warn);
        }

        const chips = doc.createElement('div');
        chips.className = 'ctx-chat-chips';
        if (items.length === 0) {
          const empty = doc.createElement('span');
          empty.className = 'ctx-chat-empty-inline';
          empty.textContent = '未添付（「添付コンテキスト」タブまたは各詳細画面から添付できます）';
          chips.appendChild(empty);
        } else {
          items.forEach((it) => {
            const chip = doc.createElement('span');
            chip.className = `ctx-chat-chip ${it.missing ? 'ctx-chip-missing' : ''} ${it.omitted ? 'ctx-chip-omitted' : ''}`;

            const code = doc.createElement('code');
            code.textContent = it.evidence_id;
            const fresh = doc.createElement('span');
            fresh.className = `ctx-fresh-pill ${freshnessBadgeClass(it.freshness)}`;
            fresh.textContent = FRESHNESS_LABELS[it.freshness] || it.freshness || 'unknown';

            const rm = doc.createElement('button');
            rm.type = 'button';
            rm.className = 'ctx-chip-remove';
            rm.setAttribute('aria-label', `${it.evidence_id} を取り外す`);
            rm.textContent = '×';
            rm.addEventListener('click', () => detachItem(it.kind, it.item_id));

            chip.append(code, fresh, rm);
            chips.appendChild(chip);
          });
        }
        summaryBar.appendChild(chips);
      }

      if (attachedList) {
        attachedList.replaceChildren();
        if (items.length === 0) {
          const empty = doc.createElement('div');
          empty.className = 'ctx-chat-empty';
          empty.textContent = '添付中の項目はありません。下のリストから通信・画面・Finding・Check Catalog を選択して添付できます。';
          attachedList.appendChild(empty);
          return;
        }
        items.forEach((it) => {
          const card = doc.createElement('div');
          card.className = 'ctx-chat-item-card';

          const top = doc.createElement('div');
          top.className = 'ctx-chat-item-top';
          const evCode = doc.createElement('code');
          evCode.className = 'ctx-ev-id';
          evCode.textContent = it.evidence_id;

          const freshBadge = doc.createElement('span');
          freshBadge.className = `ctx-fresh-pill ${freshnessBadgeClass(it.freshness)}`;
          freshBadge.textContent = FRESHNESS_LABELS[it.freshness] || it.freshness;
          freshBadge.title = it.freshness_reason || '';

          top.append(evCode, freshBadge);

          if (it.missing) {
            const mb = doc.createElement('span');
            mb.className = 'ctx-flag-badge ctx-flag-missing';
            mb.textContent = '欠損';
            top.appendChild(mb);
          }
          if (it.omitted) {
            const ob = doc.createElement('span');
            ob.className = 'ctx-flag-badge ctx-flag-omitted';
            ob.textContent = `省略 (${it.omit_reason || '上限超過'})`;
            top.appendChild(ob);
          }
          if (it.truncated) {
            const tb = doc.createElement('span');
            tb.className = 'ctx-flag-badge ctx-flag-truncated';
            tb.textContent = '切り詰め';
            top.appendChild(tb);
          }

          const titleEl = doc.createElement('div');
          titleEl.className = 'ctx-chat-item-label';
          titleEl.textContent = it.label || it.item_id;

          const metaRow = doc.createElement('div');
          metaRow.className = 'ctx-chat-item-meta';
          const missingFields = Array.isArray(it.missing_fields) ? it.missing_fields : [];
          if (missingFields.length > 0) {
            const mf = doc.createElement('span');
            mf.className = 'ctx-missing-fields';
            mf.textContent = `欠損フィールド: ${missingFields.join(', ')}`;
            metaRow.appendChild(mf);
          }

          const btnRow = doc.createElement('div');
          btnRow.className = 'ctx-chat-item-actions';
          if (it.ui_link) {
            const link = doc.createElement('a');
            link.className = 'ctx-citation-link';
            link.href = safeUiHref(it.ui_link);
            link.textContent = '詳細画面へ移動 →';
            btnRow.appendChild(link);
          }
          const detachBtn = doc.createElement('button');
          detachBtn.type = 'button';
          detachBtn.className = 'history-btn ctx-chat-mini-btn';
          detachBtn.setAttribute('aria-label', `${it.evidence_id} を取り外す`);
          detachBtn.textContent = '取り外し';
          detachBtn.addEventListener('click', () => detachItem(it.kind, it.item_id));
          btnRow.appendChild(detachBtn);

          card.append(top, titleEl, metaRow, btnRow);
          attachedList.appendChild(card);
        });
      }
    }

    function renderCatalogPicker() {
      const list = panel.querySelector('#ctxChatCatalogList');
      if (!list) return;
      list.replaceChildren();

      if (!catalog || !catalog.allowed) {
        const empty = doc.createElement('div');
        empty.className = 'ctx-chat-empty';
        empty.textContent = currentScanId
          ? 'このスキャンの参照カタログを取得できませんでした。'
          : 'スキャンを選択すると添付可能な資料一覧が表示されます。';
        list.appendChild(empty);
        return;
      }

      const keyMap = {
        finding: 'findings',
        traffic: 'traffic',
        page: 'pages',
        alert: 'alerts',
        check: 'checks',
        summaries: 'summaries',
      };
      const rawItems = Array.isArray(catalog[keyMap[catalogKindFilter]]) ? catalog[keyMap[catalogKindFilter]] : [];
      const filtered = catalogSearch
        ? rawItems.filter((it) => `${it.evidence_id || ''} ${it.label || ''} ${it.url || ''}`.toLowerCase().includes(catalogSearch))
        : rawItems;

      if (filtered.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'ctx-chat-empty';
        empty.textContent = '該当する添付候補がありません。';
        list.appendChild(empty);
        return;
      }

      const attachedSet = new Set(
        ((activeConversation && activeConversation.attached_items) || []).map((it) => `${it.kind}::${it.item_id}`)
      );

      filtered.slice(0, 60).forEach((it) => {
        const row = doc.createElement('div');
        row.className = 'ctx-chat-catalog-row';

        const info = doc.createElement('div');
        info.className = 'ctx-chat-catalog-info';
        const ev = doc.createElement('code');
        ev.className = 'ctx-ev-id';
        ev.textContent = it.evidence_id;
        const lbl = doc.createElement('div');
        lbl.className = 'ctx-chat-item-label';
        lbl.textContent = it.label || it.item_id;
        info.append(ev, lbl);

        const isAttached = attachedSet.has(`${it.kind}::${it.item_id}`);
        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = `history-btn ctx-chat-mini-btn ${isAttached ? 'active' : 'primary'}`;
        btn.textContent = isAttached ? '取り外し' : '添付';
        btn.setAttribute('aria-label', `${it.label || it.item_id} を${isAttached ? '取り外す' : '添付する'}`);
        btn.addEventListener('click', () => {
          if (isAttached) detachItem(it.kind, it.item_id);
          else attachItem({ kind: it.kind, item_id: it.item_id, scan_id: currentScanId, assessment_id: currentAssessmentId });
        });

        row.append(info, btn);
        list.appendChild(row);
      });
    }

    function renderMessages() {
      const log = panel.querySelector('#ctxChatMessages');
      if (!log) return;
      log.replaceChildren();

      const msgs = (activeConversation && Array.isArray(activeConversation.messages)) ? activeConversation.messages : [];
      if (msgs.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'ctx-chat-empty';
        empty.textContent = '通信・画面・Finding・Check Catalog を添付して質問すると、観測事実（出典リンク付き）・推測・確認事項・限界に分けて回答します。';
        log.appendChild(empty);
        return;
      }

      msgs.forEach((msg) => {
        const item = doc.createElement('article');
        item.className = `ctx-chat-msg ctx-chat-msg-${msg.role === 'user' ? 'user' : 'assistant'}`;

        const hdr = doc.createElement('div');
        hdr.className = 'ctx-chat-msg-hdr';
        const roleEl = doc.createElement('strong');
        roleEl.textContent = msg.role === 'user' ? 'アナリスト' : 'Advisor (読み取り専用)';
        const tsEl = doc.createElement('span');
        tsEl.className = 'ctx-chat-msg-ts';
        tsEl.textContent = msg.created_at || '';
        hdr.append(roleEl, tsEl);
        item.appendChild(hdr);

        if (msg.role === 'user') {
          const body = doc.createElement('p');
          body.className = 'ctx-chat-user-text';
          body.textContent = msg.text || '';
          item.appendChild(body);
        } else {
          if (msg.status !== 'succeeded') {
            const errBox = doc.createElement('div');
            errBox.className = 'ctx-chat-error-box';
            errBox.textContent = `[${msg.status || 'failed'}] ${msg.error_message || msg.reason || '回答を生成できませんでした。'}`;
            item.appendChild(errBox);
          }
          const ans = msg.answer && typeof msg.answer === 'object' ? msg.answer : null;
          if (ans) {
            // 1. 観測事実（出典つき）
            const factsSec = doc.createElement('section');
            factsSec.className = 'ctx-ans-section ctx-ans-facts';
            const factsH = doc.createElement('h4');
            factsH.textContent = '観測事実（出典つき）';
            factsSec.appendChild(factsH);
            const facts = Array.isArray(ans.observed_facts) ? ans.observed_facts : [];
            if (facts.length === 0) {
              const none = doc.createElement('div');
              none.className = 'ctx-ans-empty';
              none.textContent = '該当する観測事実はありません。';
              factsSec.appendChild(none);
            } else {
              const ul = doc.createElement('ul');
              facts.forEach((fact) => {
                const li = doc.createElement('li');
                const stmt = doc.createElement('span');
                stmt.textContent = fact.statement || '';
                li.appendChild(stmt);
                const cites = Array.isArray(fact.citations) ? fact.citations : [];
                if (cites.length > 0) {
                  const citeWrap = doc.createElement('span');
                  citeWrap.className = 'ctx-citations';
                  cites.forEach((c) => {
                    const a = doc.createElement('a');
                    a.className = 'ctx-citation-link';
                    a.href = safeUiHref(c.ui_link);
                    a.textContent = `[${c.evidence_id}]`;
                    a.title = `${c.label || c.evidence_id} (${c.freshness || ''}) の詳細へ移動`;
                    citeWrap.appendChild(a);
                  });
                  li.appendChild(citeWrap);
                }
                ul.appendChild(li);
              });
              factsSec.appendChild(ul);
            }
            item.appendChild(factsSec);

            // 未確認（架空または文脈外の証跡 ID）
            const unverified = Array.isArray(ans.unverified_claims) ? ans.unverified_claims : [];
            if (unverified.length > 0) {
              const uvSec = doc.createElement('section');
              uvSec.className = 'ctx-ans-section ctx-ans-unverified';
              const uvH = doc.createElement('h4');
              uvH.textContent = '未確認（架空または文脈外の証跡 ID のため観測事実から除外）';
              const ul = doc.createElement('ul');
              unverified.forEach((u) => {
                const li = doc.createElement('li');
                li.textContent = `[未確認] ${u.statement || ''}`;
                ul.appendChild(li);
              });
              uvSec.append(uvH, ul);
              item.appendChild(uvSec);
            }

            // 2. 推測
            item.appendChild(renderBulletSection('推測（未確認）', ans.inferences, 'ctx-ans-inferences'));
            // 3. 確認事項
            item.appendChild(renderBulletSection('確認事項', ans.verification_items, 'ctx-ans-verifications'));
            // 4. 限界
            item.appendChild(renderBulletSection('限界', ans.limitations, 'ctx-ans-limitations'));
          }
        }
        log.appendChild(item);
      });
    }

    function renderBulletSection(heading, items, cls) {
      const sec = doc.createElement('section');
      sec.className = `ctx-ans-section ${cls}`;
      const h = doc.createElement('h4');
      h.textContent = heading;
      sec.appendChild(h);
      const list = Array.isArray(items) ? items : [];
      if (list.length === 0) {
        const none = doc.createElement('div');
        none.className = 'ctx-ans-empty';
        none.textContent = 'なし';
        sec.appendChild(none);
      } else {
        const ul = doc.createElement('ul');
        list.forEach((txt) => {
          const li = doc.createElement('li');
          li.textContent = String(txt || '');
          ul.appendChild(li);
        });
        sec.appendChild(ul);
      }
      return sec;
    }

    function renderConversationsList() {
      const list = panel.querySelector('#ctxChatConvList');
      if (!list) return;
      list.replaceChildren();

      if (conversations.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'ctx-chat-empty';
        empty.textContent = 'このスキャンには保存済みの会話がありません。「新しい会話を作成」で開始できます。';
        list.appendChild(empty);
        return;
      }

      conversations.forEach((c) => {
        const card = doc.createElement('div');
        const isCurrent = activeConversation && activeConversation.id === c.id;
        card.className = `ctx-chat-item-card ${isCurrent ? 'active' : ''}`;

        const titleEl = doc.createElement('div');
        titleEl.className = 'ctx-chat-item-label';
        titleEl.textContent = c.title || c.id;

        const meta = doc.createElement('div');
        meta.className = 'ctx-chat-item-meta';
        meta.textContent = `添付 ${c.attached_count || 0} 件・メッセージ ${c.message_count || 0} 件・更新 ${c.updated_at || ''}`;

        const actions = doc.createElement('div');
        actions.className = 'ctx-chat-item-actions';

        const openBtn = doc.createElement('button');
        openBtn.type = 'button';
        openBtn.className = `history-btn ctx-chat-mini-btn ${isCurrent ? 'active' : 'primary'}`;
        openBtn.textContent = isCurrent ? '表示中' : '開く';
        openBtn.addEventListener('click', async () => {
          await selectConversation(c.id);
          switchTab('chat');
        });

        const exportJson = doc.createElement('a');
        exportJson.className = 'history-btn ctx-chat-mini-btn';
        exportJson.href = `/api/v1/context-chat/conversations/${encodeURIComponent(c.id)}/export?format=json&assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
        exportJson.download = `${c.id}.json`;
        exportJson.textContent = 'JSON出力';

        const exportMd = doc.createElement('a');
        exportMd.className = 'history-btn ctx-chat-mini-btn';
        exportMd.href = `/api/v1/context-chat/conversations/${encodeURIComponent(c.id)}/export?format=markdown&assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
        exportMd.download = `${c.id}.md`;
        exportMd.textContent = 'MD出力';

        const delBtn = doc.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'history-btn ctx-chat-mini-btn ctx-btn-danger';
        delBtn.textContent = '削除';
        delBtn.setAttribute('aria-label', `${c.title || c.id} を削除する`);
        delBtn.addEventListener('click', () => deleteConversation(c.id));

        actions.append(openBtn, exportJson, exportMd, delBtn);
        card.append(titleEl, meta, actions);
        list.appendChild(card);
      });
    }

    async function loadStatus(isCurrent = () => true) {
      if (!isCurrent()) return;
      if (!scopeClient) return;
      const res = await scopeClient.get('/api/v1/context-chat/status');
      if (!isCurrent()) return;
      if (res && res.isSuccess() && res.data) {
        advisorStatus = res.data.advisor || null;
        scopes = Array.isArray(res.data.scopes) ? res.data.scopes : [];
        const activeFromApp = getActiveScanId();
        if (!currentScanId) {
          const matchActive = activeFromApp && scopes.find((s) => s.scan_id === activeFromApp);
          if (matchActive) {
            currentScanId = matchActive.scan_id;
            currentAssessmentId = matchActive.assessment_id || 'default';
          } else if (scopes.length > 0) {
            currentScanId = scopes[0].scan_id;
            currentAssessmentId = scopes[0].assessment_id || 'default';
          }
        }
      }
      renderAdvisorBanner();
      renderScopeSelectors();
    }

    async function loadScopeData(isCurrent = () => true) {
      if (!isCurrent()) return;
      const scopeAssessment = currentAssessmentId;
      const scopeScan = currentScanId;
      const tools = panel.querySelector('#ctxAdvisorTools');
      if (tools) tools.replaceChildren();
      if (global.VulixAdvisorPanel) global.VulixAdvisorPanel.render({
        api: scopeClient, document: doc, host: tools,
        assessmentId: scopeAssessment, scanId: scopeScan, attachItem,
        isCurrent: () => isOpen && currentAssessmentId === scopeAssessment && currentScanId === scopeScan,
      });
      if (!scopeClient || !currentScanId) {
        catalog = null;
        conversations = [];
        renderCatalogPicker();
        renderConversationsList();
        renderAttachedViews();
        renderMessages();
        return;
      }
      const q = `assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
      const [catRes, convRes] = await Promise.all([
        scopeClient.get(`/api/v1/context-chat/catalog?${q}`),
        scopeClient.get(`/api/v1/context-chat/conversations?${q}`),
      ]);
      if (!isCurrent() || scopeAssessment !== currentAssessmentId || scopeScan !== currentScanId) return;
      catalog = (catRes && catRes.isSuccess() && catRes.data) ? catRes.data : null;
      conversations = (convRes && convRes.isSuccess() && convRes.data && Array.isArray(convRes.data.conversations))
        ? convRes.data.conversations
        : [];
      if (conversations.length > 0) {
        const keep = activeConversation && conversations.some((c) => c.id === activeConversation.id)
          ? activeConversation.id
          : conversations[0].id;
        if (!isCurrent()) return;
        await selectConversation(keep, isCurrent);
        if (!isCurrent()) return;
      } else {
        activeConversation = null;
        resolvedContext = null;
      }
      renderCatalogPicker();
      renderConversationsList();
      renderAttachedViews();
      renderMessages();
    }

    async function selectConversation(convId, isCurrent = () => true) {
      if (!isCurrent()) return;
      if (!scopeClient || !convId) return;
      const q = `assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
      const res = await scopeClient.get(`/api/v1/context-chat/conversations/${encodeURIComponent(convId)}?${q}`);
      if (!isCurrent() || q !== `assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`) return;
      if (res && res.isSuccess() && res.data) {
        activeConversation = res.data.conversation || null;
        resolvedContext = res.data.resolved_context || null;
        if (res.data.advisor) {
          advisorStatus = res.data.advisor;
          renderAdvisorBanner();
        }
        renderAttachedViews();
        renderCatalogPicker();
        renderMessages();
        renderConversationsList();
      }
    }

    async function ensureConversation(isCurrent = () => true) {
      if (!isCurrent()) return null;
      if (activeConversation && activeConversation.id) return activeConversation;
      return createNewConversation([], isCurrent);
    }

    async function createNewConversation(initialItems = [], isCurrent = () => true) {
      if (!isCurrent()) return null;
      if (!scopeClient || !currentScanId) {
        announceStatus('先にスキャンを選択してください。');
        return null;
      }
      const originAssessment = currentAssessmentId, originScan = currentScanId;
      const res = await scopeClient.post('/api/v1/context-chat/conversations', {
        assessment_id: currentAssessmentId,
        scan_id: currentScanId,
        attached_items: initialItems,
      });
      if (!isCurrent() || originAssessment !== currentAssessmentId || originScan !== currentScanId) return null;
      if (res && res.isSuccess() && res.data && res.data.conversation) {
        activeConversation = res.data.conversation;
        resolvedContext = res.data.resolved_context || null;
        const q = `assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
        if (!isCurrent()) return null;
        const convRes = await scopeClient.get(`/api/v1/context-chat/conversations?${q}`);
        if (!isCurrent()) return null;
        conversations = (convRes && convRes.isSuccess() && convRes.data && Array.isArray(convRes.data.conversations))
          ? convRes.data.conversations
          : conversations;
        renderAttachedViews();
        renderCatalogPicker();
        renderMessages();
        renderConversationsList();
        announceStatus('新しい会話を作成しました。');
        return activeConversation;
      }
      announceStatus((res && res.data && res.data.error) || '会話の作成に失敗しました。');
      return null;
    }

    async function attachItem(item, isCurrent = () => true) {
      if (!isCurrent()) return false;
      if (!item || !item.kind || !item.item_id) return false;
      if (!isOpen) await open(isCurrent);
      if (!isCurrent()) return false;
      if (item.scan_id && item.scan_id !== currentScanId) {
        scopeVersion += 1;
        currentScanId = item.scan_id;
        currentAssessmentId = item.assessment_id || 'default';
        activeConversation = null;
        resolvedContext = null;
        renderScopeSelectors();
        await loadScopeData();
      }
      const conv = await ensureConversation(isCurrent);
      if (!isCurrent() || !conv) return false;
      const res = await scopeClient.put(`/api/v1/context-chat/conversations/${encodeURIComponent(conv.id)}/context`, {
        assessment_id: currentAssessmentId,
        scan_id: currentScanId,
        action: 'attach',
        item: {
          kind: item.kind,
          item_id: item.item_id,
          assessment_id: currentAssessmentId,
          scan_id: currentScanId,
        },
      });
      if (!isCurrent()) return false;
      if (res && res.isSuccess() && res.data) {
        activeConversation = res.data.conversation;
        resolvedContext = res.data.resolved_context;
        renderAttachedViews();
        renderCatalogPicker();
        announceStatus(`${KIND_LABELS[item.kind] || item.kind} を添付しました。`);
        return true;
      }
      announceStatus((res && res.data && res.data.error) || '添付に失敗しました。');
      return false;
    }

    async function attachPageUrl(url, operation) {
      const version = scopeVersion;
      const isCurrent = operation ? () => scopeVersion === version &&
        currentAssessmentId === operation.assessmentId && currentScanId === operation.scanId &&
        operation.isCurrent() : () => true;
      if (!isCurrent()) return false;
      await open(isCurrent);
      if (!isCurrent()) return false;
      const redact = global.VulixWorkspaceModule ? global.VulixWorkspaceModule.redactWorkspaceText : String;
      const match = catalog && (catalog.pages || []).find(item => redact(item.url) === redact(url));
      if (!match) {
        announceStatus('データなし: 選択した画面の保存済み証跡がありません。「添付コンテキスト」で記録済みの画面を選択してください。');
        switchTab('context');
        return false;
      }
      return attachItem({ kind: 'page', item_id: match.item_id, scan_id: currentScanId, assessment_id: currentAssessmentId }, isCurrent);
    }

    async function detachItem(kind, itemId) {
      if (!activeConversation || !scopeClient) return;
      const res = await scopeClient.put(`/api/v1/context-chat/conversations/${encodeURIComponent(activeConversation.id)}/context`, {
        assessment_id: currentAssessmentId,
        scan_id: currentScanId,
        action: 'detach',
        kind,
        item_id: itemId,
      });
      if (res && res.isSuccess() && res.data) {
        activeConversation = res.data.conversation;
        resolvedContext = res.data.resolved_context;
        renderAttachedViews();
        renderCatalogPicker();
        announceStatus('添付項目を取り外しました。');
      }
    }

    async function deleteConversation(convId) {
      if (!scopeClient || !convId) return;
      const q = `assessment_id=${encodeURIComponent(currentAssessmentId)}&scan_id=${encodeURIComponent(currentScanId)}`;
      const res = await scopeClient.delete(`/api/v1/context-chat/conversations/${encodeURIComponent(convId)}?${q}`);
      if (res && res.isSuccess()) {
        if (activeConversation && activeConversation.id === convId) {
          activeConversation = null;
          resolvedContext = null;
        }
        await loadScopeData();
        announceStatus('会話を削除しました。');
      } else {
        announceStatus('会話の削除に失敗しました。');
      }
    }

    async function sendQuestion(question, textarea) {
      const originAssessment = currentAssessmentId, originScan = currentScanId;
      const conv = await ensureConversation();
      if (originAssessment !== currentAssessmentId || originScan !== currentScanId) return;
      if (!conv || !scopeClient) return;
      isSending = true;
      const sendBtn = panel.querySelector('#ctxChatSendBtn');
      if (sendBtn) {
        sendBtn.disabled = true;
        sendBtn.textContent = '送信中...';
      }
      announceStatus('Advisor へ質問を送信しています...');
      try {
        const res = await scopeClient.post(`/api/v1/context-chat/conversations/${encodeURIComponent(conv.id)}/messages`, {
          assessment_id: currentAssessmentId,
          scan_id: currentScanId,
          question,
        });
        if (originAssessment !== currentAssessmentId || originScan !== currentScanId) return;
        if (res && res.isSuccess() && res.data) {
          activeConversation = res.data.conversation || activeConversation;
          resolvedContext = res.data.resolved_context || resolvedContext;
          if (res.data.advisor) {
            advisorStatus = res.data.advisor;
            renderAdvisorBanner();
          }
          if (textarea) textarea.value = '';
          renderAttachedViews();
          renderMessages();
          renderConversationsList();
          const st = res.data.turn && res.data.turn.status;
          announceStatus(st === 'succeeded' ? 'Advisor の回答を受信しました。' : `回答状態: ${st || 'failed'}`);
        } else {
          announceStatus((res && res.data && res.data.error) || '質問の送信に失敗しました。');
        }
      } finally {
        isSending = false;
        if (sendBtn) {
          sendBtn.disabled = false;
          sendBtn.textContent = '質問を送信';
        }
      }
    }

    async function open(isCurrent = () => true) {
      if (!isCurrent()) return;
      if (!panel.children.length) buildShell();
      setToggleState(true);
      await loadStatus(isCurrent);
      if (!isCurrent()) return;
      await loadScopeData(isCurrent);
      if (!isCurrent()) return;
      const closeBtn = panel.querySelector('#ctxChatCloseBtn');
      if (closeBtn && typeof closeBtn.focus === 'function') closeBtn.focus();
    }

    function close() {
      setToggleState(false);
    }

    function toggle() {
      if (isOpen) close();
      else open();
    }

    function syncActiveScan(scanId) {
      if (scanId && scanId !== currentScanId && isOpen) {
        scopeVersion += 1;
        currentScanId = scanId;
        activeConversation = null;
        resolvedContext = null;
        renderScopeSelectors();
        loadScopeData();
      }
    }

    function syncActiveScope(nextAssessmentId, nextScanId) {
      const targetAid = nextAssessmentId || 'default';
      if (targetAid !== currentAssessmentId || (nextScanId && nextScanId !== currentScanId)) {
        scopeVersion += 1;
        currentAssessmentId = targetAid;
        currentScanId = nextScanId || '';
        activeConversation = null;
        resolvedContext = null;
        conversations = [];
        catalog = null;
        updateCountBadge();
        if (isOpen) {
          renderScopeSelectors();
          loadScopeData();
        }
      }
    }

    function onKeyDown(evt) {
      if (evt.key === 'Escape' && isOpen) {
        evt.preventDefault();
        // 機能説明の Popover が開いていれば、まずそれだけを閉じる。
        const popover = doc.getElementById('ctxAdvisorHelp');
        if (popover && typeof popover.hidePopover === 'function' && popover.matches(':popover-open')) {
          popover.hidePopover();
          return;
        }
        close();
        if (toggleBtn && typeof toggleBtn.focus === 'function') toggleBtn.focus();
      }
    }

    if (toggleBtn) {
      toggleBtn.addEventListener('click', toggle);
    }
    doc.addEventListener('keydown', onKeyDown);

    function destroy() {
      scopeVersion += 1;
      doc.removeEventListener('keydown', onKeyDown);
      if (scopeClient && typeof scopeClient.cancelAll === 'function') {
        scopeClient.cancelAll('Context chat destroyed');
      }
    }

    return {
      open,
      close,
      toggle,
      attachItem,
      attachPageUrl,
      detachItem,
      syncActiveScan,
      syncActiveScope,
      destroy,
    };
  }

  const exported = Object.freeze({
    clampPanelWidth,
    FRESHNESS_LABELS,
    KIND_LABELS,
    ADVISOR_STATE_LABELS,
    safeUiHref,
    freshnessBadgeClass,
    formatBudgetNotice,
    createContextChatController,
  });

  global.VulixContextChatModule = exported;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis);
