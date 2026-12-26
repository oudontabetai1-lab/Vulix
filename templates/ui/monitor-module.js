/* Monitor の表示 root とライフサイクル。WS と scan 状態は既存 owner に一元化する。 */
(function (global) {
  'use strict';

  const sameIdentity = (a, b) => a && b && ['server_id', 'run_id', 'scan_id']
    .every(key => typeof a[key] === 'string' && a[key] && a[key] === b[key]);

  // レイアウトの状態・保存・プリセット・最大化は workspace-layout.js が正本（ここは DOM への反映だけ）。
  function layoutApi() {
    if (global && global.VulixWorkspaceLayout) return global.VulixWorkspaceLayout;
    if (typeof require === 'function') {
      try { return require('./workspace-layout.js'); } catch (_) { return null; }
    }
    return null;
  }

  function createMonitorModule(legacyDocument) {
    let root = null;
    let host = null;
    let expected = null;
    let selectedScan = null;
    let context = () => null;
    let hasMounted = false;
    let layoutCleanups = [];
    const homes = [];
    const actions = new Set([
      'sendIntervention', 'confirmAbort', 'toggleManualPayload', 'sendManualPayload',
      'switchCenterTab', 'smOnSearch', 'smSetMode', 'smExpandAll', 'smZoom', 'smResetView',
      'sendCrawlReview', 'openCrawlReviewDetails', 'openManualCrawlFromReview',
      'renderCrawlReviewList', 'confirmPlan', 'filterFindings', 'showNetTab',
      'togglePayloadExpand', 'toggleUrlList', 'openLightbox', '_smHidePopover', 'openScenarioBuilder',
      'scnAddStep', 'scnLoadLoginTemplate', 'scnCloseBuilder', 'scnSaveBuilder',
      'scnSetField', 'scnChangeAction', 'scnMoveStep', 'scnDuplicateStep', 'scnDeleteStep',
      'scnPalFill', 'scnPalAddForm', 'scnPalNavigate', 'scnDeleteFlow',
      'rerunLastScan', 'openManualCrawlAfterScan',
    ]);

    // 親 document を検索しない。Monitor root と既存設定 document だけを参照する。
    const scopedDocument = new Proxy(legacyDocument, {
      get(target, key) {
        if (key === 'getElementById') return id => (root && root.getElementById(id)) || target.getElementById(id);
        if (key === 'querySelector') return selector => (root && root.querySelector(selector)) || target.querySelector(selector);
        if (key === 'querySelectorAll') return selector => root
          ? [...root.querySelectorAll(selector), ...target.querySelectorAll(selector)]
          : target.querySelectorAll(selector);
        if (key === 'body' && root) return root;
        const value = Reflect.get(target, key, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

    function canSend() {
      // legacy /monitor は従来どおり直接操作できる。一度 /app へ移植した後は、
      // unmount 済みの旧要素から操作イベントが発火しても送信しない。
      if (!hasMounted) return true;
      if (!host || host.hidden) return false;
      // scan 指定なしのライブ画面は現行 WS のみを操作する。scan 指定時だけ
      // 選択中の server/run/scan identity を固定して、取り違え送信を防ぐ。
      return !selectedScan || sameIdentity(expected, context());
    }

    // 既存テンプレートの単純な操作式だけを解釈する。別 document で inline JS を実行しない。
    function onAction(event) {
      const attr = 'on' + event.type;
      const element = event.composedPath().find(node => node.getAttribute && node.hasAttribute(attr));
      if (!element || element.getRootNode() !== root) return;
      const expression = element.getAttribute(attr).trim();
      event.stopImmediatePropagation();
      if (event.type === 'click') event.preventDefault();
      if (element.classList.contains('btn-show-shot')) {
        const image = element.nextElementSibling;
        image.src = element.dataset.src;
        image.classList.remove('monitor-screenshot-hidden');
        element.classList.add('monitor-screenshot-hidden');
        return;
      }
      const close = expression.match(/^document\.getElementById\('([\w-]+)'\)\.(style\.display='none'|classList\.remove\('active'\)|remove\(\))$/);
      if (close) {
        const node = root.getElementById(close[1]);
        if (node) {
          if (close[2].startsWith('style')) node.classList.add('monitor-screenshot-hidden');
          else if (close[2].startsWith('classList')) node.classList.remove('active');
          else node.remove();
        }
        return;
      }
      if (expression === "this.classList.remove('active')") {
        element.classList.remove('active');
        return;
      }
      if (expression === "document.getElementById('scanConfigOverlay').classList.add('active')") {
        host.ownerDocument.defaultView.location.hash = '/setup';
        return;
      }
      const call = expression.match(/^(\w+)\((.*)\)$/s);
      if (!call || !actions.has(call[1])) return;
      const tokens = call[2].trim() ? call[2].match(/'[^']*'|"[^"]*"|[^,\s]+/g) : [];
      const args = [];
      for (const token of tokens) {
        if (/^(['"]).*\1$/s.test(token)) args.push(token.slice(1, -1));
        else if (/^-?\d+(?:\.\d+)?$/.test(token)) args.push(Number(token));
        else if (token === 'true' || token === 'false') args.push(token === 'true');
        else if (token === 'this') args.push(element);
        else if (token === 'this.value') args.push(element.value);
        else if (token === 'this.src') args.push(element.src);
        else return;
      }
      global[call[1]](...args);
      if (['openManualCrawlFromReview', 'openManualCrawlAfterScan'].includes(call[1])) {
        host.ownerDocument.defaultView.location.hash = '/setup?focus=manual-crawl';
      }
    }

    function setupPaneLayout(shadowRoot) {
      const main = shadowRoot.querySelector('.main');
      if (!main) return;
      const panels = main.querySelectorAll(':scope > .panel');
      if (panels.length < 3) return;

      const panelLeft = panels[0];
      const panelCenter = panels[1];
      const panelRight = panels[2];
      const storage = (host && host.ownerDocument && host.ownerDocument.defaultView && host.ownerDocument.defaultView.localStorage) ||
        (typeof localStorage !== 'undefined' ? localStorage : null);

      const api = layoutApi();
      if (!api) return;
      const controller = api.createMonitorLayoutController({
        storage,
        legacyKey: api.LEGACY_MONITOR_KEY,
        legacyWidth: main.getBoundingClientRect().width,
      });

      // Create separators
      const sepLeft = legacyDocument.createElement('div');
      sepLeft.className = 'pane-separator';
      sepLeft.id = 'sepLeft';
      sepLeft.setAttribute('role', 'separator');
      sepLeft.setAttribute('tabindex', '0');
      sepLeft.setAttribute('aria-orientation', 'vertical');
      sepLeft.setAttribute('aria-label', 'ログペインの幅を調整');

      const sepRight = legacyDocument.createElement('div');
      sepRight.className = 'pane-separator';
      sepRight.id = 'sepRight';
      sepRight.setAttribute('role', 'separator');
      sepRight.setAttribute('tabindex', '0');
      sepRight.setAttribute('aria-orientation', 'vertical');
      sepRight.setAttribute('aria-label', '検出ペインの幅を調整');

      main.insertBefore(sepLeft, panelCenter);
      main.insertBefore(sepRight, panelRight);

      // Create collapsed bars
      function makeCollapsedBar(paneName, titleText) {
        const bar = legacyDocument.createElement('div');
        bar.className = 'pane-collapsed-bar';
        bar.setAttribute('role', 'button');
        bar.setAttribute('tabindex', '0');
        bar.setAttribute('data-pane', paneName);
        bar.setAttribute('aria-label', `${titleText} を展開`);
        bar.setAttribute('title', `${titleText} を展開`);
        bar.innerHTML = `<button type="button" class="pane-header-btn" data-action="expand" data-pane="${paneName}" aria-label="${titleText} を展開" title="展開">▸</button><span class="pane-collapsed-title">${titleText}</span>`;
        return bar;
      }

      const leftBar = makeCollapsedBar('left', 'Event Log');
      const centerBar = makeCollapsedBar('center', 'Scan Workspace');
      const rightBar = makeCollapsedBar('right', 'Findings');

      panelLeft.prepend(leftBar);
      panelCenter.prepend(centerBar);
      panelRight.prepend(rightBar);

      // Create pane header action buttons
      function makeHeaderActions(paneName, titleText) {
        const group = legacyDocument.createElement('div');
        group.className = 'pane-header-actions';
        group.innerHTML = `<button type="button" class="pane-header-btn btn-collapse" data-action="collapse" data-pane="${paneName}" aria-label="${titleText} を折りたたむ" aria-expanded="true" title="折りたたむ">▾</button><button type="button" class="pane-header-btn btn-maximize" data-action="maximize" data-pane="${paneName}" aria-label="${titleText} を最大化" title="最大化">⤢</button>`;
        return group;
      }

      const leftHdr = panelLeft.querySelector('.panel-header');
      const centerHdr = panelCenter.querySelector('.panel-header');
      const rightHdr = panelRight.querySelector('.panel-header');

      const leftActions = makeHeaderActions('left', 'Event Log');
      const centerActions = makeHeaderActions('center', 'Scan Workspace');
      const rightActions = makeHeaderActions('right', 'Findings');

      if (leftHdr) leftHdr.appendChild(leftActions);
      if (centerHdr) centerHdr.appendChild(centerActions);
      if (rightHdr) rightHdr.appendChild(rightActions);

      // Create layout toolbar
      const layoutToolbar = legacyDocument.createElement('div');
      layoutToolbar.className = 'monitor-layout-toolbar monitor-toolbar-secondary';
      layoutToolbar.setAttribute('role', 'toolbar');
      layoutToolbar.setAttribute('aria-label', 'レイアウトプリセット');
      layoutToolbar.innerHTML = '<button type="button" class="layout-preset-btn active" data-preset="standard" title="標準レイアウト" aria-pressed="true">標準</button><button type="button" class="layout-preset-btn" data-preset="browser_focus" title="ブラウザ優先レイアウト" aria-pressed="false">ブラウザ</button><button type="button" class="layout-preset-btn" data-preset="log_focus" title="ログ優先レイアウト" aria-pressed="false">ログ</button>';

      const headerTitle = shadowRoot.querySelector('#headerTitle');
      if (headerTitle && headerTitle.parentNode) {
        headerTitle.parentNode.insertBefore(layoutToolbar, headerTitle.nextSibling);
      }

      const panes = [[panelLeft, 'left'], [panelCenter, 'center'], [panelRight, 'right']];

      function applyLayout(layout) {
        for (const btn of layoutToolbar.querySelectorAll('.layout-preset-btn')) {
          const isActive = btn.dataset.preset === layout.preset;
          btn.classList.toggle('active', isActive);
          btn.setAttribute('aria-pressed', String(isActive));
        }
        for (const [panel, side] of panes) {
          const pane = api.canonicalPane(side);
          const isMax = layout.maximized === pane;
          const collapsed = !layout.maximized && Boolean(layout.collapsed[pane]);
          const hidden = Boolean(layout.maximized) && !isMax;
          panel.style.display = hidden ? 'none' : (side === 'right' && !collapsed ? 'grid' : 'flex');
          // 比率をそのまま flex-grow にする（余白の配分＝保存した比率）。
          panel.style.flex = isMax ? '1 1 100%' : (collapsed ? '0 0 36px' : `${layout.ratios[pane]} 1 0px`);
          panel.style.width = isMax ? '100%' : (collapsed ? '36px' : '');
          panel.style.minWidth = side === 'center' && !collapsed && !isMax ? '200px' : '';
          panel.classList.toggle('is-collapsed', collapsed);
          panel.classList.toggle('is-maximized', isMax);
        }
        for (const [sep, side] of [[sepLeft, 'left'], [sepRight, 'right']]) {
          const pane = api.canonicalPane(side);
          const visible = !layout.maximized && !layout.collapsed[pane] && !layout.collapsed.browser;
          sep.style.display = visible ? 'flex' : 'none';
          sep.setAttribute('aria-valuenow', String(Math.round(layout.ratios[pane])));
          sep.setAttribute('aria-valuemin', String(api.RATIO_BOUNDS[pane].min));
          sep.setAttribute('aria-valuemax', String(api.RATIO_BOUNDS[pane].max));
        }

        const updateBtnStates = (actionsEl, side, labelText) => {
          if (!actionsEl) return;
          const pane = api.canonicalPane(side);
          const colBtn = actionsEl.querySelector('.btn-collapse');
          if (colBtn) {
            const isCol = Boolean(layout.collapsed[pane]);
            colBtn.setAttribute('aria-expanded', String(!isCol));
            colBtn.setAttribute('aria-label', isCol ? `${labelText} を展開` : `${labelText} を折りたたむ`);
            colBtn.title = isCol ? '展開' : '折りたたむ';
            colBtn.textContent = isCol ? '▸' : '▾';
          }
          const maxBtn = actionsEl.querySelector('.btn-maximize');
          if (maxBtn) {
            const isMax = layout.maximized === pane;
            maxBtn.classList.toggle('active', isMax);
            maxBtn.setAttribute('aria-label', isMax ? '元に戻す' : `${labelText} を最大化`);
            maxBtn.title = isMax ? '元に戻す' : '最大化';
            maxBtn.textContent = isMax ? '🗗' : '⤢';
          }
        };

        updateBtnStates(leftActions, 'left', 'Event Log');
        updateBtnStates(centerActions, 'center', 'Scan Workspace');
        updateBtnStates(rightActions, 'right', 'Findings');
      }
      const unsubscribe = controller.subscribe(applyLayout);

      function setPreset(name) {
        if (name === 'browser_focus') {
          const browserTab = shadowRoot.querySelector('#ctab-browser');
          if (browserTab) {
            if (typeof global.switchCenterTab === 'function') {
              global.switchCenterTab('browser', browserTab);
            } else {
              browserTab.click();
            }
          }
        }
        controller.applyPreset(name);
      }

      function onToolbarClick(event) {
        const btn = event.target.closest('.layout-preset-btn');
        if (!btn || !btn.dataset.preset) return;
        event.preventDefault();
        setPreset(btn.dataset.preset);
      }
      layoutToolbar.addEventListener('click', onToolbarClick);

      function onPanelHeaderClick(event) {
        const actionBtn = event.target.closest('.pane-header-btn');
        if (!actionBtn) return;
        const action = actionBtn.dataset.action;
        const pane = actionBtn.dataset.pane;
        if (!pane) return;
        event.preventDefault();
        event.stopPropagation();
        if (action === 'collapse' || action === 'expand') {
          controller.toggleCollapse(pane);
        } else if (action === 'maximize') {
          controller.toggleMaximize(pane);
        }
      }
      panelLeft.addEventListener('click', onPanelHeaderClick);
      panelCenter.addEventListener('click', onPanelHeaderClick);
      panelRight.addEventListener('click', onPanelHeaderClick);

      function onCollapsedBarClick(event) {
        const pane = event.currentTarget.dataset.pane;
        if (!pane) return;
        event.preventDefault();
        controller.toggleCollapse(pane);
      }
      function onCollapsedBarKey(event) {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          const pane = event.currentTarget.dataset.pane;
          if (pane) controller.toggleCollapse(pane);
        }
      }
      for (const bar of [leftBar, centerBar, rightBar]) {
        bar.addEventListener('click', onCollapsedBarClick);
        bar.addEventListener('keydown', onCollapsedBarKey);
      }

      // 左の境界は Event Log、右の境界は Findings の幅を動かす（右は向きが逆）。
      function bindSeparator(sep, side) {
        const pane = api.canonicalPane(side);
        const sign = side === 'right' ? -1 : 1;
        function onPointerDown(e) {
          if (e.button !== 0) return;
          e.preventDefault();
          try { sep.setPointerCapture(e.pointerId); } catch (_) {}
          sep.classList.add('is-active');
          main.classList.add('is-resizing');
          const startX = e.clientX;
          const start = controller.getState().ratios[pane];
          const containerW = main.getBoundingClientRect().width || 1000;
          function onPointerMove(moveEvent) {
            controller.resize(pane, start + sign * ((moveEvent.clientX - startX) / containerW) * 100);
          }
          function onPointerUp(upEvent) {
            try { sep.releasePointerCapture(upEvent.pointerId); } catch (_) {}
            sep.classList.remove('is-active');
            main.classList.remove('is-resizing');
            sep.removeEventListener('pointermove', onPointerMove);
            sep.removeEventListener('pointerup', onPointerUp);
            sep.removeEventListener('pointercancel', onPointerUp);
          }
          sep.addEventListener('pointermove', onPointerMove);
          sep.addEventListener('pointerup', onPointerUp);
          sep.addEventListener('pointercancel', onPointerUp);
        }
        function onKeyDown(e) {
          if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) return;
          e.preventDefault();
          const flipped = { ArrowLeft: 'ArrowRight', ArrowRight: 'ArrowLeft' };
          controller.keyboardResize(pane, sign < 0 ? (flipped[e.key] || e.key) : e.key, 2);
        }
        sep.addEventListener('pointerdown', onPointerDown);
        sep.addEventListener('keydown', onKeyDown);
      }

      bindSeparator(sepLeft, 'left');
      bindSeparator(sepRight, 'right');

      layoutCleanups.push(() => {
        unsubscribe();
        sepLeft.remove();
        sepRight.remove();
        leftBar.remove();
        centerBar.remove();
        rightBar.remove();
        leftActions.remove();
        centerActions.remove();
        rightActions.remove();
        layoutToolbar.remove();
        panelLeft.style.width = '';
        panelLeft.style.flex = '';
        panelLeft.style.display = '';
        panelLeft.classList.remove('is-collapsed', 'is-maximized');
        panelCenter.style.width = '';
        panelCenter.style.flex = '';
        panelCenter.style.minWidth = '';
        panelCenter.style.display = '';
        panelCenter.classList.remove('is-collapsed', 'is-maximized');
        panelRight.style.width = '';
        panelRight.style.flex = '';
        panelRight.style.display = '';
        panelRight.classList.remove('is-collapsed', 'is-maximized');
      });

      applyLayout(controller.getState());
    }

    function unmount() {
      if (!host) return;
      for (const cleanup of layoutCleanups) {
        try { cleanup(); } catch (_) {}
      }
      layoutCleanups = [];
      for (const type of ['click', 'input', 'change']) root.removeEventListener(type, onAction, true);
      for (const { node, marker } of homes) marker.replaceWith(node);
      homes.length = 0;
      root.replaceChildren();
      host.hidden = true;
      root = null;
      host = null;
      expected = null;
      selectedScan = null;
    }

    function mount(target, options = {}) {
      unmount();
      host = target;
      hasMounted = true;
      root = target.shadowRoot || target.attachShadow({ mode: 'open' });
      context = options.getContext;
      selectedScan = options.scanId || null;
      expected = context();
      // 同じ DOM を移すので、レビュー編集中の値、カード参照、map のイベント購読を保持する。
      for (const style of legacyDocument.querySelectorAll('head style, head link[rel=stylesheet]')) {
        root.appendChild(style.cloneNode(true));
      }
      const style = legacyDocument.createElement('style');
      style.textContent = `
:host {
  display: flex;
  flex-direction: column;
  height: calc(100vh - 58px);
  font: 13px system-ui;
  color: var(--text);
  overflow: hidden;
}
.monitor-screenshot-hidden { display: none !important; }
.hdr-view-toggle { display: none; }
/* 状態表示の正本は /app の共通ヘッダー。この style は移植先だけに入るので単独 /monitor は不変。 */
/* wsBadge は JS が className を書き換えるので id で指定する。 */
.shell-duplicate, .header #wsBadge { display: none !important; }
.header { flex-wrap: wrap; gap: 6px 10px; }
.header .monitor-toolbar-secondary {
  margin-left: auto;
  padding-left: 8px;
  border-left: 1px solid var(--border);
  min-width: 0;
}
.header .header-stats {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}
.header-stat .lbl {
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.monitor-delivery-health-wrap {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  padding: 6px 10px;
  border-bottom: 1px solid var(--border);
}
.monitor-delivery-health-wrap > #monitorDeliveryHealth {
  flex: 1 1 auto;
  min-width: 0;
  padding: 0 !important;
  border-bottom: none !important;
}
.monitor-delivery-health-wrap > .context-help-trigger {
  flex-shrink: 0;
  margin-left: 0;
  margin-top: 1px;
}
.main {
  display: flex !important;
  flex-direction: row !important;
  flex: 1 1 0 !important;
  min-height: 0 !important;
  overflow: hidden !important;
  position: relative !important;
}
.main.is-resizing {
  user-select: none !important;
}
.panel {
  min-height: 0;
  min-width: 0;
  overflow: hidden;
  position: relative;
  transition: width 0.12s ease, flex 0.12s ease;
}
.main.is-resizing .panel {
  transition: none !important;
}
.panel.is-collapsed {
  width: 36px !important;
  min-width: 36px !important;
  max-width: 36px !important;
  flex: 0 0 36px !important;
  display: flex !important;
  flex-direction: column !important;
}
.panel.is-collapsed > *:not(.pane-collapsed-bar) {
  display: none !important;
}
.pane-collapsed-bar {
  display: none;
  width: 36px;
  height: 100%;
  flex-direction: column;
  align-items: center;
  justify-content: flex-start;
  padding: 10px 4px;
  background: var(--surface);
  border-right: 1px solid var(--border);
  cursor: pointer;
  user-select: none;
  gap: 8px;
  box-sizing: border-box;
}
.panel.is-collapsed .pane-collapsed-bar {
  display: flex !important;
}
.pane-collapsed-bar:hover, .pane-collapsed-bar:focus, .pane-collapsed-bar:focus-visible {
  background: var(--surface2);
}
.pane-collapsed-bar:focus, .pane-collapsed-bar:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -2px;
}
.pane-collapsed-title {
  writing-mode: vertical-rl;
  transform: rotate(180deg);
  font-size: 0.76rem;
  font-weight: 600;
  color: var(--text-muted);
  letter-spacing: 0.05em;
  white-space: nowrap;
  margin-top: 8px;
}
.panel.is-maximized {
  width: 100% !important;
  min-width: 100% !important;
  max-width: 100% !important;
  flex: 1 1 100% !important;
  z-index: 10;
}
.pane-separator {
  width: 6px;
  flex: 0 0 6px;
  background: var(--surface);
  border-left: 1px solid var(--border);
  border-right: 1px solid var(--border);
  cursor: col-resize;
  display: flex;
  align-items: center;
  justify-content: center;
  touch-action: none;
  user-select: none;
  z-index: 5;
  outline: none;
  box-sizing: border-box;
}
.pane-separator::after {
  content: '';
  width: 2px;
  height: 24px;
  border-radius: 1px;
  background: var(--text-muted);
  opacity: 0.4;
}
.pane-separator:hover, .pane-separator:focus-visible, .pane-separator.is-active {
  background: var(--surface2);
}
.pane-separator:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: -1px;
}
.pane-separator:hover::after, .pane-separator:focus-visible::after, .pane-separator.is-active::after {
  background: var(--accent);
  opacity: 1;
}
.pane-header-actions {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  margin-left: auto;
  order: 1;
}
.pane-header-btn {
  background: transparent;
  border: 1px solid transparent;
  color: var(--text-muted);
  border-radius: 4px;
  width: 20px;
  height: 20px;
  padding: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  font-size: var(--font-size-2xs, 0.7rem);
  line-height: 1;
}
.pane-header-btn:hover {
  background: var(--surface2);
  color: var(--text);
  border-color: var(--border);
}
.pane-header-btn:focus,
.pane-header-btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
.pane-header-btn.active {
  color: var(--accent);
  background: var(--surface2);
  border-color: var(--accent);
}
.monitor-layout-toolbar {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  background: var(--surface2);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 2px;
  margin-left: 12px;
}
.layout-preset-btn {
  background: transparent;
  border: none;
  color: var(--text-muted);
  border-radius: 4px;
  padding: 3px 8px;
  font-size: 0.72rem;
  font-weight: 600;
  cursor: pointer;
}
.layout-preset-btn:hover {
  color: var(--text);
}
.layout-preset-btn.active {
  background: var(--surface);
  color: var(--text);
  box-shadow: 0 1px 2px rgba(0,0,0,0.25);
}
.layout-preset-btn:focus,
.layout-preset-btn:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 1px;
}
/* 768〜900px は3ペインのまま、画面外へ切れないように左右ペインも縮める。 */
@media (min-width: 768px) and (max-width: 900px) {
  .panel:not(.is-collapsed) { flex-shrink: 1 !important; min-width: 0 !important; }
  .panel:not(.center-panel):not(.is-collapsed):not(.is-maximized) { max-width: 30%; }
  .panel-header, .panel-header > div { flex-wrap: wrap; gap: 4px; }
}
@media (max-width: 767px) {
  :host {
    height: auto;
    min-height: calc(100vh - 58px);
    overflow: visible;
  }
  .header {
    flex-wrap: wrap !important;
    gap: 6px 10px !important;
  }
  .monitor-layout-toolbar {
    display: inline-flex !important;
    margin-left: 6px !important;
    flex-shrink: 0 !important;
  }
  .main {
    flex-direction: column !important;
    overflow-y: visible !important;
    min-height: 280px !important;
  }
  .current-test {
    max-height: 240px;
  }
  .pane-separator {
    display: none !important;
  }
  .panel {
    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
    flex: none !important;
    border-right: none !important;
    border-bottom: 1px solid var(--border) !important;
  }
  .panel:not(.is-collapsed) {
    min-height: 240px;
  }
  .panel.is-collapsed {
    display: flex !important;
    width: 100% !important;
    min-width: 0 !important;
    max-width: none !important;
    height: auto !important;
    min-height: 36px !important;
    flex: 0 0 auto !important;
    border-right: none !important;
    border-bottom: 1px solid var(--border) !important;
  }
  .panel.is-collapsed .pane-collapsed-bar {
    display: flex !important;
    width: 100% !important;
    height: 36px !important;
    min-height: 36px !important;
    flex-direction: row !important;
    align-items: center !important;
    justify-content: flex-start !important;
    padding: 0 10px !important;
    border-right: none !important;
    gap: 8px !important;
    box-sizing: border-box !important;
  }
  .panel.is-collapsed .pane-collapsed-title {
    writing-mode: horizontal-tb !important;
    transform: none !important;
    margin-top: 0 !important;
    margin-left: 4px !important;
    font-size: 0.76rem !important;
  }
  .panel.is-maximized {
    width: 100% !important;
    min-width: 0 !important;
    flex: none !important;
  }
  .pane-header-actions {
    display: inline-flex !important;
  }
}
`;
      root.appendChild(style);
      for (const selector of ['.header', '#viewLiveMonitor', '#planModalOverlay', '#crawlReviewOverlay', '#scenarioBuilderOverlay', '#lightbox']) {
        const node = legacyDocument.querySelector(selector);
        if (!node) continue;
        const marker = legacyDocument.createComment('Monitor module');
        node.replaceWith(marker);
        homes.push({ node, marker });
        root.appendChild(node);
      }
      setupPaneLayout(root);
      setupContextHelpAnchors(root);
      for (const type of ['click', 'input', 'change']) root.addEventListener(type, onAction, true);
      host.hidden = false;
    }

    function setupContextHelpAnchors(shadowRoot) {
      const ibLabel = shadowRoot.querySelector('#interventionBar .ib-label');
      if (ibLabel) ibLabel.setAttribute('data-context-help', 'monitor.pause_resume_stop');

      const deliveryHealth = shadowRoot.getElementById('monitorDeliveryHealth');
      if (deliveryHealth) {
        if (!deliveryHealth.parentElement || !deliveryHealth.parentElement.classList.contains('monitor-delivery-health-wrap')) {
          const wrap = legacyDocument.createElement('div');
          wrap.className = 'monitor-delivery-health-wrap';
          deliveryHealth.parentNode.insertBefore(wrap, deliveryHealth);
          wrap.appendChild(deliveryHealth);
        }
        deliveryHealth.setAttribute('data-context-help', 'monitor.partial_or_unexecuted');
      }

      const statTests = shadowRoot.getElementById('statTests');
      const fieldsLbl = statTests && statTests.parentElement && statTests.parentElement.querySelector('.lbl');
      if (fieldsLbl && !fieldsLbl.querySelector('[data-context-help="portal.progress_denominator"]')) {
        const text = (fieldsLbl.textContent || 'Fields Tested').trim();
        const span = legacyDocument.createElement('span');
        span.className = 'monitor-help-label';
        span.setAttribute('data-context-help', 'portal.progress_denominator');
        span.textContent = text;
        fieldsLbl.textContent = '';
        fieldsLbl.appendChild(span);
      }
    }

    function updateContext() {
      if (!host || selectedScan) return;
      expected = context();
    }

    return { document: scopedDocument, mount, unmount, canSend, updateContext };
  }

  const monitorModuleExport = {
    createMonitorModule,
    sameIdentity,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = monitorModuleExport;
  }
  if (global) {
    global.VulixMonitorModule = monitorModuleExport;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
