/* Opt-in /app router. Existing Portal and Monitor documents remain the owners
   of their controls, polling, and the single live EventStream. */
(function (global) {
  'use strict';

  const { ModuleRegistry } = global.VulixAppShell;
  const { ApiClient } = global.VulixApiClient;
  const navigationModel = global.VulixNavigationModel;
  const registry = new ModuleRegistry();
  const api = new ApiClient();
  const monitor = document.getElementById('monitorFrame');
  const monitorHost = document.getElementById('monitorModule');
  const summarySurface = document.getElementById('summarySurface');
  const findingsSurface = document.getElementById('findingsSurface');
  const settingsSurface = document.getElementById('settingsSurface');
  const crawlSurface = document.getElementById('crawlSurface');
  const trafficSurface = document.getElementById('trafficSurface');
  const message = document.getElementById('message');
  const agentSkillsSurface = document.getElementById('agentSkillsSurface');
  const setupSurface = document.getElementById('setupSurface');
  const title = document.getElementById('viewTitle');
  const context = document.getElementById('scanContext');
  const breadcrumbGroup = document.getElementById('breadcrumbGroup');
  const breadcrumbView = document.getElementById('breadcrumbView');
  const breadcrumbScanWrap = document.getElementById('breadcrumbScanWrap');
  const breadcrumbScan = document.getElementById('breadcrumbScan');
  let currentScanStatus = null;
  let workspace = null;
  const presentation = global.VulixScanPresentation;
  // 接続状態と最終受信時刻は WS 由来。scan 状態のキャッシュ(currentScanStatus)には混ぜない。
  let streamInfo = { connection: 'unknown', lastEventAt: null, scanId: '' };
  let barView = null; // 表示中バーの { scanId, execState, freshness(明示指定), signature }
  let liveContext = null; // 配信中の scan の最新 context。同じ scan の表示では常にこれを正本にする。
  let saved = null; // 保存済み scan の一覧記録 { scanId, record, note, outdated }

  const CONNECTION_LABELS = {
    connected: '● connected',
    reconnecting: '↻ reconnecting',
    disconnected: '✕ disconnected',
    auth_required: '⊘ 再ログインが必要',
    unknown: '? connection unknown',
  };
  const FRESHNESS_LABELS = { fresh: '✓ fresh', stale: '⚠ stale', snapshot: '■ snapshot', unknown: '? freshness unknown' };
  const FRESHNESS_REASONS = {
    recent_event: '直近にイベントを受信しています',
    no_recent_event: `${presentation.STALE_AFTER_MS / 1000}秒以上イベントを受信していません`,
    not_connected: '接続していないため、表示は更新されません',
    no_event: 'イベント未受信',
    terminal: '終了時点の記録です',
    declared: '画面側で指定された状態です（snapshot は保存済みの記録）',
  };

  function updateStreamInfo(state) {
    if (!state || !state.connection) return;
    streamInfo = {
      connection: Object.prototype.hasOwnProperty.call(CONNECTION_LABELS, state.connection) ? state.connection : 'unknown',
      lastEventAt: Number.isFinite(state.last_event_at) ? state.last_event_at : null,
      scanId: state.scan_id || '',
    };
  }

  // 値が変わったときだけ書き換える（#scanContext は aria-live のため、再読み上げを避ける）。
  function setBadge(selector, className, key, value, text, tooltip) {
    const el = context.querySelector(selector);
    if (!el) return;
    if (el.textContent !== text) el.textContent = text;
    if (el.dataset[key] !== value) {
      el.dataset[key] = value;
      el.className = `${className} ${className.replace('-badge', '')}-${value}`;
    }
    if (el.title !== tooltip) el.title = tooltip;
  }

  // 再同期の押下から、この時間は「再同期中」と表示して連打を防ぐ。
  const RESYNC_PENDING_MS = 10000;
  let resyncRequestedAt = 0;

  // 再同期は配信元(Monitor)の再接続で行う。再接続すると scan_snapshot が届き、値を置き換える。
  function requestResync() {
    if (resyncRequestedAt && Date.now() - resyncRequestedAt < RESYNC_PENDING_MS) return;
    resyncRequestedAt = Date.now();
    const stream = monitor && monitor.contentWindow && monitor.contentWindow._eventStream;
    if (stream && typeof stream.reconnect === 'function') stream.reconnect();
    else if (monitor && !monitor.getAttribute('src')) monitor.src = '/monitor';
    refreshStreamBadges();
  }
  context.addEventListener('click', (event) => {
    const target = event.target && event.target.closest && event.target.closest('.scan-resync-btn');
    if (target) requestResync();
  });

  function refreshStreamBadges() {
    if (!barView) return;
    // 最終受信時刻は、受信中の scan と表示中の scan が一致する場合だけ使う。
    const otherScan = Boolean(barView.scanId && streamInfo.scanId !== barView.scanId);
    const lastEventAt = otherScan ? null : streamInfo.lastEventAt;
    const connection = streamInfo.connection;
    const derived = barView.freshness
      ? { freshness: barView.freshness, reason: 'declared' }
      : presentation.deriveFreshness({ execState: barView.execState, connection, lastEventAt, now: Date.now() });
    setBadge('.scan-conn-badge', 'scan-conn-badge', 'conn', connection, CONNECTION_LABELS[connection], 'ダッシュボードとサーバの接続状態');
    setBadge('.scan-freshness-badge', 'scan-freshness-badge', 'freshness', derived.freshness,
      FRESHNESS_LABELS[derived.freshness] || derived.freshness, FRESHNESS_REASONS[derived.reason]);
    // 古い値は確定に見せない。バーに印を付け、再同期の操作を出す。
    const prompt = presentation.deriveResyncPrompt({ freshness: derived.freshness, reason: derived.reason, connection });
    const bar = context.querySelector('.scan-status-bar');
    if (bar) {
      if (prompt.show) bar.dataset.stale = 'true';
      else delete bar.dataset.stale;
    }
    if (!prompt.show) resyncRequestedAt = 0;
    const pending = prompt.show && resyncRequestedAt > 0 && Date.now() - resyncRequestedAt < RESYNC_PENDING_MS;
    // 接続中のまま古くなった変化と再同期要求だけを 1 回読み上げる（切断は接続バッジが伝える）。
    const notice = context.querySelector('.scan-stale-notice');
    const noticeText = pending
      ? '再同期を要求しました。最新の値を取得しています'
      : (derived.reason === 'no_recent_event' ? `表示が古くなっています: ${FRESHNESS_REASONS.no_recent_event}` : '');
    if (notice && notice.textContent !== noticeText) notice.textContent = noticeText;
    const resync = context.querySelector('.scan-resync-btn');
    if (resync) {
      const text = pending ? '↻ 再同期中…' : '↻ 再同期（表示値は未確定）';
      if (resync.hidden !== !prompt.show) resync.hidden = !prompt.show;
      if (resync.textContent !== text) resync.textContent = text;
      if (resync.getAttribute('aria-disabled') !== String(pending)) resync.setAttribute('aria-disabled', String(pending));
      if (resync.title !== prompt.note) resync.title = prompt.note;
    }
    const time = context.querySelector('.scan-updated-at');
    if (!time) return;
    const text = lastEventAt
      ? `最終更新: ${new Date(lastEventAt).toLocaleTimeString('ja-JP', { hour12: false })}`
      : `最終更新: —（${otherScan && streamInfo.lastEventAt ? 'この scan のイベントは未受信' : 'イベント未受信'}）`;
    if (time.textContent !== text) time.textContent = text;
  }

  const ROUTE_GROUP_MAP = navigationModel && navigationModel.ROUTE_GROUP_MAP
    ? navigationModel.ROUTE_GROUP_MAP
    : {
      portal: { group: 'overview', label: '概要', view: 'ポータル' },
      history: { group: 'overview', label: '概要', view: 'スキャン履歴' },
      setup: { group: 'scan', label: 'スキャン実行', view: 'Scan Setup' },
      monitor: { group: 'scan', label: 'スキャン実行', view: 'Monitor' },
      findings: { group: 'investigation', label: '結果・調査', view: 'Findings' },
      crawl: { group: 'investigation', label: '結果・調査', view: 'Crawl' },
      traffic: { group: 'investigation', label: '結果・調査', view: 'Traffic' },
      audit: { group: 'operations', label: '運用・設定', view: '監査ログ' },
      'agent-skills': { group: 'operations', label: '運用・設定', view: 'Agent Skills' },
      settings: { group: 'operations', label: '運用・設定', view: 'Settings' },
    };

  const NAV_STATE_KEY = 'vulix.app.nav.collapsed';
  const navState = (() => {
    try {
      const raw = global.localStorage && global.localStorage.getItem(NAV_STATE_KEY);
      const parsed = raw ? JSON.parse(raw) : {};
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
    } catch (_) {
      return {};
    }
  })();

  function persistNavState() {
    try {
      if (global.localStorage) global.localStorage.setItem(NAV_STATE_KEY, JSON.stringify(navState));
    } catch (_) {
      // Storage is optional; navigation remains usable when it is unavailable.
    }
  }

  function warningCount(groupEl) {
    const badge = groupEl && groupEl.querySelector('[data-nav-warning-badge]');
    return badge ? Number(badge.textContent) || 0 : 0;
  }

  function setNavGroupExpanded(groupEl, expanded, persist = true) {
    if (!groupEl) return false;
    // Important warnings remain visible even when the user has collapsed a group.
    const next = navigationModel && navigationModel.expandedState
      ? navigationModel.expandedState(expanded, warningCount(groupEl) > 0)
      : (warningCount(groupEl) > 0 || Boolean(expanded));
    const items = groupEl.querySelector('.nav-group-items');
    const toggle = groupEl.querySelector('.nav-group-toggle');
    groupEl.dataset.expanded = String(next);
    if (items) items.hidden = !next;
    if (toggle) toggle.setAttribute('aria-expanded', String(next));
    if (persist && groupEl.dataset.navGroup) {
      navState[groupEl.dataset.navGroup] = !next;
      persistNavState();
    }
    return next;
  }

  function initializeNavGroups() {
    document.querySelectorAll('.nav-group').forEach((groupEl) => {
      const collapsed = navState[groupEl.dataset.navGroup] === true;
      setNavGroupExpanded(groupEl, !collapsed, false);
      const toggle = groupEl.querySelector('.nav-group-toggle');
      if (toggle && !toggle.dataset.bound) {
        toggle.dataset.bound = 'true';
        toggle.addEventListener('click', () => setNavGroupExpanded(groupEl, groupEl.dataset.expanded !== 'true'));
        toggle.addEventListener('keydown', (event) => {
          if (event.key === 'ArrowRight') {
            event.preventDefault();
            setNavGroupExpanded(groupEl, true);
            groupEl.querySelector('[data-route]')?.focus();
          } else if (event.key === 'ArrowLeft') {
            event.preventDefault();
            setNavGroupExpanded(groupEl, false);
          } else if (event.key === 'Escape') {
            event.preventDefault();
            setNavGroupExpanded(groupEl, false);
            toggle.focus();
          }
        });
      }
    });
    const buttons = Array.from(document.querySelectorAll('button[data-route]'));
    buttons.forEach((button, index) => {
      if (button.dataset.keyboardBound) return;
      button.dataset.keyboardBound = 'true';
      button.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') {
          const group = button.closest('.nav-group');
          const toggle = group && group.querySelector('.nav-group-toggle');
          if (group && toggle) {
            event.preventDefault();
            setNavGroupExpanded(group, false);
            toggle.focus();
          }
        } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
          event.preventDefault();
          const step = event.key === 'ArrowDown' ? 1 : -1;
          const nextIndex = navigationModel && navigationModel.nextNavIndex
            ? navigationModel.nextNavIndex(index, buttons.length, event.key)
            : (index + step + buttons.length) % buttons.length;
          buttons[nextIndex].focus();
        }
      });
    });
  }

  function updateBreadcrumb(routeId, scanId) {
    const info = ROUTE_GROUP_MAP[routeId] || ROUTE_GROUP_MAP.portal;
    if (breadcrumbGroup) breadcrumbGroup.textContent = info.label;
    if (breadcrumbView) breadcrumbView.textContent = info.view;
    const safeScanId = navigationModel && navigationModel.safeScanId
      ? navigationModel.safeScanId(scanId)
      : (typeof scanId === 'string' && /^[A-Za-z0-9._-]+$/.test(scanId) ? scanId : '');
    if (breadcrumbScan) breadcrumbScan.textContent = safeScanId ? `Scan ${safeScanId}` : '';
    if (breadcrumbScanWrap) breadcrumbScanWrap.hidden = !safeScanId;
  }

  function updateNavCount(route, count) {
    const btn = document.querySelector(`button.history-btn[data-route="${route}"]`);
    if (!btn) return;
    const num = Number(count) || 0;
    if (num > 0) {
      btn.setAttribute('data-nav-count', String(num));
    } else {
      btn.removeAttribute('data-nav-count');
    }
    const badge = btn.querySelector('.nav-count-badge') || document.querySelector(`[data-nav-badge="${route}"]`);
    if (badge) {
      badge.textContent = String(num);
      badge.hidden = num <= 0;
    }
    const group = btn.closest('.nav-group');
    const warning = group && group.querySelector('[data-nav-warning-badge]');
    if (warning) {
      const current = warningCount(group);
      const next = Math.max(current, num);
      warning.textContent = String(next);
      warning.dataset.visible = String(next > 0);
      if (next > 0) setNavGroupExpanded(group, true, false);
    }
  }

  function updateNavCounts(counts) {
    if (!counts) {
      updateNavCount('findings', 0);
      updateNavCount('crawl', 0);
      updateNavCount('traffic', 0);
      document.querySelectorAll('[data-nav-warning-badge]').forEach((badge) => {
        badge.textContent = '0';
        badge.dataset.visible = 'false';
        const group = badge.closest('.nav-group');
        if (group) group.dataset.warningCount = '0';
      });
      return;
    }
    if (counts.findings !== undefined || counts.findings_count !== undefined || counts.findingsCount !== undefined || counts.total_findings !== undefined) {
      const f = counts.findings_count ?? counts.findingsCount ?? counts.total_findings ?? counts.findings;
      updateNavCount('findings', Array.isArray(f) ? f.length : f);
    }
    if (counts.crawl !== undefined || counts.crawl_count !== undefined || counts.crawled_urls_count !== undefined || counts.crawledUrlsCount !== undefined || counts.crawled_count !== undefined || counts.pages_count !== undefined || counts.pages !== undefined) {
      const c = counts.crawl_count ?? counts.crawled_urls_count ?? counts.crawledUrlsCount ?? counts.crawled_count ?? counts.pages_count ?? counts.pages ?? counts.crawl;
      updateNavCount('crawl', Array.isArray(c) ? c.length : c);
    }
    if (counts.traffic !== undefined || counts.traffic_count !== undefined || counts.trafficCount !== undefined || counts.http_count !== undefined || counts.requests_count !== undefined || counts.entries !== undefined) {
      const t = counts.traffic_count ?? counts.trafficCount ?? counts.http_count ?? counts.requests_count ?? counts.entries ?? counts.traffic;
      updateNavCount('traffic', Array.isArray(t) ? t.length : t);
    }
  }

  function activateRoute(routeId) {
    const groupInfo = ROUTE_GROUP_MAP[routeId] || { group: 'overview', label: '概要' };
    const viewGroupBadge = document.getElementById('viewGroupBadge');
    if (viewGroupBadge) {
      viewGroupBadge.textContent = groupInfo.label;
      viewGroupBadge.setAttribute('data-group', groupInfo.group);
    }
    updateBreadcrumb(routeId, getActiveScanId());

    let activeGroupEl = null;
    document.querySelectorAll('[data-route]').forEach((button) => {
      if (button.dataset.route === routeId) {
        button.setAttribute('aria-current', 'page');
        activeGroupEl = button.closest('.nav-group');
      } else {
        button.removeAttribute('aria-current');
      }
    });

    document.querySelectorAll('.nav-group').forEach((groupEl) => {
      const isMatch = (activeGroupEl && groupEl === activeGroupEl) || (groupEl.dataset.navGroup === groupInfo.group);
      if (isMatch) {
        groupEl.setAttribute('data-active', 'true');
        groupEl.classList.add('nav-group-active');
      } else {
        groupEl.removeAttribute('data-active');
        groupEl.classList.remove('nav-group-active');
      }
    });
  }

  function redactDisplayUrl(raw) {
    if (!raw || typeof raw !== 'string') return raw || '';
    const str = raw.trim();
    if (!str) return '';
    let url = str.replace(/\b(https?:\/\/)[^\s/?#@]+@/gi, '$1<redacted>@');
    const sensitive = /(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|auth[_-]?token|cookie|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])|(?:^|[._-])(?:auth|authentication|authorization|session|otp|ticket)$)/i;
    url = url.replace(/([?&#])([^=&#]+)=([^&#]*)/g, (match, sep, k, v) => {
      if (sensitive.test(k)) {
        return sep + k + '=<redacted>';
      }
      return match;
    });
    return url;
  }

  // 対象 URL と状態文言の表示用マスク。文中の URL は一覧画面と同じ強い方でも伏せる。
  function redactText(text) {
    const reader = global.VulixSummaryReader;
    let masked = String(text).replace(/\b([a-z][a-z\d+.-]*:\/\/)[^\s/?#]+@/gi, '$1<redacted>@');
    if (reader) {
      masked = masked.replace(/https?:\/\/\S+/gi, (url) => reader.redactDisplayUrl(url));
      // 秘密のキーは `key = value` の空白を詰めてから伏せる。
      masked = masked.replace(/(?<![^\s&=?])([^\s&=?]+)\s*=\s*/g, (all, key) => (reader.isSecretKey(key) ? `${key}=` : all));
      // URL の外の key=value も伏せる。語ごとに掛けて、入れ子の深さ制限に掛からないようにする。
      masked = masked.split(/(\s+)/).map((word) => reader.maskKv(word)).join('');
    }
    return redactDisplayUrl(masked);
  }

  // 対象 URL の表示用マスク。既存の redactText と findings/crawl 側の URL 伏せ字関数を組み合わせて
  // 再利用し、既存の http://<redacted>@host 表示を保ちつつ壊れた URL や埋め込み userinfo を隠す。
  function redactTargetDisplayUrl(raw) {
    if (typeof raw !== 'string') return '';
    const str = raw.trim();
    if (!str) return '';
    const linkFn = (global.VulixFindingsModule && typeof global.VulixFindingsModule.redactDisplayUrl === 'function')
      ? global.VulixFindingsModule.redactDisplayUrl
      : ((global.VulixCrawlModule && typeof global.VulixCrawlModule.redactLinkUrl === 'function')
        ? global.VulixCrawlModule.redactLinkUrl : null);
    if (linkFn && linkFn(str) === '[redacted-url]') return '[redacted-url]';
    const base = redactText(str);
    if (!linkFn || !base || base === '（URL非表示）') return base;
    const lead = base.match(/^(https?:\/\/)<redacted>@/i);
    const checkTarget = lead ? (lead[1] + base.slice(lead[0].length)) : base;
    const checked = linkFn(checkTarget);
    if (checked === '[redacted-url]') return '[redacted-url]';
    if (checked === checkTarget) return base;
    if (lead && checked.slice(0, lead[1].length).toLowerCase() === lead[1].toLowerCase()) {
      return lead[0] + checked.slice(lead[1].length);
    }
    return checked;
  }

  function getActiveScanId() {
    const currentRoute = parseRoute(global.location.hash);
    if (currentRoute && currentRoute.scanId && /^[A-Za-z0-9._-]+$/.test(currentRoute.scanId)) {
      return currentRoute.scanId;
    }
    const statusScanId = currentScanStatus && (currentScanStatus.scan_id || currentScanStatus.scanId);
    if (statusScanId && typeof statusScanId === 'string' && statusScanId !== '—' && /^[A-Za-z0-9._-]+$/.test(statusScanId)) {
      return statusScanId;
    }
    return null;
  }

  function formatDuration(secs) {
    if (!Number.isFinite(secs) || secs < 0) return '—';
    if (secs < 60) return Math.round(secs) + '秒';
    const m = Math.floor(secs / 60);
    const s = Math.round(secs % 60).toString().padStart(2, '0');
    if (m < 60) return m + '分' + s + '秒';
    const h = Math.floor(m / 60);
    return h + '時間' + (m % 60) + '分';
  }

  // 中身を refreshStreamBadges() が管理する要素はそのまま残す。
  const KEPT = ['scan-conn-badge', 'scan-freshness-badge', 'scan-updated-at', 'scan-stale-notice', 'scan-resync-btn'];

  // 表示中のバーを next に合わせる。ノードを残すので、フォーカスと読み上げが無関係な更新で動かない。
  function patchElement(current, next) {
    for (const { name } of Array.from(current.attributes)) {
      if (!next.hasAttribute(name)) current.removeAttribute(name);
    }
    for (const { name, value } of Array.from(next.attributes)) {
      if (current.getAttribute(name) !== value) current.setAttribute(name, value);
    }
    if (!next.firstElementChild) {
      if (current.textContent !== next.textContent) current.textContent = next.textContent;
      return;
    }
    const key = (el) => el.classList[0];
    const wanted = Array.from(next.children);
    const names = wanted.map(key);
    const wantedHelpIds = new Set(wanted.map((el) => el.getAttribute && el.getAttribute('data-context-help')).filter(Boolean));
    for (const child of Array.from(current.children)) {
      if (child.classList.contains('context-help-trigger')) {
        const forId = child.getAttribute('data-context-help-for');
        if (forId && wantedHelpIds.has(forId)) continue;
        child.remove();
        continue;
      }
      if (!names.includes(key(child))) child.remove();
    }
    wanted.forEach((child, index) => {
      const nonTriggers = Array.from(current.children).filter((el) => !el.classList.contains('context-help-trigger'));
      const existing = nonTriggers.find((el) => key(el) === key(child));
      if (!existing) current.insertBefore(child, nonTriggers[index] || null);
      else if (!KEPT.includes(key(child))) patchElement(existing, child);
    });
  }

  // 配信されていない scan の対象と状態は、一覧 API の保存記録から引く。無い値は理由を表示する。
  function savedScan(scanId) {
    if (!saved || saved.scanId !== scanId) saved = { scanId, record: null, note: '保存記録を確認中', outdated: true };
    if (!saved.outdated || typeof api.get !== 'function') return saved;
    const entry = saved;
    entry.outdated = false;
    const apply = (result) => {
      if (saved !== entry) return;
      const scans = result && result.ok && result.data && Array.isArray(result.data.scans) ? result.data.scans : null;
      entry.record = (scans && scans.find((item) => item && item.id === scanId)) || null;
      entry.note = !scans ? '保存記録を取得できません' : entry.record ? '保存記録に無し' : '保存記録が見つかりません';
      if (barView && barView.scanId === scanId && barView.stored) renderScanStatusBar(barView.stored);
    };
    const scansUrl = (workspace && typeof workspace.scansEndpoint === 'function')
      ? workspace.scansEndpoint()
      : '/api/v1/scans';
    api.get(scansUrl).then(apply, () => apply(null));
    return entry;
  }

  function renderScanStatusBar(state) {
    if (!state || (!state.scan_id && !state.scanId && !state.status)) {
      currentScanStatus = null;
      barView = null;
      if (typeof context.replaceChildren === 'function') context.replaceChildren();
      else context.innerHTML = '';
      context.textContent = '';
      updateNavCounts(null);
      updateBreadcrumb(parseRoute(global.location.hash)?.id || 'portal', '');
      return;
    }
    updateNavCounts(state);
    const requested = state.scan_id || state.scanId || '';
    // 画面側の仮の値(snapshot/idle)で、配信中の scan の状態を上書きしない。
    if (requested && liveContext && liveContext.scan_id === requested) state = liveContext;
    updateStreamInfo(state);
    const isStored = Boolean(/^[A-Za-z0-9._-]+$/.test(requested) && (state.freshness === 'snapshot' || state.status === 'unavailable'));
    const input = state;
    // 配信で表示した scan の記録は古くなるので捨て、配信が止まったら取り直す。
    if (!isStored && saved && saved.scanId === requested) saved = null;
    const stored = isStored ? savedScan(requested) : null;
    const record = stored && stored.record;
    if (record && record.status) {
      state = Object.assign({}, state, { status: String(record.status), freshness: 'snapshot' },
        record.target ? { target: record.target } : {});
    }
    // 配信 context は全量なので置き換える。別 scan の対象・phase・ETA も持ち越さない。
    // 保存済みの表示は記録の値だけを使い、配信が止まる前の同じ scan の値も持ち越さない。
    const previousId = currentScanStatus && (currentScanStatus.scan_id || currentScanStatus.scanId);
    if ('server_id' in state || isStored || (requested && previousId !== requested)) currentScanStatus = null;
    currentScanStatus = Object.assign({}, currentScanStatus || {}, state);
    delete currentScanStatus.connection;
    delete currentScanStatus.last_event_at;
    let scanId = state.scan_id || state.scanId || (currentScanStatus && (currentScanStatus.scan_id || currentScanStatus.scanId)) || '';
    if (scanId === '—' || !/^[A-Za-z0-9._-]+$/.test(scanId)) {
      scanId = '';
      if (currentScanStatus) {
        delete currentScanStatus.scan_id;
        delete currentScanStatus.scanId;
      }
    }
    const rawStatus = (state.status || (currentScanStatus && currentScanStatus.status) || 'idle').toLowerCase();
    const terminalOutcome = state.terminal_outcome || (currentScanStatus && currentScanStatus.terminal_outcome) || null;

    const execState = presentation.deriveExecState(rawStatus, terminalOutcome);

    // 配信元が示さないモードは推測しない。
    const mode = state.mode || (currentScanStatus && currentScanStatus.mode) || '';
    const rawTarget = state.target || state.target_url || (currentScanStatus && (currentScanStatus.target || currentScanStatus.target_url)) || '';
    const safeTarget = rawTarget ? redactTargetDisplayUrl(rawTarget) : '';
    const statusMessage = redactText(String((currentScanStatus && currentScanStatus.message) || ''));
    const phase = state.phase || (currentScanStatus && currentScanStatus.phase) || '';

    const bar = document.createElement('span');
    bar.className = 'scan-status-bar';
    bar.setAttribute('data-testid', 'scan-status-bar');
    if (global.VulixStateConsistency && typeof global.VulixStateConsistency.classifyCanonicalProgress === 'function') {
      const canonical = global.VulixStateConsistency.classifyCanonicalProgress(
        Object.assign({}, currentScanStatus || {}, {
          status: rawStatus,
          connection: streamInfo && streamInfo.connection ? streamInfo.connection : 'connected',
          // 未指定のときは 'fresh' と決めつけず、接続と最終受信時刻から導く。
          freshness: state.freshness || (currentScanStatus && currentScanStatus.freshness) || presentation.deriveFreshness({
            execState, connection: streamInfo.connection,
            lastEventAt: streamInfo.scanId === scanId ? streamInfo.lastEventAt : null, now: Date.now() }).freshness,
        })
      );
      bar.setAttribute('data-canonical-progress-mode', canonical.mode);
      bar.setAttribute('data-canonical-completion-state', canonical.completionState);
      bar.setAttribute('data-canonical-findings-disposition', canonical.findingsDisposition);
      if (canonical.percent !== null) {
        bar.setAttribute('data-canonical-progress-percent', String(canonical.percent));
      }
    }

    // Main status text: Scan <id> · <status> (preserves exact substrings for tests)
    const main = document.createElement('span');
    main.className = 'scan-status-main';
    main.textContent = terminalOutcome
      ? `Scan ${scanId || '—'} · ${terminalOutcome.label}`
      : `Scan ${scanId || '—'} · ${rawStatus || 'idle'}${record && record.status ? ' (snapshot)' : ''}`;

    // Meta items
    const meta = document.createElement('span');
    meta.className = 'scan-status-meta scan-status-secondary';

    // Mode badge
    if (mode) {
      const modeBadge = document.createElement('span');
      modeBadge.className = 'scan-mode-badge';
      modeBadge.setAttribute('aria-live', 'off');
      modeBadge.dataset.mode = mode;
      modeBadge.textContent = `[${mode}]`;
      meta.appendChild(modeBadge);
    }

    // Project / Inspection の所属は backend に無い。推測せず、不明と理由を示す。
    if (scanId) {
      const owner = document.createElement('span');
      owner.className = 'scan-owner-badge';
      owner.setAttribute('aria-live', 'off');
      owner.textContent = '所属: 不明（サーバー未提供）';
      owner.title = 'サーバーは Project / Inspection の所属を提供していません';
      meta.appendChild(owner);
    }

    // Target URL (redacted)
    const targetText = safeTarget || (stored ? `対象: ${stored.note}` : '');
    if (targetText) {
      const targetEl = document.createElement('span');
      targetEl.className = 'scan-target-url';
      targetEl.setAttribute('aria-live', 'off');
      targetEl.textContent = targetText;
      targetEl.title = targetText;
      meta.appendChild(targetEl);
    }

    // Phase badge
    if (phase || stored) {
      const phaseBadge = document.createElement('span');
      phaseBadge.className = 'scan-phase-badge';
      phaseBadge.setAttribute('aria-live', 'off');
      if (phase) phaseBadge.dataset.phase = phase;
      phaseBadge.textContent = phase ? `phase: ${phase}` : `フェーズ: ${stored.note}`;
      meta.appendChild(phaseBadge);
    }

    // 接続状態・鮮度・最終更新時刻。中身は refreshStreamBadges() が入れる。
    for (const className of ['scan-conn-badge', 'scan-freshness-badge', 'scan-updated-at']) {
      const el = document.createElement('span');
      el.className = className;
      // #scanContext の読み上げは状態と接続の変化に限る。
      if (className !== 'scan-conn-badge') el.setAttribute('aria-live', 'off');
      meta.appendChild(el);
    }
    const staleNotice = document.createElement('span');
    staleNotice.className = 'scan-stale-notice';
    meta.appendChild(staleNotice);
    // 表示の有無と文言は refreshStreamBadges() が決める。押下は #scanContext への委譲で受ける。
    const resyncBtn = document.createElement('button');
    resyncBtn.type = 'button';
    resyncBtn.className = 'scan-resync-btn';
    resyncBtn.setAttribute('data-testid', 'scan-resync-btn');
    resyncBtn.hidden = true;
    meta.appendChild(resyncBtn);

    // State badge
    const stateBadge = document.createElement('span');
    stateBadge.className = `scan-state-badge scan-state-${execState}`;
    stateBadge.setAttribute('data-testid', 'scan-state-badge');
    stateBadge.setAttribute('data-state', execState);
    stateBadge.setAttribute('data-context-help', 'monitor.scan_state_vs_ws_state');
    stateBadge.textContent = terminalOutcome
      ? `${presentation.describeState(execState).split(' ')[0]} ${terminalOutcome.label}`
      : presentation.describeState(execState);
    if (terminalOutcome && terminalOutcome.severity) {
      stateBadge.dataset.severity = terminalOutcome.severity;
      if (terminalOutcome.color) {
        stateBadge.style.color = terminalOutcome.color;
        stateBadge.style.borderColor = terminalOutcome.color;
        stateBadge.style.backgroundColor = `${terminalOutcome.color}20`;
      }
    }
    meta.appendChild(stateBadge);

    // Canonical ETA and Progress rendering if present
    const progressGroup = document.createElement('span');
    progressGroup.className = 'scan-progress-group';
    progressGroup.setAttribute('aria-live', 'off');
    meta.appendChild(progressGroup);
    const etaData = state.eta || (state.eta_seconds !== undefined ? state : null);
    const progress = state.progress || null;
    const rawPercent = etaData && etaData.progress_percent != null ? etaData.progress_percent : progress && progress.percent;
    const shownProgress = presentation.describeProgress({
      progress, percent: rawPercent == null ? null : Number(rawPercent), execState });
    for (const [className, text] of [['scan-progress-badge', shownProgress.percent], ['scan-progress-basis', shownProgress.basis]]) {
      if (!text) continue;
      const el = document.createElement('span');
      el.className = className;
      el.setAttribute('data-testid', className);
      el.textContent = text;
      progressGroup.appendChild(el);
    }
    if (etaData && typeof etaData === 'object') {
      const etaSeconds = etaData.eta_seconds != null ? Number(etaData.eta_seconds) : null;
      const confidence = etaData.confidence || etaData.eta_confidence || '';
      const statusLabel = etaData.status_label || etaData.eta_status || '';
      const reasonCode = etaData.reason_code || '';
      const range = Array.isArray(etaData.eta_range_seconds) ? etaData.eta_range_seconds : null;

      const etaBadge = document.createElement('span');
      etaBadge.className = 'scan-eta-badge';
      etaBadge.setAttribute('data-testid', 'scan-eta-badge');
      etaBadge.setAttribute('data-context-help', 'monitor.eta_uncertainty');
      if (confidence) etaBadge.setAttribute('data-confidence', confidence);
      if (statusLabel) etaBadge.setAttribute('data-status-label', statusLabel);
      if (reasonCode) etaBadge.setAttribute('data-reason-code', reasonCode);

      let etaText = '';
      let finishText = '';
      if (execState === 'paused' || statusLabel === 'paused') {
        etaText = 'ETA: 一時停止';
      } else if (execState === 'done' || statusLabel === 'completed') {
        etaText = 'ETA: 完了';
      } else if (execState === 'aborting') {
        etaText = 'ETA: 停止処理中';
      } else if (execState === 'incomplete') {
        etaText = 'ETA: 未完了で終了';
      } else if (execState === 'error' || execState === 'failed') {
        // サーバーの推定器は失敗も aborted と報告するので、実行状態を先に見る。
        etaText = 'ETA: エラー';
      } else if (execState === 'aborted' || statusLabel === 'aborted') {
        etaText = 'ETA: 中断';
      } else if (statusLabel === 'calibrating' || confidence === 'calibrating' || reasonCode === 'insufficient_samples') {
        etaText = 'ETA: 算出中…';
      } else if (statusLabel === 'indeterminate' || confidence === 'indeterminate') {
        etaText = 'ETA: 推定困難';
      } else if (etaSeconds != null && Number.isFinite(etaSeconds) && etaSeconds >= 1) {
        etaText = `ETA: ${formatDuration(etaSeconds)}`;
        if (confidence === 'low' || reasonCode === 'dynamic_queue_growth') {
          etaText += ' (推定困難)';
        }
      }

      if (etaText) {
        etaBadge.textContent = etaText;
        const titleParts = [etaText];
        if (execState === 'running' && Number.isFinite(etaData.finish_at)) {
          finishText = `完了予定: ${new Date(etaData.finish_at).toLocaleTimeString('ja-JP', { hour12: false })}`;
          titleParts.push(finishText);
        }
        if (range && range.length === 2) {
          titleParts.push(`範囲: ${formatDuration(range[0])}〜${formatDuration(range[1])}`);
        }
        if (confidence) titleParts.push(`信頼度: ${confidence}`);
        if (reasonCode) titleParts.push(`理由: ${reasonCode}`);
        etaBadge.title = titleParts.join(' | ');
        progressGroup.appendChild(etaBadge);
      }
      if (etaText && finishText) { // タッチやキーボードでも読めるように本文にも出す。
        const finishEl = document.createElement('span');
        finishEl.className = 'scan-eta-finish';
        finishEl.textContent = finishText;
        progressGroup.appendChild(finishEl);
      }
    }

    const primary = document.createElement('span');
    primary.className = 'scan-status-primary';
    primary.appendChild(main);
    bar.appendChild(primary);
    bar.appendChild(meta);
    const note = document.createElement('span');
    note.className = 'scan-status-message';
    note.setAttribute('aria-live', 'off');
    note.textContent = statusMessage;
    note.hidden = !statusMessage;
    bar.appendChild(note);

    const shown = context.querySelector && context.querySelector('.scan-status-bar');
    if (shown && shown.isConnected && barView && barView.scanId === scanId) {
      patchElement(shown, bar);
    } else {
      if (typeof context.replaceChildren === 'function') context.replaceChildren();
      else context.innerHTML = '';
      context.appendChild(bar);
    }
    barView = { scanId, execState, freshness: state.freshness || null, stored: isStored ? input : null };
    updateBreadcrumb(parseRoute(global.location.hash)?.id || 'portal', scanId || getActiveScanId() || '');
    refreshStreamBadges();
    if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(context, { locale: document.documentElement.lang || 'ja' });
    }
    if (workspace && typeof workspace.syncScanContext === 'function') {
      workspace.syncScanContext(currentScanStatus || state);
    }
  }

  let activeScope = null;
  let contextHandler = null;
  // マウント世代トークン: ナビゲーションごとに加算する。iframe の load 完了コールバックは
  // 自分の世代がまだアクティブかを照合し、別 route / 別 scan へ遷移後に発火した stale な
  // load で hidden/surface/context を書き換えてクロス識別を起こすのを防ぐ。
  let mountToken = 0;
  let pendingMonitorLoad = null; // 未発火の monitor load リスナ（unmount で解除する）

  function unavailable(text) {
    monitor.hidden = true;
    if (monitorHost) monitorHost.hidden = true;
    if (summarySurface) summarySurface.hidden = true;
    if (findingsSurface) findingsSurface.hidden = true;
    if (agentSkillsSurface) agentSkillsSurface.hidden = true;
    if (setupSurface) setupSurface.hidden = true;
    if (settingsSurface) settingsSurface.hidden = true;
    if (crawlSurface) crawlSurface.hidden = true;
    if (trafficSurface) trafficSurface.hidden = true;
    message.hidden = false;
    message.replaceChildren();
    const heading = document.createElement('h2');
    heading.textContent = '画面を表示できません';
    const detail = document.createElement('p');
    detail.textContent = text;
    const link = document.createElement('a');
    link.href = '#/portal';
    link.textContent = 'ポータルへ戻る';
    message.append(heading, detail, link);
  }

  function clearMessage() {
    message.hidden = true;
    message.replaceChildren();
  }

  function cancelPendingMonitorLoad() {
    if (pendingMonitorLoad) {
      monitor.removeEventListener('load', pendingMonitorLoad);
      pendingMonitorLoad = null;
    }
  }

  if (monitor.addEventListener) monitor.addEventListener('load', () => {
    if (monitor.getAttribute('src')) monitor.dataset.loaded = 'true';
    if (monitor.contentWindow && monitor.contentWindow.VulixAppBridge) monitor.dataset.ready = 'true';
  });

  function ensureMonitor(onReady) {
    const token = mountToken; // このマウントの世代を固定し、発火時に stale 判定する
    if (monitor.dataset.ready === 'true' && monitor.contentWindow && monitor.contentWindow.VulixAppBridge) {
      if (token === mountToken) onReady(monitor.contentWindow.VulixAppBridge);
      return;
    }
    const loaded = () => {
      monitor.removeEventListener('load', loaded);
      if (pendingMonitorLoad === loaded) pendingMonitorLoad = null;
      // 既に別 route / 別 scan へ遷移済みなら stale。hidden/surface/context を一切触らない。
      if (token !== mountToken) return;
      try {
        const bridge = monitor.contentWindow && monitor.contentWindow.VulixAppBridge;
        if (!bridge || typeof bridge.setSurface !== 'function' || typeof bridge.getContext !== 'function') {
          unavailable('Monitor bridge を初期化できませんでした。');
          return;
        }
        monitor.dataset.ready = 'true';
        onReady(bridge);
      } catch (_) {
        unavailable('Monitor bridge を安全に利用できませんでした。');
      }
    };
    pendingMonitorLoad = loaded;
    monitor.addEventListener('load', loaded, { once: true });
    // 先読みが bridge の無いページで終わっていたら load は再発火しないので、読み直す。
    if (!monitor.getAttribute('src') || monitor.dataset.loaded === 'true') {
      delete monitor.dataset.loaded;
      monitor.src = '/monitor';
    }
  }

  function stopContextSubscription() {
    if (contextHandler) global.removeEventListener('message', contextHandler);
    contextHandler = null;
  }

  function contextFor(current, scanId) {
    return !scanId || current.scan_id === scanId ? current : { scan_id: scanId, status: 'unavailable' };
  }

  function attachMonitorContextHelp() {
    if (monitorHost && monitorHost.shadowRoot &&
        global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(monitorHost.shadowRoot, { locale: document.documentElement.lang || 'ja' });
    }
  }

  function showMonitorSurface(surface, onReady, scanId) {
    clearMessage();
    if (findingsSurface) findingsSurface.hidden = true;
    if (agentSkillsSurface) agentSkillsSurface.hidden = true;
    if (setupSurface) setupSurface.hidden = true;
    if (settingsSurface) settingsSurface.hidden = true;
    if (crawlSurface) crawlSurface.hidden = true;
    if (trafficSurface) trafficSurface.hidden = true;
    monitor.hidden = Boolean(onReady);
    ensureMonitor((bridge) => {
      bridge.setSurface(surface);
      monitor.classList.toggle('transport-owner', surface === 'monitor');
      monitor.setAttribute('aria-hidden', String(surface === 'monitor'));
      monitor.inert = surface === 'monitor'; // 隠した iframe を Tab 順に入れない。
      const current = bridge.getContext();
      renderScanStatusBar(contextFor(current, scanId));
      if (onReady) onReady(bridge, current);
      else {
        monitor.hidden = false;
        if (surface === 'monitor') {
          bridge.mountMonitor(monitorHost);
          attachMonitorContextHelp();
        }
      }
    });
  }

  const summaryModules = global.VulixSummaryModules.createSummaryModules({
    api,
    surfaceEl: summarySurface,
    titleEl: title,
    contextEl: context,
    clearMessage,
    hideOthers() {
      monitor.hidden = true;
      if (monitorHost) monitorHost.hidden = true;
      if (findingsSurface) findingsSurface.hidden = true;
      if (agentSkillsSurface) agentSkillsSurface.hidden = true;
      if (setupSurface) setupSurface.hidden = true;
      if (settingsSurface) settingsSurface.hidden = true;
      if (crawlSurface) crawlSurface.hidden = true;
      if (trafficSurface) trafficSurface.hidden = true;
    },
  });
  summaryModules.forEach((module) => registry.register(module));

  function openManualCrawlPanel(route) {
    if (route && route.focus === 'manual-crawl') setupSurface?._setupInstance?.focusManualCrawl?.();
    const transfer = setupSurface?._setupInstance?.transfer;
    if (route && route.resume && transfer) {
      // 再描画で同じ再開をもう一度尋ねないよう、URL からは外す。
      global.history?.replaceState?.(null, '', '#/setup');
      transfer.startResume(route.resume);
    }
  }

  registry.register({ id: 'setup', title: 'Scan Setup', route: '#/setup', mount(route) {
    title.textContent = 'Scan Setup';
    if (route && route.scanId) renderScanStatusBar({ scan_id: route.scanId, status: 'snapshot', freshness: 'snapshot' });
    else renderScanStatusBar(null);
    clearMessage();
    cancelPendingMonitorLoad();
    stopContextSubscription();
    monitor.hidden = true;
    if (monitorHost) monitorHost.hidden = true;
    if (findingsSurface) findingsSurface.hidden = true;
    if (agentSkillsSurface) agentSkillsSurface.hidden = true;
    if (settingsSurface) settingsSurface.hidden = true;
    if (crawlSurface) crawlSurface.hidden = true;
    if (trafficSurface) trafficSurface.hidden = true;

    if (setupSurface) setupSurface._scanStartInFlight = false;
    const getSetupStartBtn = () => setupSurface ? setupSurface.querySelector('#setupStartScanBtn') : null;
    const showSetupError = (text) => {
      let errBox = setupSurface ? setupSurface.querySelector('#setupStartError') : null;
      if (!errBox && setupSurface) {
        errBox = document.createElement('div');
        errBox.id = 'setupStartError';
        errBox.className = 'setup-start-error';
        errBox.setAttribute('role', 'alert');
        errBox.style.cssText = 'background:rgba(226,112,143,0.18);border:1px solid var(--critical);color:var(--critical);padding:10px 14px;border-radius:6px;margin:8px 0 12px;font-size:0.85rem;font-weight:600;';
        const header = setupSurface.querySelector('.setup-header') || setupSurface.firstChild;
        if (header && header.parentNode) {
          header.parentNode.insertBefore(errBox, header.nextSibling);
        } else {
          setupSurface.insertBefore(errBox, setupSurface.firstChild);
        }
      }
      if (errBox) {
        errBox.textContent = text;
        errBox.hidden = false;
      }
    };
    const clearSetupError = () => {
      const errBox = setupSurface ? setupSurface.querySelector('#setupStartError') : null;
      if (errBox) {
        errBox.hidden = true;
        errBox.textContent = '';
      }
    };

    if (global.VulixSetupModule && setupSurface) {
      if (setupSurface.childElementCount > 0) {
        clearMessage();
        clearSetupError();
        setupSurface._scanStartInFlight = false;
        if (setupSurface._setupInstance && typeof setupSurface._setupInstance.resetHandshake === 'function') {
          setupSurface._setupInstance.resetHandshake();
        }
        const existingBtn = getSetupStartBtn();
        if (existingBtn) existingBtn.disabled = false;
        setupSurface.hidden = false;
        monitor.hidden = true;
        openManualCrawlPanel(route);
        ensureMonitor((bridge) => {
          setupSurface._setupInstance?.manualCrawlPanel?.activate(bridge);
          monitor.classList.add('transport-owner');
          monitor.setAttribute('aria-hidden', 'true');
          monitor.setAttribute('tabindex', '-1');
          monitor.inert = true;
          monitor.hidden = true;
          const current = bridge.getContext();
          if (current && current.scan_id && (!route.scanId || route.scanId === current.scan_id)) renderScanStatusBar(current);
        });
        return;
      }
      const scope = api.createScope();
      activeScope = scope;
      global.VulixSetupModule.loadAndRenderSetup(setupSurface, {
        api: scope,
        onUnavailable: (reason) => {
          if (activeScope !== scope || registry.getActiveId() !== 'setup') return;
          if (setupSurface) setupSurface.hidden = true;
          showMonitorSurface('setup', (bridge) => {
            const frame = monitor.contentWindow;
            if (frame && frame.document) {
              let banner = frame.document.getElementById('setupSchemaUnavailableBanner');
              if (!banner) {
                banner = frame.document.createElement('div');
                banner.id = 'setupSchemaUnavailableBanner';
                banner.className = 'setup-unavailable-banner';
                const body = frame.document.querySelector('.cfg-body') || frame.document.body;
                if (body) body.insertBefore(banner, body.firstChild);
              }
              banner.textContent = `設定宣言が利用できません (${reason || 'unavailable'})。旧Setup画面を表示しています。`;
              banner.style.display = 'block';
            }
          });
        },
        onStartScan: (config, handshakeCtrl) => {
          if (setupSurface && setupSurface._scanStartInFlight) return;
          if (setupSurface) setupSurface._scanStartInFlight = true;
          const startBtn = getSetupStartBtn();
          if (startBtn) startBtn.disabled = true;
          clearSetupError();

          const send = (config) => ensureMonitor((bridge) => {
            const resetInFlight = () => {
              if (setupSurface) setupSurface._scanStartInFlight = false;
              const btn = getSetupStartBtn();
              if (btn) btn.disabled = false;
            };

            const callbacks = {
              onAccepted: (scanId) => {
                resetInFlight();
                const sc = global.VulixStateConsistency;
                let acceptRes = null;
                if (handshakeCtrl && typeof handshakeCtrl.accept === 'function') {
                  acceptRes = handshakeCtrl.accept({ status: 'accepted', scanId: scanId || '' });
                }
                const normalizedId = sc && typeof sc.normalizeScanId === 'function'
                  ? sc.normalizeScanId(scanId)
                  : (typeof scanId === 'string' && scanId.trim() ? scanId.trim() : null);
                const accepted = acceptRes
                  ? Boolean(acceptRes.canNavigate && acceptRes.state === 'accepted' && acceptRes.scanId)
                  : Boolean(normalizedId);
                if (!accepted) {
                  const rawReason = (acceptRes && acceptRes.error && acceptRes.error.message)
                    || 'サーバー応答に有効な scan_id が含まれていないため開始を確定できません。';
                  const safeMsg = sc && typeof sc.redactDiagnosticText === 'function'
                    ? sc.redactDiagnosticText(rawReason)
                    : rawReason;
                  showSetupError(`スキャン開始が確定できませんでした: ${safeMsg}`);
                  context.textContent = `スキャン開始エラー: ${safeMsg}`;
                  return;
                }
                clearSetupError();
                const confirmedScanId = (acceptRes && acceptRes.scanId) || normalizedId;
                renderScanStatusBar({ scan_id: confirmedScanId, status: 'scanning' });
                global.location.hash = (acceptRes && acceptRes.targetRoute) || '#/monitor';
              },
              onRejected: (rejectionMsg, reasonCode) => {
                resetInFlight();
                if (handshakeCtrl && typeof handshakeCtrl.reject === 'function') {
                  handshakeCtrl.reject(rejectionMsg || '');
                }
                const safeMsg = global.VulixStateConsistency && typeof global.VulixStateConsistency.redactDiagnosticText === 'function'
                  ? global.VulixStateConsistency.redactDiagnosticText(rejectionMsg || '')
                  : (rejectionMsg || '');
                const safeCode = /^[a-z][a-z0-9_]{0,63}$/.test(String(reasonCode || ''))
                  ? ` (${reasonCode})` : '';
                showSetupError(`スキャン開始が拒否されました${safeCode}: ${safeMsg}`);
                context.textContent = `スキャン開始拒否${safeCode}: ${safeMsg}`;
              },
              onTimeout: () => {
                resetInFlight();
                if (handshakeCtrl && typeof handshakeCtrl.timeout === 'function') {
                  handshakeCtrl.timeout();
                }
                showSetupError('スキャン開始リクエストがタイムアウトしました。');
                context.textContent = 'スキャン開始タイムアウト';
              },
            };

            let started = false;
            try {
              if (typeof bridge.startScan === 'function') {
                started = bridge.startScan(config, callbacks);
              } else if (monitor.contentWindow && monitor.contentWindow.state && monitor.contentWindow.state.ws) {
                const ws = monitor.contentWindow.state.ws;
                if (typeof monitor.contentWindow._markOwnScan === 'function') {
                  monitor.contentWindow._markOwnScan(config);
                }
                if (ws.readyState === 1) {
                  ws.send(JSON.stringify({ action: 'start_scan', config }));
                  started = true;
                } else if (ws.readyState === 0) {
                  ws.addEventListener('open', () => {
                    try {
                      ws.send(JSON.stringify({ action: 'start_scan', config }));
                    } catch (_) {}
                  }, { once: true });
                  started = true;
                }
              }
            } catch (_) {
              started = false;
            }

            if (!started) {
              resetInFlight();
              if (handshakeCtrl && typeof handshakeCtrl.disconnect === 'function') {
                handshakeCtrl.disconnect('WebSocket未接続。スキャンを開始できませんでした。');
              }
              showSetupError('WebSocket未接続。スキャンを開始できませんでした。');
              context.textContent = 'WebSocket未接続';
              return;
            }
          });
          // 危険な設定は確認してから送る。取り消したら開始前の状態へ戻す。
          global.VulixConfirmRisk.checkScan(config, send, () => {
            if (setupSurface) setupSurface._scanStartInFlight = false;
            const btn = getSetupStartBtn();
            if (btn) btn.disabled = false;
            if (handshakeCtrl && typeof handshakeCtrl.reset === 'function') handshakeCtrl.reset();
          });
        },
      }).then((ok) => {
        if (activeScope !== scope || registry.getActiveId() !== 'setup') return;
        if (ok && setupSurface) {
          if (typeof ok === 'object') setupSurface._setupInstance = ok;
          clearMessage();
          clearSetupError();
          setupSurface._scanStartInFlight = false;
          setupSurface.hidden = false;
          monitor.hidden = true;
          openManualCrawlPanel(route);
          ensureMonitor((bridge) => {
            setupSurface._setupInstance?.manualCrawlPanel?.activate(bridge);
            monitor.classList.add('transport-owner');
            monitor.setAttribute('aria-hidden', 'true');
            monitor.setAttribute('tabindex', '-1');
            monitor.inert = true;
            monitor.hidden = true;
            const current = bridge.getContext();
            if (current && current.scan_id && (!route.scanId || route.scanId === current.scan_id)) renderScanStatusBar(current);
          });
        }
      });
    } else {
      showMonitorSurface('setup');
    }
  }, unmount() {
    cancelPendingMonitorLoad();
    stopContextSubscription();
    try {
      if (monitor.contentWindow && monitor.contentWindow.VulixAppBridge &&
          typeof monitor.contentWindow.VulixAppBridge.cancelPendingStartScan === 'function') {
        monitor.contentWindow.VulixAppBridge.cancelPendingStartScan();
      }
    } catch (_) {}
    if (activeScope) activeScope.cancelAll('Setup module unmounted');
    activeScope = null;
    if (setupSurface) {
      setupSurface._setupInstance?.manualCrawlPanel?.deactivate();
      if (setupSurface._setupInstance && typeof setupSurface._setupInstance.cancelPendingTransfers === 'function') {
        setupSurface._setupInstance.cancelPendingTransfers();
      }
      setupSurface.hidden = true;
    }
    monitor.classList.remove('transport-owner');
    monitor.hidden = true;
  } });

  registry.register({ id: 'monitor', title: 'Monitor', route: '#/monitor', mount(route) {
    title.textContent = 'Monitor';
    if (findingsSurface) findingsSurface.hidden = true;
    if (settingsSurface) settingsSurface.hidden = true;
    if (crawlSurface) crawlSurface.hidden = true;
    if (trafficSurface) trafficSurface.hidden = true;
    let selectedScanVerified = false;
    let selectedIdentity = null;
    const unavailableText = '指定された scan のライブ Monitor は現在の server snapshot と一致しません。過去 scan は履歴から確認してください。';
    const identityFor = (current) => {
      if (!current || !['server_id', 'run_id', 'scan_id'].every((key) =>
        typeof current[key] === 'string' && current[key].length > 0)) return null;
      return { server_id: current.server_id, run_id: current.run_id, scan_id: current.scan_id };
    };
    const sameIdentity = (left, right) => left && right &&
      left.server_id === right.server_id && left.run_id === right.run_id && left.scan_id === right.scan_id;
    const applySelectedContext = (current) => {
      if (!route.scanId || !selectedScanVerified) return;
      const incoming = identityFor(current);
      if (!incoming || incoming.scan_id !== route.scanId) {
        monitor.hidden = true;
        unavailable(unavailableText);
        return;
      }
      if (!selectedIdentity) selectedIdentity = incoming;
      if (!sameIdentity(selectedIdentity, incoming)) {
        monitor.hidden = true;
        unavailable(unavailableText);
        return;
      }
      clearMessage();
      monitor.hidden = false;
      if (monitorHost.hidden && !monitorHost.shadowRoot?.childElementCount) {
        monitor.contentWindow.VulixAppBridge.mountMonitor(monitorHost, route.scanId);
      }
      attachMonitorContextHelp();
      monitorHost.hidden = false;
    };
    stopContextSubscription();
    contextHandler = (event) => {
      if (event.origin !== global.location.origin || event.source !== monitor.contentWindow) return;
      const data = event.data;
      if (!data || data.type !== 'vulix:scan-context' || !data.context ||
          typeof data.context.status !== 'string') return;
      const current = data.context;
      renderScanStatusBar(contextFor(current, route.scanId));
      applySelectedContext(current);
    };
    global.addEventListener('message', contextHandler);
    if (!route.scanId) {
      showMonitorSurface('monitor');
      return;
    }
    const scope = api.createScope();
    activeScope = scope;
    scope.get('/api/v1/scans').then((result) => {
      if (activeScope !== scope || registry.getActiveId() !== 'monitor') return;
      if (!result.ok || !result.data || !Array.isArray(result.data.scans)) {
        unavailable('スキャン一覧を確認できず、指定 scan の利用可能性を判定できません。');
        return;
      }
      if (!result.data.scans.some((item) => item && item.id === route.scanId)) {
        unavailable('指定 scan は見つかりません。削除済み、または存在しない可能性があります。');
        return;
      }
      selectedScanVerified = true;
      showMonitorSurface('monitor', (_bridge, current) => applySelectedContext(current), route.scanId);
    }).catch(() => {
      if (activeScope === scope && registry.getActiveId() === 'monitor') unavailable('スキャン一覧を確認できません。');
    });
  }, unmount() {
    cancelPendingMonitorLoad();
    stopContextSubscription();
    if (activeScope) activeScope.cancelAll('Monitor module unmounted');
    activeScope = null;
    const bridge = monitor.contentWindow && monitor.contentWindow.VulixAppBridge;
    if (bridge && bridge.unmountMonitor) bridge.unmountMonitor();
    monitorHost.hidden = true;
    monitor.hidden = true;
  } });

  registry.register({ id: 'agent-skills', title: 'Agent Skills', route: '#/agent-skills', mount(route) {
    title.textContent = 'Agent Skills';
    if (route && route.scanId) renderScanStatusBar({ scan_id: route.scanId, status: 'snapshot', freshness: 'snapshot' });
    else renderScanStatusBar(null);
    clearMessage();
    cancelPendingMonitorLoad();
    stopContextSubscription();
    monitor.hidden = true;
    if (monitorHost) monitorHost.hidden = true;
    if (findingsSurface) findingsSurface.hidden = true;
    if (setupSurface) setupSurface.hidden = true;
    if (settingsSurface) settingsSurface.hidden = true;
    if (crawlSurface) crawlSurface.hidden = true;
    if (trafficSurface) trafficSurface.hidden = true;
    if (agentSkillsSurface) {
      agentSkillsSurface.hidden = false;
      if (global.VulixAgentSkillsModule && typeof global.VulixAgentSkillsModule.loadAndRenderAgentSkills === 'function') {
        global.VulixAgentSkillsModule.loadAndRenderAgentSkills(agentSkillsSurface, { api });
      }
    }
  }, unmount() {
    if (agentSkillsSurface) {
      agentSkillsSurface.hidden = true;
      if (typeof agentSkillsSurface.replaceChildren === 'function') {
        agentSkillsSurface.replaceChildren();
      } else {
        while (agentSkillsSurface.firstChild) agentSkillsSurface.removeChild(agentSkillsSurface.firstChild);
      }
    }
  } });

  if (global.VulixFindingsModule && typeof global.VulixFindingsModule.createFindingsModule === 'function') {
    registry.register(
      global.VulixFindingsModule.createFindingsModule({
        api: api,
        surfaceEl: findingsSurface,
        titleEl: title,
        contextEl: context,
        unavailable: unavailable,
        clearMessage: clearMessage,
        hideOthers: function () {
          monitor.hidden = true;
          if (monitorHost) monitorHost.hidden = true;
          if (agentSkillsSurface) agentSkillsSurface.hidden = true;
          if (setupSurface) setupSurface.hidden = true;
          if (settingsSurface) settingsSurface.hidden = true;
          if (crawlSurface) crawlSurface.hidden = true;
          if (trafficSurface) trafficSurface.hidden = true;
        },
      })
    );
  }

  if (global.VulixSettingsModule && typeof global.VulixSettingsModule.createSettingsModule === 'function') {
    registry.register(
      global.VulixSettingsModule.createSettingsModule({
        api: api,
        surfaceEl: settingsSurface,
        titleEl: title,
        contextEl: context,
        unavailable: unavailable,
        clearMessage: clearMessage,
        hideOthers: function () {
          monitor.hidden = true;
          if (monitorHost) monitorHost.hidden = true;
          if (findingsSurface) findingsSurface.hidden = true;
          if (agentSkillsSurface) agentSkillsSurface.hidden = true;
          if (setupSurface) setupSurface.hidden = true;
          if (crawlSurface) crawlSurface.hidden = true;
          if (trafficSurface) trafficSurface.hidden = true;
        },
      })
    );
  }

  if (global.VulixCrawlModule && typeof global.VulixCrawlModule.createCrawlModule === 'function') {
    registry.register(
      global.VulixCrawlModule.createCrawlModule({
        api: api,
        surfaceEl: crawlSurface,
        titleEl: title,
        contextEl: context,
        unavailable: unavailable,
        clearMessage: clearMessage,
        hideOthers: function () {
          monitor.hidden = true;
          if (monitorHost) monitorHost.hidden = true;
          if (findingsSurface) findingsSurface.hidden = true;
          if (agentSkillsSurface) agentSkillsSurface.hidden = true;
          if (setupSurface) setupSurface.hidden = true;
          if (settingsSurface) settingsSurface.hidden = true;
          if (trafficSurface) trafficSurface.hidden = true;
        },
      })
    );
  }

  if (global.VulixTrafficModule && typeof global.VulixTrafficModule.createTrafficModule === 'function') {
    registry.register(
      global.VulixTrafficModule.createTrafficModule({
        api: api,
        surfaceEl: trafficSurface,
        titleEl: title,
        contextEl: context,
        unavailable: unavailable,
        clearMessage: clearMessage,
        hideOthers: function () {
          monitor.hidden = true;
          if (monitorHost) monitorHost.hidden = true;
          if (summarySurface) summarySurface.hidden = true;
          if (findingsSurface) findingsSurface.hidden = true;
          if (agentSkillsSurface) agentSkillsSurface.hidden = true;
          if (setupSurface) setupSurface.hidden = true;
          if (settingsSurface) settingsSurface.hidden = true;
          if (crawlSurface) crawlSurface.hidden = true;
        },
      })
    );
  }

  registry.setDefaultId('portal');

  function parseRoute(hash) {
    const raw = (hash || '').replace(/^#\/?/, '/');
    const parts = raw.split('?');
    const route = parts[0] || '/portal';
    if (!['/portal', '/history', '/audit', '/setup', '/monitor', '/findings', '/crawl', '/traffic', '/agent-skills', '/settings'].includes(route) || parts.length > 2) return null;
    const params = new URLSearchParams(parts[1] || '');

    const allowed = {
      '/portal': ['scan'],
      '/history': ['scan'],
      '/audit': ['scan'],
      '/setup': ['scan', 'focus', 'resume'],
      '/monitor': ['scan'],
      '/findings': ['scan', 'finding', 'url', 'search', 'severity', 'checkType', 'verification', 'provenance'],
      '/crawl': ['scan', 'node', 'task', 'action', 'url', 'mode', 'kind', 'search'],
      '/traffic': ['scan', 'entry', 'url', 'method', 'status', 'source', 'type', 'search'],
      '/agent-skills': ['scan'],
      '/settings': ['scan'],
    }[route] || [];

    for (const key of params.keys()) {
      if (!allowed.includes(key)) return null;
      if (params.getAll(key).length > 1) return null;
    }

    const scanId = params.get('scan');
    if (scanId !== null && (!scanId || scanId.length > 128 || !/^[A-Za-z0-9._-]+$/.test(scanId))) return null;
    const findingId = params.get('finding');
    if (findingId !== null && (!findingId || findingId.length > 512)) return null;
    if (findingId !== null && route !== '/findings') return null;

    const entryId = params.get('entry');
    if (entryId !== null && (!entryId || entryId.length > 256)) return null;
    if (entryId !== null && route !== '/traffic') return null;

    const nodeId = params.get('node');
    if (nodeId !== null && (!nodeId || nodeId.length > 256)) return null;
    if (nodeId !== null && route !== '/crawl') return null;

    const taskId = params.get('task');
    if (taskId !== null && (!taskId || taskId.length > 256)) return null;
    if (taskId !== null && route !== '/crawl') return null;

    const actionId = params.get('action');
    if (actionId !== null && (!actionId || actionId.length > 128)) return null;
    if (actionId !== null && route !== '/crawl') return null;
    const layoutHelper = global.VulixWorkspaceLayout;
    if (actionId !== null && layoutHelper && typeof layoutHelper.validId === 'function' && !layoutHelper.validId(actionId)) return null;

    const url = params.get('url');
    if (url !== null && (!url || url.length > 2048)) return null;
    if (url !== null && route !== '/crawl' && route !== '/findings' && route !== '/traffic') return null;

    const mode = params.get('mode');
    if (mode !== null && !['graph', 'explorer', 'list', 'knowledge', 'tasks'].includes(mode)) return null;
    if (mode !== null && route !== '/crawl') return null;

    const kind = params.get('kind');
    if (kind !== null && !['all', 'page', 'form', 'param'].includes(kind)) return null;
    if (kind !== null && route !== '/crawl') return null;

    const severity = params.get('severity');
    if (severity !== null && !['all', 'critical', 'high', 'medium', 'low', 'info'].includes(severity)) return null;
    if (severity !== null && route !== '/findings') return null;

    const checkType = params.get('checkType');
    if (checkType !== null && (!checkType || checkType.length > 64)) return null;
    if (checkType !== null && route !== '/findings') return null;

    const method = params.get('method');
    if (method !== null && (!method || method.length > 32)) return null;
    if (method !== null && route !== '/traffic') return null;

    const status = params.get('status');
    if (status !== null && (!status || status.length > 16)) return null;
    if (status !== null && route !== '/traffic') return null;

    const source = params.get('source');
    if (source !== null && (!source || source.length > 32)) return null;
    if (source !== null && route !== '/traffic') return null;

    const type = params.get('type');
    if (type !== null && (!type || type.length > 32)) return null;
    if (type !== null && route !== '/traffic') return null;

    const verification = params.get('verification');
    if (verification !== null && !['all', 'reproduced', 'assumed', 'unreproduced', 'skipped'].includes(verification)) return null;
    if (verification !== null && route !== '/findings') return null;

    const provenance = params.get('provenance');
    if (provenance !== null && !['all', 'scanner', 'agent', 'agent_verified'].includes(provenance)) return null;
    if (provenance !== null && route !== '/findings') return null;

    const search = params.get('search');
    if (search !== null && search.length > 512) return null;

    const focus = params.get('focus');
    if (focus !== null && focus !== 'manual-crawl') return null;

    const resume = params.get('resume');
    // 検査 ID はフォルダ名（ASCII 以外や空白も使える）。パスでないことだけ見て、判断はサーバーに任せる。
    if (resume !== null && /[/\\]/.test(resume)) return null;

    const result = { id: route.slice(1), scanId, findingId };
    if (focus !== null) result.focus = focus;
    if (resume !== null) result.resume = resume;
    if (entryId !== null) result.entryId = entryId;
    if (nodeId !== null) result.nodeId = nodeId;
    if (taskId !== null) result.taskId = taskId;
    if (actionId !== null) result.actionId = actionId;
    if (url !== null) result.url = url;
    if (mode !== null) result.mode = mode;
    if (kind !== null) result.kind = kind;
    if (severity !== null) result.severity = severity;
    if (checkType !== null) result.checkType = checkType;
    if (method !== null) result.method = method;
    if (status !== null) result.status = status;
    if (source !== null) result.source = source;
    if (type !== null) result.type = type;
    if (verification !== null) result.verification = verification;
    if (provenance !== null) result.provenance = provenance;
    if (search !== null) result.search = search;
    return result;
  }

  function renderRoute() {
    mountToken += 1; // 遷移ごとに世代を進め、進行中の stale な monitor load を無効化する
    const route = parseRoute(global.location.hash);
    if (!route) {
      registry.destroy();
      unavailable('URL の route または scan identifier が不正です。');
      return;
    }
    const module = registry.get(route.id);
    if (!module) {
      registry.destroy();
      unavailable('この画面は登録されていません。');
      return;
    }
    try {
      if (registry.getActiveId() === route.id) registry.destroy();
      registry.transition(route.id, route);
      // 履歴と監査ログへ scan 指定なしで来ても選択を引き継ぎ、再読み込みで戻せるよう URL に残す。
      const carried = !route.scanId && ['history', 'audit'].includes(route.id) && currentScanStatus && currentScanStatus.scan_id;
      if (carried && global.history) {
        global.history.replaceState(null, '', `${global.location.pathname}${global.location.search}#/${route.id}?scan=${encodeURIComponent(carried)}`);
      }
      const selected = route.scanId || carried || '';
      if (saved) saved.outdated = true; // 画面を移るたびに保存記録を取り直す。
      if (selected) {
        // 再読み込み直後でも接続状態と実行状態を追えるよう、配信元の Monitor を読み込んでおく。
        if (!monitor.getAttribute('src')) monitor.src = '/monitor';
        renderScanStatusBar(Object.assign({ scan_id: selected, status: 'snapshot', freshness: 'snapshot' }, (currentScanStatus && currentScanStatus.scan_id === selected) ? currentScanStatus : {}));
      } else if (route.id !== 'monitor') {
        renderScanStatusBar(null);
      }
      activateRoute(route.id);
      if (contextChat && typeof contextChat.syncActiveScan === 'function' && selected) {
        contextChat.syncActiveScan(selected);
      }
      if (workspace && typeof workspace.syncRoute === 'function') {
        workspace.syncRoute(route);
      }
      if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
        global.VulixContextHelp.attachContextHelp(document, { locale: document.documentElement.lang || 'ja' });
      }
    } catch (_) {
      unavailable('画面の初期化に失敗しました。');
    }
  }

  document.querySelectorAll('[data-route]').forEach((button) => {
    button.addEventListener('click', () => {
      const targetRoute = button.dataset.route;
      const activeScanId = getActiveScanId();
      if (activeScanId) {
        global.location.hash = `/${targetRoute}?scan=${encodeURIComponent(activeScanId)}`;
      } else {
        global.location.hash = `/${targetRoute}`;
      }
    });
  });
  const contextChat = (global.VulixContextChatModule && typeof global.VulixContextChatModule.createContextChatController === 'function')
    ? global.VulixContextChatModule.createContextChatController({ api, getActiveScanId })
    : null;
  if (contextChat) {
    global.VulixContextChat = contextChat;
  }
  workspace = (global.VulixWorkspaceModule && typeof global.VulixWorkspaceModule.createWorkspaceController === 'function')
    ? global.VulixWorkspaceModule.createWorkspaceController({ api, getActiveScanId, getContextChat: () => contextChat })
    : null;
  if (workspace) {
    global.VulixWorkspace = workspace;
  }

  const explorationLaunch = global.VulixExplorationLaunch
    ? global.VulixExplorationLaunch.createExplorationLaunchController({ api, getActiveScanId }) : null;
  const notifications = global.VulixAdvisorPanel
    ? global.VulixAdvisorPanel.createNotifications({ api, document,
      getAssessmentId: () => workspace ? workspace.getActiveAssessmentId() : 'default',
      open: () => contextChat && contextChat.open() }) : null;
  const logoutBtn = document.getElementById('appLogoutBtn');
  const logoutStatus = document.getElementById('appLogoutStatus');
  const authScope = api.createScope();
  let logoutInFlight = false;
  if (logoutBtn) {
    authScope.get('/api/auth-status').then((res) => {
      if (res && res.ok && res.data && res.data.auth_enabled === true) {
        logoutBtn.hidden = false;
      }
    }).catch(() => {});
    logoutBtn.addEventListener('click', async () => {
      if (logoutInFlight) return;
      const confirmed = (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.confirm === 'function')
        ? await global.VulixConfirmDialog.confirm({
          title: 'この端末からログアウトしますか？',
          body: 'この端末のログイン状態（セッション Cookie）を終了します。',
          note: '実行中の検査はサーバー側で継続します。',
          confirmLabel: 'ログアウト',
          cancelLabel: 'やめる',
          triggerEl: logoutBtn,
          fallbackFocusEl: logoutStatus,
        })
        : (typeof global.confirm === 'function'
          ? Boolean(global.confirm('この端末からログアウトしますか？\n実行中の検査はサーバー側で継続します。'))
          : false);
      if (!confirmed) return;
      logoutInFlight = true;
      logoutBtn.disabled = true;
      logoutBtn.textContent = 'ログアウト中…';
      if (logoutStatus) {
        logoutStatus.hidden = true;
        logoutStatus.textContent = '';
      }
      let redirected = false;
      try {
        const res = await authScope.post('/logout', {});
        if (res && res.isAborted && res.isAborted()) return;
        if (!res || !res.ok) {
          const rawReason = (res && res.data && typeof res.data.error === 'string' && res.data.error)
            || (res && res.errorMessage)
            || 'ログアウトに失敗しました。通信状態を確認して再試行してください。';
          const reason = (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function')
            ? global.VulixSummaryReader.redactErrorText(rawReason)
            : rawReason;
          if (logoutStatus) {
            logoutStatus.textContent = `ログアウト失敗: ${reason}`;
            logoutStatus.hidden = false;
          }
          return;
        }
        redirected = true;
        global.location.assign('/login');
      } catch (_) {
        if (logoutStatus) {
          logoutStatus.textContent = 'ログアウト失敗: サーバーと通信できませんでした。';
          logoutStatus.hidden = false;
        }
      } finally {
        logoutInFlight = false;
        logoutBtn.disabled = false;
        logoutBtn.textContent = 'ログアウト';
        if (!redirected) {
          const active = document.activeElement;
          if (!active || active === document.body) {
            logoutBtn.focus();
          }
        }
      }
    });
  }
  initializeNavGroups();
  if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
    global.VulixContextHelp.attachContextHelp(document, { locale: document.documentElement.lang || 'ja' });
  }
  global.addEventListener('hashchange', renderRoute);
  global.addEventListener('pagehide', () => {
    global.removeEventListener('hashchange', renderRoute);
    stopContextSubscription();
    authScope.cancelAll('App shell unloaded');
    if (global.VulixConfirmDialog && typeof global.VulixConfirmDialog.closeActive === 'function') {
      global.VulixConfirmDialog.closeActive();
    }
    if (explorationLaunch) explorationLaunch.destroy();
    if (notifications) notifications.destroy();
    registry.destroy();
    if (contextChat && typeof contextChat.destroy === 'function') contextChat.destroy();
    if (workspace && typeof workspace.destroy === 'function') workspace.destroy();
    if (activeScope) activeScope.cancelAll('App shell unloaded');
  }, { once: true });
  global.addEventListener('message', (event) => {
    if (event.origin === global.location.origin && event.source === monitor.contentWindow &&
        event.data && event.data.type === 'vulix:advisor-browser' && contextChat) {
      contextChat.syncActiveScope(workspace ? workspace.getActiveAssessmentId() : 'default', getActiveScanId());
      contextChat.attachPageUrl(typeof event.data.url === 'string' ? event.data.url.slice(0, 4096) : '');
      return;
    }
    if (event.origin !== global.location.origin) return;
    // Monitor 以外の画面を表示中でも、接続状態と最終受信時刻は追従する。
    if (event.source === monitor.contentWindow && event.data && event.data.type === 'vulix:scan-context') {
      const incoming = event.data.context;
      if (!incoming || typeof incoming.status !== 'string') return;
      const shownId = barView && barView.scanId;
      const wasLive = Boolean(shownId && liveContext && liveContext.scan_id === shownId);
      liveContext = incoming;
      updateStreamInfo(incoming);
      // Monitor は専用ハンドラが描く。他の画面は表示中の scan の配信だけを反映する。
      const follows = registry.getActiveId() !== 'monitor' && shownId;
      if (follows && incoming.scan_id === shownId) {
        renderScanStatusBar(incoming);
      } else if (follows && wasLive) {
        // 配信が別の scan へ移った。最後の状態を実行中として残さない。
        if (workspace && typeof workspace.recordLateResult === 'function' && incoming.scan_id) {
          workspace.recordLateResult({
            scan_id: incoming.scan_id,
            run_id: incoming.run_id || '',
            assessment_id: incoming.assessment_id || 'default',
            payload: incoming,
          });
        }
        currentScanStatus = null;
        renderScanStatusBar({ scan_id: shownId, status: 'snapshot', freshness: 'snapshot' });
      } else {
        if (workspace && typeof workspace.recordLateResult === 'function' && incoming.scan_id && shownId && incoming.scan_id !== shownId) {
          workspace.recordLateResult({
            scan_id: incoming.scan_id,
            run_id: incoming.run_id || '',
            assessment_id: incoming.assessment_id || 'default',
            payload: incoming,
          });
        }
        refreshStreamBadges();
      }
    }
    if (event.data && event.data.type === 'vulix:scan-counts') {
      updateNavCounts(event.data.counts || event.data);
    }
    if (event.source !== monitor.contentWindow || !event.data || event.data.type !== 'vulix:auth-required') return;
    if (explorationLaunch) explorationLaunch.destroy();
    if (notifications) notifications.destroy();
    registry.destroy();
    unavailable('認証セッションの再確認が必要です。ログイン後に /app を開き直してください。');
    const login = document.createElement('a');
    login.href = '/login';
    login.textContent = 'ログイン';
    message.append(' ／ ', login);
  });

  if (global.VulixAppShell) {
    global.VulixAppShell.renderScanStatus = renderScanStatusBar;
    global.VulixAppShell.getScanStatus = () => currentScanStatus;
    global.VulixAppShell.activateRoute = activateRoute;
    global.VulixAppShell.updateNavCounts = updateNavCounts;
    global.VulixAppShell.updateNavCount = updateNavCount;
    global.VulixAppShell.getActiveScanId = getActiveScanId;
    global.VulixAppShell.ROUTE_GROUP_MAP = ROUTE_GROUP_MAP;
  }
  global.VulixAppEntry = {
    renderScanStatusBar,
    getScanStatus: () => currentScanStatus,
    redactDisplayUrl,
    redactTargetDisplayUrl,
    activateRoute,
    updateNavCounts,
    updateNavCount,
    getActiveScanId,
    ROUTE_GROUP_MAP,
  };

  // 鮮度は時間経過だけでも変わる。
  const freshnessTimer = global.setInterval(refreshStreamBadges, 2000);
  global.addEventListener('pagehide', () => global.clearInterval(freshnessTimer), { once: true });

  if (!global.location.hash) global.history.replaceState(null, '', `${global.location.pathname}${global.location.search}#/portal`);
  renderRoute();
})(window);
