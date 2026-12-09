/* Shared workspace layout, deep-link, and Crawl cross-link primitives. */
(function (global) {
  'use strict';

  const PANE_NAMES = Object.freeze(['browser', 'inspector', 'logs']);
  // Monitor の左/中央/右 = Event Log / Scan Workspace(ブラウザ) / Findings(詳細)。
  const PANE_ALIASES = Object.freeze({
    browser: 'browser',
    inspector: 'inspector',
    logs: 'logs',
    left: 'logs',
    center: 'browser',
    right: 'inspector',
  });
  const VIEWS = new Set(['portal', 'setup', 'monitor', 'findings', 'crawl', 'traffic', 'agent-skills', 'settings', 'audit']);
  const ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;
  const STORAGE_KEYS = new Set(['preset', 'ratios', 'collapsed', 'maximized', 'filters', 'activeTab']);
  const DEFAULT_RATIOS = Object.freeze({ browser: 56, inspector: 22, logs: 22 });
  const PRESETS = Object.freeze({
    standard: Object.freeze({ browser: 56, inspector: 22, logs: 22 }),
    browser_focus: Object.freeze({ browser: 66, inspector: 22, logs: 12 }),
    log_focus: Object.freeze({ browser: 42, inspector: 18, logs: 40 }),
  });
  // プリセットが畳むペイン（ブラウザ重視は Event Log、ログ重視は Findings を畳む）。
  const PRESET_COLLAPSED = Object.freeze({
    standard: Object.freeze([]),
    browser_focus: Object.freeze(['logs']),
    log_focus: Object.freeze(['inspector']),
  });
  const RATIO_BOUNDS = Object.freeze({
    browser: Object.freeze({ min: 16, max: 70 }),
    inspector: Object.freeze({ min: 16, max: 68 }),
    logs: Object.freeze({ min: 12, max: 60 }),
  });

  function isPlainObject(value) {
    return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
  }

  function finiteNumber(value) {
    return typeof value === 'number' && Number.isFinite(value) && !Number.isNaN(value);
  }

  // 自身のキーだけを見る（保存値や URL の __proto__・constructor 等で prototype を引かない）。
  function canonicalPane(pane) {
    return typeof pane === 'string' && Object.prototype.hasOwnProperty.call(PANE_ALIASES, pane) ? PANE_ALIASES[pane] : null;
  }

  function normalizeRatios(input) {
    const source = isPlainObject(input) ? input : DEFAULT_RATIOS;
    const values = {};
    for (const pane of PANE_NAMES) {
      const raw = source[pane];
      values[pane] = finiteNumber(raw) && raw >= 0 ? raw : DEFAULT_RATIOS[pane];
    }
    const total = PANE_NAMES.reduce((sum, pane) => sum + values[pane], 0);
    if (!finiteNumber(total) || total <= 0) return { ...DEFAULT_RATIOS };
    const normalized = {};
    for (const pane of PANE_NAMES) normalized[pane] = (values[pane] / total) * 100;
    return clampRatios(normalized);
  }

  function clampRatios(input) {
    const values = {};
    for (const pane of PANE_NAMES) {
      const bounds = RATIO_BOUNDS[pane];
      const raw = input && input[pane];
      values[pane] = finiteNumber(raw) ? Math.min(bounds.max, Math.max(bounds.min, raw)) : DEFAULT_RATIOS[pane];
    }
    // Bounded water-filling: distribute the remaining difference over panes that can still move.
    for (let i = 0; i < 12; i += 1) {
      const diff = 100 - PANE_NAMES.reduce((sum, pane) => sum + values[pane], 0);
      if (Math.abs(diff) < 1e-9) break;
      const movable = PANE_NAMES.filter((pane) => (diff > 0 ? values[pane] < RATIO_BOUNDS[pane].max - 1e-12 : values[pane] > RATIO_BOUNDS[pane].min + 1e-12));
      if (!movable.length) break;
      const share = diff / movable.length;
      for (const pane of movable) {
        const bounds = RATIO_BOUNDS[pane];
        values[pane] = Math.min(bounds.max, Math.max(bounds.min, values[pane] + share));
      }
    }
    return values;
  }

  const SAFE_FILTER_KEYS = new Set(['severity', 'checkType', 'verification', 'provenance', 'mode', 'kind', 'method', 'status', 'source', 'type', 'search']);
  const SECRET_PATTERN = /token|auth|cookie|password|secret|api_?key|scanstate|confirmed|verified|executed/i;

  function sanitizeFilters(input) {
    const out = Object.create(null);
    if (!isPlainObject(input)) return out;
    for (const key of Object.keys(input)) {
      if (!SAFE_FILTER_KEYS.has(key) || SECRET_PATTERN.test(key)) continue;
      const value = input[key];
      if (typeof value === 'string' && value.length <= 512) out[key] = value;
      else if (typeof value === 'boolean' || finiteNumber(value)) out[key] = value;
    }
    return out;
  }

  function cleanPreferences(value) {
    if (!isPlainObject(value)) return {};
    const result = {};
    if (value.preset === 'custom' || (typeof value.preset === 'string' && Object.prototype.hasOwnProperty.call(PRESETS, value.preset))) {
      result.preset = value.preset;
    }
    if (isPlainObject(value.ratios)) result.ratios = normalizeRatios(value.ratios);
    if (isPlainObject(value.collapsed)) {
      result.collapsed = {};
      for (const pane of PANE_NAMES) result.collapsed[pane] = value.collapsed[pane] === true;
      if (PANE_NAMES.every((pane) => result.collapsed[pane])) result.collapsed.browser = false;
    }
    const max = canonicalPane(value.maximized);
    if (max) result.maximized = max;
    if (isPlainObject(value.filters)) result.filters = sanitizeFilters(value.filters);
    if (typeof value.activeTab === 'string' && value.activeTab.length <= 64) result.activeTab = value.activeTab;
    return result;
  }

  function defaultLayout() {
    return {
      preset: 'standard',
      ratios: { ...DEFAULT_RATIOS },
      collapsed: { browser: false, inspector: false, logs: false },
      maximized: null,
      filters: {},
      activeTab: '',
    };
  }

  function safeLayout(value) {
    const clean = cleanPreferences(value);
    const base = defaultLayout();
    return {
      preset: clean.preset || base.preset,
      ratios: normalizeRatios(clean.ratios || PRESETS[clean.preset || base.preset]),
      collapsed: { ...base.collapsed, ...(clean.collapsed || {}) },
      maximized: clean.maximized || null,
      filters: { ...(clean.filters || {}) },
      activeTab: clean.activeTab || '',
    };
  }

  function saveLayoutPreference(storage, value, key = 'vulix:workspace-layout:v1') {
    try {
      if (!storage || typeof storage.setItem !== 'function') return false;
      storage.setItem(key, JSON.stringify(cleanPreferences(value)));
      return true;
    } catch (_) {
      return false;
    }
  }

  function loadLayoutPreference(storage, key = 'vulix:workspace-layout:v1') {
    try {
      if (!storage || typeof storage.getItem !== 'function') return defaultLayout();
      const raw = storage.getItem(key);
      if (typeof raw !== 'string' || !raw.trim()) return defaultLayout();
      return safeLayout(JSON.parse(raw));
    } catch (_) {
      return defaultLayout();
    }
  }

  function applyPreset(name, current) {
    if (!Object.prototype.hasOwnProperty.call(PRESETS, name)) return safeLayout(current);
    const next = safeLayout(current);
    next.preset = name;
    next.ratios = normalizeRatios(PRESETS[name]);
    next.collapsed = { browser: false, inspector: false, logs: false };
    for (const pane of PRESET_COLLAPSED[name]) next.collapsed[pane] = true;
    next.maximized = null;
    return next;
  }

  function resizeRatios(current, pane, value) {
    const target = canonicalPane(pane);
    const next = safeLayout(current);
    if (!target || !finiteNumber(value) || value < 0) return next;
    const bounds = RATIO_BOUNDS[target];
    const desired = Math.min(bounds.max, Math.max(bounds.min, value));
    // 端のペインは中央(browser)との境界を動かすので、差分は browser だけが吸収する。
    const others = target === 'browser' ? PANE_NAMES.filter((name) => name !== target) : ['browser'];
    const fixed = PANE_NAMES.filter((name) => name !== target && !others.includes(name))
      .reduce((sum, name) => sum + next.ratios[name], 0);
    const available = 100 - desired - fixed;
    const otherTotal = others.reduce((sum, name) => sum + next.ratios[name], 0);
    next.ratios[target] = desired;
    if (!finiteNumber(otherTotal) || otherTotal <= 0) {
      next.ratios = normalizeRatios({ ...next.ratios, [target]: desired });
    } else {
      for (const name of others) next.ratios[name] = (next.ratios[name] / otherTotal) * available;
      next.ratios = clampRatios(next.ratios);
    }
    next.preset = 'custom';
    return next;
  }

  function toggleCollapsed(current, pane) {
    const target = canonicalPane(pane);
    const next = safeLayout(current);
    if (!target) return next;
    const currentlyCollapsed = next.collapsed[target];
    if (!currentlyCollapsed && PANE_NAMES.every((name) => name === target || next.collapsed[name])) return next;
    next.collapsed[target] = !currentlyCollapsed;
    if (next.collapsed[target] && next.maximized === target) next.maximized = null;
    next.preset = 'custom';
    return next;
  }

  function toggleMaximized(current, pane) {
    const target = canonicalPane(pane);
    const next = safeLayout(current);
    if (!target) return next;
    next.maximized = next.maximized === target ? null : target;
    if (next.maximized) next.collapsed[target] = false;
    next.preset = 'custom';
    return next;
  }

  const LEGACY_MONITOR_KEY = 'vulix:monitor-layout:v1';
  const LEGACY_PRESETS = Object.freeze({ standard: 'standard', 'browser-focused': 'browser_focus', 'log-focused': 'log_focus' });

  // 旧 Monitor 形式（px 幅・left/center/right）を共通形式へ変換する。壊れた値は既定へ。
  function migrateLegacyMonitorLayout(raw, containerWidth = 1280) {
    let old = null;
    try { old = typeof raw === 'string' ? JSON.parse(raw) : null; } catch (_) { old = null; }
    if (!isPlainObject(old) || old.version !== 1) return defaultLayout();
    if (typeof old.preset === 'string' && Object.prototype.hasOwnProperty.call(LEGACY_PRESETS, old.preset)) {
      return applyPreset(LEGACY_PRESETS[old.preset], defaultLayout());
    }
    const width = finiteNumber(containerWidth) && containerWidth > 0 ? containerWidth : 1280;
    const pct = (px, fallback) => (finiteNumber(px) && px > 0 ? (px / width) * 100 : fallback);
    const logs = pct(old.leftWidth, DEFAULT_RATIOS.logs);
    const inspector = pct(old.rightWidth, DEFAULT_RATIOS.inspector);
    const collapsed = {};
    const max = isPlainObject(old.collapsed) ? old.collapsed : {};
    for (const side of ['left', 'center', 'right']) collapsed[PANE_ALIASES[side]] = max[side] === true;
    return safeLayout({
      preset: 'custom',
      ratios: { logs, inspector, browser: Math.max(0, 100 - logs - inspector) },
      collapsed,
      maximized: canonicalPane(old.maximized),
    });
  }

  function initialLayout(storage, storageKey, legacyKey, legacyWidth) {
    if (legacyKey && storage) {
      try {
        const legacy = storage.getItem(legacyKey);
        if (legacy != null) {
          // 旧キーは 1 回だけ読む。新キーが既にあればそちらを優先して旧キーを捨てる。
          if (storage.getItem(storageKey) == null) {
            saveLayoutPreference(storage, migrateLegacyMonitorLayout(legacy, legacyWidth), storageKey);
          }
          if (typeof storage.removeItem === 'function') storage.removeItem(legacyKey);
        }
      } catch (_) { /* storage 不可でも既定で続行 */ }
    }
    return loadLayoutPreference(storage, storageKey);
  }

  function createMonitorLayoutController(options = {}) {
    const storage = options.storage || null;
    const storageKey = options.storageKey || 'vulix:workspace-layout:v1';
    let state = initialLayout(storage, storageKey, options.legacyKey, options.legacyWidth);
    const listeners = new Set();
    const notify = () => listeners.forEach((listener) => listener(getState()));
    const setState = (next) => {
      state = safeLayout(next);
      saveLayoutPreference(storage, state, storageKey);
      notify();
      return getState();
    };
    const getState = () => ({
      preset: state.preset,
      ratios: { ...state.ratios },
      collapsed: { ...state.collapsed },
      maximized: state.maximized,
      filters: { ...sanitizeFilters(state.filters) },
      activeTab: state.activeTab,
    });
    return {
      getState,
      subscribe(listener) {
        if (typeof listener !== 'function') return () => {};
        listeners.add(listener);
        return () => listeners.delete(listener);
      },
      applyPreset(name) { return setState(applyPreset(name, state)); },
      resize(pane, value) { return setState(resizeRatios(state, pane, value)); },
      toggleCollapse(pane) { return setState(toggleCollapsed(state, pane)); },
      toggleMaximize(pane) { return setState(toggleMaximized(state, pane)); },
      keyboardResize(pane, key, step = 4) {
        const target = canonicalPane(pane);
        if (!target) return getState();
        const current = state.ratios[target];
        const bounds = RATIO_BOUNDS[target];
        let value = current;
        if (key === 'ArrowLeft') value -= finiteNumber(step) && step > 0 ? step : 4;
        if (key === 'ArrowRight') value += finiteNumber(step) && step > 0 ? step : 4;
        if (key === 'Home') value = bounds.min;
        if (key === 'End') value = bounds.max;
        return setState(resizeRatios(state, target, value));
      },
      setPreference(key, value) {
        if (!STORAGE_KEYS.has(key)) return getState();
        return setState({ ...state, [key]: value });
      },
    };
  }

  function validId(value) {
    if (typeof value !== 'string' || !ID_PATTERN.test(value) || value.includes('..') || /[\s\x00-\x1f\x7f]/.test(value)) return false;
    return !/^(?:javascript|data|vbscript):/i.test(value);
  }

  const CANONICAL_KEYS = Object.freeze({
    scan: 'scanId', node: 'nodeId', finding: 'findingId', entry: 'trafficId', action: 'actionId',
    scanId: 'scanId', nodeId: 'nodeId', findingId: 'findingId', trafficId: 'trafficId', actionId: 'actionId',
  });
  const QUERY_ORDER = Object.freeze([['scanId', 'scan'], ['nodeId', 'node'], ['findingId', 'finding'], ['trafficId', 'entry'], ['actionId', 'action']]);
  const VIEW_ONLY = Object.freeze({ nodeId: 'crawl', actionId: 'crawl', findingId: 'findings', trafficId: 'traffic' });

  function validScanId(value) {
    return validId(value) && /^[A-Za-z0-9._-]+$/.test(value);
  }

  function contextAllowed(view, field, value) {
    if (field === 'scanId') return validScanId(value);
    if (VIEW_ONLY[field] && VIEW_ONLY[field] !== view) return false;
    return validId(value);
  }

  function buildWorkspaceDeepLink(input = {}) {
    const view = typeof input.view === 'string' ? input.view : '';
    if (!VIEWS.has(view)) return '';
    const params = new URLSearchParams();
    for (const [field, key] of QUERY_ORDER) {
      if (input[field] == null || input[field] === '') continue;
      const value = String(input[field]);
      if (!contextAllowed(view, field, value)) return '';
      params.set(key, value);
    }
    const query = params.toString();
    return `#/${view}${query ? `?${query}` : ''}`;
  }

  function parseWorkspaceDeepLink(value) {
    if (typeof value !== 'string' || value.length > 4096) return null;
    const raw = value.startsWith('#') ? value.slice(1) : value;
    const parts = raw.split('?');
    if (parts.length > 2) return null;
    const view = (parts[0] || '').replace(/^\/+/, '');
    if (!VIEWS.has(view)) return null;
    const params = new URLSearchParams(parts[1] || '');
    const result = { view };
    for (const key of params.keys()) {
      const field = Object.prototype.hasOwnProperty.call(CANONICAL_KEYS, key) ? CANONICAL_KEYS[key] : null;
      if (!field || params.getAll(key).length > 1 || result[field] !== undefined) return null;
      const item = params.get(key);
      if (!contextAllowed(view, field, item)) return null;
      result[field] = item;
    }
    return result;
  }

  function restoreWorkspaceHistory(locationLike, replace = false) {
    const source = locationLike && typeof locationLike.hash === 'string' ? locationLike.hash : '';
    const parsed = parseWorkspaceDeepLink(source);
    if (!parsed) return null;
    return { ...parsed, restored: true, replace };
  }

  function renderCrawlNodeCrossLinks(container, node, options = {}) {
    if (!container || typeof container.appendChild !== 'function') return null;
    while (container.firstChild) container.removeChild(container.firstChild);
    const data = isPlainObject(node) ? node : {};
    const doc = container.ownerDocument || global.document;
    if (!doc) return null;
    const addText = (tag, text, className) => {
      const element = doc.createElement(tag);
      if (className) element.className = className;
      element.textContent = text == null ? '' : String(text);
      container.appendChild(element);
      return element;
    };
    addText('h3', data.url || data.id || 'Crawl node', 'crawl-cross-links-title');
    addText('p', data.url || 'URL unavailable', 'crawl-cross-links-url');
    const sections = [
      ['Inputs', Array.isArray(data.inputs) ? data.inputs : null],
      ['Actions', Array.isArray(data.actions) ? data.actions : null],
      ['Findings', Array.isArray(data.findings) ? data.findings : null],
      ['Traffic', Array.isArray(data.traffic) ? data.traffic : null],
    ];
    for (const [label, entries] of sections) {
      addText('h4', label, 'crawl-cross-links-heading');
      if (!entries) {
        addText('p', `${label} unavailable: data not loaded`, 'crawl-cross-links-empty');
        continue;
      }
      if (!entries.length) {
        addText('p', `No ${label.toLowerCase()} available`, 'crawl-cross-links-empty');
        continue;
      }
      const list = doc.createElement('ul');
      list.className = 'crawl-cross-links-list';
      for (const entry of entries) {
        const item = doc.createElement('li');
        item.className = 'crawl-cross-link-item';
        const text = entry && (entry.label || entry.name || entry.url || entry.id || entry.action || entry.payload);
        const span = doc.createElement('span');
        span.textContent = text == null ? '(unnamed)' : String(text);
        item.appendChild(span);
        const type = label.toLowerCase();
        let targetView = null;
        let href = '';
        if (type === 'findings') {
          targetView = 'findings';
          const id = entry && (entry.findingId || entry.id);
          if (validId(String(id || ''))) href = buildWorkspaceDeepLink({ view: 'findings', scanId: options.scanId, findingId: String(id) });
        } else if (type === 'traffic') {
          targetView = 'traffic';
          const id = entry && (entry.trafficId || entry.entryId || entry.id);
          if (validId(String(id || ''))) href = buildWorkspaceDeepLink({ view: 'traffic', scanId: options.scanId, trafficId: String(id) });
        } else if (type === 'actions') {
          targetView = 'crawl';
          const id = entry && (entry.actionId || entry.id);
          const nodeId = options.nodeId || data.id;
          if (validId(String(id || '')) && validId(String(nodeId || ''))) {
            href = buildWorkspaceDeepLink({ view: 'crawl', scanId: options.scanId, nodeId: String(nodeId), actionId: String(id) });
          }
        }
        const link = doc.createElement('a');
        link.className = 'crawl-cross-link';
        link.textContent = href ? `Open ${targetView}` : 'Unavailable';
        if (href) {
          link.href = href;
        } else {
          link.setAttribute('aria-disabled', 'true');
          link.classList.add('is-disabled');
          link.title = 'Related data or capability is unavailable';
        }
        item.appendChild(link);
        list.appendChild(item);
      }
      container.appendChild(list);
    }
    return container;
  }

  const exported = {
    PANE_NAMES,
    PRESETS,
    PRESET_COLLAPSED,
    RATIO_BOUNDS,
    LEGACY_MONITOR_KEY,
    canonicalPane,
    migrateLegacyMonitorLayout,
    defaultLayout,
    normalizeRatios,
    clampRatios,
    saveLayoutPreference,
    loadLayoutPreference,
    createMonitorLayoutController,
    buildWorkspaceDeepLink,
    parseWorkspaceDeepLink,
    restoreWorkspaceHistory,
    renderCrawlNodeCrossLinks,
    validId,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
  if (global) global.VulixWorkspaceLayout = exported;
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
