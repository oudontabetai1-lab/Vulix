/* Pure navigation contracts shared by the /app shell and browser-independent tests. */
(function (global) {
  'use strict';

  const ROUTE_GROUP_MAP = Object.freeze({
    portal: Object.freeze({ group: 'overview', label: '概要', view: 'ポータル' }),
    history: Object.freeze({ group: 'overview', label: '概要', view: 'スキャン履歴' }),
    setup: Object.freeze({ group: 'scan', label: 'スキャン実行', view: 'Scan Setup' }),
    monitor: Object.freeze({ group: 'scan', label: 'スキャン実行', view: 'Monitor' }),
    findings: Object.freeze({ group: 'investigation', label: '結果・調査', view: 'Findings' }),
    crawl: Object.freeze({ group: 'investigation', label: '結果・調査', view: 'Crawl' }),
    traffic: Object.freeze({ group: 'investigation', label: '結果・調査', view: 'Traffic' }),
    audit: Object.freeze({ group: 'operations', label: '運用・設定', view: '監査ログ' }),
    'agent-skills': Object.freeze({ group: 'operations', label: '運用・設定', view: 'Agent Skills' }),
    settings: Object.freeze({ group: 'operations', label: '運用・設定', view: 'Settings' }),
  });

  function safeScanId(value) {
    const text = typeof value === 'string' ? value : '';
    return /^[A-Za-z0-9._-]+$/.test(text) ? text : '';
  }

  function breadcrumb(routeId, scanId) {
    const info = ROUTE_GROUP_MAP[routeId] || ROUTE_GROUP_MAP.portal;
    const id = safeScanId(scanId);
    return { group: info.label, view: info.view, scanId: id };
  }

  function nextNavIndex(index, length, key) {
    if (!Number.isInteger(index) || !Number.isInteger(length) || length < 1) return -1;
    const step = key === 'ArrowUp' ? -1 : key === 'ArrowDown' ? 1 : 0;
    if (!step) return index;
    return (index + step + length) % length;
  }

  function expandedState(expanded, hasWarning) {
    return Boolean(hasWarning) || Boolean(expanded);
  }

  const model = Object.freeze({ ROUTE_GROUP_MAP, safeScanId, breadcrumb, nextNavIndex, expandedState });
  global.VulixNavigationModel = model;
  if (typeof module !== 'undefined' && module.exports) module.exports = model;
})(typeof window !== 'undefined' ? window : globalThis);
