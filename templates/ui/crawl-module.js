/**
 * crawl-module.js — Independent Crawl screen module for Vulix /app shell
 *
 * Provides a read-only, reload-safe, scan-selected crawl graph viewer using
 * native SVG (no graphing library) with zoom, search, list, and explorer views.
 *
 * INVARIANTS:
 * - Read-only snapshot projection from API (/api/v1/scan/crawl-graph or /api/v1/scans/{id}/crawl-graph).
 * - Completeness (complete/partial/unknown) is displayed prominently; partial/unknown is never presented as complete.
 * - Missing node references (actions, inputs, findings) are shown as unavailable, never invented.
 * - Links to findings use plain text IDs (or /app findings deep link if present).
 * - All strings rendered via textContent; URLs displayed as returned (already redacted by API).
 * - Legacy sitemap view in / dashboard remains untouched.
 */
(function (global) {
  'use strict';

  const SCHEMA_VERSION = '1.0.0';
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const SENSITIVE_KEY_REGEX = /(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|cookie|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])|(?:^|[._-])(?:auth|authentication|authorization|session|otp|ticket)$)/i;

  function safeDecodePercent(raw) {
    try { return decodeURIComponent(raw); } catch (_) {}
    return String(raw).replace(/%[0-9a-f]{2}/gi, function (hex) {
      const code = parseInt(hex.slice(1), 16);
      return code < 0x80 ? String.fromCharCode(code) : '\uFFFD';
    });
  }

  function redactAuthorityUserinfo(url) {
    if (!url || !url.includes('@')) return url;
    const authStartRe = /\bhttps?:\/\/|(?:^|(?<=[?&#;=,\s]))\/\//gi;
    const endRootRe = /[/?#\s]/g;
    const endEmbProtoRelRe = /[/?#\s]|[&;](?=[^&;=/?#@\s]+=)/g;
    let out = '';
    let pos = 0;
    const n = url.length;
    while (pos < n) {
      authStartRe.lastIndex = pos;
      const m = authStartRe.exec(url);
      if (!m) {
        out += url.slice(pos);
        break;
      }
      const prefixEnd = m.index + m[0].length;
      const matchedLower = m[0].toLowerCase();
      const isProtoRelEmbedded = m.index > 1 && !matchedLower.endsWith('http://') && !matchedLower.endsWith('https://');
      const endRe = isProtoRelEmbedded ? endEmbProtoRelRe : endRootRe;
      endRe.lastIndex = prefixEnd;
      const endM = endRe.exec(url);
      let authEnd = endM ? endM.index : n;
      let authority = url.slice(prefixEnd, authEnd);
      if (url.slice(authEnd, authEnd + 2) === '//') {
        const tm = /\bhttps?:$/i.exec(authority);
        if (tm) {
          authEnd = prefixEnd + tm.index;
          authority = authority.slice(0, tm.index);
        }
      }
      const at = authority.lastIndexOf('@');
      if (at > 0) {
        out += url.slice(pos, prefixEnd) + '<redacted>@' + authority.slice(at + 1);
      } else {
        out += url.slice(pos, authEnd);
      }
      pos = authEnd;
    }
    return out;
  }

  // userinfo らしい形が残るか、先頭の authority を安全に解釈できないか（サーバー側と同じ規則）。
  function mayKeepUserinfo(original, redacted) {
    if (!original.includes('@')) return false;
    const leadRe = /^(?:(?:https?|ftp|wss?):[/\\]*|[/\\]{2,}|[a-z][a-z0-9+.\-]*:\/\/(?![/\\]))([^/\\?#]*)/i;
    let lead = leadRe.exec(redacted.trim());
    if (lead) {
      const userinfo = lead[1].slice(0, Math.max(lead[1].lastIndexOf('@'), 0));
      if (userinfo !== '' && userinfo !== '<redacted>') return true;
    }
    // ホストは伏せる前の形で調べる（userinfo の伏せ処理が壊れた部分を飲み込むことがある）。
    lead = leadRe.exec(original.trim());
    if (lead) {
      const host = lead[1].slice(lead[1].lastIndexOf('@') + 1).split('<redacted>').join('x');
      if (!/^(?:\[[0-9A-Za-z:.%]+\]|[^\s\x00-\x1f\x7f<>\[\]^|:]+)(?::[0-9]*)?$/.test(host)) return true;
      // ホストに書けない文字の percent 表記（空白・区切り等）。
      if (/%(?:[01][0-9a-f]|2[035f]|3[acef]|40|5[b-e]|7[cf])/i.test(host)) return true;
    }
    // file:/// や webpack:/// は userinfo ではない。http(s)・ftp・ws は余分なスラッシュを読み飛ばすので隠す。
    return /(?:(?:^|(?<=[?&#;=,\s]))[/\\]{2,}|(?<=:)[/\\]{2}(?![/\\])|(?<=(?:https?|ftp|wss?):)[/\\]{3,})(?!<redacted>@)[^/\\?#\s&;]+@/i.test(redacted);
  }

  function redactLinkUrl(raw) {
    const str = String(raw || '').trim();
    if (!str) return '';
    const url = redactAuthorityUserinfo(str);
    const cut = url.search(/[?#]/);
    let before = cut === -1 ? url : url.slice(0, cut);
    let tail = cut === -1 ? '' : url.slice(cut);
    const isSensitiveKey = function (k) {
      if (SENSITIVE_KEY_REGEX.test(k)) return true;
      const decoded = safeDecodePercent(k);
      return decoded !== k && SENSITIVE_KEY_REGEX.test(decoded);
    };
    if (before.includes(';') || before.includes('&')) {
      before = before.replace(/([;&])([^;&=/?#\s]+)=([^;&/\s]*)/g, function (match, sep, k) {
        return isSensitiveKey(k) ? sep + k + '=<redacted>' : match;
      });
    }
    if (tail) {
      tail = tail.replace(/([?&#;])([^&=?#;\s]+)=([^&#;\s]*)/g, function (match, sep, k) {
        return isSensitiveKey(k) ? sep + k + '=<redacted>' : match;
      });
    }
    const result = before + tail;
    return mayKeepUserinfo(str, result) ? '[redacted-url]' : result;
  }

  // サーバー側 _redact_graph_text_or_url と同じ規則で、URL の形をしたラベルだけ redactLinkUrl を通す。
  // //TODO: ask bob@x や Login?session=1 などの通常ラベルは過剰に伏せない。
  const NODE_LABEL_URL_RE = /^(?:(?:https?|ftp|wss?):[/\\]+|(?:https?|ftp|wss?):[^\s/\\?#]+@|[/\\]{2,}[^\s/\\?#]+@)/i;

  function redactNodeLabel(raw) {
    const str = String(raw == null ? '' : raw);
    const trimmed = str.trim();
    if (!trimmed) return '';
    if (NODE_LABEL_URL_RE.test(trimmed)) return redactLinkUrl(str);
    if (str.includes('@') && (str.includes('://') || /[?&#;=,\s]\/\//.test(str))) {
      return redactLinkUrl(str);
    }
    return str;
  }

  const SOURCE_LABELS = { http_crawler: 'HTTP Crawler', browser_crawler: '決定論的 Browser Crawler',
    llm_browser_agent: 'LLM Browser Agent', manual_observation: '手動観測', unknown: '発見元不明' };

  function acceptGraphResponse(request, latest, scan, selectedScan, revision, previousRevision) {
    return request === latest && scan === selectedScan &&
      !(Number.isFinite(revision) && Number.isFinite(previousRevision) && revision < previousRevision);
  }

  function projectGraphLayer(dual, layer, filters = {}) {
    const knowledge = dual.knowledge_view || {};
    const tasks = dual.task_view || {};
    const raw = layer === 'tasks' ? tasks.work_items || [] : knowledge.entities || [];
    const nodes = raw.map((item) => {
      const meta = item.metadata || {};
      const sources = (meta.exploration_methods || [meta.exploration_method || meta.source || item.method || 'unknown'])
        .map(s => s === 'manual_browser' ? 'manual_observation' : s);
      return Object.assign({}, item, { id: item.id || item.work_id, kind: item.kind || 'work_item',
        label: item.label || item.title, url: item.url || item.target || '', actor: item.actor || item.worker || 'unknown',
        sources, actors: meta.actors || [item.actor || item.worker || 'unknown'], execution: item.status || meta.exploration_status || 'unknown',
        reason: item.replan_reason || meta.exploration_error || '',
        original: item, projectionLayer: layer });
    }).filter((node) => Object.entries(filters).every(([key, value]) => !value || value === 'all' ||
      (key === 'source' ? node.sources.includes(value)
        : key === 'actor' ? node.actors.join(' ').toLowerCase().includes(value.toLowerCase())
          : String(node[key] || '') === value)));
    const edges = layer === 'tasks' ? tasks.dependencies || [] : knowledge.edges || [];
    return { nodes, edges };
  }

  const KIND_LABELS = {
    page: 'ページ',
    form: 'フォーム',
    param: 'パラメータ',
    unknown: '不明',
  };

  const KIND_CLASSES = {
    page: 'crawl-kind-page',
    form: 'crawl-kind-form',
    param: 'crawl-kind-param',
    unknown: 'crawl-kind-unknown',
  };

  const REASON_LABELS = {
    scan_in_progress: 'スキャン実行中（クロール未完了）',
    scan_aborted: 'スキャン中断',
    scan_error: 'スキャンエラー',
    scan_gaps_present: '未検査ギャップあり（到達不能/除外URL）',
    unscannable_urls_present: '検査不能URLあり',
    truncation_detected: '巡回上限到達による切り詰めあり',
    empty_scan: '巡回ノードなし（空スキャン）',
    scan_idle: 'スキャン未実行',
    scan_completed: 'スキャン完了',
    status_unknown: '状態不明',
  };

  /**
   * Format completeness status and human-readable reasons.
   * Guarantees: partial or unknown is never presented as complete.
   *
   * @param {string} rawCompleteness
   * @param {Array<string>} [rawReasons]
   * @returns {{ completeness: string, isComplete: boolean, badgeText: string, badgeClass: string, reasons: Array<string>, summaryText: string }}
   */
  function formatCompleteness(rawCompleteness, rawReasons) {
    const norm = String(rawCompleteness || '').trim().toLowerCase();
    const isComplete = norm === 'complete';
    const isPartial = norm === 'partial';

    const reasonsList = Array.isArray(rawReasons)
      ? rawReasons.map((r) => String(r || '').trim()).filter((r) => r.length > 0)
      : [];

    const translatedReasons = reasonsList.map((r) => REASON_LABELS[r] || r);

    if (isComplete) {
      return {
        completeness: 'complete',
        isComplete: true,
        badgeText: '完全 (Complete)',
        badgeClass: 'crawl-badge-complete',
        reasons: translatedReasons.length > 0 ? translatedReasons : ['すべての巡回が完了しています'],
        summaryText: 'すべての巡回が完了し、欠落や切り詰めはありません。',
      };
    }

    if (isPartial) {
      return {
        completeness: 'partial',
        isComplete: false,
        badgeText: '一部のみ (Partial)',
        badgeClass: 'crawl-badge-partial',
        reasons: translatedReasons.length > 0 ? translatedReasons : ['巡回が一部のみ完了しています'],
        summaryText: 'スキャンの進行、中断、切り詰め、または未検査ギャップにより、クロール結果は完全ではありません。',
      };
    }

    return {
      completeness: 'unknown',
      isComplete: false,
      badgeText: '未確定 (Unknown)',
      badgeClass: 'crawl-badge-unknown',
      reasons: translatedReasons.length > 0 ? translatedReasons : ['完全性を判定できません'],
      summaryText: 'スキャンが未開始、空、またはステータス不明のため、完全性は判定されていません。',
    };
  }

  /**
   * Finding の証跡表示を viewer registry に照会する（純粋）。
   * 種別は EvidenceViewerRegistry.evidenceKind、専用/汎用は VulixFeatureViewerRegistry.resolveViewer が決める。
   * どちらかが無い・manifest 未取得なら「専用表示なし（汎用表示）」と理由を返す。
   * @returns {{ kind: string, generic: boolean, text: string }}
   */
  function describeFindingViewer(finding, viewerState) {
    const evidenceReg = global.EvidenceViewerRegistry;
    const featureReg = global.VulixFeatureViewerRegistry;
    const kind = evidenceReg && typeof evidenceReg.evidenceKind === 'function'
      ? evidenceReg.evidenceKind(finding || {}) : 'fallback';
    const resolution = featureReg && typeof featureReg.resolveViewer === 'function'
      ? featureReg.resolveViewer(viewerState, 'evidence', kind)
      : { dedicated: false, label: 'viewer 定義を取得できません' };
    if (resolution.dedicated) return { kind: kind, generic: false, text: `証跡表示: ${kind.toUpperCase()}` };
    return { kind: kind, generic: true, text: `証跡表示: 専用表示なし（汎用表示）— ${resolution.label || resolution.reason || ''}` };
  }

  /**
   * Format finding count and availability for a crawl node.
   * Invariant: unknown / not loaded is never presented as 0.
   *
   * @param {Object} rawNode
   * @returns {{ loaded: boolean, count: number|null, text: string, isUnknown: boolean }}
   */
  function formatNodeFindingCount(rawNode) {
    if (!rawNode || typeof rawNode !== 'object') {
      return { loaded: false, count: null, text: '件数不明 (unknown)', isUnknown: true };
    }
    if (rawNode.findings_available === false || rawNode.findingsLoaded === false) {
      return { loaded: false, count: null, text: '件数不明 (unknown)', isUnknown: true };
    }
    if (Array.isArray(rawNode.findings)) {
      const len = rawNode.findings.length;
      return {
        loaded: true,
        count: len,
        text: len === 0 ? '0 件 (0 findings)' : `${len} 件 (${len} findings)`,
        isUnknown: false,
      };
    }
    return { loaded: false, count: null, text: '件数不明 (unknown)', isUnknown: true };
  }

  /**
   * Pure node lookup by target identifier (nodeId or url).
   * Supports normalized comparison (ignoring trailing slashes).
   *
   * @param {Array<Object>} nodes
   * @param {Object|string} target
   * @returns {{ found: boolean, node: Object|null, reason: string|null, target: Object }}
   */
  function findCrawlNode(nodes, target) {
    const list = Array.isArray(nodes) ? nodes : [];
    let tgt = {};
    if (typeof target === 'string') {
      const s = target.trim();
      tgt = s.startsWith('http://') || s.startsWith('https://') || s.startsWith('/')
        ? { url: s }
        : { nodeId: s };
    } else if (target && typeof target === 'object') {
      tgt = Object.assign({}, target);
    }

    const targetId = tgt.nodeId ? String(tgt.nodeId).trim() : '';
    const targetUrl = tgt.url ? String(tgt.url).trim() : '';

    if (!targetId && !targetUrl) {
      return { found: false, node: null, reason: 'empty_target', target: tgt };
    }

    // 1. Match by ID if specified
    if (targetId) {
      const match = list.find((n) => n && String(n.id) === targetId);
      if (match) return { found: true, node: match, reason: null, target: tgt };
    }

    // 2. Match by URL (try raw exact match first in memory, then compare redacted forms so ?session= etc. match)
    if (targetUrl) {
      const rawTargetUrl = targetUrl.toLowerCase().replace(/\/$/, '');
      const rawMatch = list.find((n) => n && n.url && String(n.url).toLowerCase().replace(/\/$/, '') === rawTargetUrl);
      if (rawMatch) return { found: true, node: rawMatch, reason: null, target: tgt };

      const normTargetUrl = redactLinkUrl(targetUrl).toLowerCase().replace(/\/$/, '');
      // 壊れた URL 同士（[redacted-url]）は同じ URL とみなさない。
      const comparable = normTargetUrl === '[redacted-url]' ? [] : list;
      const match = comparable.find((n) => {
        if (!n || !n.url) return false;
        const nUrl = redactLinkUrl(n.url).toLowerCase().replace(/\/$/, '');
        return nUrl === normTargetUrl;
      });
      if (match) return { found: true, node: match, reason: null, target: tgt };

      // Submatch: pathname matching if target URL has substantial path
      const subMatch = comparable.find((n) => {
        if (!n || !n.url) return false;
        const nUrl = redactLinkUrl(n.url).toLowerCase().replace(/\/$/, '');
        return nUrl.length > 8 && (normTargetUrl.includes(nUrl) || nUrl.includes(normTargetUrl));
      });
      if (subMatch) return { found: true, node: subMatch, reason: null, target: tgt };
    }

    return { found: false, node: null, reason: 'not_in_crawl_graph', target: tgt };
  }

  /**
   * Pure function to build a deep link to the Findings view filtered to a given URL/endpoint.
   *
   * @param {string} [scanId]
   * @param {string|Object} [optionsOrUrl]
   * @returns {string} Hash string e.g. '#/findings?scan=123&url=http%3A%2F%2F...'
   */
  function buildFindingsLink(scanId, optionsOrUrl) {
    let hash = '#/findings';
    const params = new URLSearchParams();
    if (scanId) params.set('scan', String(scanId).trim());

    if (typeof optionsOrUrl === 'string') {
      const u = redactLinkUrl(optionsOrUrl);
      if (u && u !== '[redacted-url]') params.set('url', u);
    } else if (optionsOrUrl && typeof optionsOrUrl === 'object') {
      if (optionsOrUrl.url) {
        const u = redactLinkUrl(optionsOrUrl.url);
        if (u && u !== '[redacted-url]') params.set('url', u);
      }
      if (optionsOrUrl.findingId) params.set('finding', String(optionsOrUrl.findingId).trim());
      if (optionsOrUrl.search) params.set('search', String(optionsOrUrl.search).trim());
      if (optionsOrUrl.severity && optionsOrUrl.severity !== 'all') params.set('severity', String(optionsOrUrl.severity).trim());
      if (optionsOrUrl.checkType && optionsOrUrl.checkType !== 'all') params.set('checkType', String(optionsOrUrl.checkType).trim());
      if (optionsOrUrl.verification && optionsOrUrl.verification !== 'all') params.set('verification', String(optionsOrUrl.verification).trim());
      if (optionsOrUrl.provenance && optionsOrUrl.provenance !== 'all') params.set('provenance', String(optionsOrUrl.provenance).trim());
    }

    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  /**
   * Pure function to build a deep link to the Traffic view focused on a scan, URL, and optional method.
   *
   * @param {string} [scanId]
   * @param {string} [url]
   * @param {string} [method]
   * @returns {string} Hash string e.g. '#/traffic?scan=123&url=http%3A%2F%2F...&method=POST'
   */
  function buildTrafficLink(scanId, url, method) {
    let hash = '#/traffic';
    const params = new URLSearchParams();
    if (scanId) params.set('scan', String(scanId).trim());
    if (url) {
      const u = redactLinkUrl(url);
      if (u && u !== '[redacted-url]') params.set('url', u);
    }
    if (method) params.set('method', String(method).trim().toUpperCase());
    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  /**
   * Pure function to build URL hash for Crawl view.
   *
   * @param {Object} [options]
   * @returns {string} Hash string e.g. '#/crawl?scan=123&node=...'
   */
  function buildCrawlHash(options = {}) {
    let hash = '#/crawl';
    const params = new URLSearchParams();
    if (options.scanId) params.set('scan', String(options.scanId).trim());
    if (options.nodeId) params.set('node', String(options.nodeId).trim());
    if (options.url) params.set('url', redactLinkUrl(options.url));
    if (options.mode && options.mode !== 'graph') params.set('mode', String(options.mode).trim());
    if (options.kind && options.kind !== 'all') params.set('kind', String(options.kind).trim());
    if (options.search) params.set('search', String(options.search).trim());

    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  /**
   * Pure function to parse Crawl view URL hash.
   *
   * @param {string} hash
   * @returns {{ scanId: string|null, nodeId: string|null, url: string|null, mode: string|null, kind: string|null, search: string|null }}
   */
  function parseCrawlHash(hash) {
    const raw = (hash || '').replace(/^#\/?/, '/');
    const parts = raw.split('?');
    const params = new URLSearchParams(parts[1] || '');
    return {
      scanId: params.get('scan') || null,
      nodeId: params.get('node') || null,
      url: params.get('url') || null,
      mode: params.get('mode') || null,
      kind: params.get('kind') || null,
      search: params.get('search') || null,
    };
  }

  /**
   * Pure function to resolve capability-gated action entry points for a crawl node.
   *
   * @param {Object} node
   * @param {Object} [options]
   * @returns {Array<{ id: string, label: string, enabled: boolean, reason: string|null, href?: string, url?: string }>}
   */
  function resolveCrawlNodeActions(node, options = {}) {
    const scanId = options.scanId || null;
    const rawUrl = node && node.url ? String(node.url).trim() : '';
    const redactedUrl = rawUrl ? redactLinkUrl(rawUrl) : '';
    const isBrokenUrl = !rawUrl || redactedUrl === '[redacted-url]';
    // 表示用の伏せ字は href に使わない。壊れた URL のみ無効にし、それ以外は node.url を使う。
    const hasValidHttpUrl = Boolean(!isBrokenUrl && /^https?:\/\//i.test(rawUrl));

    const manifest = options.manifest || null;
    const hasActionReplayCapability = Boolean(manifest && manifest.capabilities && manifest.capabilities.replay_action);

    return [
      {
        id: 'view_findings',
        label: '検出事項を表示',
        enabled: Boolean(scanId && !isBrokenUrl),
        href: scanId && !isBrokenUrl ? buildFindingsLink(scanId, rawUrl) : null,
        reason: !scanId || !rawUrl
          ? 'スキャンIDまたはURLがありません'
          : (isBrokenUrl ? '壊れた URL のため検出事項を URL で絞り込めません' : null),
      },
      {
        id: 'open_browser',
        label: 'ブラウザで開く',
        enabled: hasValidHttpUrl,
        url: hasValidHttpUrl ? rawUrl : null,
        reason: hasValidHttpUrl ? null : '利用可能なHTTP(S) URLがありません',
      },
      {
        id: 'replay_action',
        label: 'アクション実行 / 再送',
        enabled: hasActionReplayCapability,
        reason: hasActionReplayCapability ? null : 'not available in this version',
      },
    ];
  }

  /**
   * Normalize and format node details with explicit missing-reference fallbacks.
   * Never synthesizes or invents fake actions, inputs, or findings.
   *
   * @param {Object} rawNode
   * @returns {Object} Normalized node detail structure
   */
  function formatNodeDetail(rawNode) {
    const node = rawNode && typeof rawNode === 'object' ? rawNode : {};
    const id = String(node.id || 'unknown');
    const kind = String(node.kind || 'unknown').toLowerCase();
    const rawUrl = String(node.url || '').trim();
    const url = redactLinkUrl(rawUrl);
    const isBrokenUrl = !rawUrl || url === '[redacted-url]';
    const openHref = (!isBrokenUrl && /^https?:\/\//i.test(rawUrl)) ? rawUrl : null;
    const label = node.label ? redactNodeLabel(node.label) : (url || id);
    const parentId = node.parent_id ? String(node.parent_id) : null;

    const actions = Array.isArray(node.actions) ? node.actions.filter((a) => a && typeof a === 'object') : [];
    const inputs = Array.isArray(node.inputs) ? node.inputs.filter((i) => i && typeof i === 'object') : [];
    const findings = Array.isArray(node.findings) ? node.findings.filter((f) => f && typeof f === 'object') : [];
    const metadata = node.metadata && typeof node.metadata === 'object' ? Object.assign({}, node.metadata) : {};

    const countInfo = formatNodeFindingCount(node);
    const findingsUnavailable = countInfo.loaded
      ? '関連する検出事項なし (0 findings)'
      : (node.findings === null || node.findings_available === false || node.findingsLoaded === false
          ? '検出事項データ未読込 (unknown)'
          : '関連する検出事項なし (0 findings)');

    return {
      id: id,
      kind: KIND_LABELS[kind] ? kind : 'unknown',
      kindLabel: KIND_LABELS[kind] || kind,
      url: url,
      openHref: openHref,
      canFilterFindings: !isBrokenUrl,
      label: label,
      parentId: parentId,
      actions: actions,
      hasActions: actions.length > 0,
      actionsUnavailableText: '利用可能なアクションなし (unavailable)',
      inputs: inputs,
      hasInputs: inputs.length > 0,
      inputsUnavailableText: '入力/パラメータなし (unavailable)',
      findings: findings,
      hasFindings: findings.length > 0,
      findingsLoaded: countInfo.loaded,
      findingsCount: countInfo.count,
      findingsCountText: countInfo.text,
      findingsUnavailableText: findingsUnavailable,
      metadata: metadata,
    };
  }

  /**
   * Pure search function across nodes.
   *
   * @param {Array<Object>} nodes
   * @param {string} query
   * @returns {Array<Object>}
   */
  function searchNodes(nodes, query) {
    if (!Array.isArray(nodes)) return [];
    const q = String(query || '').trim().toLowerCase();
    if (!q) return [...nodes];

    return nodes.filter((n) => {
      if (!n || typeof n !== 'object') return false;
      const url = String(n.url || '').toLowerCase();
      const label = String(n.label || '').toLowerCase();
      const id = String(n.id || '').toLowerCase();
      const kind = String(n.kind || '').toLowerCase();
      if (url.includes(q) || label.includes(q) || id.includes(q) || kind.includes(q)) return true;

      if (Array.isArray(n.inputs)) {
        for (const input of n.inputs) {
          if (input && String(input.name || '').toLowerCase().includes(q)) return true;
        }
      }
      if (Array.isArray(n.actions)) {
        for (const act of n.actions) {
          if (act && (String(act.action || '').toLowerCase().includes(q) || String(act.method || '').toLowerCase().includes(q))) return true;
        }
      }
      if (Array.isArray(n.findings)) {
        for (const f of n.findings) {
          if (f && (String(f.id || '').toLowerCase().includes(q) || String(f.check_type || '').toLowerCase().includes(q) || String(f.field_name || '').toLowerCase().includes(q))) return true;
        }
      }
      return false;
    });
  }

  /**
   * Pure filter by node kind.
   *
   * @param {Array<Object>} nodes
   * @param {string} kind
   * @returns {Array<Object>}
   */
  function filterNodesByKind(nodes, kind) {
    if (!Array.isArray(nodes)) return [];
    const k = String(kind || '').trim().toLowerCase();
    if (!k || k === 'all') return [...nodes];
    return nodes.filter((n) => n && String(n.kind || '').toLowerCase() === k);
  }

  /**
   * Pure deterministic graph layout function (column-by-depth).
   *
   * @param {Array<Object>} nodes
   * @param {Array<Object>} edges
   * @param {Object} [options]
   * @returns {{ nodes: Array<Object>, edges: Array<Object>, width: number, height: number }}
   */
  function layoutGraph(nodes, edges, options = {}) {
    const safeNodes = Array.isArray(nodes) ? nodes : [];
    const safeEdges = Array.isArray(edges) ? edges : [];

    const colWidth = Number(options.colWidth) || 220;
    const rowHeight = Number(options.rowHeight) || 68;
    const nodeWidth = Number(options.nodeWidth) || 164;
    const nodeHeight = Number(options.nodeHeight) || 42;
    const padX = Number(options.padX) || 40;
    const padY = Number(options.padY) || 40;

    const byId = new Map();
    safeNodes.forEach((n) => {
      if (n && n.id) byId.set(n.id, n);
    });

    // Derive depths
    const depths = new Map();
    function computeDepth(nodeId, visited = new Set()) {
      if (depths.has(nodeId)) return depths.get(nodeId);
      if (visited.has(nodeId)) return 0; // cycle fallback
      visited.add(nodeId);

      const n = byId.get(nodeId);
      if (!n) return 0;

      if (n.projectionLayer === 'knowledge') {
        let depth = ['page', 'form', 'param'].indexOf(n.kind);
        try { depth = new URL(n.url).pathname.split('/').filter(Boolean).length; } catch (_) {}
        depth = Math.max(0, depth);
        depths.set(nodeId, depth);
        return depth;
      }

      if (n.metadata && typeof n.metadata.depth === 'number' && n.metadata.depth >= 0) {
        depths.set(nodeId, n.metadata.depth);
        return n.metadata.depth;
      }

      if (n.parent_id && byId.has(n.parent_id)) {
        const d = computeDepth(n.parent_id, visited) + 1;
        depths.set(nodeId, d);
        return d;
      }

      depths.set(nodeId, 0);
      return 0;
    }

    safeNodes.forEach((n) => {
      if (n && n.id) computeDepth(n.id);
    });

    // Group by depth
    const byDepth = new Map();
    safeNodes.forEach((n) => {
      if (!n || !n.id) return;
      const d = depths.get(n.id) || 0;
      if (!byDepth.has(d)) byDepth.set(d, []);
      byDepth.get(d).push(n);
    });

    const sortedDepths = Array.from(byDepth.keys()).sort((a, b) => a - b);
    let maxRows = 0;
    const layoutNodes = [];

    let nextKnowledgeColumn = 0;
    sortedDepths.forEach((d) => {
      const colNodes = byDepth.get(d);
      colNodes.sort((a, b) => {
        const ka = String(a.kind || '');
        const kb = String(b.kind || '');
        if (ka !== kb) return ka.localeCompare(kb);
        return String(a.label || a.url || a.id).localeCompare(String(b.label || b.url || b.id));
      });

      const knowledge = colNodes.every(n => n.projectionLayer === 'knowledge');
      const rows = knowledge ? Math.min(12, colNodes.length) : colNodes.length;
      const column = knowledge ? Math.max(d, nextKnowledgeColumn) : d;
      if (knowledge) nextKnowledgeColumn = column + Math.ceil(colNodes.length / 12);
      if (rows > maxRows) maxRows = rows;

      colNodes.forEach((n, i) => {
        const x = padX + (column + (knowledge ? Math.floor(i / 12) : 0)) * colWidth;
        const y = padY + (knowledge ? i % 12 : i) * rowHeight;
        layoutNodes.push(
          Object.assign({}, n, {
            x: x,
            y: y,
            width: nodeWidth,
            height: nodeHeight,
            depth: d,
          })
        );
      });
    });

    const layoutById = new Map();
    layoutNodes.forEach((n) => layoutById.set(n.id, n));

    const layoutEdges = [];
    safeEdges.forEach((e) => {
      if (!e || !e.source || !e.target) return;
      const src = layoutById.get(e.source);
      const tgt = layoutById.get(e.target);
      if (!src || !tgt) return;

      const x1 = src.x + src.width;
      const y1 = src.y + src.height / 2;
      const x2 = tgt.x;
      const y2 = tgt.y + tgt.height / 2;
      const mx = (x1 + x2) / 2;
      const pathData = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;

      layoutEdges.push({
        source: e.source,
        target: e.target,
        kind: e.kind || 'link',
        x1: x1,
        y1: y1,
        x2: x2,
        y2: y2,
        mx: mx,
        my: (y1 + y2) / 2,
        pathData: pathData,
      });
    });

    const totalWidth = Math.max(700, padX * 2 + Math.max(sortedDepths.length, nextKnowledgeColumn) * colWidth);
    const totalHeight = Math.max(480, padY * 2 + maxRows * rowHeight);

    return {
      nodes: layoutNodes,
      edges: layoutEdges,
      width: totalWidth,
      height: totalHeight,
    };
  }

  /**
   * Helper to safely create an SVG element.
   * @param {string} tag
   * @param {Object} [attrs]
   * @param {Object} [documentRef]
   */
  function createSvgElement(tag, attrs, documentRef) {
    const doc = documentRef || (typeof document !== 'undefined' ? document : null);
    if (!doc) return null;
    const el = doc.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const k in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, k)) {
          el.setAttribute(k, attrs[k]);
        }
      }
    }
    return el;
  }

  /**
   * Builds the interactive Crawl View inside a container element.
   *
   * @param {HTMLElement} container
   * @param {Object} [options]
   */
  function renderCrawlView(container, options = {}) {
    const doc = options.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return null;

    if (typeof container.replaceChildren === 'function') {
      container.replaceChildren();
    } else {
      while (container.firstChild) container.removeChild(container.firstChild);
    }

    const api = options.api;
    let initialScanId = options.scanId || null;
    let targetNodeId = options.nodeId || null;
    let targetTaskId = options.taskId || null;
    let targetUrl = options.url || null;
    let currentData = null;
    let dualData = null;
    let graphRequest = 0;
    let destroyed = false;
    let graphLimit = 200;
    let currentKnowledgeData = null;
    let currentTaskData = null;
    let currentKnowledgeScanId = null;
    let currentTaskScanId = null;
    let currentMode = (options.mode && ['graph', 'explorer', 'list', 'knowledge', 'tasks'].includes(options.mode)) ? options.mode : 'graph';
    let currentKindFilter = options.kind || 'all';
    let searchQuery = options.search || '';
    let selectedNodeId = null;
    let viewerState = null;
    // 表示中の証跡表示ラベル → finding（viewer manifest の到着時に再評価する）
    const viewerLabelTargets = new Map();

    function applyFindingViewerLabel(el, finding) {
      if (!viewerState) {
        el.className = 'crawl-finding-viewer';
        el.textContent = '証跡表示: viewer 定義を確認中';
        return;
      }
      const info = describeFindingViewer(finding, viewerState);
      el.className = info.generic ? 'crawl-finding-viewer crawl-finding-viewer-generic' : 'crawl-finding-viewer';
      el.dataset.evidenceKind = info.kind;
      el.textContent = info.text;
    }

    // グラフ表示を待たせないよう manifest は非同期に読み、到着後に表示中ラベルだけ更新する
    function loadViewerState() {
      const featureReg = global.VulixFeatureViewerRegistry;
      if (!featureReg || typeof featureReg.loadViewerManifest !== 'function') {
        viewerState = { status: 'unavailable', manifest: null };
        return;
      }
      featureReg.loadViewerManifest((path) => api.get(path)).then((state) => {
        viewerState = state;
        viewerLabelTargets.forEach((finding, el) => {
          if (el.isConnected === false) viewerLabelTargets.delete(el);
          else applyFindingViewerLabel(el, finding);
        });
      });
    }

    let viewScale = 1.0;
    let viewTx = 0;
    let viewTy = 0;
    let isPanning = false;
    let panStartX = 0;
    let panStartY = 0;

    // Outer root wrapper
    const root = doc.createElement('div');
    root.className = 'crawl-module-root';

    // ── 1. Top Bar: Title, Completeness, Scans, View Modes, Zoom, Search ──
    const toolbar = doc.createElement('div');
    toolbar.className = 'crawl-toolbar';

    // Left group: Completeness Badge
    const statusGroup = doc.createElement('div');
    statusGroup.className = 'crawl-toolbar-group';

    const completenessBadge = doc.createElement('span');
    completenessBadge.className = 'crawl-badge crawl-badge-unknown';
    completenessBadge.textContent = '読み込み中...';
    completenessBadge.setAttribute('role', 'status');
    completenessBadge.setAttribute('data-context-help', 'crawl.scope_and_auth_boundary');
    statusGroup.appendChild(completenessBadge);

    const reasonsTooltip = doc.createElement('span');
    reasonsTooltip.className = 'crawl-reasons-text';
    statusGroup.appendChild(reasonsTooltip);

    toolbar.appendChild(statusGroup);

    // Center group: Scan Selector & Refresh
    const scanGroup = doc.createElement('div');
    scanGroup.className = 'crawl-toolbar-group';

    const scanSelectLabel = doc.createElement('label');
    scanSelectLabel.className = 'crawl-label';
    scanSelectLabel.textContent = 'Scan:';
    scanGroup.appendChild(scanSelectLabel);

    const scanSelect = doc.createElement('select');
    scanSelect.className = 'crawl-select';
    scanSelect.setAttribute('aria-label', 'Scan selection');
    const optActive = doc.createElement('option');
    optActive.value = '';
    optActive.textContent = '現在のスキャン (Active)';
    scanSelect.appendChild(optActive);
    scanGroup.appendChild(scanSelect);

    const reloadBtn = doc.createElement('button');
    reloadBtn.type = 'button';
    reloadBtn.className = 'history-btn';
    reloadBtn.textContent = '更新';
    reloadBtn.title = 'クロールグラフを再読み込み';
    scanGroup.appendChild(reloadBtn);

    toolbar.appendChild(scanGroup);

    // Controls group: View Mode Buttons, Kind Filter, Search, Zoom
    const controlsGroup = doc.createElement('div');
    controlsGroup.className = 'crawl-toolbar-group crawl-toolbar-right';

    // Search input
    const searchWrap = doc.createElement('div');
    searchWrap.className = 'crawl-search-wrap';
    const searchInput = doc.createElement('input');
    searchInput.type = 'text';
    searchInput.className = 'crawl-search-input';
    searchInput.placeholder = 'URL, ラベル, パラメータで検索...';
    searchInput.setAttribute('aria-label', 'Crawl search query');
    searchWrap.appendChild(searchInput);
    controlsGroup.appendChild(searchWrap);

    // Kind filter
    const kindSelect = doc.createElement('select');
    kindSelect.className = 'crawl-select';
    kindSelect.setAttribute('aria-label', 'Filter by kind');
    [
      { id: 'all', text: 'すべての種別' },
      { id: 'page', text: 'Page のみ' },
      { id: 'form', text: 'Form のみ' },
      { id: 'param', text: 'Param のみ' },
      { id: 'unknown', text: 'Unknown のみ' },
    ].forEach((k) => {
      const opt = doc.createElement('option');
      opt.value = k.id;
      opt.textContent = k.text;
      kindSelect.appendChild(opt);
    });
    controlsGroup.appendChild(kindSelect);

    // View modes
    const modeBtnGraph = doc.createElement('button');
    modeBtnGraph.type = 'button';
    modeBtnGraph.className = 'history-btn active';
    modeBtnGraph.textContent = 'グラフ';
    modeBtnGraph.dataset.mode = 'graph';

    const modeBtnExplorer = doc.createElement('button');
    modeBtnExplorer.type = 'button';
    modeBtnExplorer.className = 'history-btn';
    modeBtnExplorer.textContent = 'ツリー (Explorer)';
    modeBtnExplorer.dataset.mode = 'explorer';

    const modeBtnList = doc.createElement('button');
    modeBtnList.type = 'button';
    modeBtnList.className = 'history-btn';
    modeBtnList.textContent = 'リスト';
    modeBtnList.dataset.mode = 'list';

    const modeBtnKnowledge = doc.createElement('button');
    modeBtnKnowledge.type = 'button';
    modeBtnKnowledge.className = 'history-btn';
    modeBtnKnowledge.textContent = '知識ビュー';
    modeBtnKnowledge.dataset.mode = 'knowledge';

    const modeBtnTasks = doc.createElement('button');
    modeBtnTasks.type = 'button';
    modeBtnTasks.className = 'history-btn';
    modeBtnTasks.textContent = 'タスクビュー';
    modeBtnTasks.dataset.mode = 'tasks';

    controlsGroup.appendChild(modeBtnGraph);
    controlsGroup.appendChild(modeBtnExplorer);
    controlsGroup.appendChild(modeBtnList);
    controlsGroup.appendChild(modeBtnKnowledge);
    controlsGroup.appendChild(modeBtnTasks);

    const graphFilters = {};
    const graphControls = doc.createElement('div');
    graphControls.className = 'crawl-toolbar crawl-projection-controls';
    function graphSelect(key, label, entries) {
      const select = doc.createElement('select');
      select.setAttribute('aria-label', label);
      select.dataset.graphFilter = key;
      entries.forEach(([value, text]) => {
        const opt = doc.createElement('option'); opt.value = value; opt.textContent = text; select.appendChild(opt);
      });
      graphControls.appendChild(select);
      graphFilters[key] = select;
      return select;
    }
    const layerSelect = graphSelect('layer', 'グラフの投影', [['crawl', 'Crawl'], ['knowledge', 'Knowledge グラフ・サイトマップ'], ['tasks', 'Task グラフ']]);
    graphSelect('source', '発見元', [['all', '全発見元'], ...Object.entries(SOURCE_LABELS)]);
    graphSelect('provenance', '観測状態', [['all', '全観測状態'], ...['observed', 'discovered', 'inferred', 'unknown'].map(x => [x, x])]);
    graphSelect('execution', '実行状態', [['all', '全実行状態'], ...['planned', 'pending', 'running', 'in_progress', 'blocked', 'incomplete', 'budget_exhausted', 'cancelled', 'complete', 'failed', 'excluded', 'unavailable', 'out_of_scope', 'unknown', 'page', 'http_exchange'].map(x => [x, x])]);
    graphSelect('entityKind', '要素の種類', [['all', '全要素'], ...['page', 'endpoint', 'test_surface_ref', 'traffic', 'work_item'].map(x => [x, x])]);
    ['actor', 'session_id'].forEach(key => {
      const input = doc.createElement('input'); input.placeholder = key; input.setAttribute('aria-label', key);
      graphFilters[key] = input; graphControls.appendChild(input);
    });
    const graphSummary = doc.createElement('div');
    graphSummary.className = 'crawl-exploration-summary'; graphSummary.setAttribute('aria-live', 'polite');
    const expandGraph = doc.createElement('button'); expandGraph.type = 'button';
    expandGraph.className = 'history-btn'; expandGraph.textContent = '次の 200 ノードを展開';
    graphControls.appendChild(expandGraph);
    expandGraph.addEventListener('click', () => { graphLimit += 200; renderActiveMode(); });
    Object.entries(graphFilters).forEach(([key, control]) => control.addEventListener(control.tagName === 'INPUT' ? 'input' : 'change', () => {
      graphLimit = 200;
      if (key === 'layer' && !dualData && control.value !== 'crawl') loadDualGraph();
      else renderActiveMode();
    }));

    async function loadDualGraph() {
      const request = ++graphRequest;
      const scan = initialScanId || '';
      const endpoint = scan ? `/api/v1/scans/${encodeURIComponent(scan)}/dual-graph` : '/api/v1/scan/dual-graph';
      try {
        const result = await api.get(endpoint);
        if (destroyed || !acceptGraphResponse(request, graphRequest, scan, initialScanId || '',
          result.data?.exploration?.checkpoint_generation, dualData?.exploration?.checkpoint_generation)) return;
        if (!result.ok || !result.data) { showBanner('error', '探索グラフ取得失敗。再読込してください。'); return; }
        dualData = result.data;
        renderActiveMode();
      } catch (_) { if (!destroyed && request === graphRequest) showBanner('error', '探索グラフ取得失敗。再読込してください。'); }
    }

    // Zoom buttons (for graph view)
    const zoomGroup = doc.createElement('div');
    zoomGroup.className = 'crawl-zoom-group';

    const zoomInBtn = doc.createElement('button');
    zoomInBtn.type = 'button';
    zoomInBtn.className = 'history-btn';
    zoomInBtn.textContent = '+';
    zoomInBtn.title = '拡大';

    const zoomOutBtn = doc.createElement('button');
    zoomOutBtn.type = 'button';
    zoomOutBtn.className = 'history-btn';
    zoomOutBtn.textContent = '−';
    zoomOutBtn.title = '縮小';

    const zoomResetBtn = doc.createElement('button');
    zoomResetBtn.type = 'button';
    zoomResetBtn.className = 'history-btn';
    zoomResetBtn.textContent = '100%';
    zoomResetBtn.title = '表示倍率リセット';

    zoomGroup.appendChild(zoomInBtn);
    zoomGroup.appendChild(zoomOutBtn);
    zoomGroup.appendChild(zoomResetBtn);
    controlsGroup.appendChild(zoomGroup);

    toolbar.appendChild(controlsGroup);
    root.appendChild(toolbar);
    root.appendChild(graphControls);
    root.appendChild(graphSummary);

    // ── 2. Content Surfaces ──
    const contentArea = doc.createElement('div');
    contentArea.className = 'crawl-content-area';

    // Status / Message banner (empty, error, loading)
    const messageBanner = doc.createElement('div');
    messageBanner.className = 'crawl-message-banner';
    messageBanner.hidden = true;
    contentArea.appendChild(messageBanner);

    // Surface 1: Graph SVG Canvas
    const graphSurface = doc.createElement('div');
    graphSurface.className = 'crawl-graph-surface';

    const svgEl = createSvgElement('svg', {
      class: 'crawl-svg-canvas',
      width: '100%',
      height: '100%',
    }, doc);

    // Defs: markers
    const defs = createSvgElement('defs', {}, doc);
    const marker = createSvgElement('marker', {
      id: 'crawl-arr',
      viewBox: '0 -5 10 10',
      refX: '9',
      markerWidth: '7',
      markerHeight: '7',
      orient: 'auto',
    }, doc);
    const markerPath = createSvgElement('path', {
      d: 'M0,-5L10,0L0,5',
      class: 'crawl-svg-marker-path',
    }, doc);
    marker.appendChild(markerPath);
    defs.appendChild(marker);
    svgEl.appendChild(defs);

    const svgViewport = createSvgElement('g', { id: 'crawlSvgViewport' }, doc);
    svgEl.appendChild(svgViewport);
    graphSurface.appendChild(svgEl);

    // Surface 2: Explorer Surface (Left: Tree, Right: Inspector)
    const explorerSurface = doc.createElement('div');
    explorerSurface.className = 'crawl-explorer-surface';
    explorerSurface.hidden = true;

    const explorerTree = doc.createElement('div');
    explorerTree.className = 'crawl-explorer-tree';
    explorerTree.setAttribute('role', 'tree');
    explorerSurface.appendChild(explorerTree);

    const explorerDetail = doc.createElement('div');
    explorerDetail.className = 'crawl-explorer-detail';
    explorerSurface.appendChild(explorerDetail);

    // Surface 3: List Surface (Table)
    const listSurface = doc.createElement('div');
    listSurface.className = 'crawl-list-surface';
    listSurface.hidden = true;

    // Surface 4: Knowledge View Surface (Read-only projection)
    const knowledgeSurface = doc.createElement('div');
    knowledgeSurface.className = 'crawl-knowledge-surface';
    knowledgeSurface.hidden = true;

    // Surface 5: Task View Surface (Read-only projection)
    const taskSurface = doc.createElement('div');
    taskSurface.className = 'crawl-task-surface';
    taskSurface.hidden = true;

    // Node Detail Drawer / Popover (for Graph and List modes)
    const detailDrawer = doc.createElement('div');
    detailDrawer.className = 'crawl-detail-drawer';
    detailDrawer.hidden = true;

    contentArea.appendChild(graphSurface);
    contentArea.appendChild(explorerSurface);
    contentArea.appendChild(listSurface);
    contentArea.appendChild(knowledgeSurface);
    contentArea.appendChild(taskSurface);
    contentArea.appendChild(detailDrawer);
    root.appendChild(contentArea);
    container.appendChild(root);

    // ── Helper: Apply View Transform ──
    function applyTransform() {
      if (!svgViewport) return;
      svgViewport.setAttribute('transform', `translate(${viewTx},${viewTy}) scale(${viewScale})`);
    }

    // Advisor は設定参照と人間レビューだけを持ち、検査は起動しない。
    function renderTasksWithAdvisor(mod, surface, data, opts) {
      mod.renderTaskView(surface, data, opts);
      const section = doc.createElement('section');
      section.className = 'kt-card';
      const heading = doc.createElement('h3');
      heading.textContent = 'Advisor 提案・結果レビュー';
      section.appendChild(heading);
      surface.appendChild(section);
      const base = initialScanId ? `/api/v1/scans/${encodeURIComponent(initialScanId)}` : '/api/v1/scan';
      api.get(base + '/advisor-cards').then(res => {
        if (!res.ok) { heading.textContent += '（取得できません）'; return; }
        const result = res.data;
        (result.cards || []).forEach(card => {
          const details = doc.createElement('details');
          const summary = doc.createElement('summary');
          summary.textContent = `${card.check_id} / ${card.kind} / ${card.review_status}`;
          const body = doc.createElement('pre');
          body.style.whiteSpace = 'pre-wrap';
          body.textContent = JSON.stringify(card, null, 2);
          const link = doc.createElement('a');
          link.href = '#/setup';
          link.textContent = 'Scanner 設定を参照';
          details.append(summary, body, link);
          const actor = doc.createElement('input');
          actor.placeholder = 'レビュー担当'; actor.setAttribute('aria-label', 'レビュー担当');
          const reason = doc.createElement('input');
          reason.placeholder = '理由'; reason.setAttribute('aria-label', 'レビュー理由');
          details.append(actor, reason);
          [['adopt', '採用'], ['hold', '保留'], ['reject', '棄却'], ['reanalyze', '再分析']].forEach(([action, label]) => {
            const button = doc.createElement('button');
            button.textContent = label;
            button.disabled = !result.review_available;
            button.addEventListener('click', async () => {
              button.disabled = true;
              const reply = await api.post(`${base}/advisor-cards/${encodeURIComponent(card.id)}/review`, {
                action, actor: actor.value, reason: reason.value, version: card.version,
              });
              if (reply.ok) {
                summary.textContent = `${card.check_id} / ${card.kind} / ${reply.data.review_status}`;
                body.textContent = JSON.stringify(reply.data, null, 2);
              } else { summary.textContent = `${card.check_id}: レビュー失敗 (${reply.status})`; }
              button.disabled = false;
            });
            details.appendChild(button);
          });
          section.appendChild(details);
        });
        if (result.omitted) heading.textContent += `（上限により ${result.omitted} 件省略）`;
      }).catch(() => { heading.textContent += '（取得できません）'; });
    }

    // ── Helper: Load Knowledge / Task View (read-only) ──
    function renderCachedKnowledgeOrTask(mode, selectedKnowledgeId) {
      const ktMod = global.VulixKnowledgeTaskView;
      if (!ktMod) return false;
      const scanKey = initialScanId || '';
      if (mode === 'knowledge' && currentKnowledgeData && currentKnowledgeScanId === scanKey) {
        hideBanner();
        ktMod.renderKnowledgeView(knowledgeSurface, currentKnowledgeData, {
          document: doc,
          scanId: initialScanId,
          selectedNodeId: selectedKnowledgeId || targetNodeId || '',
          query: searchQuery,
        });
        return true;
      }
      if (mode === 'tasks' && currentTaskData && currentTaskScanId === scanKey) {
        hideBanner();
        renderTasksWithAdvisor(ktMod, taskSurface, currentTaskData, {
          document: doc,
          scanId: initialScanId,
          selectedTaskId: targetTaskId || '',
          query: searchQuery,
          onSelectKnowledgeNode: (kid) => {
            targetNodeId = kid;
            setMode('knowledge', kid);
          },
        });
        return true;
      }
      return false;
    }

    async function loadKnowledgeOrTaskView(mode, selectedKnowledgeId, forceReload) {
      const ktMod = global.VulixKnowledgeTaskView;
      const targetSurface = mode === 'knowledge' ? knowledgeSurface : taskSurface;
      if (!ktMod) {
        showBanner('error', 'Knowledge / Task ビューモジュールを読み込めませんでした。');
        return;
      }
      if (!forceReload && renderCachedKnowledgeOrTask(mode, selectedKnowledgeId)) {
        return;
      }
      const endpoint = mode === 'knowledge'
        ? (initialScanId ? `/api/v1/scans/${encodeURIComponent(initialScanId)}/knowledge-view` : '/api/v1/scan/knowledge-view')
        : (initialScanId ? `/api/v1/scans/${encodeURIComponent(initialScanId)}/task-view` : '/api/v1/scan/task-view');
      showBanner('loading', mode === 'knowledge' ? '知識ビューを読み込み中...' : 'タスクビューを読み込み中...');
      try {
        const res = await api.get(endpoint);
        if (!res.ok || !res.data) {
          showBanner('error', `ビューの取得に失敗しました (${res.errorMessage || 'HTTP ' + res.status})。`);
          return;
        }
        hideBanner();
        const scanKey = initialScanId || '';
        if (mode === 'knowledge') {
          currentKnowledgeData = res.data;
          currentKnowledgeScanId = scanKey;
          ktMod.renderKnowledgeView(targetSurface, currentKnowledgeData, {
            document: doc,
            scanId: initialScanId,
            selectedNodeId: selectedKnowledgeId || targetNodeId || '',
            query: searchQuery,
          });
        } else {
          currentTaskData = res.data;
          currentTaskScanId = scanKey;
          renderTasksWithAdvisor(ktMod, targetSurface, currentTaskData, {
            document: doc,
            scanId: initialScanId,
            selectedTaskId: targetTaskId || '',
            query: searchQuery,
            onSelectKnowledgeNode: (kid) => {
              targetNodeId = kid;
              setMode('knowledge', kid);
            },
          });
        }
      } catch (err) {
        showBanner('error', `通信エラーが発生しました: ${err.message || 'Error'}`);
      }
    }

    // ── Helper: Switch Mode ──
    function setMode(mode, selectedKnowledgeId) {
      currentMode = mode;
      [modeBtnGraph, modeBtnExplorer, modeBtnList, modeBtnKnowledge, modeBtnTasks].forEach((b) => {
        const isActive = b.dataset.mode === mode;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-pressed', String(isActive));
      });

      graphSurface.hidden = mode !== 'graph';
      explorerSurface.hidden = mode !== 'explorer';
      listSurface.hidden = mode !== 'list';
      knowledgeSurface.hidden = mode !== 'knowledge';
      taskSurface.hidden = mode !== 'tasks';
      zoomGroup.classList.toggle('crawl-hidden', mode !== 'graph');

      if (mode === 'explorer' || mode === 'knowledge' || mode === 'tasks') {
        detailDrawer.hidden = true;
      }
      if (mode === 'knowledge' || mode === 'tasks') {
        loadKnowledgeOrTaskView(mode, selectedKnowledgeId);
        return;
      }
      renderActiveMode();
    }

    // ── Helper: Show Error / Empty / Loading ──
    function showBanner(type, message, actionText, onAction) {
      messageBanner.hidden = false;
      if (typeof messageBanner.replaceChildren === 'function') {
        messageBanner.replaceChildren();
      } else {
        while (messageBanner.firstChild) messageBanner.removeChild(messageBanner.firstChild);
      }
      messageBanner.className = `crawl-message-banner banner-${type}`;

      const text = doc.createElement('p');
      text.textContent = message;
      messageBanner.appendChild(text);

      if (actionText && typeof onAction === 'function') {
        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = 'history-btn';
        btn.textContent = actionText;
        btn.addEventListener('click', onAction);
        messageBanner.appendChild(btn);
      }
    }

    function hideBanner() {
      messageBanner.hidden = true;
    }

    // ── Helper: Render Node Detail into a Container ──
    function renderNodeDetailContent(targetContainer, node, notInGraphTarget) {
      viewerLabelTargets.clear();
      if (typeof targetContainer.replaceChildren === 'function') {
        targetContainer.replaceChildren();
      } else {
        while (targetContainer.firstChild) targetContainer.removeChild(targetContainer.firstChild);
      }

      if (node && node.projectionLayer) {
        const title = doc.createElement('h3'); title.textContent = node.label; targetContainer.appendChild(title);
        const info = doc.createElement('p');
        info.textContent = [node.provenance, node.inspection_status || '検査不明', node.execution,
          node.sources.map(s => SOURCE_LABELS[s] || s).join(', '), node.actor, node.session_id,
          node.original.metadata?.state_key, node.reason || '未観測理由: 記録なし'].filter(Boolean).join(' · ');
        targetContainer.appendChild(info);
        const details = doc.createElement('pre'); details.textContent = JSON.stringify(node.original, null, 2); targetContainer.appendChild(details);
        const links = global.VulixKnowledgeTaskView?.extractEvidenceLinks(node.original) || [];
        links.forEach(ref => { const link = doc.createElement('a'); link.href = ref.ui_link;
          link.textContent = `証跡 ${ref.label || ref.ref_id} `; targetContainer.appendChild(link); });
        if (!links.length) { const missing = doc.createElement('p'); missing.textContent = '証跡未記録'; targetContainer.appendChild(missing); }
        return;
      }

      if (notInGraphTarget) {
        const notFoundCard = doc.createElement('div');
        notFoundCard.className = 'crawl-not-found-card';

        const notFoundHdr = doc.createElement('h3');
        notFoundHdr.className = 'crawl-detail-title';
        notFoundHdr.textContent = 'ノード未検出 (Not in Crawl Graph)';
        notFoundCard.appendChild(notFoundHdr);

        const notFoundMsg = doc.createElement('p');
        notFoundMsg.className = 'crawl-not-found-msg';
        notFoundMsg.textContent = '指定された URL / ノードは現在のクロールグラフに存在しません (not in crawl graph)。';
        notFoundCard.appendChild(notFoundMsg);

        const urlRow = doc.createElement('div');
        urlRow.className = 'crawl-detail-row';
        const urlLabel = doc.createElement('strong');
        urlLabel.textContent = '対象: ';
        urlRow.appendChild(urlLabel);
        const urlCode = doc.createElement('code');
        urlCode.className = 'crawl-url-code';
        urlCode.textContent = (notInGraphTarget.url ? redactLinkUrl(notInGraphTarget.url) : '') || notInGraphTarget.nodeId || '(unknown)';
        urlRow.appendChild(urlCode);
        notFoundCard.appendChild(urlRow);

        const desc = doc.createElement('div');
        desc.className = 'crawl-unavailable-text';
        desc.textContent = 'このURLはクロール対象外であるか、スキャンの巡回スコープ外または除外された可能性があります。';
        notFoundCard.appendChild(desc);

        if (initialScanId) {
          const backWrap = doc.createElement('div');
          backWrap.classList.add('crawl-mt-14');
          const backLink = doc.createElement('a');
          backLink.className = 'history-btn';
          backLink.href = `#/findings?scan=${encodeURIComponent(initialScanId)}`;
          backLink.textContent = '← Findings 画面へ戻る';
          backWrap.appendChild(backLink);
          notFoundCard.appendChild(backWrap);
        }

        targetContainer.appendChild(notFoundCard);
        return;
      }

      if (!node) {
        const emptyMsg = doc.createElement('div');
        emptyMsg.className = 'crawl-detail-empty';
        emptyMsg.textContent = 'ノードを選択してください';
        targetContainer.appendChild(emptyMsg);
        return;
      }

      const formatted = formatNodeDetail(node);

      // Card Header
      const header = doc.createElement('div');
      header.className = 'crawl-detail-header';

      const kindBadge = doc.createElement('span');
      kindBadge.className = `crawl-kind-badge kind-${formatted.kind}`;
      kindBadge.textContent = formatted.kindLabel;
      header.appendChild(kindBadge);

      const title = doc.createElement('h3');
      title.className = 'crawl-detail-title';
      title.textContent = formatted.label;
      header.appendChild(title);

      if (formatted.kind === 'page' && global.VulixContextChat && typeof global.VulixContextChat.attachItem === 'function') {
        const scanIdForAttach = (currentData && currentData.scan_id) || initialScanId || '';
        if (scanIdForAttach && node && node.id) {
          const attachBtn = doc.createElement('button');
          attachBtn.type = 'button';
          attachBtn.className = 'history-btn crawl-action-btn ctx-attach-btn';
          attachBtn.textContent = '💬 チャットへ添付';
          attachBtn.addEventListener('click', () => {
            global.VulixContextChat.attachItem({
              kind: 'page',
              item_id: node.id,
              scan_id: scanIdForAttach,
            });
          });
          header.appendChild(attachBtn);
        }
      }

      targetContainer.appendChild(header);

      // URL row
      const urlRow = doc.createElement('div');
      urlRow.className = 'crawl-detail-row';
      const urlLabel = doc.createElement('strong');
      urlLabel.textContent = 'URL: ';
      urlRow.appendChild(urlLabel);

      const urlCode = doc.createElement('code');
      urlCode.className = 'crawl-url-code';
      urlCode.textContent = formatted.url || '(none)';
      urlRow.appendChild(urlCode);

      if (formatted.openHref) {
        const link = doc.createElement('a');
        link.href = formatted.openHref;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.className = 'crawl-external-link';
        link.textContent = ' ↗ 開く';
        urlRow.appendChild(link);
      }
      targetContainer.appendChild(urlRow);

      // Parent ID row
      const parentRow = doc.createElement('div');
      parentRow.className = 'crawl-detail-row';
      const parentLabel = doc.createElement('strong');
      parentLabel.textContent = '親ノード: ';
      parentRow.appendChild(parentLabel);
      const parentText = doc.createElement('span');
      parentText.textContent = formatted.parentId ? formatted.parentId : 'なし (起点)';
      parentRow.appendChild(parentText);
      targetContainer.appendChild(parentRow);

      // ── Actions Section ──
      const actionsSec = doc.createElement('div');
      actionsSec.className = 'crawl-detail-section';
      const actionsTitle = doc.createElement('h4');
      actionsTitle.textContent = `アクション (${formatted.actions.length})`;
      actionsSec.appendChild(actionsTitle);

      if (formatted.hasActions) {
        const actList = doc.createElement('ul');
        actList.className = 'crawl-detail-list';
        formatted.actions.forEach((act) => {
          const item = doc.createElement('li');
          item.className = 'crawl-action-item';
          const method = doc.createElement('span');
          method.className = 'crawl-method-badge';
          method.textContent = String(act.method || 'GET').toUpperCase();
          item.appendChild(method);

          const actUrl = doc.createElement('span');
          actUrl.textContent = ` ${redactLinkUrl(act.action || '')} `;
          item.appendChild(actUrl);

          const replayBtn = doc.createElement('button');
          replayBtn.type = 'button';
          replayBtn.className = 'history-btn crawl-action-btn disabled';
          replayBtn.disabled = true;
          replayBtn.setAttribute('aria-disabled', 'true');
          replayBtn.setAttribute('aria-label', 'アクション実行: not available in this version');
          replayBtn.tabIndex = 0;
          replayBtn.title = 'not available in this version';
          const rText = doc.createElement('span');
          rText.textContent = 'アクション実行';
          const rReason = doc.createElement('span');
          rReason.className = 'action-disabled-tag';
          rReason.textContent = ' (not available in this version)';
          replayBtn.append(rText, rReason);
          item.appendChild(replayBtn);

          const targetUrl = (act && act.action) || formatted.url || '';
          const currentScanId = (currentData && currentData.scan_id) || initialScanId || null;
          if (currentScanId && targetUrl) {
            const trafficLink = doc.createElement('a');
            trafficLink.className = 'history-btn crawl-traffic-link';
            trafficLink.href = buildTrafficLink(currentScanId, targetUrl, act.method || 'GET');
            trafficLink.textContent = '通信履歴を表示';
            item.appendChild(trafficLink);
          }

          actList.appendChild(item);
        });
        actionsSec.appendChild(actList);
      } else {
        const unavail = doc.createElement('div');
        unavail.className = 'crawl-unavailable-text';
        unavail.textContent = formatted.actionsUnavailableText;
        actionsSec.appendChild(unavail);
      }
      targetContainer.appendChild(actionsSec);

      // ── Inputs Section ──
      const inputsSec = doc.createElement('div');
      inputsSec.className = 'crawl-detail-section';
      const inputsTitle = doc.createElement('h4');
      inputsTitle.textContent = `入力 / パラメータ (${formatted.inputs.length})`;
      inputsSec.appendChild(inputsTitle);

      if (formatted.hasInputs) {
        const inpList = doc.createElement('ul');
        inpList.className = 'crawl-detail-list';
        formatted.inputs.forEach((inp) => {
          const item = doc.createElement('li');
          const nameSpan = doc.createElement('strong');
          nameSpan.textContent = String(inp.name || 'unnamed');
          item.appendChild(nameSpan);

          const typeSpan = doc.createElement('span');
          typeSpan.className = 'crawl-input-meta';
          typeSpan.textContent = ` (${inp.type || 'text'}, ${inp.carrier || 'input'})`;
          item.appendChild(typeSpan);
          inpList.appendChild(item);
        });
        inputsSec.appendChild(inpList);
      } else {
        const unavail = doc.createElement('div');
        unavail.className = 'crawl-unavailable-text';
        unavail.textContent = formatted.inputsUnavailableText;
        inputsSec.appendChild(unavail);
      }
      targetContainer.appendChild(inputsSec);

      // ── Linked Findings Section ──
      const findingsSec = doc.createElement('div');
      findingsSec.className = 'crawl-detail-section';
      const countInfo = formatNodeFindingCount(node);
      const findingsTitle = doc.createElement('h4');
      findingsTitle.textContent = `検出事項 (${countInfo.text})`;
      findingsSec.appendChild(findingsTitle);

      // Deep link to Findings view filtered to this URL
      if (formatted.url) {
        const linkWrap = doc.createElement('div');
        linkWrap.className = 'crawl-findings-link-wrap';
        if (formatted.canFilterFindings) {
          const findingsLink = doc.createElement('a');
          findingsLink.className = 'history-btn primary crawl-findings-deep-link';
          findingsLink.href = buildFindingsLink(initialScanId, formatted.url);
          findingsLink.textContent = countInfo.loaded
            ? `Findings 画面で確認 (${countInfo.count} 件) →`
            : `Findings 画面で確認 (件数不明) →`;
          linkWrap.appendChild(findingsLink);
        } else {
          const disabledBtn = doc.createElement('button');
          disabledBtn.type = 'button';
          disabledBtn.className = 'history-btn crawl-findings-deep-link disabled';
          disabledBtn.disabled = true;
          disabledBtn.setAttribute('aria-disabled', 'true');
          disabledBtn.title = '壊れた URL のため検出事項を URL で絞り込めません';
          disabledBtn.textContent = '検出事項を表示 (壊れた URL のため URL で絞り込めません)';
          linkWrap.appendChild(disabledBtn);
        }
        findingsSec.appendChild(linkWrap);
      }

      if (formatted.hasFindings) {
        const fList = doc.createElement('div');
        fList.className = 'crawl-findings-list';
        formatted.findings.forEach((f) => {
          const card = doc.createElement('div');
          card.className = 'crawl-finding-card';

          const sevBadge = doc.createElement('span');
          const sev = String(f.severity || 'info').toLowerCase();
          sevBadge.className = `crawl-sev-badge sev-${sev}`;
          sevBadge.textContent = String(f.severity || 'INFO').toUpperCase();
          card.appendChild(sevBadge);

          const fCheck = doc.createElement('strong');
          fCheck.textContent = ` ${f.check_type || 'finding'}`;
          card.appendChild(fCheck);

          const fViewer = doc.createElement('div');
          viewerLabelTargets.set(fViewer, f);
          applyFindingViewerLabel(fViewer, f);
          card.appendChild(fViewer);

          // Plain text ID display (no deep link invented)
          const fId = doc.createElement('div');
          fId.className = 'crawl-finding-id';
          fId.textContent = `ID: ${f.id || 'unknown'}`;
          card.appendChild(fId);

          if (f.field_name) {
            const fField = doc.createElement('div');
            fField.className = 'crawl-finding-field';
            fField.textContent = `対象フィールド: ${f.field_name}`;
            card.appendChild(fField);
          }

          if (f.verified) {
            const fVer = doc.createElement('span');
            fVer.className = 'crawl-verified-pill';
            fVer.textContent = '確証済み (verified)';
            card.appendChild(fVer);
          }

          if (f.finding_ref) {
            const fLinkWrap = doc.createElement('div');
            fLinkWrap.classList.add('crawl-mt-6');
            const fLink = doc.createElement('a');
            fLink.className = 'crawl-finding-item-link';
            fLink.href = buildFindingsLink(initialScanId, { findingId: f.finding_ref });
            fLink.textContent = 'Findings で詳細を開く →';
            fLinkWrap.appendChild(fLink);
            card.appendChild(fLinkWrap);
          }

          fList.appendChild(card);
        });
        findingsSec.appendChild(fList);
      } else {
        const unavail = doc.createElement('div');
        unavail.className = 'crawl-unavailable-text';
        unavail.textContent = countInfo.loaded
          ? formatted.findingsUnavailableText
          : '検出事項データ未読込 (unknown)';
        findingsSec.appendChild(unavail);
      }
      targetContainer.appendChild(findingsSec);

      // ── Metadata Section (Only if properties exist) ──
      const metaKeys = Object.keys(formatted.metadata);
      if (metaKeys.length > 0) {
        const metaSec = doc.createElement('div');
        metaSec.className = 'crawl-detail-section';
        const metaTitle = doc.createElement('h4');
        metaTitle.textContent = 'メタデータ';
        metaSec.appendChild(metaTitle);

        const metaList = doc.createElement('dl');
        metaList.className = 'crawl-meta-dl';
        metaKeys.forEach((k) => {
          const dt = doc.createElement('dt');
          dt.textContent = k;
          const dd = doc.createElement('dd');
          const val = formatted.metadata[k];
          dd.textContent = typeof val === 'object' ? JSON.stringify(val) : String(val);
          metaList.appendChild(dt);
          metaList.appendChild(dd);
        });
        metaSec.appendChild(metaList);
        targetContainer.appendChild(metaSec);
      }
    }

    // ── Helper: Open Detail Drawer (in Graph & List views) ──
    function openDetail(node, notInGraphTarget) {
      if (notInGraphTarget) {
        selectedNodeId = null;
        detailDrawer.hidden = false;

        const closeBtn = doc.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'crawl-drawer-close';
        closeBtn.textContent = '✕';
        closeBtn.title = '閉じる';
        closeBtn.setAttribute('aria-label', '詳細ドロワーを閉じる');
        closeBtn.addEventListener('click', () => {
          detailDrawer.hidden = true;
        });

        renderNodeDetailContent(detailDrawer, null, notInGraphTarget);
        detailDrawer.insertBefore(closeBtn, detailDrawer.firstChild);
        return;
      }

      if (!node) {
        detailDrawer.hidden = true;
        return;
      }
      selectedNodeId = node.id;
      detailDrawer.hidden = false;

      // Update URL hash state via history.replaceState (so back/forward & reload restore state)
      if (typeof window !== 'undefined' && window.location && window.history && window.history.replaceState) {
        const safeNodeUrl = redactLinkUrl(node.url || '');
        const nextHash = buildCrawlHash({
          scanId: initialScanId,
          nodeId: node.id,
          url: safeNodeUrl && safeNodeUrl !== '[redacted-url]' ? safeNodeUrl : undefined,
          mode: currentMode !== 'graph' ? currentMode : undefined,
          kind: currentKindFilter !== 'all' ? currentKindFilter : undefined,
          search: searchQuery || undefined,
        });
        (window.VulixAppShell || require('./app-shell.js')).replaceRouteHash(window, nextHash);
      }

      // Close button
      const closeBtn = doc.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'crawl-drawer-close';
      closeBtn.textContent = '✕';
      closeBtn.title = '閉じる';
      closeBtn.setAttribute('aria-label', '詳細ドロワーを閉じる');
      closeBtn.addEventListener('click', () => {
        detailDrawer.hidden = true;
      });

      renderNodeDetailContent(detailDrawer, node);
      detailDrawer.insertBefore(closeBtn, detailDrawer.firstChild);
    }

    // ── Render 1: Graph SVG ──
    function renderGraphView(filteredNodes, edges) {
      if (typeof svgViewport.replaceChildren === 'function') {
        svgViewport.replaceChildren();
      } else {
        while (svgViewport.firstChild) svgViewport.removeChild(svgViewport.firstChild);
      }

      if (!filteredNodes || filteredNodes.length === 0) {
        return;
      }

      const layout = layoutGraph(filteredNodes, edges);

      // Render edges
      layout.edges.forEach((edge) => {
        const path = createSvgElement('path', {
          d: edge.pathData,
          class: 'crawl-svg-edge',
          'marker-end': 'url(#crawl-arr)',
        }, doc);
        svgViewport.appendChild(path);

        // Edge source dot
        const dot = createSvgElement('circle', {
          cx: String(edge.x1),
          cy: String(edge.y1),
          r: '3',
          class: 'crawl-svg-edge-dot',
        }, doc);
        svgViewport.appendChild(dot);
      });

      // Render nodes
      layout.nodes.forEach((n) => {
        const displayLabel = (n.original?.metadata?.state_key || n.label)
          ? redactNodeLabel(n.original?.metadata?.state_key || n.label)
          : (redactLinkUrl(n.url || '') || String(n.id));
        const ariaLabel = n.label ? redactNodeLabel(n.label) : String(n.id);
        const g = createSvgElement('g', {
          transform: `translate(${n.x},${n.y})`,
          class: `crawl-svg-node ${selectedNodeId === n.id ? 'selected' : ''}`,
          'data-id': n.id,
          'tabindex': '0', 'role': 'button', 'aria-label': ariaLabel || String(n.id),
        }, doc);

        const kindClass = KIND_CLASSES[n.kind] || KIND_CLASSES.unknown;
        const findingsCount = Array.isArray(n.findings) ? n.findings.length : 0;

        const rect = createSvgElement('rect', {
          width: String(n.width),
          height: String(n.height),
          rx: '6',
          class: `crawl-svg-node-rect ${kindClass}${findingsCount > 0 ? ' has-findings' : ''}${selectedNodeId === n.id ? ' is-selected' : ''}`,
        }, doc);
        g.appendChild(rect);

        // Kind dot
        const dot = createSvgElement('circle', {
          cx: '14',
          cy: String(n.height / 2),
          r: '4',
          class: `crawl-svg-kind-dot ${kindClass}`,
        }, doc);
        g.appendChild(dot);

        // Node title
        const textTitle = createSvgElement('text', {
          x: '24',
          y: String(n.height / 2 - 3),
          class: 'crawl-svg-title',
        }, doc);
        textTitle.textContent = displayLabel.length > 18 ? displayLabel.slice(0, 17) + '…' : displayLabel;
        g.appendChild(textTitle);

        // Subtitle: inputs / findings
        const textSub = createSvgElement('text', {
          x: '24',
          y: String(n.height / 2 + 10),
          class: 'crawl-svg-subtitle',
        }, doc);
        const inCount = Array.isArray(n.inputs) ? n.inputs.length : 0;
        textSub.textContent = findingsCount > 0
          ? `${inCount} in · ${findingsCount} vuln`
          : `${inCount} inputs`;
        if (n.projectionLayer) textSub.textContent = `${n.provenance || ''} · ${n.execution} · ${n.inspection_status || 'unknown'}`;
        g.appendChild(textSub);

        g.addEventListener('click', (ev) => {
          ev.stopPropagation();
          openDetail(n);
          // Highlight node in SVG
          svgViewport.querySelectorAll('.crawl-svg-node').forEach((el) => el.classList.remove('selected'));
          g.classList.add('selected');
        });
        g.addEventListener('keydown', (ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openDetail(n); }
        });

        svgViewport.appendChild(g);
      });

      applyTransform();
    }

    // ── Render 2: Explorer (Tree + Detail) ──
    function renderExplorerView(filteredNodes) {
      const treeRoot = typeof explorerTree.getRootNode === 'function' ? explorerTree.getRootNode() : doc;
      const prevActive = treeRoot && treeRoot.activeElement;
      const wasFocused = Boolean(
        prevActive && typeof explorerTree.contains === 'function' && explorerTree.contains(prevActive)
        && prevActive.classList && prevActive.classList.contains('crawl-tree-row')
      );
      const prevFocusedId = wasFocused && typeof prevActive.getAttribute === 'function'
        ? prevActive.getAttribute('data-node-id')
        : null;

      if (typeof explorerTree.replaceChildren === 'function') {
        explorerTree.replaceChildren();
      } else {
        while (explorerTree.firstChild) explorerTree.removeChild(explorerTree.firstChild);
      }

      if (!filteredNodes || filteredNodes.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'crawl-detail-empty';
        empty.textContent = '一致するノードがありません';
        explorerTree.appendChild(empty);
        renderNodeDetailContent(explorerDetail, null);
        return;
      }

      const byId = new Map();
      filteredNodes.forEach((n) => byId.set(n.id, n));

      const children = new Map();
      filteredNodes.forEach((n) => {
        if (n.parent_id && byId.has(n.parent_id)) {
          if (!children.has(n.parent_id)) children.set(n.parent_id, []);
          children.get(n.parent_id).push(n.id);
        }
      });

      const roots = filteredNodes.filter((n) => !n.parent_id || !byId.has(n.parent_id));

      function syncExplorerRoving(targetRow) {
        const allRows = Array.from(explorerTree.querySelectorAll('.crawl-tree-row'));
        allRows.forEach((r) => r.setAttribute('tabindex', '-1'));
        const target = (targetRow && allRows.includes(targetRow)) ? targetRow : (allRows[0] || null);
        if (target) target.setAttribute('tabindex', '0');
        return target;
      }

      function buildTreeNode(nodeId, depth) {
        const n = byId.get(nodeId);
        if (!n) return null;

        const row = doc.createElement('div');
        row.className = `crawl-tree-row ${selectedNodeId === n.id ? 'selected' : ''}`;
        row.style.paddingLeft = `${depth * 16 + 8}px`;
        row.setAttribute('data-node-id', String(n.id));
        row.setAttribute('tabindex', '-1');
        row.setAttribute('role', 'treeitem');
        row.setAttribute('aria-selected', selectedNodeId === n.id ? 'true' : 'false');
        const safeTreeLabel = (n.label ? redactNodeLabel(n.label) : redactLinkUrl(String(n.url || ''))) || String(n.id);
        row.setAttribute('aria-label', safeTreeLabel);

        const dot = doc.createElement('span');
        dot.className = `crawl-tree-dot ${KIND_CLASSES[n.kind] || KIND_CLASSES.unknown}`;
        row.appendChild(dot);

        const label = doc.createElement('span');
        label.className = 'crawl-tree-label';
        label.textContent = safeTreeLabel;
        row.appendChild(label);

        const fc = Array.isArray(n.findings) ? n.findings.length : 0;
        if (fc > 0) {
          const vulnBadge = doc.createElement('span');
          vulnBadge.className = 'crawl-tree-vuln';
          vulnBadge.textContent = `${fc}`;
          row.appendChild(vulnBadge);
        }

        const onSelectRow = () => {
          selectedNodeId = n.id;
          explorerTree.querySelectorAll('.crawl-tree-row').forEach((r) => {
            r.classList.remove('selected');
            r.setAttribute('aria-selected', 'false');
          });
          row.classList.add('selected');
          row.setAttribute('aria-selected', 'true');
          syncExplorerRoving(row);
          renderNodeDetailContent(explorerDetail, n);
        };
        row.addEventListener('click', onSelectRow);
        row.addEventListener('focus', () => syncExplorerRoving(row));
        row.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onSelectRow();
          } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
            e.preventDefault();
            const allRows = Array.from(explorerTree.querySelectorAll('.crawl-tree-row'));
            const idx = allRows.indexOf(row);
            let next = null;
            if (e.key === 'ArrowDown' && idx >= 0) next = allRows[idx + 1];
            else if (e.key === 'ArrowUp' && idx > 0) next = allRows[idx - 1];
            else if (e.key === 'Home' && allRows.length > 0) next = allRows[0];
            else if (e.key === 'End' && allRows.length > 0) next = allRows[allRows.length - 1];
            if (next) {
              syncExplorerRoving(next);
              if (typeof next.focus === 'function') next.focus();
            }
          }
        });

        const wrap = doc.createElement('div');
        wrap.appendChild(row);

        const kids = children.get(nodeId) || [];
        kids.forEach((kId) => {
          const childNode = buildTreeNode(kId, depth + 1);
          if (childNode) wrap.appendChild(childNode);
        });

        return wrap;
      }

      roots.forEach((r) => {
        const item = buildTreeNode(r.id, 0);
        if (item) explorerTree.appendChild(item);
      });

      // Show first selected or first root node detail
      const activeNode = selectedNodeId ? byId.get(selectedNodeId) : roots[0];
      if (activeNode) {
        selectedNodeId = activeNode.id;
        renderNodeDetailContent(explorerDetail, activeNode);
      }

      const renderedRows = Array.from(explorerTree.querySelectorAll('.crawl-tree-row'));
      renderedRows.forEach((r) => {
        const isSel = selectedNodeId != null && r.getAttribute('data-node-id') === String(selectedNodeId);
        r.classList.toggle('selected', isSel);
        r.setAttribute('aria-selected', isSel ? 'true' : 'false');
      });
      let initialRow = null;
      if (wasFocused) {
        initialRow = renderedRows.find((r) => r.getAttribute('data-node-id') === prevFocusedId) || renderedRows[0] || null;
      } else if (selectedNodeId != null) {
        initialRow = renderedRows.find((r) => r.getAttribute('data-node-id') === String(selectedNodeId)) || renderedRows[0] || null;
      } else {
        initialRow = renderedRows[0] || null;
      }
      const targetRow = syncExplorerRoving(initialRow);
      if (wasFocused && targetRow && typeof targetRow.focus === 'function') {
        targetRow.focus();
      }
    }

    // ── Render 3: List View (Table) ──
    function renderListView(filteredNodes) {
      const listRoot = typeof listSurface.getRootNode === 'function' ? listSurface.getRootNode() : doc;
      const prevActive = listRoot && listRoot.activeElement;
      const wasFocused = Boolean(
        prevActive && typeof listSurface.contains === 'function' && listSurface.contains(prevActive)
        && prevActive.classList && prevActive.classList.contains('crawl-clickable')
      );
      const prevFocusedId = wasFocused && typeof prevActive.getAttribute === 'function'
        ? prevActive.getAttribute('data-node-id')
        : null;

      if (typeof listSurface.replaceChildren === 'function') {
        listSurface.replaceChildren();
      } else {
        while (listSurface.firstChild) listSurface.removeChild(listSurface.firstChild);
      }

      if (!filteredNodes || filteredNodes.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'crawl-detail-empty';
        empty.textContent = '一致するノードがありません';
        listSurface.appendChild(empty);
        return;
      }

      const tableWrap = doc.createElement('div');
      tableWrap.className = 'ui-table-wrap';

      const table = doc.createElement('table');
      table.className = 'ui-table';

      const thead = doc.createElement('thead');
      const trH = doc.createElement('tr');
      ['種別', 'ラベル', 'URL', 'アクション', '入力', '検出事項'].forEach((h) => {
        const th = doc.createElement('th');
        th.textContent = h;
        trH.appendChild(th);
      });
      thead.appendChild(trH);
      table.appendChild(thead);

      const tbody = doc.createElement('tbody');
      function syncListRoving(targetTr) {
        const allRows = Array.from(tbody.querySelectorAll('tr.crawl-clickable'));
        allRows.forEach((r) => r.setAttribute('tabindex', '-1'));
        const target = (targetTr && allRows.includes(targetTr)) ? targetTr : (allRows[0] || null);
        if (target) target.setAttribute('tabindex', '0');
        return target;
      }

      filteredNodes.forEach((n) => {
        const tr = doc.createElement('tr');
        tr.classList.add('crawl-clickable');
        if (selectedNodeId === n.id) tr.classList.add('selected-row');
        tr.setAttribute('data-node-id', String(n.id));
        tr.setAttribute('tabindex', '-1');
        tr.setAttribute('role', 'button');
        const safeListUrl = redactLinkUrl(String(n.url || ''));
        const safeListLabel = (n.label ? redactNodeLabel(n.label) : safeListUrl) || String(n.id);
        tr.setAttribute('aria-label', `${safeListLabel} の詳細`);

        // Kind
        const tdKind = doc.createElement('td');
        const kBadge = doc.createElement('span');
        kBadge.className = `crawl-kind-badge kind-${n.kind}`;
        kBadge.textContent = KIND_LABELS[n.kind] || n.kind;
        tdKind.appendChild(kBadge);
        tr.appendChild(tdKind);

        // Label
        const tdLabel = doc.createElement('td');
        tdLabel.textContent = safeListLabel;
        tr.appendChild(tdLabel);

        // URL
        const tdUrl = doc.createElement('td');
        const code = doc.createElement('code');
        code.textContent = safeListUrl;
        tdUrl.appendChild(code);
        tr.appendChild(tdUrl);

        // Actions count
        const tdAct = doc.createElement('td');
        tdAct.textContent = Array.isArray(n.actions) && n.actions.length > 0 ? `${n.actions.length}` : '—';
        tr.appendChild(tdAct);

        // Inputs count
        const tdIn = doc.createElement('td');
        tdIn.textContent = Array.isArray(n.inputs) && n.inputs.length > 0 ? `${n.inputs.length}` : '—';
        tr.appendChild(tdIn);

        // Findings count
        const tdF = doc.createElement('td');
        const fc = Array.isArray(n.findings) ? n.findings.length : 0;
        if (fc > 0) {
          const badge = doc.createElement('span');
          badge.className = 'crawl-sev-badge sev-critical';
          badge.textContent = `${fc}件`;
          tdF.appendChild(badge);
        } else {
          tdF.textContent = '0件';
        }
        tr.appendChild(tdF);

        const onSelectTr = () => {
          selectedNodeId = n.id;
          tbody.querySelectorAll('tr').forEach((row) => row.classList.remove('selected-row'));
          tr.classList.add('selected-row');
          syncListRoving(tr);
          openDetail(n);
        };
        tr.addEventListener('click', onSelectTr);
        tr.addEventListener('focus', () => syncListRoving(tr));
        tr.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onSelectTr();
          } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
            e.preventDefault();
            const allRows = Array.from(tbody.querySelectorAll('tr.crawl-clickable'));
            const idx = allRows.indexOf(tr);
            let next = null;
            if (e.key === 'ArrowDown' && idx >= 0) next = allRows[idx + 1];
            else if (e.key === 'ArrowUp' && idx > 0) next = allRows[idx - 1];
            else if (e.key === 'Home' && allRows.length > 0) next = allRows[0];
            else if (e.key === 'End' && allRows.length > 0) next = allRows[allRows.length - 1];
            if (next) {
              syncListRoving(next);
              if (typeof next.focus === 'function') next.focus();
            }
          }
        });

        tbody.appendChild(tr);
      });

      table.appendChild(tbody);
      tableWrap.appendChild(table);
      listSurface.appendChild(tableWrap);

      const renderedListRows = Array.from(tbody.querySelectorAll('tr.crawl-clickable'));
      let initialTr = null;
      if (wasFocused) {
        initialTr = renderedListRows.find((r) => r.getAttribute('data-node-id') === prevFocusedId) || renderedListRows[0] || null;
      } else if (selectedNodeId != null) {
        initialTr = renderedListRows.find((r) => r.getAttribute('data-node-id') === String(selectedNodeId)) || renderedListRows[0] || null;
      } else {
        initialTr = renderedListRows[0] || null;
      }
      const targetTr = syncListRoving(initialTr);
      if (wasFocused && targetTr && typeof targetTr.focus === 'function') {
        targetTr.focus();
      }
    }

    // ── Helper: Render Active Mode ──
    function renderActiveMode() {
      if (currentMode === 'knowledge' || currentMode === 'tasks') {
        loadKnowledgeOrTaskView(currentMode);
        return;
      }
      if (!currentData) return;
      if (currentMode === 'graph' && layerSelect.value !== 'crawl') {
        if (!dualData) return;
        const filters = {};
        Object.entries(graphFilters).forEach(([key, control]) => { if (key !== 'layer') filters[key === 'entityKind' ? 'kind' : key] = control.value; });
        const projected = projectGraphLayer(dualData, layerSelect.value, filters);
        const nodes = searchNodes(projected.nodes, searchQuery);
        const visible = nodes.slice(0, Math.min(graphLimit, 1000));
        const s = dualData.exploration || {};
        graphSummary.textContent = `探索候補 ${s.candidate_count ?? '不明'} 件（母数不明・変動中${s.truncated ? '・切詰めあり' : ''}） ${JSON.stringify(s.by_status || {})} / 検査 Coverage（TestSurfaceRef 状態件数） ${JSON.stringify(s.inspection_by_status || {})} / 残予算 ${s.remaining_budget ?? '不明'} / 再計画 ${s.replan_reason || '記録なし'} / checkpoint時刻 ${s.updated_at ? new Date(s.updated_at * 1000).toISOString() : '不明'} / revision ${s.revision ?? '不明'} / 表示 ${visible.length}/${nodes.length}（最大1000）`;
        expandGraph.disabled = visible.length >= nodes.length || visible.length >= 1000;
        hideBanner(); renderGraphView(visible, projected.edges); return;
      }
      graphSummary.textContent = ''; expandGraph.disabled = true;
      const allNodes = currentData.nodes || [];
      const searched = searchNodes(allNodes, searchQuery);
      const filtered = filterNodesByKind(searched, currentKindFilter);

      if (filtered.length === 0) {
        showBanner('empty', '検索・フィルタ条件に一致するノードがありません。');
      } else {
        hideBanner();
      }

      if (currentMode === 'graph') {
        renderGraphView(filtered, currentData.edges || []);
      } else if (currentMode === 'explorer') {
        renderExplorerView(filtered);
      } else if (currentMode === 'list') {
        renderListView(filtered);
      }
    }

    // ── Data Loader ──
    async function loadCrawlGraph(scanId) {
      initialScanId = scanId || initialScanId;
      hideBanner();
      showBanner('loading', 'クロールグラフを読み込み中...');

      const endpoint = initialScanId
        ? `/api/v1/scans/${encodeURIComponent(initialScanId)}/crawl-graph`
        : '/api/v1/scan/crawl-graph';

      try {
        const result = await api.get(endpoint);
        // manifest の初回生成でグラフ応答を遅らせないよう、グラフ取得後に読む
        loadViewerState();
        if (!result.ok || !result.data) {
          showBanner('error', `クロールグラフの取得に失敗しました (${result.errorMessage || 'HTTP ' + result.status})。`, '再試行', () => {
            loadCrawlGraph(initialScanId);
          });
          completenessBadge.className = 'crawl-badge crawl-badge-unknown';
          completenessBadge.textContent = '取得失敗';
          reasonsTooltip.textContent = result.errorMessage || '';
          return false;
        }

        currentData = result.data;
        const completenessInfo = formatCompleteness(currentData.completeness, currentData.completeness_reasons);

        completenessBadge.className = `crawl-badge ${completenessInfo.badgeClass}`;
        completenessBadge.textContent = completenessInfo.badgeText;
        reasonsTooltip.textContent = completenessInfo.reasons.join(' · ');

        // Update context text if options.onContextUpdated is provided
        if (typeof options.onContextUpdated === 'function') {
          options.onContextUpdated(currentData.scan_id || initialScanId || '—', completenessInfo.badgeText);
        }

        if (!currentData.nodes || currentData.nodes.length === 0) {
          showBanner('empty', 'クロール結果のノードが存在しません（スキャン未開始または巡回ページなし）。');
          renderActiveMode();
          return true;
        }

        hideBanner();
        renderActiveMode();

        // Node / URL lookup from options or route (Crawl graph modes only; Knowledge/Task modes resolve their own IDs)
        if ((targetUrl || targetNodeId) && ['graph', 'explorer', 'list'].includes(currentMode)) {
          const lookup = findCrawlNode(currentData.nodes, { url: targetUrl, nodeId: targetNodeId });
          if (lookup.found) {
            selectedNodeId = lookup.node.id;
            openDetail(lookup.node);
          } else {
            const safeMissing = (targetUrl ? redactLinkUrl(targetUrl) : '') || targetNodeId;
            showBanner('empty', `指定されたURL/ノードはクロールグラフに存在しません (not in crawl graph): ${safeMissing}`);
            openDetail(null, { url: targetUrl, nodeId: targetNodeId });
          }
        }

        return true;
      } catch (err) {
        showBanner('error', `通信エラーが発生しました: ${err.message || 'Error'}`, '再試行', () => {
          loadCrawlGraph(initialScanId);
        });
        return false;
      }
    }

    // ── Load scan options into selector dropdown ──
    async function loadScansList() {
      try {
        const scansUrl = (global.VulixWorkspace && typeof global.VulixWorkspace.scansEndpoint === 'function')
          ? global.VulixWorkspace.scansEndpoint()
          : '/api/v1/scans';
        const result = await api.get(scansUrl);
        if (result.ok && result.data && Array.isArray(result.data.scans)) {
          // Keep the first default option
          while (scanSelect.children.length > 1) {
            scanSelect.removeChild(scanSelect.lastChild);
          }
          const sharedTargetRedactor = global.VulixWorkspaceModule && global.VulixWorkspaceModule.redactTargetDisplayUrl;
          const redactScanTarget = (raw) => (typeof sharedTargetRedactor === 'function'
            ? sharedTargetRedactor(raw, redactLinkUrl)
            : redactLinkUrl(raw));
          result.data.scans.forEach((s) => {
            if (!s || !s.id) return;
            const opt = doc.createElement('option');
            opt.value = s.id;
            opt.textContent = `${s.id} (${s.target ? redactScanTarget(s.target) : 'target'})`;
            if (s.id === initialScanId) opt.selected = true;
            scanSelect.appendChild(opt);
          });
        }
      } catch (_) {
        // Scans list error is non-fatal
      }
    }

    // ── Event Handlers Wiring ──
    modeBtnGraph.addEventListener('click', () => setMode('graph'));
    modeBtnExplorer.addEventListener('click', () => setMode('explorer'));
    modeBtnList.addEventListener('click', () => setMode('list'));
    modeBtnKnowledge.addEventListener('click', () => setMode('knowledge'));
    modeBtnTasks.addEventListener('click', () => setMode('tasks'));

    kindSelect.addEventListener('change', () => {
      currentKindFilter = kindSelect.value;
      renderActiveMode();
    });

    searchInput.addEventListener('input', () => {
      searchQuery = searchInput.value;
      renderActiveMode();
    });

    scanSelect.addEventListener('change', () => {
      // 別の画面へ移った直後なら、URL を書き戻さない。
      if (typeof window !== 'undefined' && window.location
          && !(window.VulixAppShell || require('./app-shell.js')).isSameRoute(window, '#/crawl')) return;
      ++graphRequest; dualData = null;
      const selectedId = scanSelect.value;
      initialScanId = selectedId || null;
      currentKnowledgeData = null;
      currentTaskData = null;
      currentKnowledgeScanId = null;
      currentTaskScanId = null;
      if (typeof window !== 'undefined' && window.location) {
        if (initialScanId) {
          window.location.hash = `#/crawl?scan=${encodeURIComponent(initialScanId)}`;
        } else {
          window.location.hash = '#/crawl';
        }
      }
      loadCrawlGraph(initialScanId);
      if (layerSelect.value !== 'crawl') loadDualGraph();
    });

    reloadBtn.addEventListener('click', () => {
      if (layerSelect.value !== 'crawl') loadDualGraph();
      currentKnowledgeData = null;
      currentTaskData = null;
      currentKnowledgeScanId = null;
      currentTaskScanId = null;
      loadCrawlGraph(initialScanId);
    });

    // Zoom controls
    zoomInBtn.addEventListener('click', () => {
      viewScale = Math.min(3.0, viewScale * 1.25);
      applyTransform();
    });
    zoomOutBtn.addEventListener('click', () => {
      viewScale = Math.max(0.2, viewScale * 0.8);
      applyTransform();
    });
    zoomResetBtn.addEventListener('click', () => {
      viewScale = 1.0;
      viewTx = 0;
      viewTy = 0;
      applyTransform();
    });

    // Graph Surface Panning & Wheel Zoom
    graphSurface.addEventListener('mousedown', (ev) => {
      if (ev.target.closest('.crawl-svg-node')) return;
      isPanning = true;
      panStartX = ev.clientX - viewTx;
      panStartY = ev.clientY - viewTy;
    });

    if (typeof window !== 'undefined') {
      window.addEventListener('mousemove', (ev) => {
        if (!isPanning) return;
        viewTx = ev.clientX - panStartX;
        viewTy = ev.clientY - panStartY;
        applyTransform();
      });

      window.addEventListener('mouseup', () => {
        isPanning = false;
      });
    }

    graphSurface.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const zoomFactor = ev.deltaY < 0 ? 1.1 : 0.9;
      viewScale = Math.max(0.2, Math.min(3.0, viewScale * zoomFactor));
      applyTransform();
    });

    const onKeyEscape = (ev) => {
      if (ev.key === 'Escape' && !detailDrawer.hidden) {
        detailDrawer.hidden = true;
      }
    };
    doc.addEventListener('keydown', onKeyEscape);

    // Initial fetch
    const refreshTimer = global.setInterval ? global.setInterval(() => {
      if (currentMode === 'graph' && layerSelect.value !== 'crawl') loadDualGraph();
    }, 5000) : null;
    // Node（テスト等）では未 destroy のタイマーがイベントループを保持し続けるため unref する（ブラウザの数値 ID には unref が無い）。
    if (refreshTimer !== null && typeof refreshTimer.unref === 'function') refreshTimer.unref();
    loadScansList();
    if (currentMode === 'knowledge' || currentMode === 'tasks') {
      [modeBtnGraph, modeBtnExplorer, modeBtnList, modeBtnKnowledge, modeBtnTasks].forEach((b) => {
        const isActive = b.dataset.mode === currentMode;
        b.classList.toggle('active', isActive);
        b.setAttribute('aria-pressed', String(isActive));
      });
      graphSurface.hidden = true;
      explorerSurface.hidden = true;
      listSurface.hidden = true;
      knowledgeSurface.hidden = currentMode !== 'knowledge';
      taskSurface.hidden = currentMode !== 'tasks';
      zoomGroup.classList.add('crawl-hidden');
    }
    loadCrawlGraph(initialScanId);
    if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(root, {
        locale: (doc && doc.documentElement && doc.documentElement.lang) || 'ja',
      });
    }

    return {
      root: root,
      loadCrawlGraph: loadCrawlGraph,
      destroy: () => {
        destroyed = true; ++graphRequest;
        if (refreshTimer !== null) global.clearInterval(refreshTimer);
        doc.removeEventListener('keydown', onKeyEscape);
        if (typeof container.replaceChildren === 'function') {
          container.replaceChildren();
        } else {
          while (container.firstChild) container.removeChild(container.firstChild);
        }
      },
    };
  }

  /**
   * Factory function to create Crawl module definition for ModuleRegistry.
   *
   * @param {Object} options
   * @returns {Object} Module definition
   */
  function createCrawlModule(options = {}) {
    let activeScope = null;
    let viewInstance = null;

    return {
      id: 'crawl',
      title: 'Crawl',
      route: '#/crawl',
      mount: function (route) {
        if (options.titleEl) {
          options.titleEl.textContent = 'Crawl';
        }
        if (options.contextEl) {
          options.contextEl.textContent = '';
        }
        if (typeof options.clearMessage === 'function') {
          options.clearMessage();
        }
        if (typeof options.hideOthers === 'function') {
          options.hideOthers();
        }

        if (options.surfaceEl) {
          options.surfaceEl.hidden = false;
          activeScope = options.api && typeof options.api.createScope === 'function'
            ? options.api.createScope()
            : options.api;

          viewInstance = renderCrawlView(options.surfaceEl, {
            api: activeScope,
            scanId: route && route.scanId ? route.scanId : null,
            nodeId: route && route.nodeId ? route.nodeId : null,
            taskId: route && route.taskId ? route.taskId : null,
            url: route && route.url ? route.url : null,
            mode: route && route.mode ? route.mode : null,
            kind: route && route.kind ? route.kind : null,
            search: route && route.search ? route.search : null,
            onContextUpdated: (scanId, completeness) => {
              if (options.contextEl) {
                if (global.VulixAppShell && typeof global.VulixAppShell.renderScanStatus === 'function') {
                  // crawl の完全性は scan の実行状態ではないので、状態として渡さない。
                  global.VulixAppShell.renderScanStatus({ scan_id: scanId, status: 'snapshot', freshness: 'snapshot' });
                } else {
                  options.contextEl.textContent = `Scan ${scanId || '—'} · ${completeness || 'unknown'}`;
                }
              }
            },
          });
        }
      },
      unmount: function () {
        if (activeScope && typeof activeScope.cancelAll === 'function') {
          activeScope.cancelAll('Crawl module unmounted');
        }
        activeScope = null;
        if (viewInstance && typeof viewInstance.destroy === 'function') {
          viewInstance.destroy();
          viewInstance = null;
        }
        if (options.surfaceEl) {
          options.surfaceEl.hidden = true;
        }
      },
    };
  }

  const exportObj = {
    SCHEMA_VERSION: SCHEMA_VERSION,
    projectGraphLayer, acceptGraphResponse,
    formatCompleteness: formatCompleteness,
    formatNodeFindingCount: formatNodeFindingCount,
    describeFindingViewer: describeFindingViewer,
    formatNodeDetail: formatNodeDetail,
    searchNodes: searchNodes,
    filterNodesByKind: filterNodesByKind,
    findCrawlNode: findCrawlNode,
    layoutGraph: layoutGraph,
    buildFindingsLink: buildFindingsLink,
    buildTrafficLink: buildTrafficLink,
    buildCrawlHash: buildCrawlHash,
    parseCrawlHash: parseCrawlHash,
    redactLinkUrl: redactLinkUrl,
    resolveCrawlNodeActions: resolveCrawlNodeActions,
    renderCrawlView: renderCrawlView,
    createCrawlModule: createCrawlModule,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportObj;
  }
  if (global) {
    global.VulixCrawlModule = exportObj;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
