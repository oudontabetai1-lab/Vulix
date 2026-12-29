/**
 * traffic-module.js — Safe, Read-Only Traffic view module for Vulix /app shell
 *
 * Provides a read-only HTTP traffic inspector backed by the audit log
 * (output/<scan>/http_requests.jsonl) recorded by Vulix.
 *
 * INVARIANTS:
 * - Read-only view only: no capture engine, proxy, MITM, replay, or mutation.
 * - Action entry points (replay, mutate, send-to-proxy) are shown disabled with
 *   reason 'not available in this version' unless declared by backend capabilities.
 * - Strict redaction: credentials, Authorization/Cookie/Set-Cookie header values,
 *   URL userinfo, and query secrets are masked before rendering in the DOM or export.
 * - Bounded windowed/chunked rendering prevents UI freeze on 10,000+ log lines.
 * - Cross-links to Findings display 'unknown' (never 0) until findings data is loaded.
 * - URL hash retains non-secret facet selection (scan, entry, method, status, source, type); free-text filters are kept in memory only.
 */
(function (global) {
  'use strict';

  const SENSITIVE_KEY_REGEX = /(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|cookie|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])|(?:^|[._-])(?:auth|authentication|authorization|session|otp|ticket)$)/i;
  const PAGE_SIZE = 100;
  const MAX_SEARCH_LEN = 256;
  const SEARCH_DEBOUNCE_MS = 120;
  const VALID_ENTRY_ID_RE = /^[A-Za-z0-9._:-]{1,256}$/;
  function isValidTrafficEntryId(value) {
    return typeof value === 'string' && VALID_ENTRY_ID_RE.test(value) && !value.includes('..');
  }

  function escapeHtml(value) {
    if (value == null) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function redactDisplayUrl(raw) {
    if (!raw || typeof raw !== 'string') return raw || '';
    const str = raw.trim();
    if (!str) return '';
    let parsed;
    try {
      parsed = new URL(str);
    } catch (_) {
      return '[redacted-url]';
    }
    if (!/^https?:$/.test(parsed.protocol) || !parsed.hostname) {
      return '[redacted-url]';
    }
    // userinfo: http://user:pass@host -> http://<redacted>@host
    const url = str.replace(/\b(https?:\/\/)[^\s/?#@]+@/gi, '$1<redacted>@');
    const cut = url.search(/[?#]/);
    let before = cut === -1 ? url : url.slice(0, cut);
    let tail = cut === -1 ? '' : url.slice(cut);
    const maskParam = function (match, sep, k) {
      let decoded = k;
      try { decoded = decodeURIComponent(k); } catch (_) {}
      if (SENSITIVE_KEY_REGEX.test(k) || SENSITIVE_KEY_REGEX.test(decoded)) {
        return sep + k + '=<redacted>';
      }
      return match;
    };
    if (before.includes(';') || before.includes('&')) {
      before = before.replace(/([;&])([^;&=/?#\s]+)=([^;&/\s]*)/g, maskParam);
    }
    if (tail) {
      tail = tail.replace(/([?&#;])([^&=?#;\s]+)=([^&#;\s]*)/g, maskParam);
    }
    return before + tail;
  }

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

  function redactDisplayText(raw) {
    if (!raw || typeof raw !== 'string') return raw || '';
    let text = String(raw).replace(/\b(https?:\/\/)[^\s/?#@]+@/gi, '$1<redacted>@');
    text = text.replace(/([?&;,\s{}"'])([^&=?#;\s{}"']+)=([^&#;\s,"'}]*)/g, function (match, prefix, k, v) {
      if (SENSITIVE_KEY_REGEX.test(k)) {
        return prefix + k + '=<redacted>';
      }
      return match;
    });
    text = text.replace(/\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*/gi, '$1<redacted>');
    text = text.replace(/\b(Basic\s+)[A-Za-z0-9+/=]+/gi, '$1<redacted>');
    return text;
  }

  function formatBytes(bytes) {
    if (bytes == null || isNaN(bytes)) return '—';
    const num = Number(bytes);
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / (1024 * 1024)).toFixed(1)} MB`;
  }

  function formatStatusClass(status) {
    if (!status) return 'traffic-status-unknown';
    const s = Number(status);
    if (s >= 200 && s < 300) return 'traffic-status-2xx';
    if (s >= 300 && s < 400) return 'traffic-status-3xx';
    if (s >= 400 && s < 500) return 'traffic-status-4xx';
    if (s >= 500) return 'traffic-status-5xx';
    return 'traffic-status-other';
  }

  function formatMethodClass(method) {
    const m = String(method || '').toUpperCase();
    if (m === 'GET') return 'traffic-method-get';
    if (m === 'POST') return 'traffic-method-post';
    if (m === 'PUT') return 'traffic-method-put';
    if (m === 'DELETE') return 'traffic-method-delete';
    return 'traffic-method-other';
  }

  function buildTrafficHash(scanId, entryId, filters) {
    const params = new URLSearchParams();
    if (scanId) params.set('scan', scanId);
    if (entryId) params.set('entry', entryId);
    if (filters) {
      if (filters.method && filters.method !== 'all') params.set('method', filters.method);
      if (filters.status && filters.status !== 'all') params.set('status', filters.status);
      if (filters.source && filters.source !== 'all') params.set('source', filters.source);
      if (filters.type && filters.type !== 'all') params.set('type', filters.type);
    }
    const q = params.toString();
    return q ? `#/traffic?${q}` : '#/traffic';
  }

  // 伏せて [redacted-url] になる URL は別々のものが同じ文字列になるので、件数にもリンクにも使わない。
  function isHiddenUrl(url) {
    return redactLinkUrl(url) === '[redacted-url]';
  }

  function buildCrawlLink(scanId, url) {
    const params = new URLSearchParams();
    if (scanId) params.set('scan', scanId);
    if (url && !isHiddenUrl(url)) params.set('url', redactLinkUrl(url));
    const q = params.toString();
    return q ? `#/crawl?${q}` : '#/crawl';
  }

  function buildFindingsLink(scanId, url) {
    const params = new URLSearchParams();
    if (scanId) params.set('scan', scanId);
    if (url && !isHiddenUrl(url)) params.set('url', redactLinkUrl(url));
    const q = params.toString();
    return q ? `#/findings?${q}` : '#/findings';
  }

  /**
   * Format findings count for cross-link display.
   * An unloaded, unavailable, or failed Findings count returns isUnknown: true (never 0 by default).
   * Only returns isUnknown: false when the findings response actually loaded.
   */
  function formatFindingsCount(findingsByUrl, url) {
    if (findingsByUrl === null || typeof findingsByUrl !== 'object' || isHiddenUrl(url)) {
      return { loaded: false, count: null, isUnknown: true, text: 'unknown / 未読込' };
    }
    const normUrl = (url || '').trim().replace(/\/+$/, '').toLowerCase();
    const count = Object.prototype.hasOwnProperty.call(findingsByUrl, normUrl)
      ? findingsByUrl[normUrl]
      : 0;
    return {
      loaded: true,
      count: count,
      isUnknown: false,
      text: `${count} 件`,
    };
  }

  /**
   * Resolve action entry points for a traffic entry based on backend capabilities.
   * Replay, mutation, and proxy are disabled unless declared by backend.
   */
  function resolveTrafficActions(entry, options) {
    options = options || {};
    const url = entry && entry.url ? String(entry.url).trim() : '';
    const hasValidHttpUrl = Boolean(url && /^https?:\/\//i.test(url));

    const manifest = options.manifest || (global.VulixCapabilityReader && global.VulixCapabilityReader.defaultReader && global.VulixCapabilityReader.defaultReader.manifest) || null;
    const capabilities = (manifest && manifest.capabilities) || {};

    const hasReplayCap = Boolean(capabilities.replay || capabilities.replay_traffic);
    const hasMutateCap = Boolean(capabilities.mutate || capabilities.mutate_traffic);
    const hasProxyCap = Boolean(capabilities.proxy || capabilities.send_to_proxy || capabilities.proxy_traffic);
    const hasOpenBrowserCap = Boolean(capabilities.open_browser !== false);

    return [
      {
        id: 'open_in_browser',
        label: 'ブラウザで開く',
        enabled: hasValidHttpUrl && hasOpenBrowserCap,
        url: hasValidHttpUrl ? url : null,
        reason: hasValidHttpUrl ? (hasOpenBrowserCap ? null : 'not available in this version') : '利用可能なHTTP(S) URLがありません',
      },
      {
        id: 'replay',
        label: 'リプレイ / 再送信',
        enabled: hasReplayCap,
        reason: hasReplayCap ? null : 'not available in this version',
      },
      {
        id: 'mutate',
        label: '改変送信 / Mutation',
        enabled: hasMutateCap,
        reason: hasMutateCap ? null : 'not available in this version',
      },
      {
        id: 'send_to_proxy',
        label: 'プロキシへ送信 (Proxy)',
        enabled: hasProxyCap,
        reason: hasProxyCap ? null : 'not available in this version',
      },
    ];
  }

  function filterTraffic(entries, filters) {
    if (!Array.isArray(entries)) return [];
    filters = filters || {};
    const methodFilter = (filters.method || 'all').toLowerCase();
    const statusFilter = (filters.status || 'all').toLowerCase();
    const sourceFilter = (filters.source || 'all').toLowerCase();
    const typeFilter = (filters.type || 'all').toLowerCase();
    const searchFilter = (filters.search || '').trim().toLowerCase();
    const urlFilter = (filters.url || '').trim().toLowerCase();

    return entries.filter(function (e) {
      if (methodFilter !== 'all' && (e.method || '').toLowerCase() !== methodFilter) {
        return false;
      }

      if (statusFilter !== 'all') {
        const s = e.status != null ? Number(e.status) : null;
        if (statusFilter === '2xx' && (s == null || s < 200 || s >= 300)) return false;
        if (statusFilter === '3xx' && (s == null || s < 300 || s >= 400)) return false;
        if (statusFilter === '4xx' && (s == null || s < 400 || s >= 500)) return false;
        if (statusFilter === '5xx' && (s == null || s < 500)) return false;
        if (!isNaN(statusFilter) && s !== Number(statusFilter)) return false;
      }

      if (sourceFilter !== 'all' && (e.source || '').toLowerCase() !== sourceFilter) {
        return false;
      }

      if (typeFilter !== 'all') {
        const kinds = e.input_point_kinds || {};
        if (['query', 'form', 'json', 'xml', 'multipart', 'cookie', 'header', 'graphql'].includes(typeFilter)) {
          if (!kinds[typeFilter]) return false;
        } else {
          const reqCt = (e.request_content_type || '').toLowerCase();
          const respCt = (e.response_content_type || '').toLowerCase();
          if (!reqCt.includes(typeFilter) && !respCt.includes(typeFilter)) return false;
        }
      }

      if (urlFilter) {
        const eUrl = (e.url || '').toLowerCase();
        if (eUrl !== urlFilter && !eUrl.includes(urlFilter)) return false;
      }

      if (searchFilter) {
        const urlMatch = (e.url || '').toLowerCase().includes(searchFilter);
        const methodMatch = (e.method || '').toLowerCase().includes(searchFilter);
        const postMatch = (e.post_data_preview || '').toLowerCase().includes(searchFilter);
        const respMatch = (e.response_preview || '').toLowerCase().includes(searchFilter);
        if (!urlMatch && !methodMatch && !postMatch && !respMatch) return false;
      }

      return true;
    });
  }

  function computeTrafficCounts(entries, filtered) {
    const total = Array.isArray(entries) ? entries.length : 0;
    const matchCount = Array.isArray(filtered) ? filtered.length : 0;
    return {
      total: total,
      matched: matchCount,
      label: total === matchCount ? `${total.toLocaleString()} 件` : `${total.toLocaleString()} 件中 ${matchCount.toLocaleString()} 件が一致`,
    };
  }

  /**
   * DOM Renderer for the Traffic screen.
   */
  /**
   * Traffic viewer: 1 件のリクエスト/レスポンス詳細を描く。画面 viewer registry に 'traffic' として登録し、
   * Traffic 画面は registry 照会（resolveViewer）を経てこれを使う。値は registry 側で key ベース redact 済み。
   */
  function renderTrafficEntryViewer(entry) {
    const wrapper = document.createElement('div');
    wrapper.className = 'traffic-viewer';
    wrapper.dataset.viewer = 'traffic';
    // 従来どおり各カードを詳細ペインの flex 子として並べる
    wrapper.style.display = 'contents';

    // Observation / Capture Status Card (取得・欠損・truncation・保存状況を区別して表示)
    const capStatus = (entry && entry.capture_status && typeof entry.capture_status === 'object')
      ? entry.capture_status
      : null;
    if (capStatus) {
      const obsCard = document.createElement('div');
      obsCard.className = 'traffic-card traffic-observation-card';
      obsCard.dataset.captureState = String(capStatus.state || 'unknown');
      obsCard.dataset.storageStatus = String(capStatus.storage_status || 'unknown');

      const obsTitle = document.createElement('div');
      obsTitle.className = 'traffic-card-title';
      obsTitle.textContent = '観測・保存状態 (Observation Status)';
      obsCard.appendChild(obsTitle);

      const stateLabels = {
        captured: '取得済み (captured)',
        partial: '一部欠損 (partial)',
        truncated: '切詰め (truncated)',
        omitted: '省略 (omitted)',
        unsupported: '未対応プロトコル (unsupported)',
      };
      const storageLabels = {
        persisted: '監査ログ保存済み (persisted)',
        memory_only: 'メモリ保持のみ (memory_only)',
        discarded_out_of_scope: 'スコープ外破棄',
        discarded_disabled: '観測停止中破棄',
        deleted: '削除済み (deleted)',
      };

      const stateLine = document.createElement('div');
      stateLine.className = 'traffic-meta-line';
      const stateText = stateLabels[capStatus.state] || String(capStatus.state || 'unknown');
      const storageText = storageLabels[capStatus.storage_status] || String(capStatus.storage_status || 'unknown');
      stateLine.textContent = `取得状態: ${stateText} | 保存状況: ${storageText} | 出自: ${entry.source || 'browser'} | プロトコル: ${entry.protocol || 'http'}`;
      obsCard.appendChild(stateLine);

      const bodyLine = document.createElement('div');
      bodyLine.className = 'traffic-meta-line';
      bodyLine.textContent = `Req Body: ${capStatus.request_body_status || '—'} | Resp Body: ${capStatus.response_body_status || '—'}`;
      obsCard.appendChild(bodyLine);

      const flags = [];
      if (Array.isArray(capStatus.missing_fields) && capStatus.missing_fields.length > 0) {
        flags.push(`欠損: ${capStatus.missing_fields.join(', ')}`);
      }
      if (Array.isArray(capStatus.truncated_fields) && capStatus.truncated_fields.length > 0) {
        flags.push(`切詰め: ${capStatus.truncated_fields.join(', ')}`);
      }
      if (Array.isArray(capStatus.omitted_fields) && capStatus.omitted_fields.length > 0) {
        flags.push(`省略: ${capStatus.omitted_fields.join(', ')}`);
      }
      if (entry.protocol_supported === false && entry.unsupported_reason) {
        flags.push(`未対応理由: ${entry.unsupported_reason}`);
      }
      if (entry.is_binary && entry.binary_metadata) {
        flags.push(`バイナリ: ${entry.binary_metadata.content_type || 'binary'} (${formatBytes(entry.binary_metadata.size_bytes)})`);
      }
      if (entry.is_redirect && entry.redirect_location) {
        flags.push(`リダイレクト先: ${redactDisplayUrl(entry.redirect_location)}`);
      }
      if (flags.length > 0) {
        const flagLine = document.createElement('div');
        flagLine.className = 'traffic-meta-line traffic-observation-flags';
        flagLine.textContent = flags.join(' / ');
        obsCard.appendChild(flagLine);
      }
      wrapper.appendChild(obsCard);
    }

    // Request Metadata Card
    const reqCard = document.createElement('div');
    reqCard.className = 'traffic-card';
    const reqTitle = document.createElement('div');
    reqTitle.className = 'traffic-card-title';
    reqTitle.textContent = 'リクエスト詳細 (Request)';
    reqCard.appendChild(reqTitle);

    const reqMeta = document.createElement('div');
    reqMeta.className = 'traffic-meta-line';
    reqMeta.textContent = `Method: ${entry.method} | Size: ${formatBytes(entry.request_size)} | Type: ${escapeHtml(entry.request_content_type || '—')}`;
    reqCard.appendChild(reqMeta);

    if (entry.request_headers && Object.keys(entry.request_headers).length > 0) {
      const hTitle = document.createElement('div');
      hTitle.className = 'traffic-subheading';
      hTitle.textContent = 'Headers:';
      const hTable = document.createElement('table');
      hTable.className = 'ui-table traffic-subtable';
      const hTbody = document.createElement('tbody');
      Object.entries(entry.request_headers).forEach(([hk, hv]) => {
        const tr = document.createElement('tr');
        const tdK = document.createElement('td');
        tdK.className = 'traffic-header-key';
        tdK.textContent = hk;
        const tdV = document.createElement('td');
        tdV.className = 'traffic-header-val';
        tdV.textContent = redactDisplayText(hv);
        tr.append(tdK, tdV);
        hTbody.appendChild(tr);
      });
      hTable.appendChild(hTbody);
      reqCard.append(hTitle, hTable);
    }

    if (entry.post_data_preview) {
      const bTitle = document.createElement('div');
      bTitle.className = 'traffic-subheading';
      bTitle.textContent = 'Body Preview (伏字・上限長):';
      const pre = document.createElement('pre');
      pre.className = 'traffic-body-pre';
      pre.textContent = redactDisplayText(entry.post_data_preview);
      reqCard.append(bTitle, pre);
    }
    wrapper.appendChild(reqCard);

    // Response Metadata Card
    const respCard = document.createElement('div');
    respCard.className = 'traffic-card';
    const respTitle = document.createElement('div');
    respTitle.className = 'traffic-card-title';
    respTitle.textContent = 'レスポンス詳細 (Response)';
    respCard.appendChild(respTitle);

    const respMeta = document.createElement('div');
    respMeta.className = 'traffic-meta-line';
    respMeta.textContent = `Status: ${entry.status != null ? entry.status : '—'} | Size: ${formatBytes(entry.response_size)} | Type: ${escapeHtml(entry.response_content_type || '—')}`;
    respCard.appendChild(respMeta);

    if (entry.response_headers && Object.keys(entry.response_headers).length > 0) {
      const rhTitle = document.createElement('div');
      rhTitle.className = 'traffic-subheading';
      rhTitle.textContent = 'Headers:';
      const rhTable = document.createElement('table');
      rhTable.className = 'ui-table traffic-subtable';
      const rhTbody = document.createElement('tbody');
      Object.entries(entry.response_headers).forEach(([hk, hv]) => {
        const tr = document.createElement('tr');
        const tdK = document.createElement('td');
        tdK.className = 'traffic-header-key';
        tdK.textContent = hk;
        const tdV = document.createElement('td');
        tdV.className = 'traffic-header-val';
        tdV.textContent = redactDisplayText(hv);
        tr.append(tdK, tdV);
        rhTbody.appendChild(tr);
      });
      rhTable.appendChild(rhTbody);
      respCard.append(rhTitle, rhTable);
    }

    if (entry.response_preview) {
      const rbTitle = document.createElement('div');
      rbTitle.className = 'traffic-subheading';
      rbTitle.textContent = 'Body Preview (伏字・上限長):';
      const pre = document.createElement('pre');
      pre.className = 'traffic-body-pre';
      pre.textContent = redactDisplayText(entry.response_preview);
      respCard.append(rbTitle, pre);
    }
    wrapper.appendChild(respCard);
    return wrapper;
  }

  function registerTrafficViewer() {
    const reg = global.VulixFeatureViewerRegistry;
    if (reg && reg.screenViewers && typeof reg.screenViewers.register === 'function') {
      reg.screenViewers.register('traffic', renderTrafficEntryViewer);
    }
  }
  registerTrafficViewer();

  /**
   * 詳細ペインの本体を registry 照会で選ぶ。専用 viewer が使えなければ、伏字済みの要約だけを
   * 「専用表示なし（汎用表示）」として出す（本文プレビューやヘッダ値は出さない）。
   */
  function renderTrafficDetailBody(entry, viewerState) {
    const reg = global.VulixFeatureViewerRegistry;
    if (!reg || typeof reg.resolveViewer !== 'function') return renderTrafficEntryViewer(entry);
    const resolution = reg.resolveViewer(viewerState, 'traffic');
    if (resolution.dedicated && reg.screenViewers) return reg.screenViewers.render('traffic', entry);
    return reg.renderGenericViewer('traffic', {
      method: entry && entry.method,
      url: redactDisplayUrl(entry && entry.url),
      status: entry && entry.status,
      request_size: entry && entry.request_size,
      response_size: entry && entry.response_size,
    }, resolution);
  }

  function renderTrafficView(container, options) {
    options = options || {};
    const api = options.api || (global.VulixApiClient && new global.VulixApiClient.ApiClient());
    const scope = api && typeof api.createScope === 'function' ? api.createScope() : null;

    let allScans = [];
    let currentScanId = '';
    let allEntries = [];
    let viewerState = null;
    // 表示中の詳細本体（viewer manifest の到着時にここだけ差し替える）
    let shownBody = null;
    let shownBodyEntry = null;
    let backendAvailable = true;
    let backendReason = '';
    let isTruncated = false;
    let totalCount = 0;
    let matchedTotal = 0;
    let isFiltered = false;
    let serverFiltered = false;
    let currentPage = 0;
    let activeUrlFilter = '';
    let selectedEntry = null;
    let selectedEntryId = '';
    let findingsByUrl = null; // null => not loaded yet (unknown)
    let requestSeq = 0;
    let findingsSeq = 0;
    let activeTrafficController = null;
    let searchTimer = null;
    let shouldSyncTrafficHash = false;
    let pendingFocusFirstRow = false;

    function cancelInFlightTraffic() {
      requestSeq += 1;
      if (activeTrafficController) {
        try { activeTrafficController.abort('superseded'); } catch (_) {}
        activeTrafficController = null;
      }
    }

    container.replaceChildren();

    // Toolbar Header
    const toolbar = document.createElement('div');
    toolbar.className = 'traffic-toolbar';

    const scanSelectWrap = document.createElement('div');
    scanSelectWrap.className = 'traffic-scan-select-wrap';
    const scanLabel = document.createElement('label');
    scanLabel.className = 'ui-label';
    scanLabel.textContent = '対象スキャン:';
    const scanSelect = document.createElement('select');
    scanSelect.className = 'ui-select traffic-scan-select';
    scanSelectWrap.append(scanLabel, scanSelect);

    const filterRow = document.createElement('div');
    filterRow.className = 'traffic-filter-row';

    const methodSelect = document.createElement('select');
    methodSelect.className = 'ui-select traffic-filter-select';
    methodSelect.setAttribute('aria-label', 'HTTP メソッドで絞り込み');
    methodSelect.innerHTML = '<option value="all">すべてのメソッド</option><option value="get">GET</option><option value="post">POST</option><option value="put">PUT</option><option value="delete">DELETE</option><option value="patch">PATCH</option><option value="options">OPTIONS</option>';

    const statusSelect = document.createElement('select');
    statusSelect.className = 'ui-select traffic-filter-select';
    statusSelect.setAttribute('aria-label', 'HTTP ステータスで絞り込み');
    statusSelect.innerHTML = '<option value="all">すべてのステータス</option><option value="2xx">2xx (成功)</option><option value="3xx">3xx (リダイレクト)</option><option value="4xx">4xx (クライアントエラー)</option><option value="5xx">5xx (サーバーエラー)</option>';

    const sourceSelect = document.createElement('select');
    sourceSelect.className = 'ui-select traffic-filter-select';
    sourceSelect.setAttribute('aria-label', '出自で絞り込み');
    sourceSelect.innerHTML = '<option value="all">すべての出自 (Source)</option><option value="browser">Browser</option><option value="manual_browser">Manual Browser</option><option value="scanner">Scanner</option><option value="httpx">HTTPX</option><option value="proxy">Proxy</option><option value="replay">Replay</option>';

    const typeSelect = document.createElement('select');
    typeSelect.className = 'ui-select traffic-filter-select';
    typeSelect.setAttribute('aria-label', '入力種別で絞り込み');
    typeSelect.innerHTML = '<option value="all">すべての入力種別 (Type)</option><option value="query">Query</option><option value="form">Form (urlencoded)</option><option value="json">JSON</option><option value="xml">XML</option><option value="multipart">Multipart</option><option value="cookie">Cookie</option><option value="header">Header</option><option value="graphql">GraphQL</option>';

    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.maxLength = MAX_SEARCH_LEN;
    searchInput.className = 'ui-input traffic-search-input';
    searchInput.placeholder = '全件の URL・メソッド・本文の先頭部分（256字まで）を検索...';
    searchInput.setAttribute('aria-label', '全件の URL・メソッド・本文の先頭部分（256字まで）を検索');

    const urlFilterChip = document.createElement('span');
    urlFilterChip.className = 'crawl-url-filter-badge traffic-url-filter-chip';
    urlFilterChip.hidden = true;

    filterRow.append(methodSelect, statusSelect, sourceSelect, typeSelect, searchInput, urlFilterChip);
    toolbar.append(scanSelectWrap, filterRow);

    // Count Summary bar
    const summaryBar = document.createElement('div');
    summaryBar.className = 'traffic-summary-bar';
    const summaryLeft = document.createElement('span');
    summaryLeft.className = 'traffic-summary-left';
    const countBadge = document.createElement('span');
    countBadge.className = 'traffic-count-badge';
    countBadge.setAttribute('role', 'status');
    countBadge.setAttribute('aria-live', 'polite');
    countBadge.textContent = '読み込み中...';
    countBadge.setAttribute('data-context-help', 'traffic.empty_vs_failed_capture');
    summaryLeft.appendChild(countBadge);

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.className = 'history-btn traffic-refresh-btn';
    refreshBtn.textContent = '↻ 更新';
    refreshBtn.setAttribute('aria-label', 'トラフィック一覧を再取得');
    summaryBar.append(summaryLeft, refreshBtn);

    // Main Split View
    const splitView = document.createElement('div');
    splitView.className = 'traffic-split-view';

    const listPane = document.createElement('div');
    listPane.className = 'traffic-list-pane';

    const tableWrap = document.createElement('div');
    tableWrap.className = 'ui-table-wrap traffic-table-wrap';
    tableWrap.tabIndex = 0;

    const table = document.createElement('table');
    table.className = 'ui-table traffic-table';
    const thead = document.createElement('thead');
    thead.innerHTML = '<tr><th style="width:70px">Method</th><th>URL</th><th style="width:70px">Status</th><th style="width:80px">Type</th><th style="width:80px">Source</th><th style="width:80px">Size</th><th style="width:80px">Time</th></tr>';
    const tbody = document.createElement('tbody');
    table.append(thead, tbody);
    tableWrap.appendChild(table);

    // Pagination bar (server-side bounded pages; DOM row count <= PAGE_SIZE)
    const paginationBar = document.createElement('div');
    paginationBar.className = 'traffic-pagination-bar';
    paginationBar.setAttribute('role', 'navigation');
    paginationBar.setAttribute('aria-label', 'トラフィックのページ移動');
    paginationBar.hidden = true;

    const firstPageBtn = document.createElement('button');
    firstPageBtn.type = 'button';
    firstPageBtn.className = 'history-btn traffic-page-btn';
    firstPageBtn.dataset.pageAction = 'first';
    firstPageBtn.textContent = '⏮ 先頭';

    const prevPageBtn = document.createElement('button');
    prevPageBtn.type = 'button';
    prevPageBtn.className = 'history-btn traffic-page-btn';
    prevPageBtn.dataset.pageAction = 'prev';
    prevPageBtn.textContent = '◀ 前へ';

    const pageInfo = document.createElement('span');
    pageInfo.className = 'traffic-page-info';

    const pageInput = document.createElement('input');
    pageInput.type = 'number';
    pageInput.min = '1';
    pageInput.className = 'ui-input traffic-page-input';
    pageInput.setAttribute('aria-label', '移動先ページ番号');

    const pageGoBtn = document.createElement('button');
    pageGoBtn.type = 'button';
    pageGoBtn.className = 'history-btn traffic-page-btn';
    pageGoBtn.dataset.pageAction = 'jump';
    pageGoBtn.textContent = '移動';

    const nextPageBtn = document.createElement('button');
    nextPageBtn.type = 'button';
    nextPageBtn.className = 'history-btn traffic-page-btn';
    nextPageBtn.dataset.pageAction = 'next';
    nextPageBtn.textContent = '次へ ▶';

    const lastPageBtn = document.createElement('button');
    lastPageBtn.type = 'button';
    lastPageBtn.className = 'history-btn traffic-page-btn';
    lastPageBtn.dataset.pageAction = 'last';
    lastPageBtn.textContent = '最後へ ⏭';

    paginationBar.append(firstPageBtn, prevPageBtn, pageInfo, pageInput, pageGoBtn, nextPageBtn, lastPageBtn);
    listPane.append(tableWrap, paginationBar);

    const detailPane = document.createElement('div');
    detailPane.className = 'traffic-detail-pane';

    splitView.append(listPane, detailPane);
    container.append(toolbar, summaryBar, splitView);
    if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(container, {
        locale: (typeof document !== 'undefined' && document.documentElement && document.documentElement.lang) || 'ja',
      });
    }

    function getFilters() {
      return {
        method: methodSelect.value,
        status: statusSelect.value,
        source: sourceSelect.value,
        type: typeSelect.value,
        search: searchInput.value,
        url: activeUrlFilter,
      };
    }

    function updateUrlChip() {
      if (!activeUrlFilter) {
        urlFilterChip.hidden = true;
        urlFilterChip.replaceChildren();
        return;
      }
      urlFilterChip.hidden = false;
      urlFilterChip.replaceChildren();
      const txt = document.createElement('span');
      txt.textContent = `URL絞込: ${redactDisplayUrl(activeUrlFilter) || activeUrlFilter}`;
      const clr = document.createElement('button');
      clr.type = 'button';
      clr.className = 'findings-chip-clear';
      clr.textContent = '✕';
      clr.setAttribute('aria-label', 'URL絞り込みを解除');
      clr.addEventListener('click', () => {
        activeUrlFilter = '';
        pendingFocusFirstRow = false;
        updateUrlChip();
        currentPage = 0;
        loadTrafficForScan(currentScanId);
      });
      urlFilterChip.append(txt, clr);
    }

    function renderDetail(entry) {
      detailPane.replaceChildren();
      if (!entry) {
        const placeholder = document.createElement('div');
        placeholder.className = 'traffic-detail-placeholder';
        placeholder.textContent = '左側の一覧からトラフィック項目を選択してください。';
        detailPane.appendChild(placeholder);
        return;
      }

      const hdr = document.createElement('div');
      hdr.className = 'traffic-detail-hdr';

      const methodBadge = document.createElement('span');
      methodBadge.className = `traffic-badge ${formatMethodClass(entry.method)}`;
      methodBadge.textContent = entry.method;

      const statusBadge = document.createElement('span');
      statusBadge.className = `traffic-badge ${formatStatusClass(entry.status)}`;
      statusBadge.textContent = entry.status != null ? String(entry.status) : '—';

      const urlText = document.createElement('div');
      urlText.className = 'traffic-detail-url';
      urlText.textContent = redactDisplayUrl(entry.url);

      hdr.append(methodBadge, statusBadge, urlText);
      detailPane.appendChild(hdr);

      // Actions row (capability-gated entry points)
      const actionsCard = document.createElement('div');
      actionsCard.className = 'traffic-actions-card';
      const actions = resolveTrafficActions(entry);

      actions.forEach(function (act) {
        if (act.enabled) {
          if (act.url) {
            const a = document.createElement('a');
            a.className = 'history-btn traffic-action-btn primary';
            a.href = act.url;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.textContent = `↗ ${act.label}`;
            actionsCard.appendChild(a);
          }
        } else {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'history-btn traffic-action-btn disabled';
          btn.disabled = true;
          btn.setAttribute('aria-disabled', 'true');
          btn.setAttribute('aria-label', `${act.label}: ${act.reason || 'not available in this version'}`);
          btn.tabIndex = 0;
          btn.title = act.reason || 'not available in this version';

          const labelSpan = document.createElement('span');
          labelSpan.textContent = act.label;
          const reasonSpan = document.createElement('span');
          reasonSpan.className = 'action-disabled-tag';
          reasonSpan.textContent = ` (${act.reason || 'not available in this version'})`;

          btn.append(labelSpan, reasonSpan);
          actionsCard.appendChild(btn);
        }
      });
      if (global.VulixContextChat && typeof global.VulixContextChat.attachItem === 'function' && currentScanId && entry.id) {
        const attachBtn = document.createElement('button');
        attachBtn.type = 'button';
        attachBtn.className = 'history-btn traffic-action-btn ctx-attach-btn';
        attachBtn.textContent = '💬 チャットへ添付';
        attachBtn.addEventListener('click', function () {
          global.VulixContextChat.attachItem({
            kind: 'traffic',
            item_id: entry.id,
            scan_id: currentScanId,
          });
        });
        actionsCard.appendChild(attachBtn);
      }
      detailPane.appendChild(actionsCard);

      // Cross-links Card (Crawl & Findings)
      const crossLinksCard = document.createElement('div');
      crossLinksCard.className = 'traffic-card traffic-cross-links-card';
      const crossTitle = document.createElement('div');
      crossTitle.className = 'traffic-card-title';
      crossTitle.textContent = '関連画面への遷移 (Cross-Links)';
      crossLinksCard.appendChild(crossTitle);

      const crossLinksRow = document.createElement('div');
      crossLinksRow.className = 'traffic-cross-links-row';

      // 1. Crawl Graph Link
      const crawlLink = document.createElement('a');
      crawlLink.className = 'history-btn traffic-cross-link';
      crawlLink.href = buildCrawlLink(currentScanId, entry.url);
      crawlLink.textContent = '🧭 Crawl Graph で表示 →';
      crossLinksRow.appendChild(crawlLink);

      // 2. Findings Link (honest: unknown when not loaded, never 0)
      const findingsLink = document.createElement('a');
      findingsLink.className = 'history-btn traffic-cross-link';
      findingsLink.href = buildFindingsLink(currentScanId, entry.url);

      const findingsCountInfo = formatFindingsCount(findingsByUrl, entry.url);
      if (findingsCountInfo.isUnknown) {
        findingsLink.textContent = '🔍 Findings (unknown / 未読込) →';
      } else {
        findingsLink.textContent = `🔍 Findings (${findingsCountInfo.count} 件) →`;
      }
      crossLinksRow.appendChild(findingsLink);

      crossLinksCard.appendChild(crossLinksRow);
      detailPane.appendChild(crossLinksCard);

      // Input-Point Kinds Card
      const ipCard = document.createElement('div');
      ipCard.className = 'traffic-card';
      const ipTitle = document.createElement('div');
      ipTitle.className = 'traffic-card-title';
      ipTitle.textContent = '検出された入力点種別 (Input-Point Kinds)';
      ipCard.appendChild(ipTitle);

      const ipGrid = document.createElement('div');
      ipGrid.className = 'traffic-ip-grid';
      const kinds = entry.input_points || {};
      const allKinds = ['query', 'form', 'json', 'xml', 'multipart', 'cookie', 'header', 'graphql'];

      allKinds.forEach(function (k) {
        const info = kinds[k] || { present: false, count: 0 };
        const chip = document.createElement('div');
        chip.className = `traffic-ip-chip ${info.present ? 'active' : 'inactive'}`;
        const nameSpan = document.createElement('span');
        nameSpan.className = 'traffic-ip-name';
        nameSpan.textContent = k.toUpperCase();
        const countSpan = document.createElement('span');
        countSpan.className = 'traffic-ip-count';
        countSpan.textContent = info.present ? `(${info.count})` : '—';
        chip.append(nameSpan, countSpan);
        ipGrid.appendChild(chip);
      });
      ipCard.appendChild(ipGrid);
      detailPane.appendChild(ipCard);

      shownBody = renderTrafficDetailBody(entry, viewerState);
      shownBodyEntry = entry;
      detailPane.appendChild(shownBody);
    }

    function renderList() {
      const tbodyRoot = typeof tbody.getRootNode === 'function' ? tbody.getRootNode() : document;
      const prevActive = tbodyRoot && tbodyRoot.activeElement;
      const wasFocusedRow = Boolean(
        prevActive && typeof tbody.contains === 'function' && tbody.contains(prevActive)
        && prevActive.classList && prevActive.classList.contains('traffic-row')
      );
      const prevFocusedId = wasFocusedRow && prevActive.dataset ? prevActive.dataset.entryId : null;

      tbody.replaceChildren();

      if (!backendAvailable) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.className = 'traffic-unavailable-cell';

        const unavailBox = document.createElement('div');
        unavailBox.className = 'traffic-unavailable-box';
        const heading = document.createElement('div');
        heading.className = 'traffic-unavailable-title';
        heading.textContent = 'トラフィック情報が利用できません (unavailable)';
        const detail = document.createElement('p');
        detail.className = 'traffic-unavailable-reason';
        detail.textContent = backendReason || '監査ログが見つからないか読み取れませんでした。';

        unavailBox.append(heading, detail);
        td.appendChild(unavailBox);
        tr.appendChild(td);
        tbody.appendChild(tr);
        countBadge.textContent = '利用不可 (unavailable)';
        paginationBar.hidden = true;
        renderDetail(null);
        return;
      }

      const filters = getFilters();
      const displayed = serverFiltered ? allEntries : filterTraffic(allEntries, filters);
      const total = serverFiltered ? totalCount : allEntries.length;
      const matched = serverFiltered ? matchedTotal : displayed.length;
      const totalPages = Math.max(1, Math.ceil(matched / PAGE_SIZE));
      const rangeStart = displayed.length > 0 ? (currentPage * PAGE_SIZE) + 1 : 0;
      const rangeEnd = displayed.length > 0 ? (currentPage * PAGE_SIZE) + displayed.length : 0;

      if (serverFiltered) {
        if (total === 0) {
          countBadge.textContent = '全 0 件';
        } else if (isFiltered) {
          countBadge.textContent = matched === 0
            ? `全 ${total.toLocaleString()} 件中 0 件一致（全件の URL・メソッド・本文先頭 256 字を検索）`
            : `全 ${total.toLocaleString()} 件中 ${matched.toLocaleString()} 件一致（${rangeStart.toLocaleString()}〜${rangeEnd.toLocaleString()} 件を表示・URL/メソッド/本文先頭 256 字を検索）`;
        } else {
          countBadge.textContent = `全 ${total.toLocaleString()} 件中 ${rangeStart.toLocaleString()}〜${rangeEnd.toLocaleString()} 件を表示（ページ ${currentPage + 1} / ${totalPages}）`;
        }
      } else {
        const counts = computeTrafficCounts(allEntries, displayed);
        countBadge.textContent = isTruncated
          ? `${counts.label}（読み込み済みの範囲だけ絞り込み）`
          : counts.label;
      }

      if (total === 0) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.className = 'ui-table-empty';
        td.textContent = 'このスキャンで記録されたHTTPトラフィックはありません (0 件)。';
        tr.appendChild(td);
        tbody.appendChild(tr);
        paginationBar.hidden = true;
        renderDetail(null);
        return;
      }

      if (displayed.length === 0) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        td.colSpan = 7;
        td.className = 'ui-table-empty';
        td.textContent = 'フィルタ条件に一致するトラフィック項目はありません。';
        tr.appendChild(td);
        tbody.appendChild(tr);
        paginationBar.hidden = !serverFiltered || matched === 0;
        renderDetail(null);
        return;
      }

      // ページングバー更新
      paginationBar.hidden = !serverFiltered;
      if (serverFiltered) {
        pageInfo.textContent = `ページ ${currentPage + 1} / ${totalPages}（${rangeStart.toLocaleString()}〜${rangeEnd.toLocaleString()} / ${matched.toLocaleString()} 件）`;
        pageInput.max = String(totalPages);
        pageInput.value = String(currentPage + 1);
        firstPageBtn.disabled = currentPage <= 0;
        prevPageBtn.disabled = currentPage <= 0;
        nextPageBtn.disabled = currentPage >= totalPages - 1;
        lastPageBtn.disabled = currentPage >= totalPages - 1;
        pageGoBtn.disabled = totalPages <= 1;
        pageInput.disabled = totalPages <= 1;
      }

      function getRovingRows() {
        return Array.from(tbody.querySelectorAll('.traffic-row'));
      }

      function syncTrafficRoving(targetRow) {
        const allRows = getRovingRows();
        allRows.forEach((r) => { r.tabIndex = -1; });
        const target = (targetRow && allRows.includes(targetRow)) ? targetRow : (allRows[0] || null);
        if (target) target.tabIndex = 0;
        return target;
      }

      function createRow(e, idx) {
        const tr = document.createElement('tr');
        tr.className = 'traffic-row';
        tr.setAttribute('role', 'button');
        tr.tabIndex = -1;
        tr.dataset.entryId = e.id;

        const isCurrent = (selectedEntryId && e.id === selectedEntryId) ||
          (selectedEntry && (e === selectedEntry || e.id === selectedEntry.id));
        if (isCurrent) {
          tr.classList.add('active');
          tr.setAttribute('aria-selected', 'true');
        }

        // Method cell
        const tdMethod = document.createElement('td');
        const mBadge = document.createElement('span');
        mBadge.className = `traffic-badge ${formatMethodClass(e.method)}`;
        mBadge.textContent = e.method;
        tdMethod.appendChild(mBadge);

        // URL cell
        const tdUrl = document.createElement('td');
        tdUrl.className = 'traffic-url-cell';
        const urlWrap = document.createElement('div');
        urlWrap.className = 'traffic-url-text';
        urlWrap.textContent = redactDisplayUrl(e.url);
        urlWrap.title = redactDisplayUrl(e.url);
        tdUrl.appendChild(urlWrap);

        // Status cell
        const tdStatus = document.createElement('td');
        const sBadge = document.createElement('span');
        sBadge.className = `traffic-badge ${formatStatusClass(e.status)}`;
        sBadge.textContent = e.status != null ? String(e.status) : '—';
        tdStatus.appendChild(sBadge);

        // Type cell
        const tdType = document.createElement('td');
        const activeKinds = Object.entries(e.input_point_kinds || {})
          .filter(([, v]) => Boolean(v))
          .map(([k]) => k.toUpperCase());
        tdType.textContent = activeKinds.length > 0 ? activeKinds.slice(0, 2).join(',') : (e.request_content_type ? 'RAW' : '—');

        // Source cell (取得状態が partial/truncated/omitted/unsupported の場合は併記)
        const tdSource = document.createElement('td');
        const capState = e.capture_status && e.capture_status.state ? String(e.capture_status.state) : '';
        tdSource.textContent = (capState && capState !== 'captured')
          ? `${e.source || 'browser'} (${capState})`
          : (e.source || 'browser');

        // Size cell
        const tdSize = document.createElement('td');
        tdSize.textContent = formatBytes(e.response_size != null ? e.response_size : e.request_size);

        // Time cell
        const tdTime = document.createElement('td');
        tdTime.textContent = e.time || '—';

        tr.append(tdMethod, tdUrl, tdStatus, tdType, tdSource, tdSize, tdTime);

        function selectThis() {
          selectedEntry = e;
          selectedEntryId = e.id;
          renderDetail(e);

          tbody.querySelectorAll('.traffic-row').forEach(function (r) {
            r.classList.remove('active');
            r.removeAttribute('aria-selected');
          });
          tr.classList.add('active');
          tr.setAttribute('aria-selected', 'true');

          if (global.location && typeof global.location.hash === 'string') {
            const nextHash = buildTrafficHash(currentScanId, e.id, getFilters());
            (global.VulixAppShell || require('./app-shell.js')).replaceRouteHash(global, nextHash);
          }
        }

        tr.addEventListener('click', selectThis);
        tr.addEventListener('focus', () => syncTrafficRoving(tr));
        tr.addEventListener('keydown', function (evt) {
          if (evt.key === 'Enter' || evt.key === ' ') {
            evt.preventDefault();
            selectThis();
            syncTrafficRoving(tr);
          } else if (evt.key === 'ArrowDown' || evt.key === 'ArrowUp' || evt.key === 'Home' || evt.key === 'End') {
            evt.preventDefault();
            const allRows = getRovingRows();
            const idx = allRows.indexOf(tr);
            if (idx >= 0) {
              let next = null;
              if (evt.key === 'ArrowDown') next = allRows[idx + 1];
              else if (evt.key === 'ArrowUp') next = allRows[idx - 1];
              else if (evt.key === 'Home') next = allRows[0];
              else if (evt.key === 'End') next = allRows[allRows.length - 1];
              if (next) {
                syncTrafficRoving(next);
                if (typeof next.focus === 'function') next.focus();
              }
            }
          }
        });

        return tr;
      }

      const frag = document.createDocumentFragment();
      const limitRows = Math.min(displayed.length, PAGE_SIZE);
      for (let i = 0; i < limitRows; i++) {
        frag.appendChild(createRow(displayed[i], i));
      }
      tbody.appendChild(frag);

      // ページ内に対象 entry があればそれを選択、なければ先頭を選択し URL hash も同期する
      const matchedSelected = selectedEntryId
        ? displayed.find((e) => e.id === selectedEntryId)
        : null;
      if (matchedSelected) {
        selectedEntry = matchedSelected;
        renderDetail(matchedSelected);
      } else if (displayed.length > 0) {
        selectedEntry = displayed[0];
        selectedEntryId = displayed[0].id;
        renderDetail(displayed[0]);
        const firstTr = tbody.querySelector('.traffic-row');
        if (firstTr) {
          firstTr.classList.add('active');
          firstTr.setAttribute('aria-selected', 'true');
        }
      } else {
        selectedEntry = null;
        selectedEntryId = '';
        renderDetail(null);
      }
      if (shouldSyncTrafficHash) {
        updateHash();
      }

      const renderedRows = Array.from(tbody.querySelectorAll('.traffic-row'));
      let tabRow = null;
      if (pendingFocusFirstRow) {
        tabRow = renderedRows[0] || null;
      } else if (wasFocusedRow) {
        tabRow = renderedRows.find((r) => r.dataset && r.dataset.entryId === prevFocusedId) || renderedRows[0] || null;
      } else {
        tabRow = renderedRows.find((r) => r.classList.contains('active')) || renderedRows[0] || null;
      }
      const syncedRow = syncTrafficRoving(tabRow);
      if ((pendingFocusFirstRow || wasFocusedRow) && syncedRow && typeof syncedRow.focus === 'function') {
        syncedRow.focus();
      }
      pendingFocusFirstRow = false;
    }

    function goToPage(nextPage, opts) {
      opts = opts || {};
      const totalPages = Math.max(1, Math.ceil(matchedTotal / PAGE_SIZE));
      const clamped = Math.max(0, Math.min(totalPages - 1, Number(nextPage) || 0));
      pageInput.value = String(clamped + 1);
      if (clamped === currentPage) return;
      shouldSyncTrafficHash = true;
      currentPage = clamped;
      selectedEntry = null;
      selectedEntryId = '';
      if (opts.focusFirstRow) pendingFocusFirstRow = true;
      loadTrafficForScan(currentScanId);
    }

    function jumpFromPageInput() {
      const totalPages = Math.max(1, Math.ceil(matchedTotal / PAGE_SIZE));
      const trimmed = String(pageInput.value || '').trim();
      if (!trimmed) {
        pageInput.value = String(currentPage + 1);
        return;
      }
      const raw = Number(trimmed);
      if (!Number.isFinite(raw)) {
        pageInput.value = String(currentPage + 1);
        return;
      }
      const clampedPage = Math.max(0, Math.min(totalPages - 1, Math.trunc(raw) - 1));
      pageInput.value = String(clampedPage + 1);
      goToPage(clampedPage, { focusFirstRow: true });
    }

    firstPageBtn.addEventListener('click', () => goToPage(0, { focusFirstRow: true }));
    prevPageBtn.addEventListener('click', () => goToPage(currentPage - 1, { focusFirstRow: true }));
    nextPageBtn.addEventListener('click', () => goToPage(currentPage + 1, { focusFirstRow: true }));
    lastPageBtn.addEventListener('click', () => {
      const totalPages = Math.max(1, Math.ceil(matchedTotal / PAGE_SIZE));
      goToPage(totalPages - 1, { focusFirstRow: true });
    });
    pageGoBtn.addEventListener('click', jumpFromPageInput);
    pageInput.addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter') {
        evt.preventDefault();
        jumpFromPageInput();
      }
    });
    refreshBtn.addEventListener('click', () => {
      loadTrafficForScan(currentScanId);
    });

    [methodSelect, statusSelect, sourceSelect, typeSelect].forEach((el) => {
      el.addEventListener('change', () => {
        shouldSyncTrafficHash = true;
        pendingFocusFirstRow = false;
        cancelInFlightTraffic();
        currentPage = 0;
        selectedEntry = null;
        selectedEntryId = '';
        updateHash();
        loadTrafficForScan(currentScanId);
      });
    });

    searchInput.addEventListener('input', () => {
      if (searchTimer) {
        clearTimeout(searchTimer);
        searchTimer = null;
      }
      // 入力の時点で進行中の要求を即座に無効化し、古い応答やページ送りフォーカス予約を解除する
      shouldSyncTrafficHash = true;
      pendingFocusFirstRow = false;
      cancelInFlightTraffic();
      currentPage = 0;
      selectedEntry = null;
      selectedEntryId = '';
      updateHash();
      const delay = searchInput.value.trim() ? SEARCH_DEBOUNCE_MS : 0;
      if (delay === 0) {
        loadTrafficForScan(currentScanId);
      } else {
        searchTimer = setTimeout(() => {
          searchTimer = null;
          loadTrafficForScan(currentScanId);
        }, delay);
      }
    });

    searchInput.addEventListener('keydown', (evt) => {
      if (evt.key === 'Enter') {
        evt.preventDefault();
        if (searchTimer) {
          clearTimeout(searchTimer);
          searchTimer = null;
        }
        shouldSyncTrafficHash = true;
        pendingFocusFirstRow = false;
        cancelInFlightTraffic();
        currentPage = 0;
        selectedEntry = null;
        selectedEntryId = '';
        loadTrafficForScan(currentScanId);
      }
    });

    function updateHash() {
      if (global.location && typeof global.location.hash === 'string') {
        const nextHash = buildTrafficHash(currentScanId, selectedEntryId, getFilters());
        (global.VulixAppShell || require('./app-shell.js')).replaceRouteHash(global, nextHash);
      }
    }

    scanSelect.addEventListener('change', () => {
      const nextScan = scanSelect.value;
      if (nextScan && nextScan !== currentScanId) {
        if (searchTimer) {
          clearTimeout(searchTimer);
          searchTimer = null;
        }
        shouldSyncTrafficHash = true;
        pendingFocusFirstRow = false;
        cancelInFlightTraffic();
        currentScanId = nextScan;
        currentPage = 0;
        selectedEntry = null;
        selectedEntryId = '';
        findingsByUrl = null;
        updateHash();
        loadTrafficForScan(nextScan);
        loadFindingsForScan(nextScan);
      }
    });

    async function loadFindingsForScan(scanId) {
      const mySeq = ++findingsSeq;
      if (!scanId || !api) {
        findingsByUrl = null;
        if (selectedEntry) {
          renderDetail(selectedEntry);
        }
        return;
      }
      try {
        const res = await (scope ? scope.request(`/api/v1/scans/${encodeURIComponent(scanId)}/findings`) : api.request(`/api/v1/scans/${encodeURIComponent(scanId)}/findings`));
        if (mySeq !== findingsSeq || scanId !== currentScanId) return;
        if (res && res.isSuccess() && res.data && res.data.findings_available !== false && Array.isArray(res.data.findings)) {
          const map = {};
          res.data.findings.forEach(function (f) {
            const matchUrl = f && ((typeof f.traffic_match_url === 'string' && f.traffic_match_url.trim()) ? f.traffic_match_url : f.url);
            if (matchUrl && !isHiddenUrl(matchUrl)) {
              const norm = String(matchUrl).trim().replace(/\/+$/, '').toLowerCase();
              map[norm] = (map[norm] || 0) + 1;
            }
          });
          findingsByUrl = map;
        } else {
          findingsByUrl = null;
        }
      } catch (_) {
        if (mySeq !== findingsSeq) return;
        findingsByUrl = null;
      }
      if (selectedEntry) {
        renderDetail(selectedEntry);
      }
    }

    function buildTrafficEndpoint(scanId, opts) {
      opts = opts || {};
      const base = scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}/traffic` : '/api/v1/scan/traffic';
      const params = new URLSearchParams();
      params.set('offset', String(Math.max(0, currentPage * PAGE_SIZE)));
      params.set('limit', String(PAGE_SIZE));
      const f = getFilters();
      if (f.method && f.method !== 'all') params.set('method', f.method);
      if (f.status && f.status !== 'all') params.set('status', f.status);
      if (f.source && f.source !== 'all') params.set('source', f.source);
      if (f.type && f.type !== 'all') params.set('type', f.type);
      const qVal = (f.search || '').trim().slice(0, MAX_SEARCH_LEN);
      if (qVal) params.set('q', qVal);
      if (f.url) params.set('url', f.url);
      if (opts.entryId && isValidTrafficEntryId(String(opts.entryId))) {
        params.set('entry_id', String(opts.entryId));
      }
      return `${base}?${params.toString()}`;
    }

    async function loadTrafficForScan(scanId, opts) {
      cancelInFlightTraffic();
      const mySeq = requestSeq;
      const controller = typeof AbortController === 'function' ? new AbortController() : null;
      activeTrafficController = controller;
      countBadge.textContent = 'トラフィック読み込み中...';
      const endpoint = buildTrafficEndpoint(scanId, opts);
      const reqOpts = controller ? { signal: controller.signal } : {};

      try {
        const res = await (scope ? scope.request(endpoint, reqOpts) : api.request(endpoint, reqOpts));
        if (mySeq !== requestSeq) return;
        if (res && typeof res.isAborted === 'function' && res.isAborted()) return;
        if (res && res.isSuccess() && res.data) {
          backendAvailable = res.data.available !== false;
          backendReason = res.data.reason || '';
          allEntries = Array.isArray(res.data.entries) ? res.data.entries : [];
          isTruncated = Boolean(res.data.truncated);
          serverFiltered = res.data.server_filtered === true;
          totalCount = typeof res.data.total === 'number' ? res.data.total : allEntries.length;
          matchedTotal = typeof res.data.matched_total === 'number'
            ? res.data.matched_total
            : (serverFiltered ? totalCount : allEntries.length);
          isFiltered = Boolean(res.data.filtered);
          if (typeof res.data.offset === 'number' && Number.isFinite(res.data.offset)) {
            currentPage = Math.max(0, Math.floor(res.data.offset / PAGE_SIZE));
          }
          if (opts && opts.entryId && res.data.resolved_entry_index === null) {
            selectedEntry = null;
            selectedEntryId = '';
          }
        } else {
          backendAvailable = false;
          backendReason = (res && res.data && (res.data.reason || res.data.error)) || (res && res.errorMessage) || '監査ログが見つかりません';
          allEntries = [];
          totalCount = 0;
          matchedTotal = 0;
          serverFiltered = false;
        }
      } catch (err) {
        if (mySeq !== requestSeq) return;
        backendAvailable = false;
        backendReason = err && err.message ? err.message : '通信エラーが発生しました';
        allEntries = [];
        totalCount = 0;
        matchedTotal = 0;
        serverFiltered = false;
      } finally {
        if (activeTrafficController === controller) {
          activeTrafficController = null;
        }
      }

      renderList();
    }

    async function initScansAndLoad(routeParams) {
      routeParams = routeParams || {};
      // 一覧は viewer manifest を待たずに描く。待つ間の詳細は「確認中」の汎用表示で、届いたら本体だけ差し替える
      const featureReg = global.VulixFeatureViewerRegistry;
      if (featureReg && typeof featureReg.loadViewerManifest === 'function') {
        viewerState = featureReg.VIEWER_STATE_PENDING;
        featureReg.loadViewerManifest((path) => (scope ? scope.request(path) : api.request(path))).then((state) => {
          viewerState = state;
          if (shownBody && shownBodyEntry && shownBody.parentNode === detailPane) {
            const next = renderTrafficDetailBody(shownBodyEntry, viewerState);
            detailPane.replaceChild(next, shownBody);
            shownBody = next;
          }
        });
      }
      try {
        const scansUrl = (global.VulixWorkspace && typeof global.VulixWorkspace.scansEndpoint === 'function')
          ? global.VulixWorkspace.scansEndpoint()
          : '/api/v1/scans';
        const res = await (scope ? scope.request(scansUrl) : api.request(scansUrl));
        if (res && res.isSuccess() && res.data) {
          if (Array.isArray(res.data.scans)) {
            allScans = res.data.scans;
          } else if (Array.isArray(res.data)) {
            allScans = res.data;
          }
        } else {
          allScans = [];
        }
      } catch (_) {
        allScans = [];
      }

      scanSelect.replaceChildren();
      allScans.forEach((sc) => {
        const opt = document.createElement('option');
        opt.value = sc.id;
        opt.textContent = sc.name || sc.id;
        scanSelect.appendChild(opt);
      });

      let targetScan = routeParams.scanId || '';
      if (!targetScan && allScans.length > 0) {
        targetScan = allScans[0].id;
      }

      if (targetScan) {
        if (!allScans.some((s) => s.id === targetScan)) {
          const opt = document.createElement('option');
          opt.value = targetScan;
          opt.textContent = targetScan;
          scanSelect.appendChild(opt);
        }
        scanSelect.value = targetScan;
        currentScanId = targetScan;
      }

      shouldSyncTrafficHash = Boolean(
        routeParams.scanId || routeParams.entryId || routeParams.method || routeParams.status
        || routeParams.source || routeParams.type || routeParams.url || routeParams.search
      );
      if (routeParams.entryId && isValidTrafficEntryId(routeParams.entryId)) {
        selectedEntryId = routeParams.entryId;
      } else {
        selectedEntryId = '';
      }
      if (routeParams.method) methodSelect.value = routeParams.method;
      if (routeParams.status) statusSelect.value = routeParams.status;
      if (routeParams.source) sourceSelect.value = routeParams.source;
      if (routeParams.type) typeSelect.value = routeParams.type;
      if (routeParams.search) searchInput.value = routeParams.search;
      if (routeParams.url) {
        activeUrlFilter = routeParams.url;
        updateUrlChip();
      }

      const initialOpts = selectedEntryId ? { entryId: selectedEntryId } : {};
      if (currentScanId) {
        await loadTrafficForScan(currentScanId, initialOpts);
        loadFindingsForScan(currentScanId);
      } else {
        await loadTrafficForScan('', initialOpts);
      }
    }

    return {
      initScansAndLoad: initScansAndLoad,
      destroy: function () {
        requestSeq += 1;
        findingsSeq += 1;
        if (searchTimer) {
          clearTimeout(searchTimer);
          searchTimer = null;
        }
        if (activeTrafficController) {
          try { activeTrafficController.abort('Traffic view destroyed'); } catch (_) {}
          activeTrafficController = null;
        }
        if (scope) scope.cancelAll('Traffic view destroyed');
        container.replaceChildren();
      },
    };
  }

  /**
   * Module factory conforming to VulixAppShell ModuleRegistry.
   */
  function createTrafficModule(options) {
    options = options || {};
    let viewInstance = null;

    return {
      id: 'traffic',
      title: 'Traffic',
      route: '#/traffic',
      capabilities: ['traffic'],
      mount: function (route) {
        if (typeof options.hideOthers === 'function') {
          options.hideOthers();
        }
        if (typeof options.clearMessage === 'function') {
          options.clearMessage();
        }
        if (options.titleEl) {
          options.titleEl.textContent = 'Traffic';
        }
        if (options.contextEl) {
          if (route && route.scanId) {
            if (global.VulixAppShell && typeof global.VulixAppShell.renderScanStatus === 'function') {
              global.VulixAppShell.renderScanStatus({ scan_id: route.scanId, status: 'snapshot', freshness: 'snapshot' });
            } else {
              options.contextEl.textContent = `Scan ${route.scanId} · snapshot`;
            }
          } else {
            options.contextEl.textContent = '';
          }
        }
        if (options.surfaceEl) {
          options.surfaceEl.hidden = false;
          viewInstance = renderTrafficView(options.surfaceEl, { api: options.api });
          viewInstance.initScansAndLoad(route);
        }
      },
      unmount: function () {
        if (viewInstance) {
          viewInstance.destroy();
          viewInstance = null;
        }
        if (options.surfaceEl) {
          options.surfaceEl.hidden = true;
        }
      },
    };
  }

  // Public module API surface (CommonJS / browser global), NOT a data export/download action
  const exportObj = {
    escapeHtml: escapeHtml,
    redactDisplayUrl: redactDisplayUrl,
    redactDisplayText: redactDisplayText,
    formatBytes: formatBytes,
    buildTrafficHash: buildTrafficHash,
    buildCrawlLink: buildCrawlLink,
    buildFindingsLink: buildFindingsLink,
    formatFindingsCount: formatFindingsCount,
    resolveTrafficActions: resolveTrafficActions,
    renderTrafficEntryViewer: renderTrafficEntryViewer,
    renderTrafficDetailBody: renderTrafficDetailBody,
    filterTraffic: filterTraffic,
    computeTrafficCounts: computeTrafficCounts,
    renderTrafficView: renderTrafficView,
    createTrafficModule: createTrafficModule,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportObj;
  }
  if (global) {
    global.VulixTrafficModule = exportObj;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
