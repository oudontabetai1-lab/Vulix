/**
 * findings-module.js — Findings view module for Vulix /app shell
 *
 * Provides an independent findings list and detail view with multi-dimensional
 * filtering (severity, check type, verification status, provenance), evidence
 * viewer rendering via EvidenceViewerRegistry, explicit provenance/verification/review
 * badges (color + text), full-dataset counts with partial-data indication, and
 * deep linking support via URL hash.
 *
 * INVARIANTS:
 * - Agent-reported findings are explicitly labeled, retained, never hidden, removed, or downgraded.
 * - Counts derive from the full dataset; capped/partial results explicitly state partiality.
 * - All untrusted markup in evidence/payload is rendered inertly (escaped, redacted).
 * - Stale or unknown IDs display an explicit not-found state without fabricating fake findings.
 */
(function (global) {
  'use strict';

  const CHECK_HELP = global.VulixCheckHelp || (typeof require === 'function' && typeof process !== 'undefined' ? require(process.cwd() + '/templates/ui/check-help.js') : null);
  const SENSITIVE_KEY_REGEX = /(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|cookie|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])|(?:^|[._-])(?:auth|authentication|authorization|session|otp|ticket)$)/i;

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
    // http(s):// でも / 始まりの相対 URL でもなく @ を含む値は、資格情報を含む形を残さないよう [redacted-url] にする。
    if (str.includes('@') && !/^https?:\/\//i.test(str) && !str.startsWith('/')) {
      return '[redacted-url]';
    }
    return redactLinkUrl(str);
  }

  /**
   * 外部ブラウザで開くための安全な href を解決する（表示用の伏せ字は使い回さない）。
   * - 壊れた URL（redactLinkUrl が '[redacted-url]'、new URL 失敗、http/https 以外）は無効（null）。
   * - 整った http(s) URL で userinfo が無ければ元の文字列をそのまま返す。
   * - 整った http(s) URL に userinfo がある場合は、先頭の userinfo だけを外した URL を返す。
   */
  function resolveExternalOpenUrl(rawUrl) {
    const str = rawUrl ? String(rawUrl).trim() : '';
    if (!str || !/^https?:\/\//i.test(str)) return null;
    if (redactLinkUrl(str) === '[redacted-url]') return null;
    let parsed;
    try {
      parsed = new URL(str);
    } catch (_) {
      return null;
    }
    if (!/^https?:$/.test(parsed.protocol) || !parsed.hostname) return null;
    const schemeEnd = str.indexOf('://') + 3;
    const after = str.slice(schemeEnd);
    const cut = after.search(/[/?#\\]/);
    const auth = cut === -1 ? after : after.slice(0, cut);
    const at = auth.lastIndexOf('@');
    if (parsed.username || parsed.password || at !== -1) {
      if (at !== -1) {
        return str.slice(0, schemeEnd) + auth.slice(at + 1) + (cut === -1 ? '' : after.slice(cut));
      }
      parsed.username = '';
      parsed.password = '';
      return parsed.toString();
    }
    return str;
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

  const findingViewerHelpers = {
    redactUrl: function (value) { return redactDisplayUrl(value); },
    redactText: function (value) { return redactDisplayText(value); },
  };

  function attachFindingsContextHelp(container, options) {
    if (!container || !global.VulixContextHelp ||
        typeof global.VulixContextHelp.attachContextHelp !== 'function') return [];
    return global.VulixContextHelp.attachContextHelp(container, options || {});
  }

  function rawFindingKey(d) {
    if (!d || typeof d !== 'object') return '';
    const base = [
      d.url || '',
      d.field_name || '',
      d.check_type || '',
      d.evidence_type || '',
      d.payload || '',
    ];
    if (d.injection_location === 'json_body') {
      base.push(JSON.stringify(d.injection_method ?? null), JSON.stringify(d.injection_pointer ?? null));
    }
    return base.join('||');
  }

  /**
   * Deterministic redacted finding key (used only as fallback when finding_ref is absent).
   * @param {Object} d
   * @returns {string}
   */
  function findingKey(d) {
    if (!d || typeof d !== 'object') return '';
    const base = [
      redactLinkUrl(d.url || ''),
      d.field_name || '',
      d.check_type || '',
      d.evidence_type || '',
      d.payload || '',
    ];
    if (d.injection_location === 'json_body') {
      base.push(JSON.stringify(d.injection_method ?? null), JSON.stringify(d.injection_pointer ?? null));
    }
    return base.join('||');
  }

  function _baseFallbackId(finding, index) {
    if (!finding || typeof finding !== 'object') return String(index ?? '');
    if (finding.id != null && String(finding.id).trim()) return String(finding.id).trim();
    if (finding.finding_id != null && String(finding.finding_id).trim()) return String(finding.finding_id).trim();
    const key = findingKey(finding);
    if (key) return key;
    return String(index ?? '');
  }

  /**
   * Resolve finding ID: uses server-assigned finding_ref when present,
   * otherwise falls back to redacted key disambiguated by list order.
   */
  function getFindingId(finding, index, findingsList) {
    if (!finding || typeof finding !== 'object') return String(index ?? '');
    if (finding.finding_ref != null && String(finding.finding_ref).trim()) {
      return String(finding.finding_ref).trim();
    }
    const base = _baseFallbackId(finding, index);
    if (!Array.isArray(findingsList) || findingsList.length <= 1) return base;
    const used = new Set();
    const targetIdx = typeof index === 'number' && index >= 0 ? index : findingsList.indexOf(finding);
    if (targetIdx < 0) return base;
    for (let i = 0; i <= targetIdx; i++) {
      const f = findingsList[i];
      if (!f || typeof f !== 'object') continue;
      if (f.finding_ref != null && String(f.finding_ref).trim()) {
        used.add(String(f.finding_ref).trim());
        continue;
      }
      const b = _baseFallbackId(f, i);
      let cand = b;
      let n = 2;
      while (used.has(cand)) {
        cand = `${b}-${n}`;
        n += 1;
      }
      used.add(cand);
      if (i === targetIdx) return cand;
    }
    return base;
  }

  /**
   * Compute Severity badge label and class (color + text).
   */
  function getSeverityLabel(finding) {
    const sev = (finding && finding.severity ? String(finding.severity) : 'info').toLowerCase();
    const labelMap = {
      critical: 'CRITICAL',
      high: 'HIGH',
      medium: 'MEDIUM',
      low: 'LOW',
      info: 'INFO',
    };
    const text = labelMap[sev] || sev.toUpperCase();
    return {
      value: sev,
      text: text,
      cls: 'sev-badge sev-' + (labelMap[sev] ? sev : 'info'),
    };
  }

  /**
   * Compute Verification badge label and class (color + text).
   */
  function getVerificationLabel(finding) {
    if (!finding) return { state: 'unreproduced', text: 'not reproduced', cls: 'verify-badge verify-unreproduced' };
    const st = (finding.verification_state || '').toLowerCase();

    if (st === 'reproduced') {
      return { state: 'reproduced', text: 'reproduced', cls: 'verify-badge verify-reproduced' };
    }
    if (st === 'assumed') {
      return { state: 'assumed', text: 'assumed（推定）', cls: 'verify-badge verify-assumed' };
    }
    if (st === 'unreproduced') {
      return { state: 'unreproduced', text: 'not reproduced', cls: 'verify-badge verify-unreproduced' };
    }
    if (st === 'skipped') {
      return { state: 'skipped', text: 'skipped (needs review)', cls: 'verify-badge verify-skipped' };
    }
    if (st === 'not_checked' || st === 'untested' || st === 'not_tested') {
      return { state: 'untested', text: 'not tested（未検査）', cls: 'verify-badge verify-unreproduced' };
    }
    if (st === 'unknown' || st === 'unavailable') {
      return { state: 'unknown', text: 'unknown（未確定）', cls: 'verify-badge verify-unreproduced' };
    }
    if (finding.verified === false) {
      return { state: 'unreproduced', text: 'not reproduced', cls: 'verify-badge verify-unreproduced' };
    }
    if (finding.source === 'agent' && !finding.agent_verified) {
      return { state: 'assumed', text: 'assumed（推定）', cls: 'verify-badge verify-assumed' };
    }
    if (finding.verified === true) {
      return { state: 'reproduced', text: 'reproduced', cls: 'verify-badge verify-reproduced' };
    }
    // 未確証/未判定 (verified 未指定または null): non-pass として扱う
    return { state: 'unreproduced', text: 'not verified（未確証）', cls: 'verify-badge verify-unreproduced' };
  }

  /**
   * Compute Review State badge label and class (color + text).
   */
  function getReviewStateLabel(finding) {
    if (!finding) return { state: 'unreviewed', text: '未設定 (unreviewed)', cls: 'review-badge review-unset' };
    const raw = finding.review_state || finding.review_status;
    if (raw) {
      const state = String(raw).toLowerCase();
      const map = {
        reviewed: { text: 'reviewed（レビュー済）', cls: 'review-badge review-reviewed' },
        in_review: { text: 'in review（レビュー中）', cls: 'review-badge review-in-review' },
        false_positive: { text: 'false positive（誤検知）', cls: 'review-badge review-false-positive' },
        accepted: { text: 'accepted（受容）', cls: 'review-badge review-accepted' },
        needs_review: { text: 'needs review（要レビュー）', cls: 'review-badge review-needs-review' },
      };
      if (map[state]) {
        return { state: state, text: map[state].text, cls: map[state].cls };
      }
      return { state: state, text: String(raw), cls: 'review-badge review-in-review' };
    }
    return { state: 'unreviewed', text: '未設定 (unreviewed)', cls: 'review-badge review-unset' };
  }

  /**
   * Compute Provenance badge label and class (color + text).
   * Agent findings are explicitly identified and never downgraded or hidden.
   */
  function getProvenanceLabel(finding) {
    if (!finding) {
      return { source: 'scanner', isAgent: false, agentVerified: false, text: '決定論スキャナ', cls: 'provenance-badge provenance-scanner' };
    }
    const isAgent = finding.source === 'agent';
    const agentVerified = Boolean(finding.agent_verified);

    if (isAgent) {
      if (agentVerified) {
        return {
          source: 'agent',
          isAgent: true,
          agentVerified: true,
          text: 'Agent発見 (決定論的再現確認済)',
          cls: 'provenance-badge provenance-agent-verified',
        };
      }
      return {
        source: 'agent',
        isAgent: true,
        agentVerified: false,
        text: 'Agent発見 (未確証)',
        cls: 'provenance-badge provenance-agent',
      };
    }

    return {
      source: 'scanner',
      isAgent: false,
      agentVerified: false,
      text: '決定論スキャナ',
      cls: 'provenance-badge provenance-scanner',
    };
  }

  /**
   * Filter findings by severity, check type, verification, provenance, and text search.
   * Pure function: does not mutate inputs.
   */
  function filterFindings(findings, filters) {
    if (!Array.isArray(findings)) return [];
    if (!filters || typeof filters !== 'object') return [...findings];

    const sevFilter = (filters.severity || 'all').toLowerCase();
    const typeFilter = (filters.checkType || 'all').toLowerCase();
    const verifyFilter = (filters.verification || 'all').toLowerCase();
    const provFilter = (filters.provenance || 'all').toLowerCase();
    const searchFilter = (filters.search || '').trim().toLowerCase();
    const urlFilter = (filters.url || '').trim().toLowerCase();

    return findings.filter(function (f) {
      if (!f || typeof f !== 'object') return false;

      // Severity
      if (sevFilter !== 'all') {
        const s = (f.severity || 'info').toLowerCase();
        if (s !== sevFilter) return false;
      }

      // Check type
      if (typeFilter !== 'all') {
        const ct = (f.check_type || '').toLowerCase();
        if (ct !== typeFilter) return false;
      }

      // Verification
      if (verifyFilter !== 'all') {
        const vInfo = getVerificationLabel(f);
        if (vInfo.state !== verifyFilter) return false;
      }

      // Provenance
      if (provFilter !== 'all') {
        const pInfo = getProvenanceLabel(f);
        if (provFilter === 'agent' && !pInfo.isAgent) return false;
        if (provFilter === 'scanner' && pInfo.isAgent) return false;
        if (provFilter === 'agent_verified' && (!pInfo.isAgent || !pInfo.agentVerified)) return false;
      }

      // URL filter
      if (urlFilter) {
        const normFilter = urlFilter.replace(/\/$/, '');
        const matchesUrlCandidate = function (raw) {
          const fUrl = String(raw || '').toLowerCase();
          const normFUrl = fUrl.replace(/\/$/, '');
          return normFUrl === normFilter || fUrl.includes(urlFilter) || urlFilter.includes(normFUrl);
        };
        const hasMatchUrl = typeof f.traffic_match_url === 'string' && f.traffic_match_url.trim() !== '';
        const matched = matchesUrlCandidate(f.url) || (hasMatchUrl && matchesUrlCandidate(f.traffic_match_url));
        if (!matched) {
          return false;
        }
      }

      // Text search
      if (searchFilter) {
        const target = (
          (f.check_type || '') + ' ' +
          (f.url || '') + ' ' +
          (f.field_name || '') + ' ' +
          (f.payload || '') + ' ' +
          (f.evidence || '') + ' ' +
          (f.traffic_match_url || '')
        ).toLowerCase();
        if (!target.includes(searchFilter)) return false;
      }

      return true;
    });
  }

  /**
   * Pure calculation of dataset counts and partial-dataset indication.
   */
  function computeFindingCounts(findings, filters, meta) {
    const all = Array.isArray(findings) ? findings : [];
    const loaded = all.length;
    const filtered = filterFindings(all, filters).length;

    let total = null;
    if (meta && typeof meta.total_findings_count === 'number') {
      total = meta.total_findings_count;
    } else if (meta && typeof meta.findings_count === 'number') {
      total = meta.findings_count;
    }

    const isPartial = total === null || loaded < total;
    let label = '';

    if (total === null) {
      label = `表示中: ${filtered} 件 (総件数: 不明)`;
    } else if (loaded < total) {
      label = `表示中: ${filtered} / ${loaded} 件 (全 ${total} 件中)`;
    } else {
      if (filtered === total) {
        label = `全 ${total} 件`;
      } else {
        label = `表示中: ${filtered} / ${total} 件`;
      }
    }

    return {
      total: total,
      loaded: loaded,
      filtered: filtered,
      isPartial: isPartial,
      label: label,
    };
  }

  function deriveFindingsState({ loading = false, unavailable = false, findings = [], status = '' } = {}) {
    if (loading) return { state: 'loading', reason: '検出結果を読み込み中です。' };
    if (unavailable) return { state: 'unavailable', reason: '検出結果を取得できないため閲覧できません。' };
    if (Array.isArray(findings) && findings.length === 0) {
      const normalized = String(status || '').toLowerCase();
      return normalized === 'done'
        ? { state: 'empty', reason: 'このスキャンで検出された脆弱性はありません（0 件）。' }
        : { state: 'empty', reason: '検出は 0 件ですが、スキャンが完了していない可能性があります。' };
    }
    return { state: 'ready', reason: '' };
  }

  /**
   * Resolve a finding by canonical finding_ref or read-only legacy alias.
   * Ambiguous legacy aliases never silently pick one record.
   */
  function resolveFindingById(findings, findingId) {
    if (!Array.isArray(findings) || findingId == null || findingId === '') {
      return { status: 'not_found', finding: null, index: -1, canonicalId: null, viaAlias: false };
    }
    const target = String(findingId).trim();

    // 1. Canonical finding_ref / list-disambiguated ID (unambiguous).
    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      if (!f || typeof f !== 'object') continue;
      const cid = getFindingId(f, i, findings);
      if (cid === target) {
        return { status: 'found', finding: f, index: i, canonicalId: cid, viaAlias: false };
      }
    }

    // 2. Read-only legacy aliases (explicit id/finding_id, raw key, redacted key, index).
    const matches = [];
    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      if (!f || typeof f !== 'object') continue;
      const hit =
        (f.id != null && String(f.id).trim() === target) ||
        (f.finding_id != null && String(f.finding_id).trim() === target) ||
        rawFindingKey(f) === target ||
        findingKey(f) === target ||
        String(i) === target;
      if (hit) matches.push({ finding: f, index: i, canonicalId: getFindingId(f, i, findings) });
    }
    if (matches.length === 1) {
      return {
        status: 'found',
        finding: matches[0].finding,
        index: matches[0].index,
        canonicalId: matches[0].canonicalId,
        viaAlias: true,
      };
    }
    if (matches.length > 1) {
      return { status: 'ambiguous', finding: null, index: -1, canonicalId: null, viaAlias: true };
    }
    return { status: 'not_found', finding: null, index: -1, canonicalId: null, viaAlias: false };
  }

  async function resolveLegacyDigestFinding(findings, findingId) {
    const target = String(findingId || '').trim();
    if (!target.startsWith('finding_') || !Array.isArray(findings) || !global.crypto || !global.crypto.subtle) {
      return null;
    }
    const enc = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
    if (!enc) return null;
    const matches = [];
    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      if (!f || typeof f !== 'object') continue;
      for (const candidateKey of [rawFindingKey(f), findingKey(f)]) {
        if (!candidateKey || !candidateKey.replace(/\|/g, '')) continue;
        const buf = await global.crypto.subtle.digest('SHA-256', enc.encode(candidateKey));
        const hex = Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 16);
        if (`finding_${hex}` === target) {
          matches.push({ finding: f, index: i, canonicalId: getFindingId(f, i, findings) });
          break;
        }
      }
    }
    if (matches.length === 1) {
      return { status: 'found', finding: matches[0].finding, index: matches[0].index, canonicalId: matches[0].canonicalId, viaAlias: true };
    }
    if (matches.length > 1) {
      return { status: 'ambiguous', finding: null, index: -1, canonicalId: null, viaAlias: true };
    }
    return null;
  }

  /**
   * Find a finding by its ID (finding_ref, explicit id/finding_id, legacy key, or index).
   */
  function findFindingById(findings, findingId) {
    const res = resolveFindingById(findings, findingId);
    return res.status === 'found' ? res.finding : null;
  }

  /**
   * Pure function to build a deep link to the Crawl view focused on a URL/node.
   *
   * @param {string} [scanId]
   * @param {string|Object} [findingOrUrl]
   * @param {string} [nodeId]
   * @returns {string} Hash string e.g. '#/crawl?scan=123&url=http%3A%2F%2F...'
   */
  function buildCrawlLink(scanId, findingOrUrl, nodeId) {
    let hash = '#/crawl';
    const params = new URLSearchParams();
    if (scanId) params.set('scan', String(scanId).trim());

    let targetUrl = '';
    let targetNodeId = nodeId ? String(nodeId).trim() : '';

    if (typeof findingOrUrl === 'string') {
      targetUrl = findingOrUrl.trim();
    } else if (findingOrUrl && typeof findingOrUrl === 'object') {
      if (typeof findingOrUrl.traffic_match_url === 'string' && findingOrUrl.traffic_match_url.trim()) {
        targetUrl = findingOrUrl.traffic_match_url.trim();
      } else if (findingOrUrl.url) {
        targetUrl = String(findingOrUrl.url).trim();
      }
      if (!targetNodeId && findingOrUrl.nodeId) targetNodeId = String(findingOrUrl.nodeId).trim();
      if (!targetNodeId && findingOrUrl.node_id) targetNodeId = String(findingOrUrl.node_id).trim();
    }

    if (targetNodeId) params.set('node', targetNodeId);
    if (targetUrl) params.set('url', redactLinkUrl(targetUrl));

    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  /**
   * Pure function to build a deep link to the Traffic view focused on a URL/entry.
   *
   * @param {string} [scanId]
   * @param {string|Object} [findingOrUrl]
   * @returns {string} Hash string e.g. '#/traffic?scan=123&url=http%3A%2F%2F...'
   */
  function buildTrafficLink(scanId, findingOrUrl) {
    let hash = '#/traffic';
    const params = new URLSearchParams();
    if (scanId) params.set('scan', String(scanId).trim());

    let matchUrl = '';
    let rawUrl = '';
    if (typeof findingOrUrl === 'string') {
      rawUrl = findingOrUrl.trim();
    } else if (findingOrUrl && typeof findingOrUrl === 'object') {
      if (typeof findingOrUrl.traffic_match_url === 'string' && findingOrUrl.traffic_match_url.trim()) {
        matchUrl = findingOrUrl.traffic_match_url.trim();
      } else if (findingOrUrl.url) {
        rawUrl = String(findingOrUrl.url).trim();
      }
    }

    if (matchUrl) {
      params.set('url', redactLinkUrl(matchUrl));
    } else if (rawUrl) {
      params.set('url', redactDisplayUrl(rawUrl));
    }

    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  // URL の比較用正規化（伏せ字 userinfo・fragment・末尾 / を除き小文字化）。query は別段で比較する。
  function normalizeRawLinkUrl(value) {
    return String(value || '').trim().replace(/^(https?:\/\/)(?:<redacted>|__redacted__)@/i, '$1').replace(/#.*$/, '').replace(/\/+$/, '').toLowerCase();
  }
  function normalizeLinkUrl(value) {
    return normalizeRawLinkUrl(redactLinkUrl(value));
  }
  function stripQuery(value) {
    return value.replace(/\?.*$/, '').replace(/\/+$/, '');
  }

  function workspaceLayout() {
    if (global && global.VulixWorkspaceLayout) return global.VulixWorkspaceLayout;
    if (typeof require === 'function') {
      try { return require('./workspace-layout.js'); } catch (_) { return null; }
    }
    return null;
  }

  // 同じ URL の候補を、完全一致 → query 違いの順で探す（部分一致はしない＝取り違え防止）。
  function matchByUrl(items, url, pick) {
    if (url === '[redacted-url]') return null; // 壊れた URL 同士を同じ URL とみなさない
    const exact = items.filter((item) => item && normalizeLinkUrl(item.url) === url);
    if (exact.length) return pick(exact);
    const base = stripQuery(url);
    const loose = items.filter((item) => item && item.url && stripQuery(normalizeLinkUrl(item.url)) === base);
    return loose.length ? pick(loose) : null;
  }

  /**
   * Finding 詳細から Crawl ノードと Traffic 行への深リンクを解決する（純粋関数）。
   * 深リンクは Crawl→Finding と同じ workspace-layout の規則（validId）で組み、
   * 作れないときは href を null にして理由を返す。
   *
   * @param {Object} finding
   * @param {{scanId?: string, crawl?: {state: string, nodes?: Array}, traffic?: {state: string, entries?: Array, truncated?: boolean}}} data
   * @returns {{crawl: {href: string|null, reason: string|null}, traffic: {href: string|null, reason: string|null}}}
   */
  function resolveFindingCrossLinks(finding, data = {}) {
    const layout = workspaceLayout();
    const scanId = data.scanId ? String(data.scanId) : '';
    const url = normalizeLinkUrl(finding && finding.url);
    // サーバーが traffic_reader / crawl_graph と同じ規則で作った traffic_match_url を優先して照合する。
    const matchUrl = normalizeLinkUrl(
      (finding && typeof finding.traffic_match_url === 'string' && finding.traffic_match_url.trim())
        ? finding.traffic_match_url
        : (finding && finding.url)
    );
    const method = finding && finding.method ? String(finding.method).toUpperCase() : '';
    const common = !layout ? '深リンクの部品を読み込めませんでした'
      : !scanId ? 'スキャン ID がないため移動先を特定できません'
        : !url ? 'この Finding には対象 URL がありません' : null;
    const pending = (source, label) => {
      if (!source || source.state === 'loading') return `${label}を確認中…`;
      if (source.state !== 'ok') return `${label}を取得できませんでした`;
      return null;
    };
    const link = (input, reason) => {
      const href = input ? layout.buildWorkspaceDeepLink(input) : '';
      return href ? { href, reason: null } : { href: null, reason };
    };

    let crawl;
    const crawlWait = common || pending(data.crawl, 'Crawl データ');
    if (crawlWait) {
      crawl = { href: null, reason: crawlWait };
    } else {
      // 生の URL の完全一致を先に試す（比較のみに使用し、hash・href・要求へは出さない）。無ければ伏せた形で照合。
      const rawCrawlUrl = normalizeRawLinkUrl(finding && finding.url);
      const crawlNodes = data.crawl.nodes || [];
      const rawExactNode = rawCrawlUrl
        ? crawlNodes.find((item) => item && normalizeRawLinkUrl(item.url) === rawCrawlUrl)
        : null;
      const node = rawExactNode || matchByUrl(crawlNodes, matchUrl, (list) => list[0]);
      if (!node) crawl = { href: null, reason: 'この URL は Crawl グラフにありません' };
      else if (!layout.validId(String(node.id || ''))) crawl = { href: null, reason: 'Crawl ノード ID が深リンクの規則に合いません' };
      else crawl = link({ view: 'crawl', scanId, nodeId: String(node.id) }, 'Crawl への深リンクを作れません');
    }

    let traffic;
    const trafficWait = common || pending(data.traffic, '通信履歴');
    if (trafficWait) {
      traffic = { href: null, reason: trafficWait };
    } else if (data.traffic.tooLong) {
      traffic = { href: null, reason: 'URL が長すぎるため通信履歴を照合できません（上限 2,048 文字）' };
    } else {
      const entry = matchByUrl(data.traffic.entries || [], matchUrl, (list) => {
        const sameMethod = method ? list.filter((e) => String(e.method || '').toUpperCase() === method) : [];
        const pool = sameMethod.length ? sameMethod : list;
        return pool[pool.length - 1];
      });
      if (!entry) {
        traffic = { href: null, reason: data.traffic.truncated
          ? '取得済みの通信履歴（上限まで）に該当する行がありません'
          : 'この URL の通信履歴がありません' };
      } else if (!layout.validId(String(entry.id || ''))) {
        traffic = { href: null, reason: '通信履歴の ID が深リンクの規則に合いません' };
      } else {
        traffic = link({ view: 'traffic', scanId, trafficId: String(entry.id) }, 'Traffic への深リンクを作れません');
        if (traffic.href) {
          const hasServerKind = typeof data.traffic.urlMatchKind === 'string' && data.traffic.urlMatchKind !== '';
          const queryDiffers = hasServerKind
            ? Boolean(data.traffic.queryStripped || data.traffic.urlMatchKind === 'base_only')
            : Boolean(data.traffic.queryStripped || normalizeLinkUrl(entry.url) !== matchUrl);
          if (queryDiffers) {
            traffic.note = 'URL の query が異なる通信';
          }
        }
      }
    }
    return { crawl, traffic };
  }

  /**
   * Pure function to resolve action entry points for a finding based on
   * implemented backend capabilities and finding data.
   *
   * @param {Object} finding
   * @param {Object} [options]
   * @returns {Array<{ id: string, label: string, enabled: boolean, reason: string|null, href?: string, url?: string }>}
   */
  function resolveFindingActions(finding, options = {}) {
    const scanId = options.scanId !== undefined ? options.scanId : ((finding && finding.scan_id) || null);
    const url = finding && finding.url ? String(finding.url).trim() : '';
    const openUrl = resolveExternalOpenUrl(url);
    const hasValidHttpUrl = Boolean(openUrl);

    const manifest = options.manifest || null;
    const capabilities = (manifest && manifest.capabilities) || null;
    const hasReplayCapability = Boolean(capabilities && (capabilities.replay_finding || capabilities.replay));

    const hasTrafficCap = Boolean(
      capabilities && (
        capabilities.traffic === true ||
        (capabilities.traffic && capabilities.traffic.available !== false)
      )
    );
    const hasExplicitReqDetail = Boolean(
      capabilities && (
        capabilities.request_detail === true ||
        (capabilities.request_detail && capabilities.request_detail.available !== false)
      )
    );

    const hasRequestDetailCapability = Boolean(
      hasExplicitReqDetail || (hasTrafficCap && scanId && url)
    );

    let reqDetailReason = null;
    let reqDetailHref = null;

    if (hasRequestDetailCapability) {
      if (scanId && url) {
        reqDetailHref = buildTrafficLink(scanId, finding);
      }
    } else {
      if (hasTrafficCap && (!scanId || !url)) {
        reqDetailReason = 'スキャンIDまたはURLがありません';
      } else {
        reqDetailReason = 'not available in this version';
      }
    }

    return [
      {
        id: 'crawl_graph',
        label: 'クロールグラフで表示',
        enabled: Boolean(scanId && url),
        href: scanId && url ? buildCrawlLink(scanId, finding) : null,
        reason: scanId && url ? null : 'スキャンIDまたはURLがありません',
      },
      {
        id: 'open_browser',
        label: 'ブラウザで開く',
        enabled: hasValidHttpUrl,
        url: openUrl,
        reason: hasValidHttpUrl ? null : '利用可能なHTTP(S) URLがありません',
      },
      {
        id: 'reproduce',
        label: '再検証 / 再現実行',
        enabled: hasReplayCapability,
        reason: hasReplayCapability ? null : 'not available in this version',
      },
      {
        id: 'request_detail',
        label: 'リクエスト詳細',
        enabled: hasRequestDetailCapability,
        href: reqDetailHref,
        reason: reqDetailReason,
      },
    ];
  }

  /**
   * Parse deep link hash parameters: scan, finding, and filters.
   */
  function parseFindingDeepLink(hash) {
    const raw = (hash || '').replace(/^#\/?/, '/');
    const parts = raw.split('?');
    const params = new URLSearchParams(parts[1] || '');
    const out = {
      scanId: params.get('scan') || null,
      findingId: params.get('finding') || null,
    };
    if (params.get('url')) out.url = params.get('url');
    if (params.get('search')) out.search = params.get('search');
    if (params.get('severity')) out.severity = params.get('severity');
    if (params.get('checkType')) out.checkType = params.get('checkType');
    if (params.get('verification')) out.verification = params.get('verification');
    if (params.get('provenance')) out.provenance = params.get('provenance');
    return out;
  }

  /**
   * Build hash string for deep link with scan, finding, and optional filters.
   */
  function buildFindingHash(scanId, findingId, filters) {
    let hash = '#/findings';
    const params = new URLSearchParams();
    if (scanId) params.set('scan', scanId);
    if (findingId) params.set('finding', findingId);

    if (filters && typeof filters === 'object') {
      if (filters.url) params.set('url', redactLinkUrl(filters.url));
      if (filters.search) params.set('search', String(filters.search).trim());
      if (filters.severity && filters.severity !== 'all') params.set('severity', String(filters.severity).trim());
      if (filters.checkType && filters.checkType !== 'all') params.set('checkType', String(filters.checkType).trim());
      if (filters.verification && filters.verification !== 'all') params.set('verification', String(filters.verification).trim());
      if (filters.provenance && filters.provenance !== 'all') params.set('provenance', String(filters.provenance).trim());
    }

    const qs = params.toString();
    if (qs) hash += '?' + qs;
    return hash;
  }

  // viewer manifest の照会結果。mount 時に読み込み、未取得なら汎用表示へ落とす。
  let evidenceViewerState = null;

  /**
   * 証跡 viewer の選択を VulixFeatureViewerRegistry の照会に委ねる resolve を返す。
   * registry スクリプトが無い環境（単体テスト等）では undefined＝従来の選択。
   */
  function evidenceViewerOptions(state) {
    const reg = global.VulixFeatureViewerRegistry;
    if (!reg || typeof reg.resolveViewer !== 'function') return undefined;
    return {
      resolve: function (kind, hasLocalViewer) {
        return reg.resolveViewer(state, 'evidence', kind, { localViewer: hasLocalViewer });
      },
    };
  }

  function loadEvidenceViewerManifest(scope) {
    const reg = global.VulixFeatureViewerRegistry;
    if (!reg || typeof reg.loadViewerManifest !== 'function') return Promise.resolve(null);
    return reg.loadViewerManifest(function (path) { return scope.get(path); }).then(function (state) {
      evidenceViewerState = state;
      return state;
    });
  }

  /**
   * Render evidence block through EvidenceViewerRegistry.
   */
  function renderEvidenceContent(finding, viewerState) {
    const reg = global.EvidenceViewerRegistry;
    if (reg && typeof reg.render === 'function') {
      try {
        const state = viewerState === undefined ? evidenceViewerState : viewerState;
        return reg.render(finding, findingViewerHelpers, evidenceViewerOptions(state));
      } catch (err) {
        return `<section class="evidence-viewer"><h4>Evidence</h4><div>${escapeHtml(finding.evidence || '')}</div></section>`;
      }
    }
    return `<section class="evidence-viewer"><h4>Evidence</h4><div>${escapeHtml(finding.evidence || '')}</div></section>`;
  }

  /**
   * Builds the DOM layout for the Findings view.
   */
  function buildFindingsDOM(container) {
    container.replaceChildren();

    const root = document.createElement('div');
    root.className = 'findings-container';

    // ── Toolbar ──
    const toolbar = document.createElement('div');
    toolbar.className = 'findings-toolbar ui-card';

    // Row 1: Scan selector & reload
    const row1 = document.createElement('div');
    row1.className = 'findings-toolbar-row';

    const scanGroup = document.createElement('div');
    scanGroup.className = 'findings-form-group';
    const scanLabel = document.createElement('label');
    scanLabel.className = 'ui-label';
    scanLabel.htmlFor = 'findingsScanSelect';
    scanLabel.textContent = '対象スキャン:';
    const scanSelect = document.createElement('select');
    scanSelect.id = 'findingsScanSelect';
    scanSelect.className = 'ui-select';
    scanGroup.append(scanLabel, scanSelect);

    const refreshBtn = document.createElement('button');
    refreshBtn.type = 'button';
    refreshBtn.id = 'refreshFindingsBtn';
    refreshBtn.className = 'history-btn';
    refreshBtn.textContent = '↻ 更新';

    const exportLinks = document.createElement('div');
    exportLinks.id = 'findingsExportLinks';
    exportLinks.className = 'findings-export-group';
    exportLinks.hidden = true;

    const sarifLink = document.createElement('a');
    sarifLink.id = 'findingsSarifLink';
    sarifLink.className = 'history-btn';
    sarifLink.textContent = 'SARIF';
    sarifLink.hidden = true;

    const jsonLink = document.createElement('a');
    jsonLink.id = 'findingsJsonLink';
    jsonLink.className = 'history-btn';
    jsonLink.textContent = 'JSON';
    jsonLink.hidden = true;

    exportLinks.append(sarifLink, jsonLink);

    const countSummary = document.createElement('div');
    countSummary.id = 'findingsCountSummary';
    countSummary.className = 'findings-count-summary';
    countSummary.setAttribute('role', 'status');
    countSummary.setAttribute('aria-live', 'polite');

    row1.append(scanGroup, refreshBtn, exportLinks, countSummary);

    // Row 2: Filters & Search
    const row2 = document.createElement('div');
    row2.className = 'findings-toolbar-row';

    // Severity filter
    const sevSelect = document.createElement('select');
    sevSelect.id = 'filterSeverity';
    sevSelect.className = 'history-filter-select';
    sevSelect.setAttribute('aria-label', '重大度フィルタ');
    [
      { v: 'all', l: '重大度: すべて' },
      { v: 'critical', l: 'CRITICAL' },
      { v: 'high', l: 'HIGH' },
      { v: 'medium', l: 'MEDIUM' },
      { v: 'low', l: 'LOW' },
      { v: 'info', l: 'INFO' },
    ].forEach(function (opt) {
      const o = document.createElement('option');
      o.value = opt.v;
      o.textContent = opt.l;
      sevSelect.appendChild(o);
    });

    // Check type filter
    const typeSelect = document.createElement('select');
    typeSelect.id = 'filterCheckType';
    typeSelect.className = 'history-filter-select';
    typeSelect.setAttribute('aria-label', '検査種別フィルタ');
    const optTypeAll = document.createElement('option');
    optTypeAll.value = 'all';
    optTypeAll.textContent = '検査種別: すべて';
    typeSelect.appendChild(optTypeAll);

    // Verification filter
    const verifySelect = document.createElement('select');
    verifySelect.id = 'filterVerification';
    verifySelect.className = 'history-filter-select';
    verifySelect.setAttribute('aria-label', '確証状態フィルタ');
    [
      { v: 'all', l: '確証状態: すべて' },
      { v: 'reproduced', l: 'reproduced (確証)' },
      { v: 'assumed', l: 'assumed (推定)' },
      { v: 'unreproduced', l: 'not reproduced (未再現)' },
      { v: 'skipped', l: 'skipped (スキップ)' },
    ].forEach(function (opt) {
      const o = document.createElement('option');
      o.value = opt.v;
      o.textContent = opt.l;
      verifySelect.appendChild(o);
    });

    const verifyHelp = CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function'
      ? CHECK_HELP.createHelpButton(document, row2, 'verification_confirmed_vs_unconfirmed', 'ja') : null;

    // Provenance filter
    const provSelect = document.createElement('select');
    provSelect.id = 'filterProvenance';
    provSelect.className = 'history-filter-select';
    provSelect.setAttribute('aria-label', '出自フィルタ');
    [
      { v: 'all', l: '出自: すべて (Agent含む)' },
      { v: 'scanner', l: '決定論スキャナ' },
      { v: 'agent', l: 'Agent発見 (LLM独自解釈)' },
      { v: 'agent_verified', l: 'Agent発見 (再現確認済)' },
    ].forEach(function (opt) {
      const o = document.createElement('option');
      o.value = opt.v;
      o.textContent = opt.l;
      provSelect.appendChild(o);
    });

    const provHelp = CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function'
      ? CHECK_HELP.createHelpButton(document, row2, 'provenance_deterministic_vs_agent', 'ja') : null;

    // Search input
    const searchInput = document.createElement('input');
    searchInput.type = 'search';
    searchInput.id = 'findingsSearchInput';
    searchInput.className = 'history-search-input';
    searchInput.placeholder = 'URL / フィールド / ペイロードで検索…';
    searchInput.setAttribute('aria-label', '検出結果の検索');

    const urlChip = document.createElement('span');
    urlChip.id = 'findingsUrlChip';
    urlChip.className = 'crawl-url-filter-badge';
    urlChip.hidden = true;

    row2.append(sevSelect, typeSelect, verifySelect);
    if (verifyHelp) row2.appendChild(verifyHelp);
    row2.appendChild(provSelect);
    if (provHelp) row2.appendChild(provHelp);
    row2.append(searchInput, urlChip);
    toolbar.append(row1, row2);
    root.appendChild(toolbar);

    // ── Main Body: Split View (List + Detail) ──
    const splitView = document.createElement('div');
    splitView.className = 'findings-split-view';

    // List Pane
    const listPane = document.createElement('div');
    listPane.id = 'findingsListPane';
    listPane.className = 'findings-list-pane ui-card';
    listPane.tabIndex = 0;
    listPane.setAttribute('aria-label', '検出結果一覧');

    const listStatus = document.createElement('div');
    listStatus.id = 'findingsListStatus';
    listStatus.className = 'ui-status loading';
    listStatus.textContent = '検出結果を読み込み中…';
    listPane.appendChild(listStatus);

    const listContent = document.createElement('div');
    listContent.id = 'findingsListContent';
    listContent.className = 'findings-list-content';
    listPane.appendChild(listContent);

    // Detail Pane
    const detailPane = document.createElement('div');
    detailPane.id = 'findingsDetailPane';
    detailPane.className = 'findings-detail-pane ui-card';
    detailPane.tabIndex = 0;
    detailPane.setAttribute('aria-label', '検出結果詳細');

    const detailEmpty = document.createElement('div');
    detailEmpty.id = 'findingsDetailEmpty';
    detailEmpty.className = 'findings-placeholder';
    detailEmpty.textContent = '一覧から検出結果を選択すると、詳細情報と証跡が表示されます。';
    detailPane.appendChild(detailEmpty);

    const detailContent = document.createElement('div');
    detailContent.id = 'findingsDetailContent';
    detailContent.className = 'findings-detail-content';
    detailContent.hidden = true;
    detailPane.appendChild(detailContent);

    splitView.append(listPane, detailPane);
    root.appendChild(splitView);
    container.appendChild(root);

    return {
      root: root,
      scanSelect: scanSelect,
      refreshBtn: refreshBtn,
      exportLinks: exportLinks,
      sarifLink: sarifLink,
      jsonLink: jsonLink,
      countSummary: countSummary,
      sevSelect: sevSelect,
      typeSelect: typeSelect,
      verifySelect: verifySelect,
      provSelect: provSelect,
      searchInput: searchInput,
      urlChip: urlChip,
      listPane: listPane,
      listStatus: listStatus,
      listContent: listContent,
      detailPane: detailPane,
      detailEmpty: detailEmpty,
      detailContent: detailContent,
    };
  }

  /**
   * Initializes and renders Findings view into container.
   */
  function renderFindingsView(container, options) {
    options = options || {};
    const api = options.api;
    if (!api || typeof api.createScope !== 'function') {
      throw new Error('findings-module requires a valid ApiClient instance');
    }

    const scope = api.createScope();
    const dom = buildFindingsDOM(container);

    let allScans = [];
    let currentScanId = null;
    let allFindings = [];
    let backendMeta = null;
    let findingsUnavailable = false;
    let selectedFinding = null;
    let selectedFindingId = null;
    let activeUrlFilter = null;
    let checkCatalog = {};
    let checkCatalogLang = 'ja';
    // 表示中の証跡ブロック（viewer manifest の到着時にここだけ描き直す）
    let shownEvidence = null;
    // Finding→Crawl ノード / Traffic 行の解決用（Crawl はスキャン単位、Traffic は Finding URL 単位で全件検索）。
    let crossCrawl = { scanId: null, data: null, promise: null };
    let crossTrafficCache = new Map();
    let findingsLoadSeq = 0;
    let shouldSyncInitialHash = false;

    function loadCrawlCrossData(scanId) {
      if (crossCrawl.scanId === scanId && crossCrawl.promise) return crossCrawl.promise;
      const id = encodeURIComponent(scanId);
      const mine = { scanId, data: { state: 'loading' }, promise: null };
      crossCrawl = mine;
      mine.promise = scope.get(`/api/v1/scans/${id}/crawl-graph`).then(
        (res) => (res && res.ok && res.data ? { state: 'ok', nodes: Array.isArray(res.data.nodes) ? res.data.nodes : [] } : { state: 'error' }),
        () => ({ state: 'error' }),
      ).then((crawl) => {
        if (crossCrawl === mine) mine.data = crawl;
        return crawl;
      });
      return mine.promise;
    }

    function trafficCacheKey(scanId, finding) {
      const matchSrc = (finding && typeof finding.traffic_match_url === 'string' && finding.traffic_match_url.trim())
        ? finding.traffic_match_url
        : (finding && finding.url);
      return `${scanId}|${normalizeLinkUrl(matchSrc)}|${finding && finding.method ? String(finding.method).toUpperCase() : ''}`;
    }

    function loadTrafficCrossData(scanId, finding) {
      const key = trafficCacheKey(scanId, finding);
      const cached = crossTrafficCache.get(key);
      if (cached) return cached.promise;
      const id = encodeURIComponent(scanId);
      // サーバーが traffic_reader と同じ規則で作った traffic_match_url をそのまま使う（画面側伏せ字とずらさない）
      const rawTargetUrl = (finding && typeof finding.traffic_match_url === 'string' && finding.traffic_match_url.trim())
        ? finding.traffic_match_url.trim()
        : (redactDisplayUrl(finding && finding.url ? String(finding.url) : '') || String((finding && finding.url) || ''));
      // 2048 字を超える URL（長い payload 等）は query を除いたベース URL で問い合わせる
      const queryStripped = rawTargetUrl.length > 2048;
      const targetUrl = queryStripped ? stripQuery(rawTargetUrl) : rawTargetUrl;
      const method = finding && finding.method ? String(finding.method).toUpperCase() : '';
      const entry = { data: { state: 'loading' }, promise: null };
      crossTrafficCache.set(key, entry);

      if (!targetUrl || targetUrl.length > 2048) {
        entry.data = { state: 'ok', entries: [], truncated: false, queryStripped, tooLong: targetUrl.length > 2048 };
        entry.promise = Promise.resolve(entry.data);
        return entry.promise;
      }

      const queryOne = (withMethod) => {
        const params = new URLSearchParams();
        params.set('url', targetUrl);
        params.set('url_match', 'crosslink');
        params.set('order', 'desc');
        params.set('limit', '50');
        if (withMethod && method) params.set('method', method);
        return scope.get(`/api/v1/scans/${id}/traffic?${params.toString()}`).then(
          (res) => {
            if (!res || !res.ok || !res.data || res.data.available === false) return { state: 'error' };
            const rows = Array.isArray(res.data.entries) ? res.data.entries.slice().reverse() : [];
            return {
              state: 'ok',
              entries: rows,
              truncated: Boolean(res.data.truncated),
              urlMatchKind: res.data.url_match_kind || null,
              queryStripped,
            };
          },
          () => ({ state: 'error' }),
        );
      };

      entry.promise = queryOne(Boolean(method)).then((res) => {
        if (method && res.state === 'ok' && res.entries.length === 0) {
          return queryOne(false);
        }
        return res;
      }).then((traffic) => {
        entry.data = traffic;
        return traffic;
      });
      return entry.promise;
    }

    // 移動先が無いときはリンクにせず、理由の文だけを出す。
    function fillCrossLinks(section, finding) {
      const tEntry = currentScanId ? crossTrafficCache.get(trafficCacheKey(currentScanId, finding)) : null;
      const data = {
        scanId: currentScanId,
        crawl: crossCrawl.scanId === currentScanId ? crossCrawl.data : null,
        traffic: tEntry ? tEntry.data : null,
      };
      const links = resolveFindingCrossLinks(finding, data);
      const list = document.createElement('ul');
      list.className = 'findings-cross-links-list';
      for (const [key, label] of [['crawl', 'Crawl ノード'], ['traffic', '通信履歴 (Traffic)']]) {
        const item = document.createElement('li');
        item.dataset.crossLink = key;
        const name = document.createElement('span');
        name.className = 'findings-cross-link-label';
        name.textContent = `${label}: `;
        item.appendChild(name);
        if (links[key].href) {
          const a = document.createElement('a');
          a.className = 'findings-cross-link';
          a.href = links[key].href;
          a.textContent = `${label}を開く →`;
          item.appendChild(a);
          if (links[key].note) {
            const note = document.createElement('span');
            note.className = 'findings-cross-link-note';
            note.textContent = `（${links[key].note}）`;
            item.appendChild(note);
          }
        } else {
          const reason = document.createElement('span');
          reason.className = 'findings-cross-link-reason';
          reason.textContent = links[key].reason;
          item.appendChild(reason);
        }
        list.appendChild(item);
      }
      section.replaceChildren(list);
    }

    function renderCrossLinks(finding) {
      const section = document.createElement('section');
      section.className = 'findings-cross-links';
      section.setAttribute('aria-label', '関連する Crawl ノードと通信履歴');
      section.setAttribute('aria-live', 'polite');
      fillCrossLinks(section, finding);
      if (currentScanId && finding && finding.url) {
        const scanIdForReq = currentScanId;
        Promise.all([
          loadCrawlCrossData(scanIdForReq),
          loadTrafficCrossData(scanIdForReq, finding),
        ]).then(() => {
          if (section.isConnected && selectedFinding === finding && currentScanId === scanIdForReq) {
            fillCrossLinks(section, finding);
          }
        });
      }
      return section;
    }

    function fillEvidence(container, finding) {
      container.replaceChildren();
      const evidenceMarkup = renderEvidenceContent(finding);
      if (document.createRange) {
        const range = document.createRange();
        range.selectNodeContents(container);
        container.appendChild(range.createContextualFragment(evidenceMarkup));
      } else {
        container.textContent = evidenceMarkup;
      }
    }

    // 一覧は manifest を待たずに描く。待つ間の証跡は「確認中」の汎用表示で、届いたら証跡だけ描き直す
    function startEvidenceViewerLoad() {
      const reg = global.VulixFeatureViewerRegistry;
      if (!reg || typeof reg.loadViewerManifest !== 'function') return;
      if (!evidenceViewerState || evidenceViewerState.status !== 'ready') evidenceViewerState = reg.VIEWER_STATE_PENDING;
      loadEvidenceViewerManifest(scope).then(function () {
        if (shownEvidence && shownEvidence.container.isConnected !== false) {
          fillEvidence(shownEvidence.container, shownEvidence.finding);
        }
      });
    }
    let currentManifest = options.manifest || (global.VulixCapabilityReader && global.VulixCapabilityReader.defaultReader && global.VulixCapabilityReader.defaultReader.manifest) || null;

    async function loadCapabilityManifest() {
      if (currentManifest) return currentManifest;
      try {
        const res = await scope.get('/api/capability-manifest');
        if (res && res.ok && res.data) {
          currentManifest = res.data;
        }
      } catch (_) {
        // Fallback: leave currentManifest as null
      }
      return currentManifest;
    }

    function getFilters() {
      return {
        severity: dom.sevSelect.value,
        checkType: dom.typeSelect.value,
        verification: dom.verifySelect.value,
        provenance: dom.provSelect.value,
        search: dom.searchInput.value,
        url: activeUrlFilter || '',
      };
    }

    function updateTypeFilterOptions(findings) {
      const currentVal = dom.typeSelect.value;
      const types = new Set();
      (findings || []).forEach(function (f) {
        if (f && f.check_type) types.add(f.check_type.toLowerCase());
      });
      dom.typeSelect.replaceChildren();
      const allOpt = document.createElement('option');
      allOpt.value = 'all';
      allOpt.textContent = '検査種別: すべて';
      dom.typeSelect.appendChild(allOpt);

      Array.from(types).sort().forEach(function (t) {
        const o = document.createElement('option');
        o.value = t;
        o.textContent = t.toUpperCase();
        dom.typeSelect.appendChild(o);
      });

      if (Array.from(types).includes(currentVal)) {
        dom.typeSelect.value = currentVal;
      } else {
        dom.typeSelect.value = 'all';
      }
    }

    function syncFindingsHash() {
      if (!global.location || typeof global.location.hash !== 'string' || !currentScanId) return;
      const f = getFilters();
      if (activeUrlFilter && f.search === activeUrlFilter) {
        f.search = '';
      }
      const nextHash = buildFindingHash(currentScanId, selectedFindingId, f);
      (global.VulixAppShell || require('./app-shell.js')).replaceRouteHash(global, nextHash);
    }

    function clearSelection() {
      selectedFinding = null;
      selectedFindingId = null;
      dom.listContent.querySelectorAll('.findings-list-card').forEach(function (c) {
        c.classList.remove('active');
        c.removeAttribute('aria-selected');
      });
      renderDetail(null);
      syncFindingsHash();
    }

    function resetFiltersAndSelect(targetFindingId) {
      dom.sevSelect.value = 'all';
      dom.typeSelect.value = 'all';
      dom.verifySelect.value = 'all';
      dom.provSelect.value = 'all';
      dom.searchInput.value = '';
      activeUrlFilter = null;
      if (dom.urlChip) dom.urlChip.hidden = true;

      selectedFindingId = targetFindingId;
      selectedFinding = findFindingById(allFindings, targetFindingId);
      syncFindingsHash();

      renderList();
      if (selectedFinding) {
        renderDetail(selectedFinding, null, { isFilteredOut: false });
      }

      if (dom.listContent) {
        const targetIdStr = String(targetFindingId);
        const cards = dom.listContent.querySelectorAll('.findings-list-card');
        for (let i = 0; i < cards.length; i++) {
          if (cards[i].dataset.findingId === targetIdStr) {
            cards[i].classList.add('active');
            cards[i].setAttribute('aria-selected', 'true');
            if (typeof cards[i].scrollIntoView === 'function') {
              cards[i].scrollIntoView({ block: 'nearest', behavior: 'smooth' });
            }
            break;
          }
        }
      }
    }

    function renderDetail(finding, notFoundId, renderOpts) {
      dom.detailContent.replaceChildren();
      shownEvidence = null;

      if (notFoundId) {
        dom.detailEmpty.hidden = true;
        dom.detailContent.hidden = false;

        const errBox = document.createElement('div');
        errBox.className = 'ui-status error finding-not-found';
        const h = document.createElement('h3');
        h.className = 'findings-notfound-title';
        const p = document.createElement('p');
        p.className = 'findings-notfound-text';
        if (renderOpts && renderOpts.notFoundReason === 'ambiguous') {
          h.textContent = '指定された Finding を特定できません';
          p.textContent = '指定された参照は複数の Finding に一致するため特定できません。一覧から選択してください。';
        } else {
          h.textContent = '指定された Finding は見つかりません';
          const safeId = redactDisplayText(redactLinkUrl(String(notFoundId)));
          p.textContent = `ID: "${safeId}" は現在のスキャンデータに存在しないか、既に変更された可能性があります。一覧から選択してください。`;
        }
        errBox.append(h, p);
        dom.detailContent.appendChild(errBox);
        return;
      }

      if (!finding) {
        dom.detailPane.dataset.filteredOut = 'false';
        dom.detailEmpty.hidden = false;
        dom.detailContent.hidden = true;
        return;
      }

      dom.detailEmpty.hidden = true;
      dom.detailContent.hidden = false;

      renderOpts = renderOpts || {};
      const isFilteredOut = Boolean(renderOpts.isFilteredOut);
      dom.detailPane.dataset.filteredOut = isFilteredOut ? 'true' : 'false';

      if (isFilteredOut) {
        const banner = document.createElement('div');
        banner.className = 'findings-filtered-out-banner';
        banner.setAttribute('role', 'status');
        banner.dataset.filteredOut = 'true';

        const bannerText = document.createElement('span');
        bannerText.className = 'findings-filtered-out-text';
        bannerText.textContent = '絞り込みの対象外: 現在表示中の検出結果は現在のフィルタ条件により一覧から除外されています。';

        const actionsWrap = document.createElement('div');
        actionsWrap.className = 'findings-filtered-out-actions';

        const resetBtn = document.createElement('button');
        resetBtn.type = 'button';
        resetBtn.className = 'history-btn findings-reset-filter-btn';
        resetBtn.textContent = 'フィルタを解除して一覧に表示';
        resetBtn.addEventListener('click', function () {
          resetFiltersAndSelect(selectedFindingId || (finding && getFindingId(finding, allFindings.indexOf(finding))));
        });

        const clearBtn = document.createElement('button');
        clearBtn.type = 'button';
        clearBtn.className = 'history-btn findings-clear-selection-btn';
        clearBtn.textContent = '選択を解除';
        clearBtn.addEventListener('click', clearSelection);

        actionsWrap.append(resetBtn, clearBtn);
        banner.append(bannerText, actionsWrap);
        dom.detailContent.appendChild(banner);
      }

      const sev = getSeverityLabel(finding);
      const verify = getVerificationLabel(finding);
      const review = getReviewStateLabel(finding);
      const prov = getProvenanceLabel(finding);

      // Detail header
      const header = document.createElement('div');
      header.className = 'findings-detail-header';

      const titleRow = document.createElement('div');
      titleRow.className = 'findings-detail-title-row';
      const hTitle = document.createElement('h3');
      hTitle.className = 'findings-detail-title';
      hTitle.setAttribute('data-context-help', 'findings.severity_confidence_verification');
      hTitle.textContent = `${(finding.check_type || 'finding').toUpperCase()} on ${finding.field_name || 'URL'}`;
      titleRow.appendChild(hTitle);
      header.appendChild(titleRow);

      // Badges row: primary target/severity, secondary verification, muted metadata
      const badgesRow = document.createElement('div');
      badgesRow.className = 'findings-badges-row';

      const primaryGroup = document.createElement('div');
      primaryGroup.className = 'findings-badge-group findings-badge-group-primary';
      primaryGroup.dataset.hierarchy = 'primary';
      const bSev = document.createElement('span');
      bSev.className = sev.cls;
      bSev.textContent = sev.text;
      primaryGroup.appendChild(bSev);

      const secondaryGroup = document.createElement('div');
      secondaryGroup.className = 'findings-badge-group findings-badge-group-secondary';
      secondaryGroup.setAttribute('data-context-help', 'findings.reverify_and_evidence');
      secondaryGroup.dataset.hierarchy = 'secondary';
      const bVerify = document.createElement('span');
      bVerify.className = verify.cls;
      bVerify.textContent = verify.text;
      secondaryGroup.appendChild(bVerify);

      const mutedGroup = document.createElement('div');
      mutedGroup.className = 'findings-badge-group findings-badge-group-muted';
      mutedGroup.setAttribute('data-context-help', 'findings.hypothesis_vs_confirmed');
      mutedGroup.dataset.hierarchy = 'muted';
      const bReview = document.createElement('span');
      bReview.className = review.cls;
      bReview.textContent = review.text;

      const bProv = document.createElement('span');
      bProv.className = prov.cls;
      bProv.textContent = prov.text;

      mutedGroup.append(bReview, bProv);
      badgesRow.append(primaryGroup, secondaryGroup, mutedGroup);
      if (CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
        const triageHelp = CHECK_HELP.createHelpButton(document, dom.detailContent, 'finding_triage_status', checkCatalogLang);
        badgesRow.appendChild(triageHelp);
      }
      header.appendChild(badgesRow);

      // Actions row (capability-gated entry points)
      const actionsRow = document.createElement('div');
      actionsRow.className = 'findings-actions-row findings-actions-secondary';
      actionsRow.dataset.hierarchy = 'actions';

      const actions = resolveFindingActions(finding, { scanId: currentScanId, manifest: currentManifest });
      actions.forEach(function (act) {
        if (act.enabled) {
          if (act.href) {
            const a = document.createElement('a');
            a.className = 'history-btn primary findings-action-btn';
            a.href = act.href;
            a.textContent = `🔍 ${act.label} →`;
            actionsRow.appendChild(a);
          } else if (act.url) {
            const a = document.createElement('a');
            a.className = 'history-btn findings-action-btn';
            a.href = act.url;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.textContent = `↗ ${act.label}`;
            actionsRow.appendChild(a);
          } else {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'history-btn findings-action-btn';
            btn.textContent = act.label;
            actionsRow.appendChild(btn);
          }
        } else {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'history-btn findings-action-btn disabled';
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
          actionsRow.appendChild(btn);
        }
      });
      if (global.VulixContextChat && typeof global.VulixContextChat.attachItem === 'function' && currentScanId) {
        const attachBtn = document.createElement('button');
        attachBtn.type = 'button';
        attachBtn.className = 'history-btn findings-action-btn ctx-attach-btn';
        attachBtn.textContent = '💬 チャットへ添付';
        attachBtn.addEventListener('click', function () {
          global.VulixContextChat.attachItem({
            kind: 'finding',
            item_id: selectedFindingId || getFindingId(finding),
            scan_id: currentScanId,
          });
        });
        actionsRow.appendChild(attachBtn);
      }
      header.appendChild(actionsRow);
      header.appendChild(renderCrossLinks(finding));

      // Agent Callout banner if agent origin
      if (prov.isAgent) {
        const callout = document.createElement('div');
        callout.className = 'agent-finding-callout';
        callout.textContent = prov.agentVerified
          ? '🤖 Agent発見（決定論的再現確認済）: LLM が自律探索中に独自解釈で発見し、決定論スキャナによる再現性も確認された検出結果です。'
          : '🤖 Agent発見（LLM独自解釈・未確証）: LLM が自律探索中に独自解釈で発見した脆弱性仮説です。決定論的スキャナによる再現とは区別して保持されます。';
        header.appendChild(callout);
      }

      dom.detailContent.appendChild(header);

      // Metadata Table
      const metaCard = document.createElement('div');
      metaCard.className = 'findings-meta-table-wrap';
      const metaTable = document.createElement('table');
      metaTable.className = 'ui-table';
      const metaTbody = document.createElement('tbody');

      const rows = [
        { label: 'Check Type', value: (finding.check_type || '—').toUpperCase() },
        { label: 'Target URL', value: redactDisplayUrl(finding.url || '') || '—', isCode: true },
        { label: 'Field Name', value: redactDisplayText(finding.field_name || '') || '—', isCode: true },
        { label: 'Confidence', value: finding.confidence || 'tentative' },
      ];

      if (finding.evidence_details && finding.evidence_details.payload_catalog) {
        rows.push({ label: '検査値の互換性', value: '不明（未確証）' });
      }
      if (finding.payload) {
        rows.push({ label: 'Payload', value: redactDisplayText(finding.payload), isCode: true });
      }
      if (finding.cvss_score != null) {
        rows.push({ label: 'CVSS Score', value: `${finding.cvss_score} (${finding.cvss_vector || '—'})` });
      }
      if (finding.verification_note) {
        rows.push({ label: 'Verification Note', value: redactDisplayText(finding.verification_note) });
      }

      rows.forEach(function (r) {
        const tr = document.createElement('tr');
        const th = document.createElement('th');
        th.className = 'findings-detail-th';
        th.textContent = r.label;
        const td = document.createElement('td');
        if (r.isCode) {
          const code = document.createElement('code');
          code.className = 'ui-code';
          code.textContent = r.value;
          td.appendChild(code);
        } else {
          td.textContent = r.value;
        }
        if (r.label === 'Check Type' && CHECK_HELP) {
          const help = CHECK_HELP.createButton(document, dom.detailContent, finding.check_type || '', checkCatalog, checkCatalogLang);
          td.appendChild(document.createTextNode(' '));
          td.appendChild(help);
        }
        tr.append(th, td);
        metaTbody.appendChild(tr);
      });
      metaTable.appendChild(metaTbody);
      metaCard.appendChild(metaTable);
      dom.detailContent.appendChild(metaCard);

      // Evidence Section
      const evSection = document.createElement('div');
      evSection.className = 'findings-evidence-section';
      const evHeader = document.createElement('h4');
      evHeader.className = 'findings-section-heading';
      evHeader.textContent = '証跡 / エビデンス (Evidence)';
      evSection.appendChild(evHeader);

      const evContainer = document.createElement('div');
      evContainer.className = 'findings-evidence-wrap';
      fillEvidence(evContainer, finding);
      shownEvidence = { container: evContainer, finding: finding };
      evSection.appendChild(evContainer);

      dom.detailContent.appendChild(evSection);
      attachFindingsContextHelp(dom.detailContent, {
        locale: document.documentElement && document.documentElement.lang || 'ja',
      });
    }

    const CHUNK_SIZE = 50;

    function renderList() {
      const filters = getFilters();
      const filtered = filterFindings(allFindings, filters);
      const counts = computeFindingCounts(allFindings, filters, backendMeta);

      // データ取得不能なときは「0 件の正常空」を偽らない（状態バナーのみを表示する）
      if (findingsUnavailable) {
        dom.listStatus.dataset.state = 'unavailable';
        dom.countSummary.textContent = '—';
        dom.listContent.replaceChildren();
        renderDetail(null);
        return;
      }

      dom.countSummary.textContent = counts.label;
      dom.listContent.replaceChildren();

      if (allFindings.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'findings-empty-state';
        empty.dataset.state = 'empty';
        // 0 件は「安全」でも「全部検査した」でもないので、スキャン状態と併せて示す。
        const status = (backendMeta && backendMeta.status) || '';
        const label = global.VulixHistoryLabels ? global.VulixHistoryLabels.statusLabel(status) : status || '不明';
        empty.textContent = status === 'done'
          ? 'このスキャンで検出された脆弱性はありません (0 件)。0 件は、全対象を検査したことや安全を保証しません。'
          : `検出は 0 件です（スキャン状態: ${label}）。検査が完了していないため、未検査の対象が残っている可能性があります。`;
        dom.listContent.appendChild(empty);
        selectedFinding = null;
        selectedFindingId = null;
        renderDetail(null);
        syncFindingsHash();
        return;
      }

      dom.listStatus.dataset.state = 'ready';

      if (filtered.length === 0) {
        const noMatch = document.createElement('div');
        noMatch.className = 'findings-empty-state';
        noMatch.textContent = 'フィルタ条件に一致する検出結果はありません。';
        dom.listContent.appendChild(noMatch);
        if (selectedFindingId) {
          const foundAnywhere = findFindingById(allFindings, selectedFindingId);
          if (foundAnywhere) {
            selectedFinding = foundAnywhere;
            renderDetail(foundAnywhere, null, { isFilteredOut: true });
          } else {
            selectedFinding = null;
            renderDetail(null, selectedFindingId);
          }
          return;
        }
        renderDetail(null);
        return;
      }

      let stillSelected = false;
      let renderedCount = 0;
      let sentinelEl = null;

      function createFindingCard(f) {
        const canonicalIdx = allFindings.indexOf(f);
        const fid = getFindingId(f, canonicalIdx >= 0 ? canonicalIdx : 0, allFindings);
        const card = document.createElement('div');
        card.className = 'findings-list-card';
        card.setAttribute('role', 'button');
        card.tabIndex = 0;
        card.dataset.findingId = fid;

        const isCurrent = (selectedFindingId && fid === selectedFindingId) ||
          (selectedFinding && (f === selectedFinding || fid === getFindingId(selectedFinding, allFindings.indexOf(selectedFinding), allFindings)));

        if (isCurrent) {
          card.classList.add('active');
          card.setAttribute('aria-selected', 'true');
          stillSelected = true;
        }

        const sev = getSeverityLabel(f);
        const verify = getVerificationLabel(f);
        const review = getReviewStateLabel(f);
        const prov = getProvenanceLabel(f);

        // Header: check type + badges
        const cardHdr = document.createElement('div');
        cardHdr.className = 'findings-card-hdr';
        const typeSpan = document.createElement('span');
        typeSpan.className = 'findings-card-type';
        typeSpan.textContent = (f.check_type || 'finding').toUpperCase();

        const badgeWrap = document.createElement('div');
        badgeWrap.className = 'findings-card-badges';

        const primaryGroup = document.createElement('div');
        primaryGroup.className = 'findings-badge-group findings-badge-group-primary';
        primaryGroup.dataset.hierarchy = 'primary';
        const bSev = document.createElement('span');
        bSev.className = sev.cls;
        bSev.textContent = sev.text;
        primaryGroup.appendChild(bSev);

        const secondaryGroup = document.createElement('div');
        secondaryGroup.className = 'findings-badge-group findings-badge-group-secondary';
        secondaryGroup.dataset.hierarchy = 'secondary';
        const bVerify = document.createElement('span');
        bVerify.className = verify.cls;
        bVerify.textContent = verify.text;
        secondaryGroup.appendChild(bVerify);

        const mutedGroup = document.createElement('div');
        mutedGroup.className = 'findings-badge-group findings-badge-group-muted';
        mutedGroup.dataset.hierarchy = 'muted';
        const bReview = document.createElement('span');
        bReview.className = review.cls;
        bReview.textContent = review.text;

        const bProv = document.createElement('span');
        bProv.className = prov.cls;
        bProv.textContent = prov.text;

        mutedGroup.append(bReview, bProv);
        badgeWrap.append(primaryGroup, secondaryGroup, mutedGroup);
        cardHdr.append(typeSpan, badgeWrap);
        card.appendChild(cardHdr);

        // Meta: Field & URL (redacted)
        const fieldRow = document.createElement('div');
        fieldRow.className = 'findings-card-field';
        fieldRow.textContent = f.field_name ? `Field: ${redactDisplayText(f.field_name)}` : 'URL Parameter / Path';
        card.appendChild(fieldRow);

        const urlRow = document.createElement('div');
        urlRow.className = 'findings-card-url';
        urlRow.textContent = redactDisplayUrl(f.url || '');
        card.appendChild(urlRow);

        // Snippet
        if (f.evidence) {
          const snip = document.createElement('div');
          snip.className = 'findings-card-evidence';
          snip.textContent = redactDisplayText(f.evidence).slice(0, 100);
          card.appendChild(snip);
        }

        // Selection handler
        function selectThis() {
          selectedFinding = f;
          selectedFindingId = fid;
          renderDetail(f, null, { isFilteredOut: false });

          dom.listContent.querySelectorAll('.findings-list-card').forEach(function (c) {
            c.classList.remove('active');
            c.removeAttribute('aria-selected');
          });
          card.classList.add('active');
          card.setAttribute('aria-selected', 'true');
          syncFindingsHash();
        }

        card.addEventListener('click', selectThis);
        card.addEventListener('keydown', function (e) {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            selectThis();
          }
        });

        return card;
      }

      function updateSentinel() {
        if (renderedCount < filtered.length) {
          if (!sentinelEl) {
            sentinelEl = document.createElement('div');
            sentinelEl.className = 'findings-list-sentinel';
            sentinelEl.style.cssText = 'padding:10px;text-align:center;font-size:0.75rem;color:var(--text-muted);cursor:pointer;';
            sentinelEl.setAttribute('role', 'button');
            sentinelEl.tabIndex = 0;
            const appendMore = () => renderChunk(CHUNK_SIZE);
            sentinelEl.addEventListener('click', appendMore);
            sentinelEl.addEventListener('keydown', (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                appendMore();
              }
            });
          }
          sentinelEl.textContent = `${filtered.length.toLocaleString()} 件中 ${renderedCount.toLocaleString()} 件を表示中（スクロールまたはクリックで追加）`;
          dom.listContent.appendChild(sentinelEl);
        } else if (sentinelEl && sentinelEl.parentNode) {
          sentinelEl.remove();
          sentinelEl = null;
        }
      }

      function renderChunk(count) {
        if (sentinelEl && sentinelEl.parentNode) {
          sentinelEl.remove();
        }
        const frag = document.createDocumentFragment();
        const target = Math.min(filtered.length, renderedCount + count);
        for (let i = renderedCount; i < target; i++) {
          const card = createFindingCard(filtered[i]);
          frag.appendChild(card);
        }
        renderedCount = target;
        dom.listContent.appendChild(frag);
        updateSentinel();
      }

      // Initial chunk: if selected finding is within filtered, ensure initial render includes it
      let initialCount = CHUNK_SIZE;
      if (selectedFindingId) {
        const selIdx = filtered.findIndex((f) => getFindingId(f, allFindings.indexOf(f)) === selectedFindingId);
        if (selIdx >= 0) {
          initialCount = Math.max(CHUNK_SIZE, selIdx + 1);
        }
      }

      renderChunk(initialCount);

      // Scroll listener on dom.listPane for bounded infinite scroll
      if (!dom.listPane._hasScrollBound) {
        dom.listPane._hasScrollBound = true;
        let scrollRaf = false;
        dom.listPane.addEventListener('scroll', () => {
          if (scrollRaf) return;
          scrollRaf = true;
          requestAnimationFrame(() => {
            scrollRaf = false;
            if (dom._activeRenderChunk && dom.listPane.scrollTop + dom.listPane.clientHeight >= dom.listPane.scrollHeight - 300) {
              dom._activeRenderChunk(CHUNK_SIZE);
            }
          });
        }, { passive: true });
      }
      dom._activeRenderChunk = (count) => {
        if (renderedCount < filtered.length) {
          renderChunk(count);
        }
      };

      if (!stillSelected) {
        if (selectedFindingId) {
          const foundAnywhere = findFindingById(allFindings, selectedFindingId);
          if (foundAnywhere) {
            selectedFinding = foundAnywhere;
            renderDetail(foundAnywhere, null, { isFilteredOut: true });
          } else {
            selectedFinding = null;
            renderDetail(null, selectedFindingId);
          }
        } else {
          renderDetail(null);
        }
      } else if (selectedFinding) {
        renderDetail(selectedFinding, null, { isFilteredOut: false });
      }
    }

    function updateExportLinks(scanId) {
      if (!dom.exportLinks || !dom.sarifLink || !dom.jsonLink) return;
      const scan = scanId ? allScans.find(function (s) { return s && s.id === scanId; }) : null;
      const id = scan && scan.id ? String(scan.id) : '';
      const hasSarif = Boolean(id && scan.sarif_available);
      const hasJson = Boolean(id && scan.json_available);
      if (hasSarif) {
        dom.sarifLink.href = `/reports/${encodeURIComponent(id)}/report.sarif`;
        dom.sarifLink.download = `wscan-${id}.sarif`;
        dom.sarifLink.setAttribute('aria-label', `Scan ${id} の SARIF を出力`);
        dom.sarifLink.hidden = false;
      } else {
        dom.sarifLink.hidden = true;
        if (typeof dom.sarifLink.removeAttribute === 'function') dom.sarifLink.removeAttribute('href');
      }
      if (hasJson) {
        dom.jsonLink.href = `/reports/${encodeURIComponent(id)}/evidence.json`;
        dom.jsonLink.download = `wscan-${id}.json`;
        dom.jsonLink.setAttribute('aria-label', `Scan ${id} の JSON を出力`);
        dom.jsonLink.hidden = false;
      } else {
        dom.jsonLink.hidden = true;
        if (typeof dom.jsonLink.removeAttribute === 'function') dom.jsonLink.removeAttribute('href');
      }
      dom.exportLinks.hidden = !hasSarif && !hasJson;
    }

    async function loadFindingsForScan(scanId, targetFindingId) {
      if (!scanId) return;
      const mySeq = ++findingsLoadSeq;
      currentScanId = scanId;
      updateExportLinks(scanId);
      crossTrafficCache = new Map();
      findingsUnavailable = false;
      dom.listStatus.hidden = false;
      dom.listStatus.className = 'ui-status loading';
      dom.listStatus.dataset.state = 'loading';
      dom.listStatus.textContent = `スキャン (${scanId}) の検出結果を読み込み中…`;
      dom.listContent.replaceChildren();

      try {
        const res = await scope.get(`/api/v1/scans/${encodeURIComponent(scanId)}/findings`);
        if (mySeq !== findingsLoadSeq || scanId !== currentScanId) return;
        dom.listStatus.hidden = true;

        // データ欠落（evidence.json 無し等・API は 404/500 で findings_available:false を返す）と
        // 取得失敗（通信/HTTP エラー）を区別する
        const dataUnavailable = !!(res.data && (res.data.findings === null || res.data.findings_available === false));
        if (!res.ok || dataUnavailable) {
          dom.listStatus.hidden = false;
          dom.listStatus.className = dataUnavailable ? 'ui-status unavailable' : 'ui-status error';
          const reason = dataUnavailable && res.data && (res.data.findings_reason || res.data.error);
          dom.listStatus.textContent = reason
            ? `検出結果データは利用できません: ${redactDisplayText(String(reason))}`
            : dataUnavailable
              ? 'このスキャンの検出結果データは利用できません（evidence.json が存在しないか、読み取れません）。'
              : '検出結果エンドポイントとの通信に失敗しました。';
          dom.listStatus.dataset.state = 'unavailable';
          allFindings = [];
          backendMeta = null;
          findingsUnavailable = true;
          selectedFinding = null;
          selectedFindingId = null;
          updateTypeFilterOptions([]);
          renderList();
          renderDetail(null);
          return;
        }

        allFindings = Array.isArray(res.data.findings) ? res.data.findings : [];
        backendMeta = res.data;
        dom.listStatus.dataset.state = allFindings.length ? 'ready' : 'empty';
        updateTypeFilterOptions(allFindings);

        if (targetFindingId) {
          let resolved = resolveFindingById(allFindings, targetFindingId);
          if (resolved.status === 'not_found') {
            const legacyMatch = await resolveLegacyDigestFinding(allFindings, targetFindingId);
            if (mySeq !== findingsLoadSeq) return;
            if (legacyMatch) resolved = legacyMatch;
          }
          if (resolved.status !== 'found') {
            selectedFinding = null;
            selectedFindingId = null;
            renderList();
            renderDetail(null, targetFindingId, { notFoundReason: resolved.status });
            return;
          }
          selectedFinding = resolved.finding;
          selectedFindingId = resolved.canonicalId;
          if (resolved.viaAlias) {
            shouldSyncInitialHash = true;
          }
        } else {
          const initialFiltered = filterFindings(allFindings, getFilters());
          if (initialFiltered.length > 0) {
            selectedFinding = initialFiltered[0];
            selectedFindingId = getFindingId(initialFiltered[0], allFindings.indexOf(initialFiltered[0]), allFindings);
          } else {
            selectedFinding = null;
            selectedFindingId = null;
          }
        }

        renderList();
        if (shouldSyncInitialHash) {
          syncFindingsHash();
        }
      } catch (err) {
        if (mySeq !== findingsLoadSeq) return;
        dom.listStatus.hidden = false;
        dom.listStatus.className = 'ui-status error';
        dom.listStatus.textContent = '検出結果エンドポイントとの通信に失敗しました。';
        dom.listStatus.dataset.state = 'unavailable';
        renderDetail(null);
      }
    }

    async function initScansAndLoad(route) {
      startEvidenceViewerLoad();
      shouldSyncInitialHash = Boolean(
        route && (route.scanId || route.findingId || route.url || route.search || route.severity || route.checkType || route.verification || route.provenance)
      );
      const targetScanId = route && route.scanId ? route.scanId : null;
      const targetFindingId = route && route.findingId ? route.findingId : null;
      const targetUrl = route && route.url ? route.url : null;
      const targetSearch = route && route.search ? route.search : null;

      if (targetUrl) {
        activeUrlFilter = targetUrl;
        dom.searchInput.value = targetUrl;
        if (dom.urlChip) {
          dom.urlChip.hidden = false;
          dom.urlChip.replaceChildren();
          const chipText = document.createElement('span');
          chipText.textContent = `URLフィルタ: ${targetUrl}`;
          const chipClear = document.createElement('button');
          chipClear.type = 'button';
          chipClear.className = 'findings-chip-clear';
          chipClear.textContent = '✕';
          chipClear.title = 'URLフィルタ解除';
          chipClear.addEventListener('click', function () {
            activeUrlFilter = null;
            dom.searchInput.value = '';
            dom.urlChip.hidden = true;
            onFilterChange();
          });
          dom.urlChip.append(chipText, chipClear);
        }
      } else if (targetSearch) {
        dom.searchInput.value = targetSearch;
      }

      if (route && route.severity) dom.sevSelect.value = route.severity;
      if (route && route.checkType) dom.typeSelect.value = route.checkType;
      if (route && route.verification) dom.verifySelect.value = route.verification;
      if (route && route.provenance) dom.provSelect.value = route.provenance;

      await loadCapabilityManifest();
      const lang = document.documentElement && document.documentElement.lang;
      checkCatalogLang = lang && lang.toLowerCase().startsWith('en') ? 'en' : 'ja';
      if (CHECK_HELP) {
        const catalog = await CHECK_HELP.loadCatalog(api, checkCatalogLang);
        checkCatalog = catalog.checks || {};
        checkCatalogLang = catalog.lang || checkCatalogLang;
      }
      dom.listStatus.hidden = false;
      dom.listStatus.className = 'ui-status loading';
      dom.listStatus.dataset.state = 'loading';
      dom.listStatus.textContent = 'スキャン履歴を確認中…';

      try {
        const scansUrl = (global.VulixWorkspace && typeof global.VulixWorkspace.scansEndpoint === 'function')
          ? global.VulixWorkspace.scansEndpoint()
          : '/api/v1/scans';
        const res = await scope.get(scansUrl);
        if (!res.ok || !res.data || !Array.isArray(res.data.scans)) {
          dom.listStatus.className = 'ui-status error';
          dom.listStatus.textContent = 'スキャン一覧を取得できませんでした。';
          return;
        }

        allScans = res.data.scans;
        dom.scanSelect.replaceChildren();

        if (allScans.length === 0) {
          updateExportLinks(null);
          dom.listStatus.className = 'ui-status loading';
          dom.listStatus.textContent = 'スキャン履歴がありません。';
          return;
        }

        allScans.forEach(function (s) {
          const opt = document.createElement('option');
          opt.value = s.id;
          const target = s.target ? ` (${redactDisplayUrl(s.target)})` : '';
          const cnt = s.findings_count != null
            ? (s.partial && s.status === 'scanning'
                ? ` — 実行中（途中 ${s.findings_count} 件）`
                : ` — ${s.findings_count}件${s.partial ? '（途中・中断）' : ''}`)
            : ' — 件数不明';
          opt.textContent = `${s.id}${target}${cnt}`;
          dom.scanSelect.appendChild(opt);
        });

        if (targetScanId) {
          const foundScan = allScans.some(function (s) { return s.id === targetScanId; });
          if (!foundScan) {
            updateExportLinks(null);
            dom.listStatus.className = 'ui-status unavailable';
            dom.listStatus.textContent = `指定された Scan ID "${targetScanId}" は見つかりません。削除済みまたは存在しない可能性があります。`;
            renderDetail(null);
            return;
          }
          dom.scanSelect.value = targetScanId;
          await loadFindingsForScan(targetScanId, targetFindingId);
        } else {
          const scanWithFindings = allScans.find(function (s) { return s.findings_count > 0; });
          const defaultScanId = (scanWithFindings || allScans[0]).id;
          dom.scanSelect.value = defaultScanId;
          await loadFindingsForScan(defaultScanId, null);
        }
      } catch (err) {
        dom.listStatus.className = 'ui-status error';
        dom.listStatus.textContent = 'スキャン一覧の読み込みに失敗しました。';
        dom.listStatus.dataset.state = 'unavailable';
      }
    }

    function onFilterChange() {
      renderList();
      syncFindingsHash();
    }

    // Attach event listeners
    dom.scanSelect.addEventListener('change', function () {
      const scanId = dom.scanSelect.value;
      const nextHash = buildFindingHash(scanId, null, getFilters());
      // 別の画面へ移った直後なら、URL を書き戻さない。
      if (global.location && !(global.VulixAppShell || require('./app-shell.js')).isSameRoute(global, nextHash)) return;
      if (global.location && global.location.hash !== nextHash) {
        global.location.hash = nextHash;
      } else {
        loadFindingsForScan(scanId, null);
      }
    });

    dom.refreshBtn.addEventListener('click', function () {
      if (currentScanId) loadFindingsForScan(currentScanId, selectedFindingId);
    });

    dom.sevSelect.addEventListener('change', onFilterChange);
    dom.typeSelect.addEventListener('change', onFilterChange);
    dom.verifySelect.addEventListener('change', onFilterChange);
    dom.provSelect.addEventListener('change', onFilterChange);
    dom.searchInput.addEventListener('input', function () {
      if (activeUrlFilter && dom.searchInput.value !== activeUrlFilter) {
        activeUrlFilter = null;
        if (dom.urlChip) dom.urlChip.hidden = true;
      }
      onFilterChange();
    });

    return {
      dom: dom,
      scope: scope,
      initScansAndLoad: initScansAndLoad,
      destroy: function () {
        scope.cancelAll('Findings view destroyed');
        container.replaceChildren();
      },
    };
  }

  /**
   * Module factory conforming to VulixAppShell ModuleRegistry.
   */
  function createFindingsModule(options) {
    options = options || {};
    let viewInstance = null;
    let cachedManifest = options.manifest || null;

    return {
      id: 'findings',
      title: 'Findings',
      route: '#/findings',
      capabilities: ['findings'],
      mount: function (route) {
        if (typeof options.hideOthers === 'function') {
          options.hideOthers();
        }
        if (typeof options.clearMessage === 'function') {
          options.clearMessage();
        }
        if (options.titleEl) {
          options.titleEl.textContent = 'Findings';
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
          viewInstance = renderFindingsView(options.surfaceEl, { api: options.api, manifest: cachedManifest });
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

  const exportObj = {
    escapeHtml: escapeHtml,
    redactDisplayUrl: redactDisplayUrl,
    redactLinkUrl: redactLinkUrl,
    redactDisplayText: redactDisplayText,
    resolveFindingById: resolveFindingById,
    findingViewerHelpers: findingViewerHelpers,
    attachFindingsContextHelp: attachFindingsContextHelp,
    findingKey: findingKey,
    getFindingId: getFindingId,
    getSeverityLabel: getSeverityLabel,
    getVerificationLabel: getVerificationLabel,
    getReviewStateLabel: getReviewStateLabel,
    getProvenanceLabel: getProvenanceLabel,
    filterFindings: filterFindings,
    computeFindingCounts: computeFindingCounts,
    findFindingById: findFindingById,
    parseFindingDeepLink: parseFindingDeepLink,
    buildFindingHash: buildFindingHash,
    deriveFindingsState: deriveFindingsState,
    buildCrawlLink: buildCrawlLink,
    buildTrafficLink: buildTrafficLink,
    resolveFindingActions: resolveFindingActions,
    resolveFindingCrossLinks: resolveFindingCrossLinks,
    renderEvidenceContent: renderEvidenceContent,
    evidenceViewerOptions: evidenceViewerOptions,
    loadEvidenceViewerManifest: loadEvidenceViewerManifest,
    buildFindingsDOM: buildFindingsDOM,
    renderFindingsView: renderFindingsView,
    createFindingsModule: createFindingsModule,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportObj;
  }
  if (global) {
    global.VulixFindingsModule = exportObj;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
