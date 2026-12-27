/* Shared safe summaries for the opt-in application shell. */
(function (global) {
  'use strict';

  const SECRET_KEY = /(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])|(?:^|[._-])aspsessionid[a-z]*(?:$|[._-])|(?:^|[._-])(?:auth|authorization|session|otp|ticket)$)/i;
  const hidden = '（URL非表示）';
  const sensitive = (key) => {
    if (!key) return false;
    let decoded = key;
    try { decoded = decodeURIComponent(key); } catch (_) {}
    return SECRET_KEY.test(key) || SECRET_KEY.test(decoded) || /(?:^|[._-])(?:jsessionid|jessionid)(?:$|[._-])/i.test(decoded);
  };
  function maskPath(path) {
    return String(path || '').replace(/(?:%28|\()([A-Z](?:%28|\()[^%()]*?(?:%29|\)))+(?:%29|\))/gi, '(<redacted>)')
      .replace(/;([^/;?#=]+)=([^/;?#]*)/g, (all, key) => sensitive(key) ? `;${key}=<redacted>` : all);
  }
  function unsafePath(path) {
    let decoded = path;
    try { decoded = decodeURIComponent(path); } catch (_) {}
    return /\/\((?:[A-Z]\([^)]*\))+\)(?:\/|$)/i.test(decoded) || decoded.split('/').some((segment) => segment.split(';').slice(1).some((part) => {
      const at = part.indexOf('='); return at >= 0 && part.slice(at + 1) !== '<redacted>' && sensitive(part.slice(0, at));
    }));
  }
  function maskKv(value, depth = 0) {
    return String(value || '').replace(/([^&=?\s]*)=([^&]*)/g, (all, key, val) => {
      if (sensitive(key)) return `${key}=<redacted>`;
      if (depth < 2 && val) {
        try {
          const decoded = /%[0-9a-f]{2}/i.test(val) ? decodeURIComponent(val) : val;
          const masked = maskKv(decoded, depth + 1);
          if (masked !== decoded) return `${key}=${decoded === val ? masked : encodeURIComponent(masked).replace(/%3C/gi, '<').replace(/%3E/gi, '>')}`;
        } catch (_) {}
      }
      return all;
    });
  }
  function redactDisplayUrl(raw) {
    if (typeof raw !== 'string' || !raw.trim()) return '';
    const value = raw.trim();
    const prefix = /^[a-z][a-z\d+.-]*:\/\//i.test(value) ? '' : 'http://';
    let parsed;
    try { parsed = new URL(prefix + value); } catch (_) { return hidden; }
    if (!/^https?:$/.test(parsed.protocol) || !parsed.hostname) return hidden;
    let shown = prefix + value;
    shown = shown.replace(/^(https?:\/\/)([^/?#]*)/i, (_, scheme, auth) =>
      `${scheme}${auth.includes('@') ? '<redacted>@' + auth.slice(auth.lastIndexOf('@') + 1) : auth}`);
    const authorityStart = prefix.length;
    const authorityEnd = ['/', '?', '#'].map((ch) => shown.indexOf(ch, authorityStart)).filter((i) => i >= 0).reduce((a, b) => Math.min(a, b), shown.length);
    const authority = shown.slice(authorityStart, authorityEnd);
    let tail = shown.slice(authorityEnd);
    const hashAt = tail.indexOf('#');
    let fragment = '';
    if (hashAt >= 0) { fragment = tail.slice(hashAt + 1); tail = tail.slice(0, hashAt); }
    const queryAt = tail.indexOf('?');
    let path = queryAt >= 0 ? tail.slice(0, queryAt) : tail;
    const query = queryAt >= 0 ? maskKv(tail.slice(queryAt + 1)) : '';
    path = maskPath(path);
    if (unsafePath(path)) return hidden;
    return shown.slice(0, authorityStart) + authority + path + (queryAt >= 0 ? '?' + query : '') + (fragment ? '#' + maskKv(fragment) : '');
  }
  const MAX_ERROR_TEXT_LEN = 1000;
  const URL_TRAIL_CHARS = new Set(['.', ',', ';', ':', '!', '?', ')', '}', ']']);
  const KEY_CHAR_RE = /[A-Za-z0-9_.-]/;
  const ENC_DELIM_RE = /^%(?:26|23|20|3[bB]|2[cC]|22|27|28|29|5[bBdD]|7[bBdD]|3[cCeE]|0[aAdD])/;
  const isHex = (ch) => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
  const splitTrail = (val) => {
    let end = val.length;
    while (end > 0 && URL_TRAIL_CHARS.has(val[end - 1])) end -= 1;
    return [val.slice(0, end), val.slice(end)];
  };
  const isCookieKey = (key) => /^(?:set[-_])?cookie$/i.test(String(key || ''));
  const isAuthKey = (key) => /^(?:proxy[-_])?authorization$/i.test(String(key || ''));
  function maskQuotedOrScalar(val) {
    if (val[0] === '"' || val[0] === "'") {
      const q = val[0];
      const closed = val.length > 1 && val.endsWith(q);
      return `${q}<redacted>${closed ? q : ''}`;
    }
    const [, trail] = splitTrail(val);
    return `<redacted>${trail}`;
  }
  function redactEncodedKv(text) {
    if (!/%3[dD]/.test(text)) return text;
    const stopVal = /[\s&,;'"`()\[\]{}<>。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]/;
    let out = '';
    let cursor = 0;
    const eqRe = /%3[dD]/g;
    let m;
    while ((m = eqRe.exec(text)) !== null) {
      const eq = m.index;
      if (eq < cursor) continue;
      let kStart = eq;
      while (kStart > cursor && KEY_CHAR_RE.test(text[kStart - 1])) {
        if (kStart >= 3 && text[kStart - 3] === '%' && isHex(text[kStart - 2]) && isHex(text[kStart - 1])) {
          break;
        }
        kStart -= 1;
      }
      const key = text.slice(kStart, eq);
      if (!sensitive(key) && !isCookieKey(key)) continue;
      const valStart = eq + 3;
      let valEnd = valStart;
      while (valEnd < text.length && !stopVal.test(text[valEnd])) {
        if (text[valEnd] === '%' && ENC_DELIM_RE.test(text.slice(valEnd, valEnd + 3))) {
          break;
        }
        valEnd += 1;
      }
      if (valEnd === valStart) continue;
      const rawVal = text.slice(valStart, valEnd);
      const [, trail] = splitTrail(rawVal);
      const keepEnd = valEnd - trail.length;
      if (keepEnd <= valStart) continue;
      out += text.slice(cursor, valStart) + '<redacted>';
      cursor = keepEnd;
      eqRe.lastIndex = cursor;
    }
    return cursor === 0 ? text : out + text.slice(cursor);
  }
  function redactErrorText(raw) {
    if (raw == null) return '';
    const full = String(raw);
    const truncated = full.length > MAX_ERROR_TEXT_LEN;
    let text = truncated ? full.slice(0, MAX_ERROR_TEXT_LEN) : full;
    // 1. URLs (stop at whitespace, ASCII delimiters, fullwidth punctuation/brackets; strip trailing ASCII punct linearly)
    text = text.replace(
      /(?:https?|imaps?|pop3s?|smtps?|wss?):\/\/[^\s<>"'`。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]+/gi,
      (match) => {
        const [core, trail] = splitTrail(match);
        return redactDisplayUrl(core) + trail;
      }
    );
    // 2. Cookie / Set-Cookie unquoted header values (including RFC 6265 quoted cookie values after =)
    text = text.replace(
      /(^|[\s,;{([`'":：])((?:set[-_])?cookie[ \t]*:[ \t]*)([^ \t="'`\r\n。、！？））」』】](?:[^="'`\r\n。、！？））」』】]|=(?:"(?:[^"\\\r\n]|\\.)*"?|'(?:[^'\\\r\n]|\\.)*'?)?)*)/gi,
      (_, pre, head, val) => {
        const [, trail] = splitTrail(val);
        return `${pre}${head}<redacted>${trail}`;
      }
    );
    // 3. Authorization / Proxy-Authorization with scheme, and standalone Bearer / Basic values
    text = text.replace(
      /(^|[\s,;{([`'":。、！？：（）「」『』【】])((?:proxy[-_])?authorization\s*[:=]\s*)(bearer|basic|token)\s+("[^"\r\n]*"?|'[^'\r\n]*'?|[^\s,;'"`()\[\]{}。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]+)/gi,
      (_, pre, head, scheme, val) => `${pre}${head}${scheme} ${maskQuotedOrScalar(val)}`
    );
    text = text.replace(
      /(^|[\s,;{([`'":=。、！？：（）「」『』【】])(bearer|basic)\s+("[^"\r\n]*"?|'[^'\r\n]*'?|[^\s,;'"`()\[\]{}。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]+)/gi,
      (_, pre, scheme, val) => `${pre}${scheme} ${maskQuotedOrScalar(val)}`
    );
    // 4. Quoted keys (JSON / dict repr) with closed or unclosed quoted/scalar values
    text = text.replace(
      /(["'])([A-Za-z0-9_.-]+)\1(\s*[:=]\s*)("(?:[^"\\\r\n]|\\.)*"?|'(?:[^'\\\r\n]|\\.)*'?|[^\s,;'"`()\[\]{}。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]+)/g,
      (all, kq, key, sep, val) => {
        if (!sensitive(key) && !isCookieKey(key)) return all;
        if (val === '<redacted>' || val === '""' || val === "''") return all;
        return `${kq}${key}${kq}${sep}${maskQuotedOrScalar(val)}`;
      }
    );
    // 5. Unquoted keys (key=val, key: val, key="val", including unclosed quotes); linear scan without consuming val on skipped keys
    const kvRe = /(^|[\s&?,;:({\[`'"。、！？：（）「」『』【】])([A-Za-z0-9_.-]+)(\s*[:=]\s*)("(?:[^"\\\r\n]|\\.)*"?|'(?:[^'\\\r\n]|\\.)*'?|[^\s&,;'"`()\[\]{}。、！？；：（）「」『』【】〔〕［］｛｝〈〉《》]+)/g;
    let out = '';
    let cursor = 0;
    let m;
    while ((m = kvRe.exec(text)) !== null) {
      const [all, pre, key, sep, val] = m;
      const skip = (!sensitive(key) && !isCookieKey(key))
        || (isAuthKey(key) && /^(?:bearer|basic|token)$/i.test(val))
        || val === '<redacted>' || val === '""' || val === "''";
      if (skip) {
        kvRe.lastIndex = m.index + pre.length + key.length;
        continue;
      }
      out += text.slice(cursor, m.index) + `${pre}${key}${sep}${maskQuotedOrScalar(val)}`;
      cursor = m.index + all.length;
      kvRe.lastIndex = cursor;
    }
    if (cursor > 0) text = out + text.slice(cursor);
    // 6. URL-encoded %3D key-value pairs outside URLs
    text = redactEncodedKv(text);
    return truncated ? `${text}…` : text;
  }
  const resultData = (result, key) => result && result.ok && result.data && Array.isArray(result.data[key]) ? result.data[key] : null;
  function createSummaryReader(api) {
    return {
      async scans(options) {
        const base = (global.VulixWorkspace && typeof global.VulixWorkspace.scansEndpoint === 'function')
          ? global.VulixWorkspace.scansEndpoint()
          : '/api/v1/scans';
        let endpoint = base;
        if (options && typeof options === 'object') {
          const params = [];
          if (options.offset !== undefined && options.offset !== null) {
            params.push(`offset=${encodeURIComponent(String(options.offset))}`);
          }
          if (options.limit !== undefined && options.limit !== null) {
            params.push(`limit=${encodeURIComponent(String(options.limit))}`);
          }
          if (params.length) {
            endpoint += (base.includes('?') ? '&' : '?') + params.join('&');
          }
        }
        const result = await api.get(endpoint);
        if (resultData(result, 'scans') === null) return null;
        const d = result.data;
        const scans = d.scans;
        const total = typeof d.total === 'number' && Number.isFinite(d.total) && d.total >= 0 ? d.total : scans.length;
        const offset = typeof d.offset === 'number' && Number.isFinite(d.offset) && d.offset >= 0 ? d.offset : 0;
        const limit = typeof d.limit === 'number' && Number.isFinite(d.limit) && d.limit > 0 ? d.limit : scans.length;
        const hasMore = typeof d.has_more === 'boolean' ? d.has_more : (offset + scans.length < total);
        return { scans, storage: d.storage || null, total, offset, limit, has_more: hasMore };
      },
      async audit() { const result = await api.get('/api/v1/audit'); return resultData(result, 'audit'); },
      async status() { const result = await api.get('/api/v1/scan/status'); return result && result.ok && result.data ? result.data : null; },
      async schedules() { const result = await api.get('/api/v1/schedules'); return resultData(result, 'schedules'); },
      redactDisplayUrl,
      redactErrorText,
    };
  }
  global.VulixSummaryReader = { createSummaryReader, redactDisplayUrl, redactErrorText, maskKv, isSecretKey: sensitive };
})(typeof window !== 'undefined' ? window : globalThis);
