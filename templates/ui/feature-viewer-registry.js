/* Safe, versioned UI projection for feature gating and evidence rendering. */
(function (global) {
  'use strict';

  const REGISTRY_API_VERSION = '1.0';
  const BUILTIN_EVIDENCE_TYPES = Object.freeze(['http', 'json', 'dom', 'screenshot', 'timeline']);
  const SENSITIVE_KEY = /(?:authorization|cookie|token|secret|password|api[_-]?key|credential|session|csrf|xsrf|private[_-]?key)/i;
  const STATUS_LABELS = Object.freeze({
    supported: '対応',
    partial: '一部対応',
    unsupported: '非対応',
    blocked: '権限でブロック',
    failed: '実行失敗',
  });

  function text(value) {
    if (value === null || value === undefined) return '';
    return String(value);
  }

  function redact(value, key) {
    if (key && SENSITIVE_KEY.test(String(key))) return '[redacted]';
    if (Array.isArray(value)) return value.map(item => redact(item, ''));
    if (value && typeof value === 'object') {
      const out = {};
      Object.keys(value).forEach(name => {
        if (!name.startsWith('_')) out[name] = redact(value[name], name);
      });
      return out;
    }
    return value;
  }

  function node(tag, value) {
    const element = document.createElement(tag);
    if (element.nodeType === undefined) element.nodeType = 1;
    if (value !== undefined) element.textContent = text(value);
    return element;
  }

  function card(title, rows, className) {
    const root = node('section');
    root.className = className || 'ui-registry-card';
    const heading = node('h3', title);
    root.appendChild(heading);
    Object.keys(rows || {}).forEach(key => {
      const row = node('div');
      row.className = 'ui-registry-row';
      const label = node('strong', key);
      const value = node('span', rows[key]);
      row.append(label, value);
      root.appendChild(row);
    });
    return root;
  }

  function fallback(kind, value, reason) {
    const safe = redact(value || {});
    return card('Unknown ' + (kind || 'item'), {
      type: kind || 'unknown',
      status: reason || 'unavailable',
      data: JSON.stringify(safe),
    }, 'ui-registry-fallback');
  }

  function renderHttp(value) {
    const safe = redact(value || {});
    return card('HTTP evidence', {
      method: safe.method || '',
      url: safe.url || '',
      status: safe.status || '',
      headers: JSON.stringify(safe.headers || {}),
      body: safe.body || '',
      details: JSON.stringify(safe),
    });
  }

  function renderJson(value) {
    const safe = redact(value || {});
    return card('JSON evidence', { value: JSON.stringify(safe), details: JSON.stringify(safe) });
  }

  function renderDom(value) {
    const safe = redact(value || {});
    return card('DOM evidence', {
      selector: safe.selector || '',
      text: safe.text || safe.content || '',
      details: JSON.stringify(safe),
    });
  }

  function renderScreenshot(value) {
    const safe = redact(value || {});
    return card('Screenshot evidence', {
      name: safe.name || '',
      mime_type: safe.mime_type || '',
      description: safe.description || '',
      details: JSON.stringify(safe),
    });
  }

  function renderTimeline(value) {
    return card('Timeline evidence', { events: JSON.stringify(redact(value || [])) });
  }

  class EvidenceViewerRegistry {
    constructor(options) {
      this.viewers = Object.create(null);
      const opts = options || {};
      this.manifest = opts.manifest && typeof opts.manifest === 'object' ? opts.manifest : null;
      this.register('http', renderHttp);
      this.register('json', renderJson);
      this.register('dom', renderDom);
      this.register('screenshot', renderScreenshot);
      this.register('timeline', renderTimeline);
    }

    register(type, renderer) {
      if (!type || typeof renderer !== 'function') throw new TypeError('evidence viewer requires a type and renderer');
      this.viewers[String(type)] = renderer;
      return this;
    }

    render(type, value) {
      const renderer = this.viewers[String(type)];
      if (!renderer) return fallback('evidence:' + (type || 'unknown'), value, 'unknown_type');
      try {
        const rendered = renderer(redact(value || {}));
        return rendered && rendered.nodeType ? rendered : fallback('evidence:' + type, value, 'invalid_renderer');
      } catch (_) {
        return fallback('evidence:' + type, value, 'renderer_failed');
      }
    }

    renderEvent(event) {
      const item = event && typeof event === 'object' ? event : {};
      return this.render(item.evidence_type || item.type, item.evidence || item.data || item);
    }

    renderFinding(finding) {
      const item = finding && typeof finding === 'object' ? finding : {};
      const type = item.evidence_type || item.type || 'unknown';
      return this.render(type, item.evidence || item);
    }
  }

  function capabilityEntry(manifest, id) {
    const source = manifest && typeof manifest === 'object' ? manifest : {};
    const entries = source.capabilities || source.plugins || source.features || {};
    if (Array.isArray(entries)) return entries.find(item => item && (item.id === id || item.capability_id === id)) || null;
    return entries[id] || null;
  }

  function gateCapability(manifest, id, options) {
    const opts = options || {};
    const entry = capabilityEntry(manifest, id);
    if (!entry) return { enabled: false, state: 'unsupported', reason: 'Capability is not declared' };
    const state = String(entry.runtime_status || entry.status || (entry.available === false ? 'unsupported' : 'supported')).toLowerCase();
    const mode = String(opts.mode || 'normal').toLowerCase();
    const scope = String(opts.scope || 'portal').toLowerCase();
    const modes = entry.modes || entry.applicable_modes;
    const scopes = entry.scopes || entry.workspace_scopes;
    if (Array.isArray(modes) && modes.length && !modes.includes(mode)) {
      return { enabled: false, state: 'unsupported', reason: 'Unavailable in ' + mode + ' mode' };
    }
    if (Array.isArray(scopes) && scopes.length && !scopes.includes(scope)) {
      return { enabled: false, state: 'unsupported', reason: 'Unavailable in ' + scope + ' workspace' };
    }
    if (entry.permission === false || entry.permission_denied === true) {
      return { enabled: false, state: 'blocked', reason: entry.reason || 'Permission denied' };
    }
    return { enabled: state === 'supported', state: state, reason: entry.reason || STATUS_LABELS[state] || 'Unavailable' };
  }

  function projectAgentRuntime(runtime) {
    const source = runtime && typeof runtime === 'object' ? runtime : {};
    const profile = ['minimal', 'standard', 'experimental'].includes(source.profile) ? source.profile : 'standard';
    const skills = Array.isArray(source.skills) ? source.skills.map(item => {
      const skill = redact(item || {});
      return Object.assign({}, skill, {
        display_status: skill.permission_denied || skill.available === false ? 'unavailable' : 'available',
        reason: skill.reason || (skill.permission_denied ? 'Permission denied' : ''),
      });
    }) : [];
    const findings = Array.isArray(source.findings) ? source.findings.map(item => {
      const finding = redact(item || {});
      const confirmed = finding.status === 'confirmed' || finding.verification_state === 'reproduced';
      return Object.assign({}, finding, { evidence_class: confirmed ? 'confirmed_finding' : 'hypothesis' });
    }) : [];
    return {
      profile: profile,
      role: text(source.role),
      work_item: text(source.work_item),
      skills: skills,
      tools: Array.isArray(source.tools) ? source.tools.map(item => redact(item)) : [],
      budget: redact(source.budget || {}),
      goal_candidate: redact(source.goal_candidate || {}),
      findings: findings,
    };
  }

  function resolveCheck(checkId, catalog, runtime, locale) {
    const id = text(checkId);
    const source = catalog && typeof catalog === 'object' ? catalog : {};
    const entries = source.checks || {};
    const entry = entries[id];
    const selectedLocale = String(locale || 'ja').toLowerCase().startsWith('en') ? 'en' : 'ja';
    const description = entry && entry[selectedLocale] ? entry[selectedLocale] : entry || null;
    const availability = runtime && runtime[id] ? runtime[id] : { state: 'unsupported', reason: 'Runtime support is unknown' };
    return {
      check_id: id,
      catalog_version: source.catalog_version || null,
      description: description || { title: 'Description unavailable', short_description: 'Unknown check' },
      runtime: {
        state: availability.state || availability.status || 'unsupported',
        reason: availability.reason || '',
      },
    };
  }

  function validateSelectedChecks(selected) {
    if (!Array.isArray(selected) || selected.length === 0) {
      return { valid: false, error: 'Select at least one check before starting.' };
    }
    const checks = selected.filter(item => typeof item === 'string' && item.trim()).map(item => item.trim());
    return checks.length ? { valid: true, checks: Array.from(new Set(checks)) } :
      { valid: false, error: 'Select at least one check before starting.' };
  }

  // ── 画面からの viewer 照会 ──
  // 画面は manifest（/api/ui/feature-viewer-registry）を照会して専用 viewer の有無を決める。
  // 未登録の種別・manifest 取得失敗は汎用表示に落とし、「専用表示なし」と理由を明示する。
  const VIEWER_MANIFEST_PATH = '/api/ui/feature-viewer-registry';
  const GENERIC_REASON_LABELS = Object.freeze({
    manifest_pending: 'viewer 定義を確認中です',
    manifest_unavailable: 'viewer 定義を取得できません',
    viewer_unregistered: 'この画面の viewer は未登録です',
    type_unregistered: '未登録の証跡種別です',
  });
  // 応答しない manifest で画面の再描画が止まり続けないよう、この時間で取得失敗として扱う
  const VIEWER_MANIFEST_TIMEOUT_MS = 5000;
  const VIEWER_STATE_PENDING = Object.freeze({ status: 'pending', manifest: null });
  let viewerManifestLoad = null;

  function viewerStateFrom(data) {
    const ok = data && typeof data === 'object' && data.manifest_kind === 'ui_feature_viewer_registry' &&
      Array.isArray(data.evidence_types);
    return ok ? { status: 'ready', manifest: data } : { status: 'unavailable', manifest: null };
  }

  // fetcher は ApiClient scope の get 相当（{ok|isSuccess(), data} を返す）。成功時だけページ内で共有し、
  // 失敗（画面遷移による取消を含む）は保持せず次回の照会で取り直す。
  // 画面は結果を待たずに一覧を描き、届いた時点で証跡表示だけを描き直す（待つ間は manifest_pending）。
  function loadViewerManifest(fetcher, options) {
    if (viewerManifestLoad) return viewerManifestLoad;
    const timeoutMs = options && options.timeoutMs > 0 ? options.timeoutMs : VIEWER_MANIFEST_TIMEOUT_MS;
    let timer = null;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('viewer manifest timeout')), timeoutMs);
    });
    const pending = Promise.race([Promise.resolve().then(() => fetcher(VIEWER_MANIFEST_PATH)), timeout])
      .then(res => {
        const success = res && (typeof res.isSuccess === 'function' ? res.isSuccess() : res.ok);
        return viewerStateFrom(success ? res.data : null);
      })
      .catch(() => ({ status: 'unavailable', manifest: null }))
      .then(state => {
        clearTimeout(timer);
        if (state.status !== 'ready' && viewerManifestLoad === pending) viewerManifestLoad = null;
        return state;
      });
    viewerManifestLoad = pending;
    return pending;
  }

  function resetViewerManifest() {
    viewerManifestLoad = null;
  }

  // 純粋関数: 画面 viewer（evidence/traffic）と証跡種別から、専用表示か汎用表示かを決める。
  // localViewer は画面側で明示登録された拡張 viewer（manifest の組込み種別に無くても専用扱い）。
  function resolveViewer(state, viewerId, kind, options) {
    const opts = options || {};
    const generic = reason => ({ dedicated: false, reason: reason, label: GENERIC_REASON_LABELS[reason] });
    if (state && state.status === 'pending') return generic('manifest_pending');
    if (!state || state.status !== 'ready' || !state.manifest) return generic('manifest_unavailable');
    const viewers = Array.isArray(state.manifest.viewers) ? state.manifest.viewers : [];
    if (!viewers.includes(viewerId)) return generic('viewer_unregistered');
    if (kind !== undefined && kind !== null && !opts.localViewer &&
        !state.manifest.evidence_types.includes(String(kind))) {
      return generic('type_unregistered');
    }
    return { dedicated: true, reason: '', label: '' };
  }

  // 汎用表示のカード。見出しで「専用表示なし」と理由を示し、値は redact 済みの要約だけを出す。
  function renderGenericViewer(kind, value, resolution) {
    const reason = resolution && (resolution.label || resolution.reason) || GENERIC_REASON_LABELS.type_unregistered;
    const root = card('専用表示なし（汎用表示）: ' + (kind || 'unknown'), {
      reason: reason,
      data: JSON.stringify(redact(value || {})),
    }, 'ui-registry-fallback ui-registry-generic');
    if (root.setAttribute) root.setAttribute('role', 'note');
    return root;
  }

  // 画面 viewer の共有インスタンス（traffic-module が 'traffic' を登録する）。
  const screenViewers = new EvidenceViewerRegistry();

  const api = Object.freeze({
    REGISTRY_API_VERSION,
    BUILTIN_EVIDENCE_TYPES,
    EvidenceViewerRegistry,
    GENERIC_REASON_LABELS,
    VIEWER_MANIFEST_PATH,
    VIEWER_STATE_PENDING,
    gateCapability,
    loadViewerManifest,
    renderGenericViewer,
    resetViewerManifest,
    resolveViewer,
    screenViewers,
    viewerStateFrom,
    projectAgentRuntime,
    redact,
    resolveCheck,
    validateSelectedChecks,
  });
  global.VulixFeatureViewerRegistry = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
