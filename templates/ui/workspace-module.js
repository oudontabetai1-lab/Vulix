/**
 * workspace-module.js — 共通ワークスペース（ヘッダー・作業ビュー往来・支援方式・移行プレビューとロールバック・隔離）
 *
 * 既存 /app シェル・デザインシステム・各画面（Crawl / Knowledge / Task / Traffic / Findings /
 * Setup / Monitor / Advisor カード / Context Chat）を再利用し、同一 Assessment 内で
 * 「観測 / 探索 / 検査 / レビュー」と「手動 / ルールベース / AI 支援」を安全に行き来する。
 *
 * 不変条件:
 * - ビュー移動だけでは開始・再開・再送・権限変更のどれも起こらない。
 * - 通信中・待機中に観測またはレビューへ移るときは停止と完了確認を行い、不可/不明なら保留する。
 * - 戻っても自動再開しない。
 * - 支援方式と作業ビューを組み合わせても権限を合算しない（Hybrid は独立選択肢に含めない）。
 * - 権限昇格はサーバー発行 nonce トークン確認＋サーバー側スコープ再検証を通す。
 * - コパイロットは全ビューで任意かつ読取専用（LLM 無効でも基本操作可）。
 * - 別 Assessment・別認証主体へ切り替えるときは URL・選択・証跡・下書き・権限許可をすべて隔離・再読込する。
 * - 遅れて届いた結果は常に元の実行に紐づける。
 * - 色は tokens.css / components.css のトークンのみ使用（ハードコード色なし）。
 */
(function (global) {
  'use strict';

  const WORK_VIEW_ORDER = Object.freeze(['observe', 'explore', 'inspect', 'review']);
  const PASSIVE_VIEWS = new Set(['observe', 'review']);
  const ASSISTANCE_ORDER = Object.freeze(['manual', 'rule_based', 'ai_assisted']);

  const DEFAULT_WORK_VIEWS = Object.freeze({
    observe: Object.freeze({
      id: 'observe',
      label: '観測',
      policyBadge: '受動のみ・対象への追加通信ゼロ',
      description: '受動取得した情報を整理する。対象への追加通信なし。',
      primaryRoute: 'traffic',
      defaultHash: '#/traffic',
      linkedViews: Object.freeze([
        Object.freeze({ id: 'traffic', label: 'Traffic（通信履歴）', route: 'traffic', hash: '#/traffic' }),
        Object.freeze({ id: 'knowledge', label: 'Knowledge ビュー', route: 'crawl', hash: '#/crawl?mode=knowledge' }),
        Object.freeze({ id: 'findings', label: '受動検出 / Findings', route: 'findings', hash: '#/findings' }),
        Object.freeze({ id: 'portal', label: '概要・履歴', route: 'portal', hash: '#/portal' }),
      ]),
    }),
    explore: Object.freeze({
      id: 'explore',
      label: '探索',
      policyBadge: '許可範囲の構造確認のみ・検査は開始しない',
      description: '既存の許可範囲で構造を確認する。検査は始めない。',
      primaryRoute: 'crawl',
      defaultHash: '#/crawl?mode=graph',
      linkedViews: Object.freeze([
        Object.freeze({ id: 'crawl', label: 'Crawl グラフ', route: 'crawl', hash: '#/crawl?mode=graph' }),
        Object.freeze({ id: 'knowledge', label: 'Knowledge ビュー', route: 'crawl', hash: '#/crawl?mode=knowledge' }),
        Object.freeze({ id: 'tasks', label: 'Task ビュー', route: 'crawl', hash: '#/crawl?mode=tasks' }),
        Object.freeze({ id: 'traffic', label: 'Traffic', route: 'traffic', hash: '#/traffic' }),
        Object.freeze({ id: 'advisor-cards', label: 'Advisor カード', route: 'crawl', hash: '#/crawl?mode=knowledge' }),
      ]),
    }),
    inspect: Object.freeze({
      id: 'inspect',
      label: '検査',
      policyBadge: '設定と結果の管理・開始は明示操作と権限確認',
      description: '設定と結果の管理。開始は既存の明示操作と権限確認を通す。',
      primaryRoute: 'setup',
      defaultHash: '#/setup',
      linkedViews: Object.freeze([
        Object.freeze({ id: 'setup', label: 'Scan Setup', route: 'setup', hash: '#/setup' }),
        Object.freeze({ id: 'monitor', label: 'Monitor', route: 'monitor', hash: '#/monitor' }),
        Object.freeze({ id: 'findings', label: 'Findings', route: 'findings', hash: '#/findings' }),
        Object.freeze({ id: 'traffic', label: 'Traffic', route: 'traffic', hash: '#/traffic' }),
      ]),
    }),
    review: Object.freeze({
      id: 'review',
      label: 'レビュー',
      policyBadge: '保存済み証跡の照合のみ・対象への追加通信ゼロ',
      description: '保存済みの証跡と結果を照合する。対象への追加通信なし。',
      primaryRoute: 'findings',
      defaultHash: '#/findings',
      linkedViews: Object.freeze([
        Object.freeze({ id: 'findings', label: 'Findings', route: 'findings', hash: '#/findings' }),
        Object.freeze({ id: 'advisor-cards', label: 'Advisor カード', route: 'crawl', hash: '#/crawl?mode=knowledge' }),
        Object.freeze({ id: 'traffic', label: 'Traffic', route: 'traffic', hash: '#/traffic' }),
        Object.freeze({ id: 'crawl', label: 'Crawl / サイトマップ', route: 'crawl', hash: '#/crawl?mode=explorer' }),
        Object.freeze({ id: 'context-chat', label: 'コパイロット（読取専用）', action: 'open_copilot' }),
      ]),
    }),
  });

  const DEFAULT_ASSISTANCE_MODES = Object.freeze({
    manual: Object.freeze({
      id: 'manual',
      label: '手動',
      description: '人の操作のみで作業する（LLM 不要）',
    }),
    rule_based: Object.freeze({
      id: 'rule_based',
      label: 'ルールベース',
      description: '決定論ルール・既定スキャナで支援する（LLM 不要）',
    }),
    ai_assisted: Object.freeze({
      id: 'ai_assisted',
      label: 'AI 支援',
      description: 'LLM 補助（外部送信同意・機密最小化・予算は別判定）',
    }),
  });

  const SECRET_KEY_RE = /(?:auth_pass|_pass\b|password|passwd|pwd|secret|token|cookie|authorization|api[_-]?key|credential|bearer|private[_-]?key|totp|csrf|xsrf|session[_-]?id)/i;
  const URL_CRED_RE = /\b(https?:\/\/)[^\s/?#@]+@/gi;
  const BEARER_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
  const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

  function redactWorkspaceText(value) {
    if (typeof value !== 'string') return '';
    return value
      .replace(URL_CRED_RE, '$1<redacted>@')
      .replace(BEARER_RE, '$1 <redacted>')
      .replace(/([?&#])([^=&#]+)=([^&#]*)/g, (match, sep, key) => (
        SECRET_KEY_RE.test(key) ? `${sep}${key}=<redacted>` : match
      ));
  }

  function defaultTargetBaseRedactor(str) {
    let base = redactWorkspaceText(str);
    const reader = global.VulixSummaryReader;
    if (reader && typeof reader.redactDisplayUrl === 'function') {
      const fromSummary = reader.redactDisplayUrl(base);
      if (fromSummary && fromSummary !== '（URL非表示）') {
        base = fromSummary;
      } else {
        base = base.replace(/https?:\/\/\S+/gi, (u) => reader.redactDisplayUrl(u));
        if (typeof reader.maskKv === 'function') {
          base = base.split(/(\s+)/).map((w) => reader.maskKv(w)).join('');
        }
      }
    }
    return base;
  }

  // 対象 URL の表示用マスク（/app 共通）。既存の URL 伏せ字関数だけを組み合わせて再利用し、
  // 普通の URL 表示と http://<redacted>@host を保ちつつ壊れた URL や埋め込み userinfo・機密クエリを隠す。
  function redactTargetDisplayUrlOnce(str, baseRedactor) {
    if (!str || str === '[redacted-url]' || str === '（URL非表示）') return str;
    const linkFn = (global.VulixFindingsModule && typeof global.VulixFindingsModule.redactDisplayUrl === 'function')
      ? global.VulixFindingsModule.redactDisplayUrl
      : ((global.VulixCrawlModule && typeof global.VulixCrawlModule.redactLinkUrl === 'function')
        ? global.VulixCrawlModule.redactLinkUrl : null);
    if (linkFn && linkFn(str) === '[redacted-url]') return '[redacted-url]';
    const base = typeof baseRedactor === 'function' ? baseRedactor(str) : defaultTargetBaseRedactor(str);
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

  function redactTargetDisplayUrl(raw, baseRedactor) {
    if (typeof raw !== 'string') return '';
    let cur = raw.trim();
    if (!cur) return '';
    for (let i = 0; i < 3; i += 1) {
      const next = redactTargetDisplayUrlOnce(cur, baseRedactor);
      if (next === cur) return cur;
      cur = next;
    }
    return cur;
  }

  function redactWorkspaceState(input) {
    if (input === null || input === undefined) return input;
    if (typeof input === 'string') return redactWorkspaceText(input);
    if (Array.isArray(input)) return input.map(redactWorkspaceState);
    if (typeof input !== 'object') return input;
    const out = {};
    for (const key of Object.keys(input)) {
      if (SECRET_KEY_RE.test(key)) continue;
      out[key] = redactWorkspaceState(input[key]);
    }
    return out;
  }

  function safeAssessmentId(raw) {
    const text = typeof raw === 'string' ? raw.trim() : '';
    if (!text) return 'default';
    if (!SAFE_ID_RE.test(text) || text.includes('..')) return 'default';
    return text;
  }

  function bindLateResultClient(result, active) {
    const res = result || {};
    const cur = active || {};
    const samePrincipal = String(res.principal_id || 'local-unauthenticated') === String(cur.principal_id || 'local-unauthenticated');
    const sameAssessment = String(res.assessment_id || 'default') === String(cur.assessment_id || 'default');
    const sameScan = Boolean(res.scan_id) && String(res.scan_id) === String(cur.scan_id || '');
    const sameRun = (!res.run_id || !cur.run_id) || String(res.run_id) === String(cur.run_id);
    const visible = samePrincipal && sameAssessment && sameScan && sameRun;
    let isolatedReason = '';
    if (!samePrincipal) isolatedReason = 'different_principal';
    else if (!sameAssessment) isolatedReason = 'different_assessment';
    else if (!sameScan || !sameRun) isolatedReason = 'different_execution';
    return {
      boundToOrigin: true,
      originScanId: String(res.scan_id || ''),
      originRunId: String(res.run_id || ''),
      originAssessmentId: String(res.assessment_id || 'default'),
      originPrincipalId: String(res.principal_id || 'local-unauthenticated'),
      displayInCurrentView: visible,
      isolatedReason,
    };
  }

  /**
   * Assessment × Principal 単位で隔離されたメモリ内ビュー状態ストア。
   * 同一 Assessment 内では共有ノート・各ビューの選択/フィルタ/スクロールを復元し、
   * 別 Assessment / 別認証主体へ一切持ち越さない。
   */
  function createScopedViewMemory() {
    const scopes = new Map();
    const lateResults = new Map();

    function scopeKey(principalId, assessmentId) {
      return `${String(principalId || 'local-unauthenticated')}::${safeAssessmentId(assessmentId)}`;
    }

    function ensureScope(principalId, assessmentId) {
      const key = scopeKey(principalId, assessmentId);
      if (!scopes.has(key)) {
        scopes.set(key, {
          principalId: String(principalId || 'local-unauthenticated'),
          assessmentId: safeAssessmentId(assessmentId),
          currentView: 'observe',
          currentAssistance: 'manual',
          sharedNotes: '',
          views: Object.create(null),
          permissionGrants: Object.create(null),
        });
      }
      return scopes.get(key);
    }

    return {
      getScope(principalId, assessmentId) {
        const s = ensureScope(principalId, assessmentId);
        return {
          principalId: s.principalId,
          assessmentId: s.assessmentId,
          currentView: s.currentView,
          currentAssistance: s.currentAssistance,
          sharedNotes: s.sharedNotes,
          views: Object.assign({}, s.views),
          permissionGrants: Object.assign({}, s.permissionGrants),
        };
      },
      saveViewState(principalId, assessmentId, viewId, state) {
        if (!WORK_VIEW_ORDER.includes(viewId)) return null;
        const s = ensureScope(principalId, assessmentId);
        const clean = redactWorkspaceState(state || {});
        const normalized = {
          routeHash: typeof clean.routeHash === 'string' ? clean.routeHash.slice(0, 512) : '',
          selection: clean.selection && typeof clean.selection === 'object' ? Object.assign({}, clean.selection) : {},
          filters: clean.filters && typeof clean.filters === 'object' ? Object.assign({}, clean.filters) : {},
          scrollTop: Number.isFinite(Number(clean.scrollTop)) ? Math.max(0, Math.round(Number(clean.scrollTop))) : 0,
          draft: typeof clean.draft === 'string' ? clean.draft.slice(0, 4000) : '',
        };
        s.views[viewId] = normalized;
        if (typeof clean.draft === 'string') {
          s.sharedNotes = normalized.draft;
        }
        return Object.assign({}, normalized);
      },
      getViewState(principalId, assessmentId, viewId) {
        if (!WORK_VIEW_ORDER.includes(viewId)) return null;
        const s = ensureScope(principalId, assessmentId);
        return s.views[viewId] ? Object.assign({}, s.views[viewId]) : null;
      },
      setSharedNotes(principalId, assessmentId, notes) {
        const s = ensureScope(principalId, assessmentId);
        s.sharedNotes = redactWorkspaceText(typeof notes === 'string' ? notes : '').slice(0, 4000);
        return s.sharedNotes;
      },
      getSharedNotes(principalId, assessmentId) {
        return ensureScope(principalId, assessmentId).sharedNotes;
      },
      setActiveMode(principalId, assessmentId, workView, assistanceMode) {
        const s = ensureScope(principalId, assessmentId);
        if (WORK_VIEW_ORDER.includes(workView)) s.currentView = workView;
        if (ASSISTANCE_ORDER.includes(assistanceMode)) s.currentAssistance = assistanceMode;
        return this.getScope(principalId, assessmentId);
      },
      recordPermissionGrant(principalId, assessmentId, key, value) {
        const s = ensureScope(principalId, assessmentId);
        if (typeof key === 'string' && key && !SECRET_KEY_RE.test(key)) {
          s.permissionGrants[key] = Boolean(value);
        }
      },
      hasPermissionGrant(principalId, assessmentId, key) {
        const s = ensureScope(principalId, assessmentId);
        return Boolean(s.permissionGrants[key]);
      },
      recordLateResult(result, activeContext) {
        const binding = bindLateResultClient(result, activeContext);
        const originKey = `${binding.originPrincipalId}::${binding.originAssessmentId}::${binding.originScanId}`;
        if (!lateResults.has(originKey)) lateResults.set(originKey, []);
        const bucket = lateResults.get(originKey);
        bucket.push({
          originRunId: binding.originRunId,
          originScanId: binding.originScanId,
          payload: redactWorkspaceState(result && result.payload ? result.payload : {}),
        });
        if (bucket.length > 100) bucket.splice(0, bucket.length - 100);
        return binding;
      },
      getOriginResults(principalId, assessmentId, scanId) {
        const originKey = `${String(principalId || 'local-unauthenticated')}::${safeAssessmentId(assessmentId)}::${String(scanId || '')}`;
        return (lateResults.get(originKey) || []).slice();
      },
    };
  }

  function buildHashWithScan(baseHash, scanId) {
    const clean = typeof baseHash === 'string' && baseHash.startsWith('#/') ? baseHash : '#/portal';
    if (!scanId || !/^[A-Za-z0-9._-]+$/.test(scanId)) return clean;
    const parts = clean.split('?');
    const params = new URLSearchParams(parts[1] || '');
    params.set('scan', scanId);
    return `${parts[0]}?${params.toString()}`;
  }

  function extractScanIdFromHash(hash) {
    const raw = typeof hash === 'string' ? hash : '';
    const idx = raw.indexOf('?');
    if (idx < 0) return '';
    return new URLSearchParams(raw.slice(idx + 1)).get('scan') || '';
  }

  function createWorkspaceController(options = {}) {
    const doc = options.document || global.document;
    const win = options.window || global;
    const api = options.api || (global.VulixApiClient && global.VulixApiClient.defaultClient);
    const getActiveScanId = typeof options.getActiveScanId === 'function' ? options.getActiveScanId : () => '';
    const getContextChat = typeof options.getContextChat === 'function' ? options.getContextChat : () => global.VulixContextChat;

    const memory = createScopedViewMemory();
    const scopeClient = api && typeof api.createScope === 'function' ? api.createScope() : api;

    let principalId = 'local-unauthenticated';
    let assessmentId = 'default';
    let assessments = ['default'];
    let scansInAssessment = [];
    let migrationSources = [];
    let migrationRollbackRecord = null;
    let currentView = 'observe';
    let currentAssistance = 'manual';
    let userTouchedMode = false;
    let descriptor = null;
    let communication = { state: 'idle', active_communication: false, pending_jobs: 0, running_job: null, reason: '' };
    let activeTarget = '';
    let backendStatus = {};
    let pendingRaf = 0;
    let restoreSeq = 0;
    let destroyed = false;
    let dialogReturnFocusEl = null;
    let assessmentSwitchSeq = 0;
    const cleanups = [];

    if (!doc) {
      return {
        memory,
        getState() { return { principalId, assessmentId, currentView, currentAssistance, communication }; },
        getActiveAssessmentId() { return assessmentId; },
        scansEndpoint() { return assessmentId === 'default' ? '/api/v1/scans' : `/api/v1/scans?assessment_id=${encodeURIComponent(assessmentId)}`; },
        syncRoute() {},
        syncScanContext() {},
        recordLateResult(result) { return memory.recordLateResult(result, { principal_id: principalId, assessment_id: assessmentId, scan_id: '' }); },
        destroy() { destroyed = true; },
      };
    }

    const assessmentSelect = doc.getElementById('wsAssessmentSelect');
    const targetValueEl = doc.getElementById('wsTargetValue');
    const viewTablist = doc.getElementById('wsViewTablist');
    const assistanceSelect = doc.getElementById('wsAssistanceSelect');
    const assistanceReasonEl = doc.getElementById('wsAssistanceReason');
    const commBadgeEl = doc.getElementById('wsCommStateBadge');
    const jobBadgeEl = doc.getElementById('wsRunningJobBadge');
    const stopBtn = doc.getElementById('wsStopBtn');
    const migrationBtn = doc.getElementById('wsMigrationBtn');
    const contextStrip = doc.getElementById('workspaceContextStrip');
    const viewPolicyBadge = doc.getElementById('wsViewPolicyBadge');
    const viewLinksContainer = doc.getElementById('wsViewLinks');
    const statusMsgEl = doc.getElementById('wsStatusMessage');
    const draftToggleBtn = doc.getElementById('wsDraftToggleBtn');
    const draftPanel = doc.getElementById('wsDraftPanel');
    const draftInput = doc.getElementById('wsDraftInput');
    const draftHintEl = doc.getElementById('wsDraftHint');
    const dialogEl = doc.getElementById('wsDialog');

    function addListener(el, type, fn) {
      if (!el || typeof el.addEventListener !== 'function') return;
      el.addEventListener(type, fn);
      cleanups.push(() => el.removeEventListener(type, fn));
    }

    function announce(text, kind) {
      if (!statusMsgEl) return;
      statusMsgEl.textContent = text ? redactWorkspaceText(String(text)) : '';
      statusMsgEl.dataset.kind = kind || 'info';
      statusMsgEl.hidden = !text;
    }

    function currentCombinations() {
      if (descriptor && descriptor.combinations && descriptor.combinations[currentView]) {
        return descriptor.combinations[currentView];
      }
      return {
        manual: { allowed: true, reason: '' },
        rule_based: { allowed: true, reason: '' },
        ai_assisted: {
          allowed: false,
          reason_code: 'descriptor_unavailable',
          reason: 'LLM 設定またはサーバー宣言を確認できていないため、AI 支援は保留中です（手動・ルールベースは利用可能）。',
        },
      };
    }

    function getScrollContainer() {
      const candidates = [
        doc.querySelector('#findingsSurface:not([hidden]) .findings-list-pane'),
        doc.querySelector('#findingsSurface:not([hidden])'),
        doc.querySelector('#trafficSurface:not([hidden]) .traffic-table-wrap'),
        doc.querySelector('#crawlSurface:not([hidden]) .crawl-explorer-tree'),
        doc.querySelector('#crawlSurface:not([hidden]) .crawl-list-surface'),
        doc.querySelector('#setupSurface:not([hidden])'),
        doc.querySelector('#summarySurface:not([hidden])'),
      ];
      return candidates.find((el) => el && !el.hidden) || null;
    }

    function captureCurrentDomState() {
      const hash = (win.location && typeof win.location.hash === 'string') ? win.location.hash : '';
      const params = new URLSearchParams((hash.split('?')[1]) || '');
      const selection = {};
      for (const key of ['scan', 'finding', 'entry', 'node', 'task', 'action', 'mode']) {
        const val = params.get(key);
        if (val) selection[key] = val;
      }
      const filters = {};
      for (const key of ['search', 'severity', 'checkType', 'verification', 'provenance', 'method', 'status', 'kind']) {
        const val = params.get(key);
        if (val) filters[key] = val;
      }
      const findingsSearch = doc.getElementById('findingsSearchInput');
      if (findingsSearch && !findingsSearch.closest('[hidden]') && findingsSearch.value) {
        filters.findingsSearch = findingsSearch.value;
      }
      const trafficSearch = doc.getElementById('trafficSearchInput');
      if (trafficSearch && !trafficSearch.closest('[hidden]') && trafficSearch.value) {
        filters.trafficSearch = trafficSearch.value;
      }
      const crawlSearch = doc.getElementById('crawlSearchInput');
      if (crawlSearch && !crawlSearch.closest('[hidden]') && crawlSearch.value) {
        filters.crawlSearch = crawlSearch.value;
      }
      const scrollEl = getScrollContainer();
      const scrollTop = scrollEl ? Number(scrollEl.scrollTop) || 0 : 0;
      const draft = draftInput ? redactWorkspaceText(draftInput.value || '') : '';
      return {
        routeHash: hash,
        selection,
        filters,
        scrollTop,
        draft,
      };
    }

    function cancelPendingRestore() {
      restoreSeq += 1;
      if (pendingRaf && typeof win.cancelAnimationFrame === 'function') {
        win.cancelAnimationFrame(pendingRaf);
        pendingRaf = 0;
      }
    }

    function normalizeRoutePrefix(hash) {
      return typeof hash === 'string' ? hash.split('?')[0] : '';
    }

    function scheduleRestoreDomState(restored) {
      if (!restored || destroyed) return;
      cancelPendingRestore();
      const mySeq = restoreSeq;
      if (draftInput) {
        const shared = memory.getSharedNotes(principalId, assessmentId);
        const nextNote = typeof restored.draft === 'string' && restored.draft ? restored.draft : shared;
        draftInput.value = nextNote || '';
      }

      const filters = (restored.filters && typeof restored.filters === 'object') ? restored.filters : {};
      const targetScroll = Number.isFinite(Number(restored.scrollTop))
        ? Math.max(0, Math.round(Number(restored.scrollTop)))
        : 0;
      const filterBindings = [
        ['findingsSearch', 'findingsSearchInput'],
        ['trafficSearch', 'trafficSearchInput'],
        ['crawlSearch', 'crawlSearchInput'],
      ].filter(([key]) => typeof filters[key] === 'string' && filters[key].length > 0);

      const MAX_RESTORE_FRAMES = 90;
      const MAX_RESTORE_MS = 2500;
      const startedAt = Date.now();
      let attempts = 0;
      let stableFrames = 0;

      const applyOnce = () => {
        pendingRaf = 0;
        if (destroyed || mySeq !== restoreSeq) return;
        attempts += 1;

        let allFiltersApplied = true;
        for (const [key, inputId] of filterBindings) {
          const el = doc.getElementById(inputId);
          if (!el || el.closest('[hidden]')) {
            allFiltersApplied = false;
            continue;
          }
          if (el.value !== filters[key]) {
            el.value = filters[key];
            el.dispatchEvent(new Event('input', { bubbles: true }));
          }
        }

        let scrollReady = targetScroll <= 0;
        if (targetScroll > 0) {
          const scrollEl = getScrollContainer();
          if (scrollEl) {
            const maxScroll = Math.max(0, (Number(scrollEl.scrollHeight) || 0) - (Number(scrollEl.clientHeight) || 0));
            if (maxScroll >= targetScroll) {
              if (Math.abs((Number(scrollEl.scrollTop) || 0) - targetScroll) <= 1) {
                stableFrames += 1;
              } else {
                scrollEl.scrollTop = targetScroll;
                stableFrames = Math.abs((Number(scrollEl.scrollTop) || 0) - targetScroll) <= 1 ? 1 : 0;
              }
              scrollReady = stableFrames >= 3;
            } else if (maxScroll > 0 && (attempts >= MAX_RESTORE_FRAMES || (Date.now() - startedAt) >= MAX_RESTORE_MS)) {
              scrollEl.scrollTop = maxScroll;
              scrollReady = true;
            } else {
              stableFrames = 0;
            }
          } else {
            stableFrames = 0;
          }
        }

        if (allFiltersApplied && scrollReady) return;
        if (attempts >= MAX_RESTORE_FRAMES || (Date.now() - startedAt) >= MAX_RESTORE_MS) return;
        if (typeof win.requestAnimationFrame === 'function') {
          pendingRaf = win.requestAnimationFrame(applyOnce);
        }
      };

      if (typeof win.requestAnimationFrame === 'function') {
        pendingRaf = win.requestAnimationFrame(applyOnce);
      } else {
        applyOnce();
      }
    }

    function renderAssessmentSelect() {
      if (!assessmentSelect) return;
      assessmentSelect.replaceChildren();
      for (const id of assessments) {
        const opt = doc.createElement('option');
        opt.value = id;
        opt.textContent = id === 'default' ? 'default（既定 Assessment）' : id;
        if (id === assessmentId) opt.selected = true;
        assessmentSelect.appendChild(opt);
      }
      assessmentSelect.value = assessmentId;
    }

    function renderTarget() {
      if (!targetValueEl) return;
      const safe = redactTargetDisplayUrl(activeTarget || '');
      if (safe) {
        targetValueEl.textContent = safe;
        targetValueEl.title = safe;
        targetValueEl.dataset.empty = 'false';
      } else {
        targetValueEl.textContent = '対象未選択（データなし）';
        targetValueEl.title = '保存済みまたは実行中のスキャン対象がありません';
        targetValueEl.dataset.empty = 'true';
      }
    }

    function renderWorkViewTabs() {
      if (!viewTablist) return;
      const tabs = Array.from(viewTablist.querySelectorAll('[data-work-view]'));
      tabs.forEach((tab) => {
        const vid = tab.dataset.workView;
        const active = vid === currentView;
        tab.setAttribute('aria-selected', String(active));
        tab.tabIndex = active ? 0 : -1;
        tab.classList.toggle('active', active);
      });
      if (contextStrip) {
        const activeTab = viewTablist.querySelector(`[data-work-view="${currentView}"]`);
        if (activeTab && activeTab.id) {
          contextStrip.setAttribute('aria-labelledby', activeTab.id);
        }
        contextStrip.dataset.workView = currentView;
      }
    }

    function renderAssistanceSelect() {
      if (!assistanceSelect) return;
      const combos = currentCombinations();
      assistanceSelect.replaceChildren();
      const unavailableReasons = [];
      for (const aid of ASSISTANCE_ORDER) {
        const info = DEFAULT_ASSISTANCE_MODES[aid];
        const combo = combos[aid] || { allowed: true, reason: '' };
        const opt = doc.createElement('option');
        opt.value = aid;
        opt.disabled = !combo.allowed;
        opt.textContent = combo.allowed ? info.label : `${info.label}（利用不可）`;
        if (!combo.allowed && combo.reason) {
          unavailableReasons.push(`${info.label}: ${combo.reason}`);
        }
        if (aid === currentAssistance) opt.selected = true;
        assistanceSelect.appendChild(opt);
      }
      assistanceSelect.value = currentAssistance;

      if (assistanceReasonEl) {
        const activeCombo = combos[currentAssistance];
        const parts = [];
        if (activeCombo && activeCombo.reason) parts.push(activeCombo.reason);
        if (unavailableReasons.length > 0) parts.push(unavailableReasons.join(' ／ '));
        const gov = descriptor && descriptor.llm_governance;
        if (gov && !gov.llm_enabled) {
          parts.push('LLM 無効でも基本操作は継続可能');
        }
        const text = parts.join(' ／ ');
        assistanceReasonEl.textContent = text;
        assistanceReasonEl.hidden = !text;
      }
    }

    function renderCommAndJob() {
      const state = String((communication && communication.state) || 'idle');
      const active = Boolean(communication && communication.active_communication === true);
      const unknown = communication && (communication.active_communication === 'unknown' || communication.pending_jobs === null);
      const pending = Number(communication && communication.pending_jobs) || 0;
      const busy = active || pending > 0 || state === 'stopping';

      if (commBadgeEl) {
        let label = '通信停止中';
        let tone = 'idle';
        if (unknown) {
          label = '通信状態不明（切替保留）';
          tone = 'warning';
        } else if (state === 'stopping') {
          label = '停止確認中…';
          tone = 'warning';
        } else if (active) {
          label = '通信中';
          tone = 'active';
        } else if (pending > 0) {
          label = `待機処理あり (${pending})`;
          tone = 'warning';
        } else if (PASSIVE_VIEWS.has(currentView)) {
          label = '受動のみ（追加通信なし）';
          tone = 'passive';
        }
        commBadgeEl.textContent = label;
        commBadgeEl.dataset.commState = tone;
      }

      if (jobBadgeEl) {
        const job = communication && communication.running_job;
        if (job && job.id) {
          jobBadgeEl.textContent = `ジョブ: ${job.kind === 'manual_crawl' ? '手動巡回' : job.id} (${job.status || 'running'})`;
          jobBadgeEl.dataset.jobActive = 'true';
        } else if (pending > 0) {
          jobBadgeEl.textContent = `待機ジョブ: ${pending} 件`;
          jobBadgeEl.dataset.jobActive = 'true';
        } else {
          jobBadgeEl.textContent = '実行中ジョブなし';
          jobBadgeEl.dataset.jobActive = 'false';
        }
      }

      if (stopBtn) {
        stopBtn.disabled = !busy && !unknown;
        stopBtn.setAttribute('aria-disabled', String(!busy && !unknown));
        stopBtn.title = busy || unknown
          ? '実行中または待機中の通信・ジョブを停止します'
          : '停止対象の実行中ジョブはありません';
      }
    }

    function renderContextStrip() {
      const viewMeta = DEFAULT_WORK_VIEWS[currentView] || DEFAULT_WORK_VIEWS.observe;
      if (viewPolicyBadge) {
        viewPolicyBadge.textContent = `${viewMeta.label}: ${viewMeta.policyBadge}`;
        viewPolicyBadge.dataset.zeroTx = String(PASSIVE_VIEWS.has(currentView));
      }
      if (viewLinksContainer) {
        viewLinksContainer.replaceChildren();
        const scanId = getActiveScanId();
        for (const item of viewMeta.linkedViews) {
          if (item.action === 'open_copilot') {
            const btn = doc.createElement('button');
            btn.type = 'button';
            btn.className = 'ws-sublink-btn';
            btn.dataset.wsSublink = item.id;
            btn.textContent = item.label;
            btn.addEventListener('click', () => {
              const cc = getContextChat();
              if (cc && typeof cc.open === 'function') cc.open();
            });
            viewLinksContainer.appendChild(btn);
            continue;
          }
          const link = doc.createElement('a');
          link.className = 'ws-sublink-btn';
          link.dataset.wsSublink = item.id;
          link.href = buildHashWithScan(item.hash, scanId);
          link.textContent = item.label;
          viewLinksContainer.appendChild(link);
        }
      }
      if (draftHintEl) {
        const memStatus = backendStatus && backendStatus.assessment_memory;
        if (memStatus && !memStatus.available && memStatus.reason) {
          draftHintEl.textContent = memStatus.reason;
        } else {
          draftHintEl.textContent = `Assessment「${assessmentId}」共有ノート（全作業ビューで共有・機密値は自動除去・他 Assessment へ持ち越しません）`;
        }
      }
    }

    function renderAll() {
      renderAssessmentSelect();
      renderTarget();
      renderWorkViewTabs();
      renderAssistanceSelect();
      renderCommAndJob();
      renderContextStrip();
    }

    function closeDialog() {
      if (!dialogEl) return;
      dialogEl.hidden = true;
      dialogEl.replaceChildren();
      if (dialogReturnFocusEl && typeof dialogReturnFocusEl.focus === 'function') {
        dialogReturnFocusEl.focus();
      }
      dialogReturnFocusEl = null;
    }

    function openDialog({ title, bodyNodes, actions, triggerEl }) {
      if (!dialogEl) return;
      dialogReturnFocusEl = triggerEl || doc.activeElement;
      dialogEl.replaceChildren();

      const card = doc.createElement('div');
      card.className = 'ws-dialog-card';

      const hdr = doc.createElement('div');
      hdr.className = 'ws-dialog-header';
      const heading = doc.createElement('h3');
      heading.id = 'wsDialogTitle';
      heading.textContent = title;
      const closeBtn = doc.createElement('button');
      closeBtn.type = 'button';
      closeBtn.className = 'ws-dialog-close';
      closeBtn.setAttribute('aria-label', 'ダイアログを閉じる');
      closeBtn.textContent = '✕';
      closeBtn.addEventListener('click', closeDialog);
      hdr.append(heading, closeBtn);

      const body = doc.createElement('div');
      body.className = 'ws-dialog-body';
      (bodyNodes || []).forEach((node) => body.appendChild(node));

      const footer = doc.createElement('div');
      footer.className = 'ws-dialog-actions';
      (actions || []).forEach((act) => {
        const btn = doc.createElement('button');
        btn.type = 'button';
        btn.className = act.primary ? 'ws-btn-primary' : 'ws-btn-secondary';
        btn.textContent = act.label;
        if (act.id) btn.id = act.id;
        if (act.disabled) btn.disabled = true;
        btn.addEventListener('click', () => {
          if (typeof act.onClick === 'function') act.onClick();
        });
        footer.appendChild(btn);
      });

      card.append(hdr, body, footer);
      dialogEl.appendChild(card);
      dialogEl.hidden = false;
      const focusTarget = footer.querySelector('button:not(:disabled)') || closeBtn;
      if (focusTarget && typeof focusTarget.focus === 'function') {
        focusTarget.focus();
      }
    }

    addListener(doc, 'keydown', (event) => {
      if (event.key === 'Escape' && dialogEl && !dialogEl.hidden) {
        event.preventDefault();
        closeDialog();
      }
    });

    async function postJson(path, payload) {
      if (scopeClient && typeof scopeClient.post === 'function') {
        return scopeClient.post(path, payload);
      }
      if (typeof win.fetch === 'function') {
        const resp = await win.fetch(path, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await resp.json().catch(() => null);
        return { ok: resp.ok, status: resp.status, data };
      }
      return { ok: false, status: 0, data: null };
    }

    async function getJson(path) {
      if (scopeClient && typeof scopeClient.get === 'function') {
        return scopeClient.get(path);
      }
      if (typeof win.fetch === 'function') {
        const resp = await win.fetch(path);
        const data = await resp.json().catch(() => null);
        return { ok: resp.ok, status: resp.status, data };
      }
      return { ok: false, status: 0, data: null };
    }

    async function loadDescriptor(explicitScanId) {
      const targetAid = assessmentId;
      const scanId = explicitScanId !== undefined ? explicitScanId : (getActiveScanId() || '');
      const q = new URLSearchParams({ assessment_id: targetAid });
      if (scanId) q.set('scan_id', scanId);
      try {
        const res = await getJson(`/api/v1/workspace/descriptor?${q.toString()}`);
        if (destroyed || targetAid !== assessmentId || !res || !res.ok || !res.data) {
          renderAll();
          return null;
        }
        const data = res.data;
        const incomingPrincipal = String(data.principal_id || 'local-unauthenticated');
        if (incomingPrincipal !== principalId) {
          principalId = incomingPrincipal;
          if (draftInput) draftInput.value = '';
        }
        descriptor = data;
        if (Array.isArray(data.assessments) && data.assessments.length > 0) {
          assessments = data.assessments.slice();
        }
        scansInAssessment = Array.isArray(data.scans_in_assessment) ? data.scans_in_assessment.slice() : [];
        migrationSources = Array.isArray(data.migration_sources) ? data.migration_sources.slice() : [];
        migrationRollbackRecord = (data.scope_state && data.scope_state.migration_rollback) || null;
        if (!userTouchedMode) {
          const persistedView = data.scope_state && WORK_VIEW_ORDER.includes(data.scope_state.current_view)
            ? data.scope_state.current_view
            : null;
          const persistedAssist = data.scope_state && ASSISTANCE_ORDER.includes(data.scope_state.current_assistance)
            ? data.scope_state.current_assistance
            : null;
          if (persistedView) {
            currentView = persistedView;
          } else if (data.workspace_defaults && WORK_VIEW_ORDER.includes(data.workspace_defaults.default_view)) {
            currentView = data.workspace_defaults.default_view;
          }
          if (persistedAssist) {
            currentAssistance = persistedAssist;
          } else if (data.workspace_defaults && ASSISTANCE_ORDER.includes(data.workspace_defaults.default_assistance)) {
            currentAssistance = data.workspace_defaults.default_assistance;
          }
        }
        if (data.scope_state && data.scope_state.views && typeof data.scope_state.views === 'object') {
          for (const vid of WORK_VIEW_ORDER) {
            const sv = data.scope_state.views[vid];
            if (sv && typeof sv === 'object' && !memory.getViewState(principalId, assessmentId, vid)) {
              memory.saveViewState(principalId, assessmentId, vid, {
                routeHash: sv.route_hash || '',
                selection: sv.selection || {},
                filters: sv.filters || {},
                scrollTop: sv.scroll_top || 0,
                draft: typeof sv.draft === 'string' ? sv.draft : (data.scope_state.shared_notes || ''),
              });
            }
          }
        }
        if (data.scope_state && typeof data.scope_state.shared_notes === 'string') {
          memory.setSharedNotes(principalId, assessmentId, data.scope_state.shared_notes);
          if (draftInput && !draftInput.value) {
            draftInput.value = data.scope_state.shared_notes;
          }
        }
        if (data.communication && typeof data.communication === 'object') {
          communication = data.communication;
        }
        if (typeof data.active_target === 'string') {
          activeTarget = data.active_target;
        }
        backendStatus = data.backend_status || {};
        renderAll();
        if (!userTouchedMode) {
          const persistedForCurrent = memory.getViewState(principalId, assessmentId, currentView);
          if (persistedForCurrent) {
            const curHash = (win.location && typeof win.location.hash === 'string') ? win.location.hash : '';
            const savedHash = persistedForCurrent.routeHash || '';
            const curPrefix = normalizeRoutePrefix(curHash);
            const savedPrefix = normalizeRoutePrefix(savedHash);
            if ((!curHash || curHash === '#/') && savedHash && win.location) {
              win.location.hash = savedHash;
            }
            if (!savedPrefix || !curPrefix || curPrefix === savedPrefix) {
              scheduleRestoreDomState(persistedForCurrent);
            }
          }
        }
        return data;
      } catch (_) {
        renderAll();
        return null;
      }
    }

    function clearMountedSurfacesForIsolation() {
      ['findingsSurface', 'trafficSurface', 'crawlSurface', 'summarySurface'].forEach((id) => {
        const el = doc.getElementById(id);
        if (el) {
          if (typeof el.replaceChildren === 'function') el.replaceChildren();
          else el.textContent = '';
        }
      });
      if (global.VulixAppEntry && typeof global.VulixAppEntry.renderScanStatusBar === 'function') {
        global.VulixAppEntry.renderScanStatusBar(null);
      }
    }

    async function switchAssessment(nextAssessmentId) {
      cancelPendingRestore();
      const seq = ++assessmentSwitchSeq;
      const prevState = captureCurrentDomState();
      memory.saveViewState(principalId, assessmentId, currentView, prevState);

      assessmentId = safeAssessmentId(nextAssessmentId);
      userTouchedMode = true;
      const scoped = memory.getScope(principalId, assessmentId);
      currentView = scoped.currentView;
      currentAssistance = scoped.currentAssistance;
      activeTarget = '';

      // 旧 Assessment の画面内容・下書き・ステータス・チャットを即時クリア（混入防止）
      if (draftInput) {
        draftInput.value = scoped.sharedNotes || '';
      }
      clearMountedSurfacesForIsolation();
      const cc = getContextChat();
      if (cc && typeof cc.syncActiveScope === 'function') {
        cc.syncActiveScope(assessmentId, '');
      }
      renderAll();

      // 新 Assessment のスキャン一覧と状態をサーバーから取得して安全に遷移・再読込する
      const data = await loadDescriptor('');
      if (destroyed || seq !== assessmentSwitchSeq) return;

      if (data && data.scope_state) {
        if (WORK_VIEW_ORDER.includes(data.scope_state.current_view)) {
          currentView = data.scope_state.current_view;
        }
        if (ASSISTANCE_ORDER.includes(data.scope_state.current_assistance)) {
          currentAssistance = data.scope_state.current_assistance;
        }
        if (draftInput) {
          draftInput.value = data.scope_state.shared_notes || '';
        }
      }

      const validScanIds = new Set(scansInAssessment.map((s) => String(s && s.scan_id ? s.scan_id : '')).filter(Boolean));
      const savedTarget = memory.getViewState(principalId, assessmentId, currentView);
      const savedScanId = savedTarget ? extractScanIdFromHash(savedTarget.routeHash) : '';

      let targetHash = '';
      if (savedTarget && savedTarget.routeHash && (!savedScanId || validScanIds.has(savedScanId))) {
        targetHash = savedTarget.routeHash;
      } else if (scansInAssessment.length > 0 && scansInAssessment[0].scan_id) {
        const firstScanId = String(scansInAssessment[0].scan_id);
        const curRoute = ((win.location && win.location.hash) || '#/findings').split('?')[0];
        const baseRoute = ['#/findings', '#/traffic', '#/crawl', '#/portal', '#/history', '#/setup', '#/monitor'].includes(curRoute)
          ? curRoute
          : (DEFAULT_WORK_VIEWS[currentView] || DEFAULT_WORK_VIEWS.observe).defaultHash;
        targetHash = buildHashWithScan(baseRoute, firstScanId);
        if (cc && typeof cc.syncActiveScope === 'function') {
          cc.syncActiveScope(assessmentId, firstScanId);
        }
      } else {
        // この Assessment にスキャンが 0 件のときは、他 Assessment の結果を表示しない clean 画面へ移る
        targetHash = '#/setup';
      }

      if (win.location) {
        if (win.location.hash !== targetHash) {
          win.location.hash = targetHash;
        } else if (typeof win.dispatchEvent === 'function') {
          win.dispatchEvent(new Event('hashchange'));
        }
      }

      renderAll();
      announce(`Assessment を「${assessmentId}」へ切り替えました（前 Assessment の選択・証跡・機密・下書き・許可は持ち越しません）。`, 'info');
    }

    async function performTransition({ toView, toAssistance, requestStop = false, requestedProfileChange = null, confirmationToken = '', triggerEl = null }) {
      const savedBefore = captureCurrentDomState();
      memory.saveViewState(principalId, assessmentId, currentView, savedBefore);

      const payload = {
        assessment_id: assessmentId,
        from_view: currentView,
        to_view: toView,
        from_assistance: currentAssistance,
        to_assistance: toAssistance,
        request_stop: Boolean(requestStop),
        save_view_state: {
          route_hash: savedBefore.routeHash,
          selection: savedBefore.selection,
          filters: savedBefore.filters,
          scroll_top: savedBefore.scrollTop,
          draft: savedBefore.draft,
        },
      };
      if (requestedProfileChange !== null) {
        payload.requested_profile_change = requestedProfileChange;
        if (confirmationToken) payload.confirmation_token = confirmationToken;
      }

      const res = await postJson('/api/v1/workspace/transition', payload);
      if (destroyed) return false;
      const data = res && res.data;
      if (!data) {
        const commBusy = communication && (communication.active_communication === true || communication.active_communication === 'unknown' || Number(communication.pending_jobs) > 0);
        if (PASSIVE_VIEWS.has(toView) && commBusy) {
          announce('通信停止をサーバーで確認できないため、安全側に切替を保留しました。', 'warning');
          renderAll();
          return false;
        }
        announce('サーバーと同期できませんでした。現在の状態を維持します。', 'warning');
        renderAll();
        return false;
      }

      if (data.communication) {
        communication = data.communication;
      }

      if (data.status === 'held' && data.requires_stop) {
        announce(data.reason || '通信停止が確認できるまで切替を保留しました。', 'warning');
        renderAll();
        if (!requestStop) {
          const p = doc.createElement('p');
          p.textContent = data.reason || '通信中または待機中の処理が残っています。停止を確認してから切り替えますか？';
          const note = doc.createElement('p');
          note.className = 'ws-dialog-note';
          note.textContent = '切替後に元のビューへ戻っても、停止した通信やスキャンは自動では再開しません。';
          openDialog({
            title: `「${(DEFAULT_WORK_VIEWS[toView] || {}).label || toView}」へ移る前に通信を停止`,
            bodyNodes: [p, note],
            triggerEl,
            actions: [
              {
                id: 'wsConfirmStopAndSwitchBtn',
                label: '停止して切替を試みる',
                primary: true,
                onClick: () => {
                  closeDialog();
                  performTransition({ toView, toAssistance, requestStop: true, triggerEl });
                },
              },
              {
                id: 'wsCancelStopDialogBtn',
                label: 'キャンセル（元のビューを保持）',
                primary: false,
                onClick: () => {
                  closeDialog();
                  announce('切替をキャンセルしました。現在の作業ビューを維持します。', 'info');
                },
              },
            ],
          });
        }
        return false;
      }

      if (data.status === 'rejected' && data.requires_confirmation) {
        announce(data.reason || '権限変更の確認が必要です。元の状態を維持しました。', 'warning');
        renderAll();
        const issuedToken = typeof data.confirmation_token === 'string' ? data.confirmation_token : '';
        const scopeP = doc.createElement('p');
        scopeP.textContent = `範囲: ${data.confirmation_scope || ''}`;
        const impactP = doc.createElement('p');
        impactP.textContent = `影響: ${data.confirmation_impact || ''}`;
        const warnP = doc.createElement('p');
        warnP.className = 'ws-dialog-note';
        warnP.textContent = '確認後、サーバー発行トークンとサーバー側スコープ・PermissionBoundary で再検証します。拒否された場合は元の状態を保持します。';
        openDialog({
          title: '権限変更の確認',
          bodyNodes: [scopeP, impactP, warnP],
          triggerEl,
          actions: [
            {
              id: 'wsConfirmPermissionBtn',
              label: '範囲と影響を確認して適用',
              primary: true,
              onClick: () => {
                closeDialog();
                performTransition({
                  toView,
                  toAssistance,
                  requestedProfileChange,
                  confirmationToken: issuedToken,
                  triggerEl,
                });
              },
            },
            {
              id: 'wsRejectPermissionBtn',
              label: '拒否（元の状態を保つ）',
              primary: false,
              onClick: () => {
                closeDialog();
                announce('権限変更を拒否しました。元の状態を維持しています。', 'info');
                renderAll();
              },
            },
          ],
        });
        return false;
      }

      if (!data.transitioned) {
        announce(data.reason || '切替は拒否されました。元の状態を維持しています。', 'warning');
        renderAll();
        return false;
      }

      userTouchedMode = true;
      const prevView = currentView;
      currentView = data.effective_view || toView;
      currentAssistance = data.effective_assistance || toAssistance;
      memory.setActiveMode(principalId, assessmentId, currentView, currentAssistance);
      if (data.scope_state && typeof data.scope_state.shared_notes === 'string') {
        memory.setSharedNotes(principalId, assessmentId, data.scope_state.shared_notes);
      }

      const restoredLocal = memory.getViewState(principalId, assessmentId, currentView);
      const restoredServer = data.restored_view_state;
      const restored = restoredLocal || (restoredServer ? {
        routeHash: restoredServer.route_hash || '',
        selection: restoredServer.selection || {},
        filters: restoredServer.filters || {},
        scrollTop: restoredServer.scroll_top || 0,
        draft: restoredServer.draft || (data.scope_state && data.scope_state.shared_notes) || '',
      } : null);

      renderAll();

      if (prevView !== currentView) {
        const viewMeta = DEFAULT_WORK_VIEWS[currentView] || DEFAULT_WORK_VIEWS.observe;
        const targetHash = (restored && restored.routeHash)
          ? restored.routeHash
          : buildHashWithScan(viewMeta.defaultHash, getActiveScanId());
        if (win.location && targetHash && win.location.hash !== targetHash) {
          win.location.hash = targetHash;
        }
        scheduleRestoreDomState(restored || { draft: memory.getSharedNotes(principalId, assessmentId), scrollTop: 0, filters: {} });
        const msg = data.communication_stopped
          ? `通信停止を確認し「${viewMeta.label}」へ切り替えました（戻っても自動再開しません）。`
          : `作業ビューを「${viewMeta.label}」へ切り替えました（自動開始・再送・権限変更なし）。`;
        announce(msg, 'info');
      } else {
        announce(`支援方式を「${(DEFAULT_ASSISTANCE_MODES[currentAssistance] || {}).label || currentAssistance}」へ切り替えました。`, 'info');
      }
      return true;
    }

    async function handleStopClick() {
      const res = await postJson('/api/v1/workspace/stop', {});
      if (destroyed) return;
      const data = res && res.data;
      if (data) {
        communication = {
          state: data.stopped ? 'idle' : (data.status || 'unknown'),
          active_communication: data.active_communication,
          pending_jobs: data.pending_jobs,
          running_job: data.stopped ? null : (communication && communication.running_job),
          reason: data.reason || '',
        };
        announce(data.reason || (data.stopped ? '通信を停止しました。' : '停止状態を確認中です。'), data.ok ? 'info' : 'warning');
      } else {
        announce('停止要求の応答を確認できませんでした。', 'warning');
      }
      renderAll();
    }

    async function openMigrationPreviewDialog(triggerEl) {
      await loadDescriptor();
      if (destroyed) return;

      const intro = doc.createElement('p');
      intro.textContent = '現在のダッシュボード設定およびこの Assessment 内の保存済みスキャン履歴をもとに、旧設定を上書きせず共通ワークスペース表示への対応と切り戻し可否をプレビューします。未対応の値は実行せず再選択を促します。';

      const formRow = doc.createElement('div');
      formRow.className = 'ws-migration-row';
      const label = doc.createElement('label');
      label.htmlFor = 'wsMigrationModeSelect';
      label.textContent = '移行プレビュー対象（実際の設定・保存済みスキャン履歴）';
      const select = doc.createElement('select');
      select.id = 'wsMigrationModeSelect';
      select.className = 'ws-select';
      select.setAttribute('aria-label', '移行プレビュー対象の実設定またはスキャン履歴');

      const sources = migrationSources.length > 0
        ? migrationSources
        : [{ source_id: 'current_config', label: '現在のダッシュボード設定' }];
      sources.forEach((src) => {
        const opt = doc.createElement('option');
        opt.value = src.source_id;
        opt.textContent = src.label;
        select.appendChild(opt);
      });
      formRow.append(label, select);

      const previewBox = doc.createElement('div');
      previewBox.id = 'wsMigrationResult';
      previewBox.className = 'ws-migration-result';
      previewBox.setAttribute('aria-live', 'polite');
      previewBox.textContent = 'プレビューを読み込み中…';

      let lastPreview = null;

      const updateButtons = () => {
        const applyBtn = dialogEl && dialogEl.querySelector('#wsMigrationApplyBtn');
        const rollbackBtn = dialogEl && dialogEl.querySelector('#wsMigrationRollbackBtn');
        if (applyBtn) {
          applyBtn.disabled = !(lastPreview && lastPreview.executable && lastPreview.rollback_available);
        }
        if (rollbackBtn) {
          rollbackBtn.disabled = !migrationRollbackRecord;
        }
      };

      const runPreview = async () => {
        const sourceId = select.value;
        const res = await postJson('/api/v1/workspace/migration-preview', {
          assessment_id: assessmentId,
          source_id: sourceId,
        });
        if (destroyed) return;
        const data = res && res.data;
        lastPreview = data;
        previewBox.replaceChildren();
        if (!data) {
          const err = doc.createElement('p');
          err.textContent = '移行プレビューを取得できませんでした。';
          previewBox.appendChild(err);
          updateButtons();
          return;
        }
        const statusLine = doc.createElement('p');
        statusLine.className = data.executable ? 'ws-mig-ok' : 'ws-mig-warn';
        statusLine.textContent = data.executable
          ? `実行可能: 旧データ上書きなし・${data.rollback_available ? '切り戻し可能' : 'プレビュー専用'} ／ 出自保持: ${data.provenance_label || data.legacy_mode}`
          : `実行不可（再選択が必要）: ${data.reason || '未対応の値です'}`;
        previewBox.appendChild(statusLine);

        if (data.display_state) {
          const mapLine = doc.createElement('p');
          const vLabel = (DEFAULT_WORK_VIEWS[data.display_state.work_view] || {}).label || data.display_state.work_view;
          const aLabel = (DEFAULT_ASSISTANCE_MODES[data.display_state.assistance_mode] || {}).label || data.display_state.assistance_mode;
          mapLine.textContent = `表示状態の対応: 作業ビュー「${vLabel}」＋ 支援方式「${aLabel}」（元の実行設定 mode="${data.legacy_mode}" / 参照: ${data.original_source_ref || 'なし'} は不変）`;
          previewBox.appendChild(mapLine);
        }
        if (Array.isArray(data.notes) && data.notes.length > 0) {
          const ul = doc.createElement('ul');
          ul.className = 'ws-mig-notes';
          data.notes.forEach((n) => {
            const li = doc.createElement('li');
            li.textContent = String(n);
            ul.appendChild(li);
          });
          previewBox.appendChild(ul);
        }
        updateButtons();
      };

      select.addEventListener('change', runPreview);
      openDialog({
        title: '旧モード移行プレビュー（実設定・履歴ベース / 切り戻し可能）',
        bodyNodes: [intro, formRow, previewBox],
        triggerEl,
        actions: [
          {
            id: 'wsMigrationApplyBtn',
            label: '表示状態のみ適用（旧設定は不変）',
            primary: true,
            disabled: true,
            onClick: async () => {
              const res = await postJson('/api/v1/workspace/migration-apply', {
                assessment_id: assessmentId,
                source_id: select.value,
              });
              if (destroyed || !res || !res.ok || !res.data) return;
              const st = res.data.scope_state;
              if (st) {
                currentView = st.current_view;
                currentAssistance = st.current_assistance;
                migrationRollbackRecord = st.migration_rollback || null;
                userTouchedMode = true;
              }
              renderAll();
              updateButtons();
              announce('表示状態のみ移行適用しました（元の設定・履歴は不変・いつでも切り戻し可能）。', 'info');
            },
          },
          {
            id: 'wsMigrationRollbackBtn',
            label: '元の表示状態へ切り戻す',
            primary: false,
            disabled: !migrationRollbackRecord,
            onClick: async () => {
              const res = await postJson('/api/v1/workspace/migration-rollback', {
                assessment_id: assessmentId,
              });
              if (destroyed || !res || !res.ok || !res.data) return;
              const st = res.data.scope_state;
              if (st) {
                currentView = st.current_view;
                currentAssistance = st.current_assistance;
                migrationRollbackRecord = st.migration_rollback || null;
              }
              renderAll();
              updateButtons();
              announce('移行適用を取り消し、元の表示状態へ切り戻しました（元の実行設定は不変）。', 'info');
            },
          },
          {
            id: 'wsMigrationCloseBtn',
            label: '閉じる',
            primary: false,
            onClick: closeDialog,
          },
        ],
      });
      runPreview();
    }

    // ── Event bindings ──────────────────────────────────────────────────────
    if (viewTablist) {
      const tabs = Array.from(viewTablist.querySelectorAll('[data-work-view]'));
      tabs.forEach((tab, idx) => {
        addListener(tab, 'click', () => {
          const targetView = tab.dataset.workView;
          if (!targetView || targetView === currentView) return;
          performTransition({ toView: targetView, toAssistance: currentAssistance, triggerEl: tab });
        });
        addListener(tab, 'keydown', (event) => {
          if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
            event.preventDefault();
            const step = event.key === 'ArrowRight' ? 1 : -1;
            const next = tabs[(idx + step + tabs.length) % tabs.length];
            if (next) next.focus();
          }
        });
      });
    }

    if (assistanceSelect) {
      addListener(assistanceSelect, 'change', () => {
        const nextAssist = assistanceSelect.value;
        if (!ASSISTANCE_ORDER.includes(nextAssist)) {
          assistanceSelect.value = currentAssistance;
          return;
        }
        performTransition({ toView: currentView, toAssistance: nextAssist, triggerEl: assistanceSelect });
      });
    }

    if (assessmentSelect) {
      addListener(assessmentSelect, 'change', () => {
        switchAssessment(assessmentSelect.value);
      });
    }

    if (stopBtn) {
      addListener(stopBtn, 'click', handleStopClick);
    }

    if (migrationBtn) {
      addListener(migrationBtn, 'click', () => openMigrationPreviewDialog(migrationBtn));
    }

    if (draftToggleBtn && draftPanel) {
      addListener(draftToggleBtn, 'click', () => {
        const nextOpen = draftPanel.hidden;
        draftPanel.hidden = !nextOpen;
        draftToggleBtn.setAttribute('aria-expanded', String(nextOpen));
        if (nextOpen && draftInput) draftInput.focus();
      });
    }

    if (draftInput) {
      addListener(draftInput, 'input', () => {
        const snap = captureCurrentDomState();
        memory.saveViewState(principalId, assessmentId, currentView, snap);
      });
      addListener(draftInput, 'blur', () => {
        const snap = captureCurrentDomState();
        postJson('/api/v1/workspace/view-state', {
          assessment_id: assessmentId,
          view_id: currentView,
          state: {
            route_hash: snap.routeHash,
            selection: snap.selection,
            filters: snap.filters,
            scroll_top: snap.scrollTop,
            draft: snap.draft,
          },
        }).catch(() => {});
      });
    }

    addListener(win, 'pagehide', () => {
      if (destroyed || !userTouchedMode || typeof win.fetch !== 'function') return;
      const snap = captureCurrentDomState();
      memory.saveViewState(principalId, assessmentId, currentView, snap);
      try {
        win.fetch('/api/v1/workspace/view-state', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          keepalive: true,
          body: JSON.stringify({
            assessment_id: assessmentId,
            view_id: currentView,
            state: {
              route_hash: snap.routeHash,
              selection: snap.selection,
              filters: snap.filters,
              scroll_top: snap.scrollTop,
              draft: snap.draft,
            },
          }),
        }).catch(() => {});
      } catch (_) {}
    });

    renderAll();
    loadDescriptor();

    return {
      memory,
      getActiveAssessmentId() {
        return assessmentId;
      },
      scansEndpoint() {
        return assessmentId === 'default'
          ? '/api/v1/scans'
          : `/api/v1/scans?assessment_id=${encodeURIComponent(assessmentId)}`;
      },
      getState() {
        return {
          principalId,
          assessmentId,
          currentView,
          currentAssistance,
          communication: Object.assign({}, communication),
          activeTarget,
        };
      },
      requestTransition(opts) {
        return performTransition(opts || {});
      },
      syncRoute() {
        renderContextStrip();
      },
      syncScanContext(scanCtx) {
        if (!scanCtx || typeof scanCtx !== 'object') return;
        const st = String(scanCtx.status || '').toLowerCase();
        const isLive = st === 'scanning' || st === 'running';
        const isAborting = st === 'aborting';
        if (scanCtx.target || scanCtx.target_url) {
          activeTarget = redactTargetDisplayUrl(String(scanCtx.target || scanCtx.target_url));
        }
        communication = {
          state: isAborting ? 'stopping' : (isLive ? 'active' : 'idle'),
          active_communication: isLive,
          pending_jobs: isAborting ? 1 : 0,
          running_job: (isLive || isAborting) ? {
            kind: 'scan',
            id: String(scanCtx.scan_id || scanCtx.scanId || ''),
            status: st,
            target: activeTarget,
          } : null,
          reason: '',
        };
        renderTarget();
        renderCommAndJob();
      },
      recordLateResult(result) {
        return memory.recordLateResult(result, {
          principal_id: principalId,
          assessment_id: assessmentId,
          scan_id: getActiveScanId() || '',
          run_id: '',
        });
      },
      refresh: loadDescriptor,
      destroy() {
        destroyed = true;
        cancelPendingRestore();
        cleanups.forEach((fn) => { try { fn(); } catch (_) {} });
        cleanups.length = 0;
        if (scopeClient && typeof scopeClient.cancelAll === 'function') {
          scopeClient.cancelAll('Workspace module destroyed');
        }
      },
    };
  }

  const exported = Object.freeze({
    WORK_VIEW_ORDER,
    PASSIVE_VIEWS,
    ASSISTANCE_ORDER,
    DEFAULT_WORK_VIEWS,
    DEFAULT_ASSISTANCE_MODES,
    redactWorkspaceText,
    redactTargetDisplayUrl,
    redactWorkspaceState,
    safeAssessmentId,
    bindLateResultClient,
    createScopedViewMemory,
    createWorkspaceController,
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
  if (global) global.VulixWorkspaceModule = exported;
})(typeof window !== 'undefined' ? window : globalThis);
