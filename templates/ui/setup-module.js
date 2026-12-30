/**
 * setup-module.js — 5-Tab Setup View Module for Vulix /app shell
 *
 * Backed strictly by the server's settings schema declaration (/api/v1/settings/schema).
 *
 * INVARIANTS:
 * - Field labels, applicable modes, and defaults come from server declaration.
 * - No second client-side schema or duplicate defaults.
 * - When declaration endpoint is unavailable, shows explicit unavailable state
 *   and falls back to legacy-compatible setup surface.
 * - Scan start payloads for normal, Agent, and Hybrid are byte-for-byte equivalent
 *   to what the legacy form sends for the same inputs.
 * - Full roving tabindex and arrow-key navigation across the five tabs.
 * - Explicit field-level validation errors for numbers and constraints.
 */
(function (global) {
  'use strict';

  const CHECK_HELP = global.VulixCheckHelp || (typeof require === 'function' && typeof process !== 'undefined' ? require(process.cwd() + '/templates/ui/check-help.js') : null);
  const CAPABILITY_READER_MODULE = global.VulixCapabilityReader || (typeof require === 'function' && typeof process !== 'undefined' ? (function () {
    try {
      return require(process.cwd() + '/templates/ui/capability-reader.js');
    } catch (_) {
      return null;
    }
  })() : null);
  const STATE_CONSISTENCY = global.VulixStateConsistency || (typeof require === 'function' && typeof process !== 'undefined' ? (function () {
    try {
      return require(process.cwd() + '/templates/ui/state-consistency.js');
    } catch (_) {
      return null;
    }
  })() : null);
  const SCHEMA_VERSION = '1.0.0';
  const MANIFEST_KIND = 'settings_schema';

  /**
   * Pure function to determine scanner carrier capability status from manifest declaration.
   * INVARIANT: Never manufacture runtime coverage from static declarations.
   *
   * @param {Object|null|undefined} sc - Scanner capability entry from manifest.scanners[id]
   * @returns {{ state: 'supported'|'partial'|'unsupported', label: string, badgeClass: string, detail: string }}
   */
  function getScannerSupportInfo(sc) {
    if (!sc || typeof sc !== 'object') {
      return {
        state: 'unsupported',
        label: '非対応',
        badgeClass: 'setup-status-not-applicable',
        detail: 'スキャナ情報なし',
      };
    }
    const carriers = sc.declared_carriers || {};
    const cList = Object.values(carriers);
    const suppCarriers = cList.filter((c) => c && c.state === 'supported').map((c) => c.carrier);
    const partCarriers = cList.filter((c) => c && c.state === 'partial').map((c) => c.carrier);
    const planCarriers = cList.filter((c) => c && c.state === 'planned').map((c) => c.carrier);
    const unsuppCarriers = cList.filter((c) => c && c.state === 'unsupported').map((c) => c.carrier);

    if (sc.has_page_level && suppCarriers.length === 0) {
      return {
        state: 'supported',
        label: '対応',
        badgeClass: 'setup-status-pass',
        detail: 'ページ単位検査',
      };
    }
    if (suppCarriers.length > 0) {
      if (planCarriers.length === 0 && unsuppCarriers.length === 0 && partCarriers.length === 0) {
        return {
          state: 'supported',
          label: '対応',
          badgeClass: 'setup-status-pass',
          detail: `全キャリア対応 (${suppCarriers.join(', ')})`,
        };
      }
      return {
        state: 'partial',
        label: '一部対応',
        badgeClass: 'setup-status-warning',
        detail: `対応: ${suppCarriers.join(', ')} / 未対応: ${[...planCarriers, ...unsuppCarriers].join(', ')}`,
      };
    }
    return {
      state: 'unsupported',
      label: '非対応',
      badgeClass: 'setup-status-not-applicable',
      detail: '実行可能なキャリアが宣言されていません',
    };
  }

  /**
   * Resolve or construct a CapabilityReader instance from options or environment.
   *
   * @param {Object} [options]
   * @returns {Object|null}
   */
  function resolveCapabilityReader(options = {}) {
    if (options.capabilityReader) {
      return options.capabilityReader;
    }
    const readerMod = options.capabilityReaderModule || CAPABILITY_READER_MODULE;
    if (options.capabilityManifest) {
      if (readerMod && typeof readerMod.CapabilityReader === 'function') {
        const r = new readerMod.CapabilityReader({ apiClient: options.api });
        const valErrors = r.validateManifest(options.capabilityManifest);
        if (valErrors.length === 0) {
          r.manifest = options.capabilityManifest;
          r.status = 'ready';
        } else {
          r.status = 'unavailable';
          r.errorReason = (options.capabilityManifest && options.capabilityManifest.schema_version !== r.schemaVersion)
            ? 'version_mismatch'
            : 'invalid_manifest';
          r.errorMessage = `機能マニフェストが不正です (${valErrors.length}件のエラー): ${valErrors[0]}`;
        }
        return r;
      }
      const manifest = options.capabilityManifest;
      const isBad = !manifest || typeof manifest !== 'object' || manifest.manifest_kind !== 'scanner_capability_manifest';
      return {
        status: isBad ? 'unavailable' : 'ready',
        isReady: () => !isBad,
        isUnavailable: () => isBad,
        errorMessage: isBad ? '機能マニフェストが不正です' : '',
        errorReason: isBad ? 'invalid_manifest' : null,
        manifest: manifest,
        getScannerIds: () => (manifest && manifest.scanners ? Object.keys(manifest.scanners).sort() : []),
        getDefaultChecks: () => (manifest && Array.isArray(manifest.default_checks) ? [...manifest.default_checks] : []),
        isScannerApplicable: (id, mode = 'normal') => {
          if (isBad || !manifest || !manifest.scanners || !manifest.scanners[id]) return false;
          const modes = (manifest.scanners[id].applicable_modes || []).map((m) => String(m).toLowerCase());
          return modes.includes(String(mode).toLowerCase());
        },
        getGatedReason: (id, mode = 'normal') => {
          if (isBad) return '機能情報が利用できません (unavailable)';
          if (!manifest || !manifest.scanners || !manifest.scanners[id]) return `未登録のスキャナです (${id})`;
          const modes = (manifest.scanners[id].applicable_modes || []).map((m) => String(m).toLowerCase());
          if (!modes.includes(String(mode).toLowerCase())) {
            const modeName = mode === 'agent' ? 'Agent Browser' : mode === 'hybrid' ? 'ハイブリッド' : mode;
            return `${modeName}モード非対応 (適用可能: ${modes.join(', ') || 'なし'})`;
          }
          return '';
        },
      };
    }
    if (readerMod && readerMod.defaultReader && readerMod.defaultReader.isReady()) {
      return readerMod.defaultReader;
    }
    if (readerMod && readerMod.defaultReader && readerMod.defaultReader.isUnavailable()) {
      return readerMod.defaultReader;
    }
    return null;
  }

  const MODE_LABELS = {
    normal: '通常',
    agent: 'Agent',
    hybrid: 'Hybrid',
  };

  function formatValue(v) {
    if (v === null || v === undefined) return '(なし)';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (Array.isArray(v)) return `[${v.join(', ')}]`;
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  /**
   * Pure Status Label Mapper for readiness checks.
   *
   * Hard correctness invariant:
   * Only 'pass' yields the pass/green cssClass and OK label.
   * not_checked, not_applicable, warning, fail, and unknown must NEVER
   * receive pass/green styling or an OK label.
   *
   * @param {string} status
   * @returns {{ label: string, cssClass: string }}
   */
  function preflightStatusLabel(status) {
    switch (status) {
      case 'pass':
        return { label: '✓ OK', cssClass: 'setup-status-pass' };
      case 'warning':
        return { label: '警告', cssClass: 'setup-status-warning' };
      case 'fail':
        return { label: '✗ 失敗', cssClass: 'setup-status-fail' };
      case 'not_checked':
        return { label: '未確認', cssClass: 'setup-status-not-checked' };
      case 'not_applicable':
        return { label: '非該当', cssClass: 'setup-status-not-applicable' };
      default:
        return { label: '不明', cssClass: 'setup-status-unknown' };
    }
  }

  /**
   * Pure Verdict Label Mapper for overall readiness.
   *
   * @param {string} verdict
   * @returns {{ label: string, cssClass: string }}
   */
  function preflightVerdictLabel(verdict) {
    switch (verdict) {
      case 'pass':
        return { label: '準備OK', cssClass: 'setup-verdict-pass' };
      case 'warning':
        return { label: '注意 (一部未確認/警告)', cssClass: 'setup-verdict-warning' };
      case 'fail':
        return { label: '失敗', cssClass: 'setup-verdict-fail' };
      default:
        return { label: '不明', cssClass: 'setup-verdict-unknown' };
    }
  }

  /**
   * Filter out 'pass' checks and sort non-pass checks by priority:
   * 1. fail first
   * 2. warning second
   * 3. not_checked / unknown / unavailable / not_applicable / others
   *
   * @param {Array<Object>|null|undefined} checks
   * @returns {Array<Object>}
   */
  function filterAndSortNonPassChecks(checks) {
    if (!Array.isArray(checks)) return [];
    const nonPass = checks.filter((c) => c && c.status !== 'pass');
    const getPriority = (status) => {
      if (status === 'fail') return 1;
      if (status === 'warning') return 2;
      return 3;
    };
    return nonPass.slice().sort((a, b) => {
      const prioA = getPriority(a.status);
      const prioB = getPriority(b.status);
      if (prioA !== prioB) return prioA - prioB;
      return 0;
    });
  }

  /**
   * Check whether setup config has changed since the last preflight check.
   *
   * @param {Object|null|undefined} lastPayload
   * @param {Object|null|undefined} currentPayload
   * @returns {boolean}
   */
  function isConfigStale(lastPayload, currentPayload) {
    if (!lastPayload || !currentPayload) return false;
    try {
      return JSON.stringify(lastPayload) !== JSON.stringify(currentPayload);
    } catch (_) {
      return false;
    }
  }

  /**
   * Pure state resolver for the pre-launch readiness summary.
   *
   * States:
   * - never_run -> '未確認' (non-pass styling)
   * - running -> '確認中...' (non-pass styling)
   * - result present:
   *     - verdict 'pass' (when not stale) -> '準備OK' (OK / green styling)
   *     - verdict 'warning' -> '注意 (一部未確認/警告)' (warning styling)
   *     - verdict 'fail' -> '失敗' (fail styling)
   *     - verdict unknown/other -> '不明' (non-pass styling)
   * - stale (config changed after check) -> '設定変更あり (未確認)' (stale, non-pass styling)
   * - unavailable (request failed / endpoint error) -> '利用不可' (non-pass styling)
   *
   * Hard correctness invariant:
   * ONLY when status === 'completed' AND verdict === 'pass' AND !isStale
   * does isPass become true and badgeClass become 'setup-verdict-pass'.
   * In all other states, isPass MUST be false and badgeClass MUST NOT be 'setup-verdict-pass'.
   *
   * @param {Object} options
   * @param {string} [options.status='never_run']
   * @param {string} [options.verdict='']
   * @param {Array} [options.checks=[]]
   * @param {boolean} [options.isStale=false]
   * @param {string} [options.errorMessage='']
   * @returns {Object} Pre-launch summary state descriptor
   */
  function computePrelaunchSummaryState(options = {}) {
    const status = options.status || 'never_run';
    const verdict = options.verdict || '';
    const checks = Array.isArray(options.checks) ? options.checks : [];
    const isStale = Boolean(options.isStale);
    const errorMessage = options.errorMessage || '';

    const nonPassChecks = filterAndSortNonPassChecks(checks);

    if (status === 'never_run') {
      return {
        state: 'never_run',
        isPass: false,
        isStale: false,
        badgeLabel: '未確認',
        badgeClass: 'setup-status-not-checked',
        message: 'スキャン準備状態は未確認です。スキャン前に準備チェックを実行してください。',
        buttonLabel: '⚡ 準備チェック実行',
        nonPassChecks: [],
      };
    }

    if (status === 'running') {
      return {
        state: 'running',
        isPass: false,
        isStale: false,
        badgeLabel: '確認中...',
        badgeClass: 'setup-status-unknown ui-status loading',
        message: 'スキャン準備状態を確認しています...',
        buttonLabel: '確認中...',
        nonPassChecks: nonPassChecks,
      };
    }

    if (status === 'unavailable') {
      const errNote = errorMessage ? ` (${errorMessage})` : ' (利用不可)';
      return {
        state: 'unavailable',
        isPass: false,
        isStale: false,
        badgeLabel: '利用不可',
        badgeClass: 'setup-status-fail',
        message: `スキャン準備チェックを取得できませんでした${errNote}`,
        buttonLabel: '⚡ 再試行',
        nonPassChecks: [],
      };
    }

    if (status !== 'completed') {
      return {
        state: 'unknown',
        isPass: false,
        isStale: false,
        badgeLabel: '不明',
        badgeClass: 'setup-verdict-unknown',
        message: 'スキャン準備チェック結果が不明です。',
        buttonLabel: '⚡ 再チェック',
        nonPassChecks: nonPassChecks,
      };
    }

    // status === 'completed'
    if (isStale) {
      return {
        state: 'stale',
        isPass: false,
        isStale: true,
        badgeLabel: '設定変更あり (未確認)',
        badgeClass: 'setup-status-warning',
        message: '前回の準備チェック後に設定が変更されました。最新設定で再チェックしてください。',
        buttonLabel: '⚡ 最新設定で再チェック',
        nonPassChecks: nonPassChecks,
      };
    }

    if (verdict === 'pass') {
      return {
        state: 'pass',
        isPass: true,
        isStale: false,
        badgeLabel: '準備OK',
        badgeClass: 'setup-verdict-pass',
        message: 'すべてのスキャン準備チェックを通過しました。',
        buttonLabel: '⚡ 再チェック',
        nonPassChecks: [],
      };
    }

    if (verdict === 'warning') {
      return {
        state: 'warning',
        isPass: false,
        isStale: false,
        badgeLabel: '注意 (一部未確認/警告)',
        badgeClass: 'setup-verdict-warning',
        message: '一部のチェックに警告または未確認項目があります。スキャン開始前に内容を確認してください。',
        buttonLabel: '⚡ 再チェック',
        nonPassChecks: nonPassChecks,
      };
    }

    if (verdict === 'fail') {
      return {
        state: 'fail',
        isPass: false,
        isStale: false,
        badgeLabel: '失敗',
        badgeClass: 'setup-verdict-fail',
        message: 'スキャン準備チェックで失敗が検出されました。設定や依存関係の解消を推奨します。',
        buttonLabel: '⚡ 再チェック',
        nonPassChecks: nonPassChecks,
      };
    }

    return {
      state: 'unknown',
      isPass: false,
      isStale: false,
      badgeLabel: '不明',
      badgeClass: 'setup-verdict-unknown',
      message: 'スキャン準備チェック結果が不明です。',
      buttonLabel: '⚡ 再チェック',
      nonPassChecks: nonPassChecks,
    };
  }

  const TAB_DEFINITIONS = [
    { id: 'crawl', label: 'クロール・スコープ' },
    { id: 'checks', label: '検査項目・ペイロード' },
    { id: 'auth', label: '認証・ネットワーク' },
    { id: 'ai', label: 'AI・自律探索' },
    { id: 'advanced', label: '高度な設定・フロー' },
  ];

  const FIELD_TAB_MAP = {
    // Tab 1: crawl
    'depth': 'crawl',
    'timeout': 'crawl',
    'max_forms': 'crawl',
    'request_delay': 'crawl',
    'navigation_retries': 'crawl',
    'target_urls': 'crawl',
    'access_urls': 'crawl',
    'exclude_urls': 'crawl',
    'exclude_fields': 'crawl',
    'manual_crawl_file': 'crawl',
    'proxy_export_file': 'crawl',
    'har_path': 'crawl',
    'api_spec_path': 'crawl',
    'toggles.enable_sitemap_crawl': 'crawl',
    'toggles.spa_crawl': 'crawl',
    'toggles.auto_spa_crawl': 'crawl',
    'toggles.sasori_crawl': 'crawl',
    'toggles.sasori_required': 'crawl',
    'toggles.interactive_crawl_review': 'crawl',
    'toggles.passive_observation': 'crawl',

    // Tab 2: checks
    'checks': 'checks',
    'max_payloads': 'checks',
    'payloads_file': 'checks',
    'toggles.fast_mode': 'checks',
    'state_profile': 'checks',
    'toggles.allow_state_changing_probes': 'checks',
    'toggles.community_payloads': 'checks',
    'toggles.component_intel': 'checks',
    'toggles.tls_scan': 'checks',
    'toggles.ctf_mode': 'checks',
    'ctf_flag_pattern': 'checks',
    'toggles.adaptive_payloads': 'checks',
    'toggles.payload_evolution': 'checks',
    'toggles.payload_mutation': 'checks',
    'learning_file': 'checks',

    // Tab 3: auth
    'auth_user': 'auth',
    'auth_pass': 'auth',
    'login_url': 'auth',
    'login_user_field': 'auth',
    'login_pass_field': 'auth',
    'login_success_indicator': 'auth',
    'cookies': 'auth',
    'low_priv_cookies': 'auth',
    'bearer': 'auth',
    'headers': 'auth',
    'accounts': 'auth',
    'toggles.auto_register': 'auth',
    'auto_register_count': 'auth',
    'toggles.skip_registration': 'auth',
    'toggles.relogin_on_expiry': 'auth',
    'logged_in_marker': 'auth',
    'toggles.token_lifecycle_manager': 'auth',
    'storage_state': 'auth',
    'mfa_type': 'auth',
    'mfa_field': 'auth',
    'mfa_selector': 'auth',
    'mfa_email_account': 'auth',
    'mfa_email_address': 'auth',
    'mfa_email_imap_host': 'auth',
    'mfa_email_imap_port': 'auth',
    'mfa_email_imap_user': 'auth',
    'mfa_email_imap_password': 'auth',
    'mfa_email_imap_ssl': 'auth',
    'mfa_totp_uri': 'auth',
    'mfa_totp_secret': 'auth',
    'mfa_totp_qr': 'auth',
    'mfa_totp_digits': 'auth',
    'mfa_totp_period': 'auth',
    'mfa_totp_algorithm': 'auth',
    'proxy': 'auth',
    'tls_client_cert': 'auth',
    'tls_client_key': 'auth',
    'tls_client_pfx': 'auth',
    'tls_client_cert_password': 'auth',
    'tls_ca_cert': 'auth',
    'tls_verify': 'auth',
    'toggles.tls_verify': 'auth',
    'header_scope_enforce': 'auth',
    'popup_header_intercept': 'auth',
    'allowed_hours': 'auth',
    'forbidden_hours': 'auth',

    // Tab 4: ai
    'llm': 'ai',
    'ollama_model': 'ai',
    'openai_model': 'ai',
    'gemini_model': 'ai',
    'claude_model': 'ai',
    'openai_base_url': 'ai',
    'role_models': 'ai',
    'llm_timeout_seconds': 'ai',
    'llm_stream_timeout_seconds': 'ai',
    'llm_max_retries': 'ai',
    'llm_send_policy': 'ai',
    'allow_external_llm': 'ai',
    'allowed_llm_endpoints': 'ai',
    'toggles.use_planner': 'ai',
    'toggles.interactive_plan': 'ai',
    'toggles.enable_ai_analysis': 'ai',
    'toggles.enable_waf_detection': 'ai',
    'toggles.enable_payload_learning': 'ai',
    'toggles.enable_llm_web_browsing': 'ai',
    'toggles.agent_jit_context': 'ai',
    'toggles.agent_experience_memory': 'ai',
    'toggles.agent_grounding_tools': 'ai',
    'toggles.exploration_only_profile': 'ai',
    'agent_vision': 'ai',
    'agent_runtime_profile': 'ai',
    'execution_profile': 'ai',
    'agent_model': 'ai',
    'agent_ollama_url': 'ai',
    'agent_max_steps': 'ai',
    'hybrid_llm': 'ai',
    'hybrid_model': 'ai',
    'hybrid_ollama_url': 'ai',
    'hybrid_max_steps': 'ai',
    'ollama_url': 'ai',

    // Tab 5: advanced
    'flows': 'advanced',
    'concurrency': 'advanced',
    'toggles.headless': 'advanced',
    'toggles.open_report': 'advanced',
    'report_lang': 'advanced',
    'output_dir': 'advanced',
    'toggles.checkpoint': 'advanced',
    'toggles.sarif': 'advanced',
    'test_value_profile': 'advanced',
    'test_value': 'advanced',
  };

  const ADVANCED_FIELDS = new Set([
    // Crawl tab advanced
    'request_delay', 'navigation_retries', 'target_urls', 'access_urls',
    'exclude_urls', 'exclude_fields', 'manual_crawl_file', 'proxy_export_file',
    'har_path', 'api_spec_path',
    'toggles.enable_sitemap_crawl', 'toggles.spa_crawl',
    'toggles.auto_spa_crawl', 'toggles.sasori_crawl', 'toggles.sasori_required',
    'toggles.interactive_crawl_review',
    'toggles.passive_observation',

    // Checks tab advanced
    'state_profile', 'allow_state_changing_probes', 'toggles.allow_state_changing_probes',
    'community_payloads', 'toggles.community_payloads',
    'component_intel', 'toggles.component_intel',
    'tls_scan', 'toggles.tls_scan',
    'ctf_mode', 'toggles.ctf_mode', 'ctf_flag_pattern', 'payloads_file',

    // Auth tab advanced
    'login_user_field', 'login_pass_field', 'login_success_indicator',
    'low_priv_cookies', 'headers', 'accounts',
    'toggles.auto_register', 'auto_register_count', 'toggles.skip_registration',
    'mfa_type', 'mfa_field', 'mfa_selector', 'mfa_email_account',
    'mfa_email_address', 'mfa_email_imap_host', 'mfa_email_imap_port',
    'mfa_email_imap_user', 'mfa_email_imap_password', 'mfa_email_imap_ssl',
    'mfa_totp_uri', 'mfa_totp_secret', 'mfa_totp_qr', 'mfa_totp_digits',
    'mfa_totp_period', 'mfa_totp_algorithm',
    'proxy', 'tls_client_cert', 'tls_client_key', 'tls_client_pfx',
    'tls_client_cert_password', 'tls_ca_cert', 'tls_verify', 'toggles.tls_verify',
    'header_scope_enforce', 'popup_header_intercept',
    'allowed_hours', 'forbidden_hours',

    // AI tab advanced
    'role_models', 'openai_base_url', 'llm_timeout_seconds', 'llm_stream_timeout_seconds',
    'llm_max_retries', 'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints',
    'toggles.use_planner', 'toggles.interactive_plan',
    'toggles.enable_ai_analysis', 'toggles.enable_waf_detection',
    'toggles.enable_payload_learning', 'toggles.enable_llm_web_browsing',
    'toggles.agent_jit_context', 'toggles.agent_experience_memory', 'toggles.agent_grounding_tools', 'toggles.exploration_only_profile',
    'agent_ollama_url', 'agent_max_steps', 'hybrid_ollama_url', 'hybrid_max_steps',

    // Advanced tab advanced
    'concurrency', 'output_dir', 'flows', 'test_value_profile', 'test_value',

    'toggles.adaptive_payloads', 'toggles.payload_evolution', 'toggles.payload_mutation', 'learning_file',
    'toggles.relogin_on_expiry', 'logged_in_marker', 'toggles.token_lifecycle_manager', 'storage_state',
    'ollama_url', 'toggles.checkpoint', 'toggles.sarif',
  ]);

  const KEY_TO_ID_MAP = {
    'url': 'cfgInputUrl',
    'depth': 'cfgDepth',
    'timeout': 'cfgTimeoutInput',
    'report_lang': 'cfgReportLang',
    'llm_timeout_seconds': 'cfgLlmTimeoutInput',
    'llm_stream_timeout_seconds': 'cfgLlmStreamTimeoutInput',
    'max_forms': 'cfgMaxForms',
    'concurrency': 'cfgConcurrency',
    'proxy': 'cfgProxy',
    'tls_client_cert': 'cfgTlsClientCert',
    'tls_client_key': 'cfgTlsClientKey',
    'tls_client_pfx': 'cfgTlsClientPfx',
    'tls_client_cert_password': 'cfgTlsClientCertPassword',
    'tls_ca_cert': 'cfgTlsCaCert',
    'tls_verify': 'cfgTlsVerify',
    'header_scope_enforce': 'cfgHeaderScopeEnforce',
    'popup_header_intercept': 'cfgPopupHeaderIntercept',
    'llm': 'cfgLlm',
    'llm_connection': 'cfgLlmConnection',
    'ollama_model': 'cfgOllamaModel',
    'openai_model': 'cfgOpenaiModel',
    'gemini_model': 'cfgGeminiModel',
    'claude_model': 'cfgClaudeModel',
    'openai_base_url': 'cfgLlmBaseUrl',
    'llm_max_retries': 'cfgLlmMaxRetries',
    'llm_send_policy': 'cfgLlmSendPolicy',
    'allow_external_llm': 'cfgAllowExternalLlm',
    'allowed_llm_endpoints': 'cfgAllowedLlmEndpoints',
    'auth_user': 'cfgAuthUser',
    'auth_pass': 'cfgAuthPass',
    'login_url': 'cfgLoginUrl',
    'login_user_field': 'cfgLoginUserField',
    'login_pass_field': 'cfgLoginPassField',
    'login_success_indicator': 'cfgLoginSuccess',
    'mfa_type': 'cfgMfaType',
    'mfa_field': 'cfgMfaField',
    'mfa_selector': 'cfgMfaSelector',
    'mfa_email_account': 'cfgMfaEmailAccount',
    'mfa_email_address': 'cfgMfaEmailAddress',
    'mfa_email_imap_host': 'cfgMfaEmailImapHost',
    'mfa_email_imap_port': 'cfgMfaEmailImapPort',
    'mfa_email_imap_user': 'cfgMfaEmailImapUser',
    'mfa_email_imap_password': 'cfgMfaEmailImapPassword',
    'mfa_email_imap_ssl': 'cfgMfaEmailImapSsl',
    'mfa_totp_uri': 'cfgMfaTotpUri',
    'mfa_totp_secret': 'cfgMfaTotpSecret',
    'mfa_totp_qr': 'cfgMfaTotpQr',
    'mfa_totp_digits': 'cfgMfaTotpDigits',
    'mfa_totp_period': 'cfgMfaTotpPeriod',
    'mfa_totp_algorithm': 'cfgMfaTotpAlgorithm',
    'cookies': 'cfgCookies',
    'low_priv_cookies': 'cfgLowPrivCookies',
    'max_payloads': 'cfgMaxPayloads',
    'request_delay': 'cfgDelay',
    'navigation_retries': 'cfgNavigationRetries',
    'output_dir': 'cfgOutputDir',
    'payloads_file': 'cfgPayloadsFile',
    'manual_crawl_file': 'cfgManualCrawlFile',
    'proxy_export_file': 'cfgProxyExportFile',
    'har_path': 'cfgHarPath',
    'api_spec_path': 'cfgApiSpecPath',
    'auto_register_count': 'cfgAutoRegisterCount',
    'exclude_fields': 'cfgExcludeFields',
    'exclude_urls': 'cfgExcludeUrls',
    'target_urls': 'cfgTargetUrls',
    'access_urls': 'cfgAccessUrls',
    'bearer': 'cfgBearer',
    'headers': 'cfgHeaders',
    'allowed_hours': 'cfgAllowedHours',
    'forbidden_hours': 'cfgForbiddenHours',
    'state_profile': 'cfgStateProfile',
    'ctf_flag_pattern': 'cfgCtfFlagPattern',
    'agent_vision': 'agentVision',
    'agent_runtime_profile': 'agentRuntimeProfile',
    'execution_profile': 'agentExecutionProfile',
    'agent_model': 'agentModel',
    'agent_ollama_url': 'agentOllamaUrl',
    'agent_max_steps': 'agentMaxSteps',
    'hybrid_llm': 'hybridLlm',
    'hybrid_model': 'hybridModel',
    'hybrid_max_steps': 'hybridMaxSteps',
    'hybrid_ollama_url': 'hybridOllamaUrl',
    'ollama_url': 'cfgOllamaUrl',
    'logged_in_marker': 'cfgLoggedInMarker',
    'learning_file': 'cfgLearningFile',
    'storage_state': 'cfgStorageState',
    'test_value_profile': 'cfgTestValueProfile',
    'test_value': 'cfgTestValueOverrides',
  };

  const UPLOAD_FIELD_ACCEPTS = {
    manual_crawl_file: '.json',
    proxy_export_file: '.json,.har,.xml',
    har_path: '.har,.json',
    api_spec_path: '.json,.yaml,.yml',
    payloads_file: '.txt,.json,.yaml,.yml',
    tls_client_cert: '.crt,.pem,.cer',
    tls_client_key: '.key,.pem',
    tls_client_pfx: '.pfx,.p12',
    tls_ca_cert: '.crt,.pem,.cer',
    storage_state: '.json',
  };

  function formatByteSize(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '0 B';
    if (n < 1024) return `${Math.round(n)} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function redactSetupText(raw) {
    const text = String(raw == null ? '' : raw);
    if (global.VulixSummaryReader && typeof global.VulixSummaryReader.redactErrorText === 'function') {
      return global.VulixSummaryReader.redactErrorText(text);
    }
    return text;
  }

  function describeTransferError(res, fallback) {
    const serverMsg = res && res.data && typeof res.data === 'object' && typeof res.data.error === 'string'
      ? res.data.error.trim()
      : '';
    if (serverMsg) return redactSetupText(serverMsg);
    const kind = res && typeof res.kind === 'string' ? res.kind : '';
    const code = res && typeof res.status === 'number' ? res.status : 0;
    if (kind === 'unauthorized' || code === 401) return '認証が必要です。再ログインしてから再試行してください。';
    if (code === 403) return 'アクセスが拒否されました（権限または送信元の検証エラー）。';
    if (code === 413) return 'ファイルが大きすぎます（最大 8MB）。';
    if (code === 507) return 'アップロード容量の上限に達しました。';
    if (code === 400) return 'ファイル形式または拡張子が受け付けられませんでした。';
    if (code >= 500) return 'サーバー側で処理に失敗しました。';
    if (kind === 'network_error') return '通信エラーが発生しました。接続を確認してください。';
    if (res && res.errorMessage) return redactSetupText(res.errorMessage);
    return fallback;
  }

  const FIELD_CONTEXT_HELP_MAP = {
    'toggles.exploration_only_profile': 'setup.exploration_only_profile',
    'toggles.passive_observation': 'setup.passive_observation',
  };

  const FIELD_HELP_TOPIC_MAP = {
    'depth': 'crawl_depth_concurrency',
    'crawl_depth': 'crawl_depth_concurrency',
    'concurrency': 'crawl_depth_concurrency',
    'target_urls': 'scope_target_vs_access',
    'access_urls': 'scope_target_vs_access',
    'auth_user': 'auth_login_verification',
    'auth_pass': 'auth_login_verification',
    'login_user_field': 'auth_login_verification',
    'login_pass_field': 'auth_login_verification',
    'mfa_totp_secret': 'mfa_totp_mcp',
    'mfa_type': 'mfa_totp_mcp',
    'mfa_field': 'mfa_totp_mcp',
    'header_scope_enforce': 'credential_redaction',
    'headers': 'credential_redaction',
  };

  /**
   * Helper: Parse multi-line "Name: Value" headers.
   */
  function parseHeaderText(text) {
    const out = {};
    (text || '').split('\n').forEach((line) => {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const k = line.slice(0, idx).trim();
        const v = line.slice(idx + 1).trim();
        if (k) out[k] = v;
      }
    });
    return out;
  }

  /**
   * Helper: Collect auth headers matching legacy authHeaderFields.
   */
  function buildAuthHeaderFields(getVal) {
    const bearer = getVal('cfgBearer').trim();
    const headers = parseHeaderText(getVal('cfgHeaders'));
    const out = {};
    if (bearer) out.bearer = bearer;
    if (Object.keys(headers).length) out.headers = headers;
    return out;
  }

  /**
   * Helper: LLM 再試行回数。空欄は送らない（serve が設定ファイルの値を使う）。0 は有効値として送る。
   */
  function buildLlmRetryField(getVal) {
    const raw = getVal('cfgLlmMaxRetries').trim();
    if (raw === '') return {};
    const n = parseInt(raw, 10);
    return Number.isNaN(n) ? {} : { llm_max_retries: n };
  }

  // 通常 / Hybrid の engine へそのまま渡る項目。欄が無いスイッチは送らない（engine の既定のまま）。
  const ENGINE_SWITCHES = [
    'adaptive_payloads', 'payload_evolution', 'payload_mutation', 'token_lifecycle_manager',
    'checkpoint', 'relogin_on_expiry', 'sarif',
  ];

  function buildEngineFields(getVal, hasField, toggles) {
    const out = {};
    ENGINE_SWITCHES.forEach((name) => {
      if (name in toggles) out[name] = Boolean(toggles[name]);
    });
    const texts = {
      ollama_url: 'cfgOllamaUrl',
      logged_in_marker: 'cfgLoggedInMarker',
      learning_file: 'cfgLearningFile',
      har_path: 'cfgHarPath',
      api_spec_path: 'cfgApiSpecPath',
    };
    Object.entries(texts).forEach(([key, id]) => {
      const value = getVal(id).trim();
      // Ollama URL の欄を空にした場合は空のまま送る（サーバーは内蔵の既定にする）。
      if (value || (key === 'ollama_url' && hasField(id))) out[key] = value;
    });
    return out;
  }

  /**
   * Helper: Collect time window fields matching legacy timeWindowFields.
   */
  function buildTimeWindowFields(getVal) {
    const toList = (val) => (val || '').split('\n').map((s) => s.trim()).filter(Boolean);
    const out = {};
    const a = toList(getVal('cfgAllowedHours'));
    if (a.length) out.allowed_hours = a;
    const f = toList(getVal('cfgForbiddenHours'));
    if (f.length) out.forbidden_hours = f;
    return out;
  }

  /**
   * Helper: Collect native TOTP fields matching legacy mfaTotpFields.
   */
  function buildMfaTotpFields(getVal) {
    return {
      mfa_selector: getVal('cfgMfaSelector').trim(),
      mfa_totp_uri: getVal('cfgMfaTotpUri').trim(),
      mfa_totp_secret: getVal('cfgMfaTotpSecret').trim(),
      mfa_totp_qr: getVal('cfgMfaTotpQr').trim(),
      mfa_totp_digits: getVal('cfgMfaTotpDigits').trim(),
      mfa_totp_period: getVal('cfgMfaTotpPeriod').trim(),
      mfa_totp_algorithm: getVal('cfgMfaTotpAlgorithm').trim(),
    };
  }

  /**
   * Helper: Collect MFA IMAP fields matching legacy mfaImapFields.
   */
  function buildMfaImapFields(getVal) {
    return {
      mfa_email_address: getVal('cfgMfaEmailAddress').trim(),
      mfa_email_imap_host: getVal('cfgMfaEmailImapHost').trim(),
      mfa_email_imap_port: getVal('cfgMfaEmailImapPort').trim(),
      mfa_email_imap_user: getVal('cfgMfaEmailImapUser').trim(),
      mfa_email_imap_ssl: getVal('cfgMfaEmailImapSsl').trim(),
    };
  }

  /**
   * Helper: Collect MFA IMAP password matching legacy mfaImapPassword.
   */
  function buildMfaImapPassword(getVal) {
    const v = getVal('cfgMfaEmailImapPassword').trim();
    return v ? { mfa_email_imap_password: v } : {};
  }

  function getAccounts(docOrOptions, env = {}) {
    let doc = docOrOptions;
    if (docOrOptions && docOrOptions.document) {
      doc = docOrOptions.document;
      env = docOrOptions.env || docOrOptions || env;
    }
    if (!doc && typeof document !== 'undefined') doc = document;
    if (env && Array.isArray(env.accounts)) return env.accounts;
    if (doc) {
      const list = typeof doc.querySelector === 'function' ? doc.querySelector('#accountsList') : (typeof doc.getElementById === 'function' ? doc.getElementById('accountsList') : null);
      if (list && list.children && list.children.length) {
        const rows = Array.from(list.children).filter((ch) => {
          if (!ch) return false;
          const cls = ch.className || '';
          return cls.includes('setup-account-row') || (typeof ch.querySelector === 'function' && ch.querySelector('.acc-user'));
        });
        if (rows.length) {
          return rows.map((div) => ({
            username: (div.querySelector('.acc-user')?.value || '').trim(),
            password: div.querySelector('.acc-pass')?.value || '',
            role: div.querySelector('.acc-role')?.value || 'user',
          })).filter((a) => a.username);
        }
      }
      if (typeof doc.querySelectorAll === 'function') {
        const items = doc.querySelectorAll('#accountsList > div, #accountsList .setup-account-row');
        if (items.length) {
          return Array.from(items).map((div) => ({
            username: (div.querySelector('.acc-user')?.value || '').trim(),
            password: div.querySelector('.acc-pass')?.value || '',
            role: div.querySelector('.acc-role')?.value || 'user',
          })).filter((a) => a.username);
        }
      }
    }
    return [];
  }

  function getFlows(docOrOptions, env = {}) {
    let doc = docOrOptions;
    if (docOrOptions && docOrOptions.document) {
      doc = docOrOptions.document;
      env = docOrOptions.env || docOrOptions || env;
    }
    if (!doc && typeof document !== 'undefined') doc = document;
    if (env && Array.isArray(env.flows)) return env.flows;
    if (doc) {
      const list = typeof doc.querySelector === 'function' ? doc.querySelector('#cfgFlowsList') : (typeof doc.getElementById === 'function' ? doc.getElementById('cfgFlowsList') : null);
      let flowItems = [];
      if (list && list.children && list.children.length) {
        flowItems = Array.from(list.children).filter((ch) => {
          if (!ch) return false;
          const cls = ch.className || '';
          return cls.includes('flow-item') || (typeof ch.querySelector === 'function' && ch.querySelector('.flow-name'));
        });
      }
      if (!flowItems.length && typeof doc.querySelectorAll === 'function') {
        flowItems = Array.from(doc.querySelectorAll('#cfgFlowsList .flow-item, .flow-item'));
      }
      if (flowItems.length > 0) {
        const flows = [];
        flowItems.forEach((item) => {
          const nameInput = item.querySelector('.flow-name');
          const stepsList = item.querySelector('.flow-steps-list') || item;
          if (nameInput && stepsList) {
            const steps = [];
            let stepRows = [];
            if (stepsList.children && stepsList.children.length) {
              stepRows = Array.from(stepsList.children).filter((ch) => (ch.className || '').includes('flow-step-row'));
            }
            if (!stepRows.length && typeof stepsList.querySelectorAll === 'function') {
              stepRows = Array.from(stepsList.querySelectorAll('.flow-step-row'));
            }
            stepRows.forEach((row) => {
              const actionSelect = row.querySelector('.flow-step-action');
              const targetInput = row.querySelector('.flow-step-target');
              const valueInput = row.querySelector('.flow-step-value');
              if (actionSelect) {
                const action = actionSelect.value;
                const step = { action };
                const target = targetInput ? (targetInput.value || '').trim() : '';
                const val = valueInput ? (valueInput.value || '').trim() : '';
                if (target) {
                  step.target = target;
                  if (action === 'navigate') {
                    step.url = target;
                  } else if (action === 'fill' || action === 'click' || action === 'submit') {
                    step.selector = target;
                    if (action === 'fill') step.field = target;
                  } else if (action === 'wait') {
                    const parsed = parseInt(target, 10);
                    if (!Number.isNaN(parsed)) step.ms = parsed;
                  }
                }
                if (val) {
                  step.value = val;
                  if (action === 'wait') {
                    const parsed = parseInt(val, 10);
                    if (!Number.isNaN(parsed)) step.ms = parsed;
                  }
                }
                steps.push(step);
              }
            });
            if (steps.length > 0) {
              flows.push({ name: (nameInput.value || '').trim(), steps });
            }
          }
        });
        if (flows.length > 0) return flows;
      }
    }
    if (typeof cfgFlows !== 'undefined' && Array.isArray(cfgFlows)) {
      return cfgFlows
        .filter((f) => Array.isArray(f.steps) && f.steps.length)
        .map((f) => ({ name: f.name, steps: f.steps.map((s) => Object.assign({}, s)) }));
    }
    return [];
  }

  /**
   * Pure Scan Payload Builder.
   * Produces byte-for-byte equivalent payloads to the legacy form
   * (submitScanConfig, submitAgentScan, submitHybridScan).
   *
   * @param {'normal'|'agent'|'hybrid'} mode
   * @param {Object} [env]
   * @returns {Object}
   */
  function buildScanPayload(mode, env = {}) {
    const doc = env.document || (typeof document !== 'undefined' ? document : null);
    const getVal = (id) => {
      if (env.values && typeof env.values[id] !== 'undefined') {
        const v = env.values[id];
        return v == null ? '' : String(v);
      }
      if (doc && typeof doc.getElementById === 'function') {
        const el = doc.getElementById(id);
        if (el) return el.value != null ? String(el.value) : '';
      }
      return '';
    };

    const hasField = (id) => Boolean((env.values && typeof env.values[id] !== 'undefined')
      || (doc && typeof doc.getElementById === 'function' && doc.getElementById(id)));

    const getBool = (id) => {
      if (env.values && typeof env.values[id] !== 'undefined') {
        return Boolean(env.values[id]);
      }
      if (doc && typeof doc.getElementById === 'function') {
        const el = doc.getElementById(id);
        if (el && typeof el.checked === 'boolean') return el.checked;
      }
      return false;
    };

    const parseIntOrDefault = (raw, fallback) => {
      if (raw === '' || raw === null || raw === undefined) return fallback;
      const parsed = parseInt(raw, 10);
      return Number.isNaN(parsed) ? fallback : parsed;
    };

    const getToggles = () => {
      if (env.toggles && typeof env.toggles === 'object') return env.toggles;
      if (typeof cfgToggles !== 'undefined') return cfgToggles;
      // Derive from checkboxes in doc
      const toggles = {};
      if (doc && typeof doc.querySelectorAll === 'function') {
        const cbs = doc.querySelectorAll('input[type="checkbox"][data-toggle]');
        cbs.forEach((cb) => {
          toggles[cb.dataset.toggle] = cb.checked;
        });
      }
      return toggles;
    };

    const getChecks = (forMode) => {
      if (Array.isArray(env.checks)) return [...env.checks];
      if (env.values && Array.isArray(env.values.checks)) return [...env.values.checks];
      if (doc && typeof doc.querySelectorAll === 'function') {
        if (forMode === 'agent') {
          const cbs = doc.querySelectorAll('#agentChecks input[type=checkbox]:checked, .setup-agent-check:checked');
          if (cbs.length) return Array.from(cbs).map((cb) => cb.value);
        }
        const checked = doc.querySelectorAll('#setupChecks input[type=checkbox][data-check]:checked, .cfg-check-item.checked, input[type=checkbox][data-check]:checked');
        if (checked.length) {
          return Array.from(checked).map((el) => el.dataset.check || el.value);
        }
      }
      return [];
    };

    const getAccountsLocal = () => getAccounts(doc, env);
    const getFlowsLocal = () => getFlows(doc, env);

    const getRoleModels = () => {
      if (env.role_models && typeof env.role_models === 'object') return env.role_models;
      const fields = {
        planner: 'cfgPlannerModel',
        payload: 'cfgPayloadModel',
        adaptive: 'cfgAdaptiveModel',
        triage: 'cfgTriageModel',
        report: 'cfgReportModel',
      };
      const models = {};
      for (const [role, id] of Object.entries(fields)) {
        const val = getVal(id).trim();
        if (val) models[role] = val;
      }
      return models;
    };

    const buildTestValueFields = () => {
      const out = {};
      const profEl = doc && typeof doc.getElementById === 'function' ? doc.getElementById('cfgTestValueProfile') : null;
      const ovEl = doc && typeof doc.getElementById === 'function' ? doc.getElementById('cfgTestValueOverrides') : null;
      if (profEl?.dataset?.resumeFrozen === 'true' || ovEl?.dataset?.resumeFrozen === 'true') {
        return out;
      }
      const profile = getVal('cfgTestValueProfile').trim();
      if (profile) out.test_value_profile = profile;
      const rawOv = env.values && typeof env.values.cfgTestValueOverrides !== 'undefined'
        ? env.values.cfgTestValueOverrides
        : getVal('cfgTestValueOverrides');
      const overrides = Array.isArray(rawOv)
        ? rawOv.map((s) => String(s || '').trim()).filter(Boolean)
        : String(rawOv || '').split('\n').map((s) => s.trim()).filter(Boolean);
      if (overrides.length) out.test_value = overrides;
      return out;
    };

    const url = getVal('cfgInputUrl').trim();
    const applyLlmConnectionChoice = (payload) => {
      if (doc?.getElementById('cfgLlmConnection')?.dataset?.loadFailed === 'true') return payload;
      const choice = getVal('cfgLlmConnection').trim();
      if (!choice || choice === 'legacy') return payload;
      if (choice !== 'saved') payload.llm_connection = choice;
      // Untouched provider/model/policy controls must not override saved roles or a selected connection.
      ['llm', 'hybrid_llm', 'ollama_model', 'openai_model', 'gemini_model', 'claude_model', 'agent_model', 'hybrid_model',
        'openai_base_url', 'ollama_url', 'agent_ollama_url', 'hybrid_ollama_url', 'role_models',
        'llm_send_policy', 'allow_external_llm', 'allowed_llm_endpoints'].forEach((key) => delete payload[key]);
      if (choice === 'saved' && doc?.getElementById('cfgLlmConnection')?.dataset?.hasAssignments === 'false') {
        payload.llm = 'none';
        if (mode === 'hybrid') payload.hybrid_llm = 'none';
      }
      return payload;
    };

    if (mode === 'agent') {
      const agentChecks = getChecks('agent');
      const toggles = getToggles();
      return applyLlmConnectionChoice({
        url: url,
        agent_mode: true,
        report_lang: getVal('cfgReportLang') || 'ja',
        llm: getVal('agentLlm') || getVal('cfgLlm') || 'ollama',
        agent_model: getVal('agentModel').trim(),
        agent_vision: getVal('agentVision'),
        agent_runtime_profile: getVal('agentRuntimeProfile') || 'standard',
        execution_profile: getVal('agentExecutionProfile') || 'agent',
        agent_max_steps: parseIntOrDefault(getVal('agentMaxSteps'), 50),
        agent_ollama_url: getVal('agentOllamaUrl').trim() || 'http://localhost:11434',
        llm_timeout_seconds: parseFloat(getVal('agentLlmTimeout') || getVal('cfgLlmTimeoutInput')) || 30,
        openai_base_url: ((getVal('agentLlm') || getVal('cfgLlm')) === 'openai_compatible' ? getVal('cfgLlmBaseUrl').trim() : ''),
        llm_send_policy: getVal('cfgLlmSendPolicy') || 'local_only',
        allow_external_llm: getBool('cfgAllowExternalLlm'),
        allowed_llm_endpoints: getVal('cfgAllowedLlmEndpoints')
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        proxy: getVal('cfgProxy').trim(),
        checks: agentChecks,
        login_url: (getVal('agentLoginUrl') || getVal('cfgLoginUrl')).trim(),
        auth_user: (getVal('agentAuthUser') || getVal('cfgAuthUser')).trim(),
        auth_pass: getVal('agentAuthPass') || getVal('cfgAuthPass'),
        ...buildAuthHeaderFields(getVal),
        ...buildTimeWindowFields(getVal),
        agent_jit_context: Boolean(toggles.agent_jit_context),
        agent_experience_memory: Boolean(toggles.agent_experience_memory),
        agent_grounding_tools: toggles.agent_grounding_tools !== false,
        exploration_only_profile: Boolean(toggles.exploration_only_profile),
        storage_state: getVal('cfgStorageState').trim(),
        headless: true,
        open_report: true,
        ...buildTestValueFields(),
      });
    }

    if (mode === 'hybrid') {
      const selectedChecks = getChecks('hybrid');
      const checks = selectedChecks;
      const toggles = getToggles();
      return applyLlmConnectionChoice({
        url: url,
        hybrid_mode: true,
        hybrid_llm: getVal('hybridLlm') || 'claude',
        agent_vision: getVal('agentVision'),
        agent_runtime_profile: getVal('agentRuntimeProfile') || 'standard',
        hybrid_model: getVal('hybridModel').trim(),
        hybrid_max_steps: parseIntOrDefault(getVal('hybridMaxSteps'), 30),
        hybrid_ollama_url: getVal('hybridOllamaUrl').trim() || 'http://localhost:11434',
        checks: checks,
        headless: Boolean(toggles.headless),
        depth: parseIntOrDefault(getVal('cfgDepth'), 2),
        timeout: parseIntOrDefault(getVal('cfgTimeoutInput'), 30),
        report_lang: getVal('cfgReportLang') || 'ja',
        llm_timeout_seconds: parseFloat(getVal('cfgLlmTimeoutInput')) || 30,
        llm_stream_timeout_seconds: parseFloat(getVal('cfgLlmStreamTimeoutInput')) || 90,
        concurrency: parseIntOrDefault(getVal('cfgConcurrency'), 1),
        max_forms: parseIntOrDefault(getVal('cfgMaxForms'), 50),
        request_delay: parseFloat(getVal('cfgDelay')) || 0,
        navigation_retries: parseIntOrDefault(getVal('cfgNavigationRetries'), 0),
        ...buildLlmRetryField(getVal),
        skip_registration: Boolean(toggles.skip_registration),
        open_report: Boolean(toggles.open_report),
        use_planner: Boolean(toggles.use_planner),
        interactive_plan: Boolean(toggles.interactive_plan),
        interactive_crawl_review: Boolean(toggles.interactive_crawl_review),
        enable_ai_analysis: Boolean(toggles.enable_ai_analysis),
        enable_waf_detection: Boolean(toggles.enable_waf_detection),
        enable_payload_learning: Boolean(toggles.enable_payload_learning),
        enable_llm_web_browsing: Boolean(toggles.enable_llm_web_browsing),
        ctf_mode: Boolean(toggles.ctf_mode),
        ctf_flag_pattern: getVal('cfgCtfFlagPattern').trim(),
        output_dir: getVal('cfgOutputDir').trim(),
        payloads_file: getVal('cfgPayloadsFile').trim(),
        auth_user: getVal('cfgAuthUser').trim(),
        auth_pass: getVal('cfgAuthPass'),
        login_url: getVal('cfgLoginUrl').trim(),
        login_user_field: getVal('cfgLoginUserField').trim() || 'username',
        login_pass_field: getVal('cfgLoginPassField').trim() || 'password',
        login_success_indicator: getVal('cfgLoginSuccess').trim(),
        accounts: getAccountsLocal(),
        low_priv_cookies: getVal('cfgLowPrivCookies').trim(),
        mfa_type: getVal('cfgMfaType').trim(),
        mfa_field: getVal('cfgMfaField').trim(),
        mfa_email_account: getVal('cfgMfaEmailAccount').trim(),
        ...buildMfaImapFields(getVal),
        ...buildMfaTotpFields(getVal),
        ...buildAuthHeaderFields(getVal),
        ...buildTimeWindowFields(getVal),
        ...buildMfaImapPassword(getVal),
        cookies: getVal('cfgCookies').trim(),
        llm: getVal('cfgLlm') || 'none',
        ollama_model: getVal('cfgOllamaModel').trim() || 'llama3',
        openai_model: getVal('cfgOpenaiModel').trim() || 'gpt-4o-mini',
        gemini_model: getVal('cfgGeminiModel').trim() || 'gemini-2.0-flash',
        claude_model: getVal('cfgClaudeModel').trim() || 'claude-haiku-4-5-20251001',
        openai_base_url: (getVal('cfgLlm') === 'openai_compatible' ? getVal('cfgLlmBaseUrl').trim() : ''),
        llm_send_policy: getVal('cfgLlmSendPolicy') || 'local_only',
        allow_external_llm: getBool('cfgAllowExternalLlm'),
        allowed_llm_endpoints: getVal('cfgAllowedLlmEndpoints')
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
        role_models: getRoleModels(),
        manual_crawl_file: getVal('cfgManualCrawlFile').trim(),
        proxy_export_file: getVal('cfgProxyExportFile').trim(),
        target_urls: getVal('cfgTargetUrls').split('\n').map((s) => s.trim()).filter(Boolean),
        access_urls: getVal('cfgAccessUrls').split('\n').map((s) => s.trim()).filter(Boolean),
        fast_mode: Boolean(toggles.fast_mode),
        enable_community_payloads: Boolean(toggles.community_payloads),
        enable_component_intel: Boolean(toggles.component_intel),
        enable_tls_scan: Boolean(toggles.tls_scan),
        agent_jit_context: Boolean(toggles.agent_jit_context),
        agent_experience_memory: Boolean(toggles.agent_experience_memory),
        agent_grounding_tools: toggles.agent_grounding_tools !== false,
        exploration_only_profile: Boolean(toggles.exploration_only_profile),
        max_payloads: parseIntOrDefault(getVal('cfgMaxPayloads'), 0),
        state_profile: getVal('cfgStateProfile') || 'unrestricted',
        allow_state_changing_probes: Boolean(toggles.allow_state_changing_probes),
        spa_crawl: Boolean(toggles.spa_crawl),
        auto_spa_crawl: Boolean(toggles.auto_spa_crawl),
        sasori_crawl: Boolean(toggles.sasori_crawl),
        sasori_required: Boolean(toggles.sasori_required),
        passive_observation: Boolean(toggles.passive_observation),
        enable_sitemap_crawl: Boolean(toggles.enable_sitemap_crawl),
        proxy: getVal('cfgProxy').trim(),
        tls_client_cert: getVal('cfgTlsClientCert').trim(),
        tls_client_key: getVal('cfgTlsClientKey').trim(),
        tls_client_pfx: getVal('cfgTlsClientPfx').trim(),
        tls_client_cert_password: getVal('cfgTlsClientCertPassword'),
        tls_ca_cert: getVal('cfgTlsCaCert').trim(),
        tls_verify: Boolean(toggles.tls_verify),
        exclude_fields: getVal('cfgExcludeFields') ? getVal('cfgExcludeFields').split(',').map((s) => s.trim()).filter(Boolean) : [],
        exclude_urls: getVal('cfgExcludeUrls') ? getVal('cfgExcludeUrls').split('\n').map((s) => s.trim()).filter(Boolean) : [],
        flows: getFlowsLocal(),
        auto_register: Boolean(toggles.auto_register),
        auto_register_count: parseIntOrDefault(getVal('cfgAutoRegisterCount'), 2),
        header_scope_enforce: Boolean(toggles.header_scope_enforce),
        popup_header_intercept: Boolean(toggles.popup_header_intercept),
        storage_state: getVal('cfgStorageState').trim(),
        ...buildEngineFields(getVal, hasField, toggles),
        ...buildTestValueFields(),
      });
    }

    // Default: normal mode
    const excludeFieldsRaw = getVal('cfgExcludeFields');
    const excludeUrlsRaw = getVal('cfgExcludeUrls');
    const targetUrlsRaw = getVal('cfgTargetUrls');
    const accessUrlsRaw = getVal('cfgAccessUrls');
    const selectedChecks = getChecks('normal');
    const toggles = getToggles();

    const config = {
      url: url,
      depth: parseIntOrDefault(getVal('cfgDepth'), 2),
      timeout: parseIntOrDefault(getVal('cfgTimeoutInput'), 30),
      report_lang: getVal('cfgReportLang') || 'ja',
      llm_timeout_seconds: parseFloat(getVal('cfgLlmTimeoutInput')) || 30,
      llm_stream_timeout_seconds: parseFloat(getVal('cfgLlmStreamTimeoutInput')) || 90,
      max_forms: parseIntOrDefault(getVal('cfgMaxForms'), 50),
      concurrency: parseIntOrDefault(getVal('cfgConcurrency'), 1),
      proxy: getVal('cfgProxy').trim(),
      tls_client_cert: getVal('cfgTlsClientCert').trim(),
      tls_client_key: getVal('cfgTlsClientKey').trim(),
      tls_client_pfx: getVal('cfgTlsClientPfx').trim(),
      tls_client_cert_password: getVal('cfgTlsClientCertPassword'),
      tls_ca_cert: getVal('cfgTlsCaCert').trim(),
      tls_verify: Boolean(toggles.tls_verify),
      headless: Boolean(toggles.headless),
      skip_registration: Boolean(toggles.skip_registration),
      open_report: Boolean(toggles.open_report),
      use_planner: Boolean(toggles.use_planner),
      enable_ai_analysis: Boolean(toggles.enable_ai_analysis),
      enable_waf_detection: Boolean(toggles.enable_waf_detection),
      enable_payload_learning: Boolean(toggles.enable_payload_learning),
      enable_community_payloads: Boolean(toggles.community_payloads),
      enable_component_intel: Boolean(toggles.component_intel),
      enable_tls_scan: Boolean(toggles.tls_scan),
      enable_sitemap_crawl: Boolean(toggles.enable_sitemap_crawl),
      state_profile: getVal('cfgStateProfile') || 'unrestricted',
      enable_llm_web_browsing: Boolean(toggles.enable_llm_web_browsing),
      ctf_mode: Boolean(toggles.ctf_mode),
      ctf_flag_pattern: getVal('cfgCtfFlagPattern').trim(),
      checks: selectedChecks,
      llm: getVal('cfgLlm') || 'ollama',
      ollama_model: getVal('cfgOllamaModel').trim() || 'llama3',
      openai_model: getVal('cfgOpenaiModel').trim() || 'gpt-4o-mini',
      gemini_model: getVal('cfgGeminiModel').trim() || 'gemini-2.0-flash',
      claude_model: getVal('cfgClaudeModel').trim() || 'claude-haiku-4-5-20251001',
      openai_base_url: (getVal('cfgLlm') === 'openai_compatible' ? getVal('cfgLlmBaseUrl').trim() : ''),
      llm_send_policy: getVal('cfgLlmSendPolicy') || 'local_only',
      allow_external_llm: getBool('cfgAllowExternalLlm'),
      allowed_llm_endpoints: getVal('cfgAllowedLlmEndpoints')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean),
      role_models: getRoleModels(),
      auth_user: getVal('cfgAuthUser').trim(),
      auth_pass: getVal('cfgAuthPass'),
      login_url: getVal('cfgLoginUrl').trim(),
      login_user_field: getVal('cfgLoginUserField').trim() || 'username',
      login_pass_field: getVal('cfgLoginPassField').trim() || 'password',
      login_success_indicator: getVal('cfgLoginSuccess').trim(),
      mfa_type: getVal('cfgMfaType').trim(),
      mfa_field: getVal('cfgMfaField').trim(),
      mfa_email_account: getVal('cfgMfaEmailAccount').trim(),
      ...buildMfaImapFields(getVal),
      ...buildMfaTotpFields(getVal),
      ...buildAuthHeaderFields(getVal),
      ...buildTimeWindowFields(getVal),
      ...buildMfaImapPassword(getVal),
      cookies: getVal('cfgCookies').trim(),
      low_priv_cookies: getVal('cfgLowPrivCookies').trim(),
      interactive_plan: Boolean(toggles.interactive_plan),
      interactive_crawl_review: Boolean(toggles.interactive_crawl_review),
      passive_observation: Boolean(toggles.passive_observation),
      allow_state_changing_probes: Boolean(toggles.allow_state_changing_probes),
      spa_crawl: Boolean(toggles.spa_crawl),
      auto_spa_crawl: Boolean(toggles.auto_spa_crawl),
      sasori_crawl: Boolean(toggles.sasori_crawl),
      sasori_required: Boolean(toggles.sasori_required),
      fast_mode: Boolean(toggles.fast_mode),
      max_payloads: parseIntOrDefault(getVal('cfgMaxPayloads'), 0),
      ...buildLlmRetryField(getVal),
      request_delay: parseFloat(getVal('cfgDelay')) || 0,
      navigation_retries: parseIntOrDefault(getVal('cfgNavigationRetries'), 0),
      output_dir: getVal('cfgOutputDir').trim(),
      payloads_file: getVal('cfgPayloadsFile').trim(),
      manual_crawl_file: getVal('cfgManualCrawlFile').trim(),
      proxy_export_file: getVal('cfgProxyExportFile').trim(),
      accounts: getAccountsLocal(),
      auto_register: Boolean(toggles.auto_register),
      auto_register_count: parseIntOrDefault(getVal('cfgAutoRegisterCount'), 2),
      exclude_fields: excludeFieldsRaw ? excludeFieldsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [],
      exclude_urls: excludeUrlsRaw ? excludeUrlsRaw.split('\n').map((s) => s.trim()).filter(Boolean) : [],
      target_urls: targetUrlsRaw ? targetUrlsRaw.split('\n').map((s) => s.trim()).filter(Boolean) : [],
      access_urls: accessUrlsRaw ? accessUrlsRaw.split('\n').map((s) => s.trim()).filter(Boolean) : [],
      flows: getFlowsLocal(),
      header_scope_enforce: Boolean(toggles.header_scope_enforce),
      popup_header_intercept: Boolean(toggles.popup_header_intercept),
      ...buildEngineFields(getVal, hasField, toggles),
      ...buildTestValueFields(),
    };

    return applyLlmConnectionChoice(config);
  }

  /**
   * Validate a numeric field value against declaration constraints.
   * Returns error message string or null if valid.
   */
  function validateFieldConstraint(value, field) {
    if (value === '' || value == null) return null; // handled by default
    const num = Number(value);
    if (isNaN(num) || !isFinite(num)) {
      return '有効な数値を入力してください';
    }
    if (field.type === 'integer' && !Number.isInteger(num)) {
      return '整数を入力してください';
    }
    const c = field.constraints || {};
    if (typeof c.minimum === 'number' && num < c.minimum) {
      return `最小値は ${c.minimum} です`;
    }
    if (typeof c.exclusiveMinimum === 'number' && num <= c.exclusiveMinimum) {
      return `${c.exclusiveMinimum} より大きい値を入力してください`;
    }
    return null;
  }

  /**
   * 設定ファイルから決まるサーバーの初期値を、各欄の既定値にした schema を返す。
   * 利用者の入力と preset はこの後に上書きする（入力 > preset > 設定ファイル > 内蔵の既定）。
   */
  function withServerDefaults(schema, defaults) {
    const toggles = (defaults && defaults.toggles) || {};
    const fields = schema.fields.map((field) => {
      const isToggle = field.key.startsWith('toggles.');
      const source = isToggle ? toggles : (defaults || {});
      const name = isToggle ? field.key.slice(8) : field.key;
      if (!Object.prototype.hasOwnProperty.call(source, name)) return field;
      let value = source[name];
      // 一覧の欄は入力欄の区切りに合わせて文字列にする（検査項目は一覧のまま使う）。
      if (Array.isArray(value) && name !== 'checks') {
        value = value.join(name === 'allowed_llm_endpoints' ? ',' : '\n');
      }
      // 文字列の欄に入る false は空欄にせず、設定の値として送り返せる形にする。
      if (typeof value === 'boolean' && field.type !== 'boolean') value = String(value);
      return Object.assign({}, field, { default: value });
    });
    return Object.assign({}, schema, { fields });
  }

  async function fetchServerDefaults(options) {
    try {
      let data = null;
      if (options.api && typeof options.api.get === 'function') {
        const resp = await options.api.get('/api/config/defaults');
        data = resp && resp.ok ? resp.data : null;
      } else if (typeof fetch === 'function') {
        const resp = await fetch('/api/config/defaults', { credentials: 'same-origin' });
        data = resp.ok ? await resp.json() : null;
      }
      return data && typeof data.toggles === 'object' ? data : null;
    } catch (_) {
      return null;
    }
  }

  // 初期値が無いまま固定値で検査を始めないよう、フォームは出さず再読み込みだけを出す。
  function renderDefaultsUnavailable(container, doc, retry) {
    const isEn = String((doc.documentElement && doc.documentElement.lang) || 'ja').toLowerCase().startsWith('en');
    const box = doc.createElement('div');
    box.id = 'setupDefaultsError';
    box.className = 'setup-start-error';
    box.setAttribute('role', 'alert');
    const text = doc.createElement('span');
    text.textContent = isEn
      ? 'Could not load the configured defaults, so a scan cannot be started here.'
      : '設定ファイルの初期値を取得できなかったため、この画面から検査を開始できません。';
    const button = doc.createElement('button');
    button.type = 'button';
    button.className = 'btn btn-secondary btn-sm';
    button.textContent = isEn ? 'Retry' : '再読み込み';
    button.addEventListener('click', retry);
    box.appendChild(text);
    box.appendChild(button);
    container.replaceChildren(box);
  }

  /**
   * Render schema fields into container.
   */
  function renderSettingsSchemaForm(container, fields, options = {}) {
    const doc = options.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return [];
    const currentMode = options.currentMode || 'normal';
    const handleConfigChange = typeof options.onConfigChange === 'function' ? options.onConfigChange : (() => {});
    const fieldMap = options.fieldMap || {};
    const fieldWrappers = options.fieldWrappers || [];

    (fields || []).forEach((field) => {
      const key = field.key;
      // Skip top-level persistently placed fields
      if (key === 'url' || key === 'agent_mode' || key === 'hybrid_mode') return;
      // `toggles.tls_verify` と同じ設定。2 つ描画すると食い違うため片方だけ出す。
      if (key === 'tls_verify') return;

      const fieldWrapper = doc.createElement('div');
      fieldWrapper.className = 'setup-field';
      fieldWrapper.dataset.fieldKey = key;
      fieldWrapper.dataset.modes = JSON.stringify(field.applicable_modes || []);
      if (FIELD_HELP_TOPIC_MAP[key]) {
        fieldWrapper.setAttribute('data-help-topic', FIELD_HELP_TOPIC_MAP[key]);
      }
      fieldWrappers.push(fieldWrapper);

      const elementId = KEY_TO_ID_MAP[key] || ('field_' + key.replace(/\./g, '_'));

      if (field.type === 'boolean') {
        const checkLabel = doc.createElement('label');
        checkLabel.className = 'setup-checkbox-label';
        const checkbox = doc.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.id = elementId;
        checkbox.dataset.fieldKey = key;
        // 送信値は data-toggle から集めるため、接頭辞の無いキーにも付ける。
        checkbox.dataset.toggle = key.replace(/^toggles\./, '');
        checkbox.checked = Boolean(field.default);
        const textSpan = doc.createElement('span');
        textSpan.textContent = field.label || key;
        checkLabel.appendChild(checkbox);
        checkLabel.appendChild(textSpan);
        if (FIELD_HELP_TOPIC_MAP[key] && CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
          checkLabel.appendChild(CHECK_HELP.createHelpButton(doc, fieldWrapper, FIELD_HELP_TOPIC_MAP[key], options.checkCatalogLang));
        }
        if (FIELD_CONTEXT_HELP_MAP[key]) {
          // label 内に context-help の trigger/popover を入れない（popover クリックでチェックが切り替わるのを防ぐ）
          const checkboxRow = doc.createElement('div');
          checkboxRow.className = 'setup-checkbox-row';
          checkLabel.setAttribute('data-context-help', FIELD_CONTEXT_HELP_MAP[key]);
          checkboxRow.appendChild(checkLabel);
          fieldWrapper.appendChild(checkboxRow);
        } else {
          fieldWrapper.appendChild(checkLabel);
        }
        fieldMap[key] = checkbox;
      } else if (key === 'checks') {
        // Scanner check boxes
        const groupTitle = doc.createElement('label');
        groupTitle.className = 'setup-field-title';
        groupTitle.textContent = field.label || '検査項目';
        fieldWrapper.appendChild(groupTitle);

        const checkList = doc.createElement('div');
        checkList.className = 'setup-checks-list';
        checkList.id = 'setupChecks';
        checkList.setAttribute('role', 'group');
        checkList.setAttribute('aria-label', field.label || '検査項目');

        const checksError = doc.createElement('div');
        checksError.className = 'setup-field-error';
        checksError.id = 'setupChecksError';
        checksError.setAttribute('role', 'alert');
        checksError.hidden = true;
        fieldWrapper.appendChild(checksError);

        const reader = resolveCapabilityReader(options);
        const readerMod = options.capabilityReaderModule || CAPABILITY_READER_MODULE;

        if (reader && reader.isUnavailable()) {
          checkList.classList.add('setup-checks-unavailable');
          const reasonText = reader.errorMessage || reader.errorReason || 'unavailable';
          checksError.textContent = `機能マニフェストが利用できません: ${reasonText}`;
          checksError.hidden = false;
          checkList.setAttribute('aria-invalid', 'true');
          const unavailNotice = doc.createElement('div');
          unavailNotice.className = 'setup-checks-unavailable-msg ui-status';
          unavailNotice.textContent = checksError.textContent;
          checkList.appendChild(unavailNotice);
        } else if (reader && reader.isReady()) {
          const scannerIds = reader.getScannerIds();
          const configuredChecks = new Set(
            (options.values && Array.isArray(options.values.checks))
              ? options.values.checks
              : (Array.isArray(field.default) ? field.default : reader.getDefaultChecks())
          );

          scannerIds.forEach((checkId) => {
            const sc = (reader.manifest && reader.manifest.scanners && reader.manifest.scanners[checkId]) || {};
            const item = doc.createElement('div');
            item.className = 'setup-check-item';
            item.dataset.checkId = checkId;
            if (sc.category) item.dataset.category = sc.category;

            const checkLabel = doc.createElement('label');
            checkLabel.className = 'setup-check-label';

            const cb = doc.createElement('input');
            cb.type = 'checkbox';
            cb.value = checkId;
            cb.dataset.check = checkId;
            cb.checked = configuredChecks.has(checkId);
            cb.addEventListener('change', () => {
              handleConfigChange();
              if (checksError.hidden === false) {
                checksError.hidden = true;
                checksError.textContent = '';
                checkList.removeAttribute('aria-invalid');
              }
            });

            const nameSpan = doc.createElement('span');
            nameSpan.className = 'setup-check-name';
            const displayName = (readerMod && readerMod.KNOWN_LABELS && readerMod.KNOWN_LABELS[checkId]) || sc.name || checkId;
            nameSpan.textContent = displayName;
            nameSpan.title = `${checkId} (${sc.name || checkId})`;

            checkLabel.appendChild(cb);
            checkLabel.appendChild(nameSpan);
            item.appendChild(checkLabel);

            // Support status chip
            const supp = getScannerSupportInfo(sc);
            const suppChip = doc.createElement('span');
            suppChip.className = `setup-check-status-chip ${supp.badgeClass}`;
            suppChip.dataset.support = supp.state;
            suppChip.textContent = supp.label;
            if (supp.detail) suppChip.title = supp.detail;
            item.appendChild(suppChip);

            // Prerequisites
            if (Array.isArray(sc.prerequisites) && sc.prerequisites.length > 0) {
              const prereqChip = doc.createElement('span');
              prereqChip.className = 'setup-check-prereq ui-code';
              prereqChip.dataset.prerequisites = sc.prerequisites.join(',');
              prereqChip.textContent = `前提: ${sc.prerequisites.join(', ')}`;
              prereqChip.title = `前提条件: ${sc.prerequisites.join(', ')}`;
              item.appendChild(prereqChip);
            }

            // Mode applicability
            const isApplicable = reader.isScannerApplicable(checkId, currentMode, options.permissions);
            if (!isApplicable) {
              cb.disabled = true;
              cb.setAttribute('aria-disabled', 'true');
              item.classList.add('gated');
              const gatedReason = reader.getGatedReason(checkId, currentMode, options.permissions);
              const gatedBadge = doc.createElement('span');
              gatedBadge.className = 'setup-check-gated-badge setup-na-badge';
              gatedBadge.setAttribute('role', 'note');
              gatedBadge.textContent = gatedReason;
              gatedBadge.title = gatedReason;
              item.appendChild(gatedBadge);
            }

            // Help info button
            if (CHECK_HELP && typeof CHECK_HELP.createButton === 'function') {
              const info = CHECK_HELP.createButton(doc, checkList, checkId, options.checkCatalog || {}, options.checkCatalogLang);
              item.appendChild(info);
            }

            checkList.appendChild(item);
          });
        } else {
          // Fallback when reader is uninitialized / mock environment without manifest
          const fallbackChecks = Array.isArray(field.default) ? field.default : [];
          fallbackChecks.forEach((checkId) => {
            const item = doc.createElement('div');
            item.className = 'setup-check-item';
            item.dataset.checkId = checkId;
            const checkLabel = doc.createElement('label');
            checkLabel.className = 'setup-check-label';
            const cb = doc.createElement('input');
            cb.type = 'checkbox';
            cb.value = checkId;
            cb.dataset.check = checkId;
            cb.checked = true;
            cb.addEventListener('change', () => {
              handleConfigChange();
              if (checksError.hidden === false) {
                checksError.hidden = true;
                checksError.textContent = '';
                checkList.removeAttribute('aria-invalid');
              }
            });
            const nameSpan = doc.createElement('span');
            nameSpan.className = 'setup-check-name';
            nameSpan.textContent = checkId;
            checkLabel.appendChild(cb);
            checkLabel.appendChild(nameSpan);
            item.appendChild(checkLabel);
            if (CHECK_HELP && typeof CHECK_HELP.createButton === 'function') {
              const info = CHECK_HELP.createButton(doc, checkList, checkId, options.checkCatalog || {}, options.checkCatalogLang);
              item.appendChild(info);
            }
            checkList.appendChild(item);
          });
        }
        fieldWrapper.appendChild(checkList);
        fieldMap[key] = checkList;
      } else if (key === 'role_models') {
        const groupTitle = doc.createElement('label');
        groupTitle.className = 'setup-field-title';
        groupTitle.textContent = field.label || 'ロール別モデル';
        fieldWrapper.appendChild(groupTitle);

        const grid = doc.createElement('div');
        grid.className = 'setup-subgrid';
        grid.id = 'cfgRoleModelsGrid';
        ['planner', 'payload', 'adaptive', 'triage', 'report'].forEach((role) => {
          const row = doc.createElement('div');
          row.className = 'setup-subfield';
          const inpId = 'cfg' + role.charAt(0).toUpperCase() + role.slice(1) + 'Model';
          const lbl = doc.createElement('label');
          lbl.htmlFor = inpId;
          lbl.textContent = role;
          const inp = doc.createElement('input');
          inp.type = 'text';
          inp.id = inpId;
          inp.setAttribute('aria-label', `${role} モデル設定`);
          inp.placeholder = '空=全体設定';
          row.appendChild(lbl);
          row.appendChild(inp);
          grid.appendChild(row);
        });
        fieldWrapper.appendChild(grid);
        fieldMap[key] = grid;
      } else if (key === 'accounts') {
        const groupTitle = doc.createElement('label');
        groupTitle.className = 'setup-field-title';
        groupTitle.textContent = field.label || '複数アカウント';
        fieldWrapper.appendChild(groupTitle);

        const list = doc.createElement('div');
        list.id = 'accountsList';
        list.className = 'setup-accounts-list';

        const addBtn = doc.createElement('button');
        addBtn.type = 'button';
        addBtn.id = 'addAccountRowBtn';
        addBtn.className = 'btn btn-secondary btn-sm';
        addBtn.textContent = '＋ アカウントを追加';
        addBtn.setAttribute('aria-label', 'アカウントを追加（ユーザー名、パスワード、ロールを入力）');
        addBtn.disabled = currentMode === 'agent';
        list.appendChild(addBtn);

        fieldWrapper.appendChild(list);
        fieldMap[key] = list;

        function addAccountRow(initialData = null) {
          const row = doc.createElement('div');
          row.className = 'setup-account-row';

          const userInput = doc.createElement('input');
          userInput.type = 'text';
          userInput.className = 'acc-user';
          userInput.placeholder = 'username';
          userInput.setAttribute('aria-label', 'ユーザー名');

          const passInput = doc.createElement('input');
          passInput.type = 'password';
          passInput.className = 'acc-pass';
          passInput.placeholder = 'password';
          passInput.autocomplete = 'new-password';
          passInput.setAttribute('aria-label', 'パスワード');

          const roleSelect = doc.createElement('select');
          roleSelect.className = 'acc-role';
          roleSelect.setAttribute('aria-label', 'ロール');
          ['user', 'admin', 'manager', 'guest'].forEach((role) => {
            const option = doc.createElement('option');
            option.value = role;
            option.textContent = role;
            if (role === 'user') option.selected = true;
            roleSelect.appendChild(option);
          });

          const removeBtn = doc.createElement('button');
          removeBtn.type = 'button';
          removeBtn.className = 'acc-remove-btn';
          removeBtn.textContent = '削除';
          removeBtn.setAttribute('aria-label', 'アカウントを削除');
          removeBtn.disabled = currentMode === 'agent';

          removeBtn.addEventListener('click', () => {
            if (currentMode === 'agent') return;
            if (typeof row.remove === 'function') {
              row.remove();
            } else if (row.parentNode && typeof row.parentNode.removeChild === 'function') {
              row.parentNode.removeChild(row);
            }
            handleConfigChange();
          });

          if (initialData) {
            userInput.value = initialData.username || '';
            passInput.value = initialData.password || '';
            if (initialData.role) roleSelect.value = initialData.role;
          }

          [userInput, passInput, roleSelect].forEach((input) => {
            input.addEventListener('input', () => {
              if (currentMode !== 'agent') handleConfigChange();
            });
            input.addEventListener('change', () => {
              if (currentMode !== 'agent') handleConfigChange();
            });
          });

          row.appendChild(userInput);
          row.appendChild(passInput);
          row.appendChild(roleSelect);
          row.appendChild(removeBtn);

          if (typeof list.insertBefore === 'function') {
            list.insertBefore(row, addBtn);
          } else {
            list.appendChild(row);
          }
          handleConfigChange();
          return row;
        }

        addBtn.addEventListener('click', () => {
          if (currentMode === 'agent') return;
          addAccountRow();
        });
        list.addAccountRow = addAccountRow;

        if (field.default && Array.isArray(field.default) && field.default.length > 0) {
          field.default.forEach((account) => {
            addAccountRow(account);
          });
        }
      } else if (key === 'test_value_profile') {
        const lbl = doc.createElement('label');
        lbl.htmlFor = elementId;
        lbl.textContent = field.label || '正常入力値プロファイル（今回の検査のみ）';
        fieldWrapper.appendChild(lbl);

        const select = doc.createElement('select');
        select.id = elementId;
        select.className = 'ui-input';
        const inheritOpt = doc.createElement('option');
        inheritOpt.value = '';
        inheritOpt.textContent = '保存設定を継承（現在の有効プロファイルを使用）';
        select.appendChild(inheritOpt);
        select.value = '';
        select.addEventListener('change', () => handleConfigChange());
        fieldWrapper.appendChild(select);

        const hint = doc.createElement('p');
        hint.id = 'cfgTestValueProfileHint';
        hint.className = 'cfg-field-hint';
        hint.textContent = '未指定のときは保存済みの有効プロファイルを継承します（組み込みのみにはなりません）。管理は Settings > 正常入力値で行います。';
        fieldWrapper.appendChild(hint);

        const modeNote = doc.createElement('p');
        modeNote.id = 'cfgTestValueModeNote';
        modeNote.className = 'cfg-field-hint';
        modeNote.textContent = '通常モード: 開始時に確定した正常入力値を決定論的に使用します。';
        fieldWrapper.appendChild(modeNote);

        const resumeNote = doc.createElement('p');
        resumeNote.id = 'cfgTestValueResumeNote';
        resumeNote.className = 'cfg-field-hint';
        resumeNote.hidden = true;
        fieldWrapper.appendChild(resumeNote);

        fieldMap[key] = select;
      } else if (key === 'test_value') {
        const lbl = doc.createElement('label');
        lbl.htmlFor = elementId;
        lbl.textContent = field.label || '正常入力値の個別指定（今回の検査のみ・1行につき NAME=VALUE）';
        fieldWrapper.appendChild(lbl);

        const textarea = doc.createElement('textarea');
        textarea.id = elementId;
        textarea.className = 'ui-input';
        textarea.rows = 3;
        textarea.placeholder = 'q=sample\ncity=Osaka';
        textarea.addEventListener('input', () => handleConfigChange());
        textarea.addEventListener('change', () => handleConfigChange());
        fieldWrapper.appendChild(textarea);

        const hint = doc.createElement('p');
        hint.className = 'cfg-field-hint';
        hint.textContent = 'この検査だけの個別上書きです。秘密らしい欄は Settings の env 規則（WSCAN_TV_*）を使用してください。';
        fieldWrapper.appendChild(hint);

        fieldMap[key] = textarea;
      } else if (key === 'flows') {
        const groupTitle = doc.createElement('label');
        groupTitle.className = 'setup-field-title';
        groupTitle.textContent = field.label || '複数ステップフロー';
        fieldWrapper.appendChild(groupTitle);

        const flowsContainer = doc.createElement('div');
        flowsContainer.id = 'cfgFlowsList';
        flowsContainer.className = 'setup-flows-container';

        const addFlowBtn = doc.createElement('button');
        addFlowBtn.type = 'button';
        addFlowBtn.id = 'addFlowBtn';
        addFlowBtn.className = 'btn btn-secondary btn-sm';
        addFlowBtn.textContent = '＋ フローを作成';
        addFlowBtn.setAttribute('aria-label', 'フローを追加');
        addFlowBtn.disabled = currentMode === 'agent';
        flowsContainer.appendChild(addFlowBtn);

        fieldWrapper.appendChild(flowsContainer);
        fieldMap[key] = flowsContainer;

        function addFlowItem(initialData = null) {
          const flowItem = doc.createElement('div');
          flowItem.className = 'flow-item';

          const nameInput = doc.createElement('input');
          nameInput.type = 'text';
          nameInput.className = 'flow-name';
          nameInput.placeholder = 'Checkout flow';
          nameInput.setAttribute('aria-label', 'フロー名');
          if (initialData && initialData.name) {
            nameInput.value = initialData.name;
          }

          const stepsContainer = doc.createElement('div');
          stepsContainer.className = 'flow-steps-list';

          const addStepBtn = doc.createElement('button');
          addStepBtn.type = 'button';
          addStepBtn.className = 'add-flow-step-btn';
          addStepBtn.textContent = '＋ ステップを追加';
          addStepBtn.setAttribute('aria-label', 'ステップを追加');
          addStepBtn.disabled = currentMode === 'agent';
          stepsContainer.appendChild(addStepBtn);

          const removeFlowBtn = doc.createElement('button');
          removeFlowBtn.type = 'button';
          removeFlowBtn.className = 'remove-flow-btn';
          removeFlowBtn.textContent = 'フローを削除';
          removeFlowBtn.setAttribute('aria-label', 'フローを削除');
          removeFlowBtn.disabled = currentMode === 'agent';

          function addStepRow(stepData = null) {
            const stepRow = doc.createElement('div');
            stepRow.className = 'flow-step-row';

            const actionSelect = doc.createElement('select');
            actionSelect.className = 'flow-step-action';
            actionSelect.setAttribute('aria-label', 'アクション');
            ['navigate', 'fill', 'click', 'submit', 'wait'].forEach((action) => {
              const option = doc.createElement('option');
              option.value = action;
              option.textContent = action;
              if (stepData && stepData.action === action) option.selected = true;
              actionSelect.appendChild(option);
            });

            const targetInput = doc.createElement('input');
            targetInput.type = 'text';
            targetInput.className = 'flow-step-target';
            targetInput.placeholder = 'URL or CSS selector';
            targetInput.setAttribute('aria-label', 'ターゲット');
            if (stepData) {
              if (stepData.url) targetInput.value = stepData.url;
              else if (stepData.selector) targetInput.value = stepData.selector;
              else if (stepData.field) targetInput.value = stepData.field;
              else if (stepData.target) targetInput.value = stepData.target;
            }

            const valueInput = doc.createElement('input');
            valueInput.type = 'text';
            valueInput.className = 'flow-step-value';
            valueInput.placeholder = 'Value / ms';
            valueInput.setAttribute('aria-label', '値またはミリ秒');
            if (stepData) {
              if (stepData.value !== undefined && stepData.value !== null) {
                valueInput.value = String(stepData.value);
              } else if (stepData.ms !== undefined && stepData.ms !== null) {
                valueInput.value = String(stepData.ms);
              }
            }

            const removeStepBtn = doc.createElement('button');
            removeStepBtn.type = 'button';
            removeStepBtn.className = 'remove-flow-step-btn';
            removeStepBtn.textContent = '削除';
            removeStepBtn.setAttribute('aria-label', 'ステップを削除');
            removeStepBtn.disabled = currentMode === 'agent';

            removeStepBtn.addEventListener('click', () => {
              if (currentMode === 'agent') return;
              if (typeof stepRow.remove === 'function') {
                stepRow.remove();
              } else if (stepRow.parentNode && typeof stepRow.parentNode.removeChild === 'function') {
                stepRow.parentNode.removeChild(stepRow);
              }
              handleConfigChange();
            });

            [actionSelect, targetInput, valueInput].forEach((input) => {
              input.addEventListener('input', () => {
                if (currentMode !== 'agent') handleConfigChange();
              });
              input.addEventListener('change', () => {
                if (currentMode !== 'agent') handleConfigChange();
              });
            });

            stepRow.appendChild(actionSelect);
            stepRow.appendChild(targetInput);
            stepRow.appendChild(valueInput);
            stepRow.appendChild(removeStepBtn);

            if (typeof stepsContainer.insertBefore === 'function') {
              stepsContainer.insertBefore(stepRow, addStepBtn);
            } else {
              stepsContainer.appendChild(stepRow);
            }
            handleConfigChange();
            return stepRow;
          }

          addStepBtn.addEventListener('click', () => {
            if (currentMode === 'agent') return;
            addStepRow();
          });

          removeFlowBtn.addEventListener('click', () => {
            if (currentMode === 'agent') return;
            if (typeof flowItem.remove === 'function') {
              flowItem.remove();
            } else if (flowItem.parentNode && typeof flowItem.parentNode.removeChild === 'function') {
              flowItem.parentNode.removeChild(flowItem);
            }
            handleConfigChange();
          });

          nameInput.addEventListener('input', () => {
            if (currentMode !== 'agent') handleConfigChange();
          });
          nameInput.addEventListener('change', () => {
            if (currentMode !== 'agent') handleConfigChange();
          });

          flowItem.appendChild(nameInput);
          flowItem.appendChild(stepsContainer);
          flowItem.appendChild(removeFlowBtn);

          if (initialData && Array.isArray(initialData.steps)) {
            initialData.steps.forEach((step) => {
              addStepRow(step);
            });
          }

          if (typeof flowsContainer.insertBefore === 'function') {
            flowsContainer.insertBefore(flowItem, addFlowBtn);
          } else {
            flowsContainer.appendChild(flowItem);
          }
          handleConfigChange();
          return flowItem;
        }

        addFlowBtn.addEventListener('click', () => {
          if (currentMode === 'agent') return;
          addFlowItem();
        });
        flowsContainer.addFlowItem = addFlowItem;

        if (field.default && Array.isArray(field.default) && field.default.length > 0) {
          field.default.forEach((flow) => {
            addFlowItem(flow);
          });
        }
      } else {
        // Standard text, textarea, select, or number input
        const label = doc.createElement('label');
        label.setAttribute('for', elementId);
        label.textContent = field.label || key;
        if (FIELD_HELP_TOPIC_MAP[key] && CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
          label.appendChild(CHECK_HELP.createHelpButton(doc, fieldWrapper, FIELD_HELP_TOPIC_MAP[key], options.checkCatalogLang));
        }
        fieldWrapper.appendChild(label);

        const isMultiline = [
          'target_urls', 'access_urls', 'exclude_urls', 'headers',
          'allowed_hours', 'forbidden_hours',
        ].includes(key);

        let input;
        if (field.constraints && Array.isArray(field.constraints.enum)) {
          input = doc.createElement('select');
          input.id = elementId;
          field.constraints.enum.forEach((optVal) => {
            const opt = doc.createElement('option');
            opt.value = optVal;
            opt.textContent = optVal;
            if (field.default === optVal) opt.selected = true;
            input.appendChild(opt);
          });
        } else if (isMultiline) {
          input = doc.createElement('textarea');
          input.id = elementId;
          input.rows = 3;
          input.value = field.default ? String(field.default) : '';
        } else {
          input = doc.createElement('input');
          input.id = elementId;
          if (field.type === 'integer' || field.type === 'number') {
            input.type = 'number';
            if (typeof field.constraints?.minimum === 'number') {
              input.min = String(field.constraints.minimum);
            }
            if (field.type === 'integer') {
              input.step = '1';
            } else {
              input.step = 'any';
            }
            input.value = field.default != null ? String(field.default) : '';
          } else if (key.includes('pass') || key.includes('secret') || key === 'mfa_totp_uri') {
            input.type = 'password';
            input.autocomplete = 'off';
            input.value = field.default ? String(field.default) : '';
          } else {
            input.type = 'text';
            input.value = field.default ? String(field.default) : '';
          }
        }

        input.dataset.fieldKey = key;
        fieldWrapper.appendChild(input);

        // Error message placeholder for validation errors
        const errorMsg = doc.createElement('span');
        errorMsg.className = 'setup-field-error';
        errorMsg.setAttribute('role', 'alert');
        errorMsg.hidden = true;
        fieldWrapper.appendChild(errorMsg);

        // Validation listener for numbers
        if (field.type === 'integer' || field.type === 'number') {
          const validate = () => {
            const err = validateFieldConstraint(input.value, field);
            if (err) {
              errorMsg.textContent = err;
              errorMsg.hidden = false;
              input.setAttribute('aria-invalid', 'true');
            } else {
              errorMsg.textContent = '';
              errorMsg.hidden = true;
              input.removeAttribute('aria-invalid');
            }
          };
          input.addEventListener('input', validate);
          input.addEventListener('blur', validate);
        }

        fieldMap[key] = input;
      }

      if (typeof container.appendChild === 'function') {
        container.appendChild(fieldWrapper);
      }
    });

    return fieldWrappers;
  }

  /**
   * Render the 5-Tab Setup View into container using the server schema declaration.
   */
  function renderSetupView(container, schema, options = {}) {
    const doc = options.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return null;

    if (typeof container.replaceChildren === 'function') {
      container.replaceChildren();
    } else {
      while (container.firstChild) container.removeChild(container.firstChild);
    }

    let currentMode = 'normal';
    let onSetupModeChangedForProbe = null;
    let execution = null; // 実行の深さの欄。サーバーが宣言しなければ作らない。
    const fieldMap = {};
    const fieldWrappers = [];
    const sourceNotes = new Map();
    const isEnglish = String((doc.documentElement && doc.documentElement.lang) || 'ja').toLowerCase().startsWith('en');
    const SOURCE_LABELS = isEnglish
      ? { screen: 'this screen', preset: 'preset', yaml: 'config file', env: 'environment variable', default: 'default' }
      : { screen: '画面', preset: 'preset', yaml: '設定ファイル', env: '環境変数', default: '既定' };
    // 欄の値の出所。利用者の入力と preset で上書きしたら表示を変える。
    function markSource(key, source) {
      const note = sourceNotes.get(key);
      if (!note) return;
      note.dataset.source = source;
      note.textContent = `${isEnglish ? 'Source' : '出所'}: ${SOURCE_LABELS[source]}`;
    }
    const fieldsByKey = {};
    for (const f of (schema.fields || [])) {
      fieldsByKey[f.key] = f;
    }
    const capabilityReader = resolveCapabilityReader(options);

    function getCurrentToggles() {
      if (options.toggles && typeof options.toggles === 'object') return options.toggles;
      if (typeof cfgToggles !== 'undefined') return cfgToggles;
      const toggles = {};
      if (doc && typeof doc.querySelectorAll === 'function') {
        const cbs = doc.querySelectorAll('input[type="checkbox"][data-toggle]');
        if (cbs && typeof cbs.forEach === 'function') {
          cbs.forEach((cb) => {
            if (cb && cb.dataset) {
              toggles[cb.dataset.toggle] = Boolean(cb.checked);
            }
          });
        }
      }
      return toggles;
    }

    const getPermissions = () => ({
      allow_state_changing: Boolean(getCurrentToggles().allow_state_changing_probes),
    });

    // Outer root wrapper
    const root = doc.createElement('div');
    root.className = 'setup-view-root';

    // Top persistent header (Target URL, Presets, Mode Selector, Start Button)
    const header = doc.createElement('div');
    header.className = 'setup-persistent-header';

    // Target URL Row
    const urlRow = doc.createElement('div');
    urlRow.className = 'setup-url-row';
    const urlLabel = doc.createElement('label');
    urlLabel.setAttribute('for', 'cfgInputUrl');
    urlLabel.textContent = fieldsByKey['url']?.label || '対象 URL (Target URL)';
    urlRow.setAttribute('data-help-topic', 'scope_target_vs_access');
    const urlInput = doc.createElement('input');
    urlInput.type = 'text';
    urlInput.id = 'cfgInputUrl';
    urlInput.className = 'setup-url-input';
    urlInput.placeholder = 'https://example.com';
    urlInput.autocomplete = 'url';
    urlInput.spellcheck = false;
    const urlError = doc.createElement('span');
    urlError.id = 'cfgInputUrlError';
    urlError.className = 'setup-field-error';
    urlError.setAttribute('role', 'alert');
    urlError.hidden = true;
    urlRow.appendChild(urlLabel);
    urlRow.appendChild(urlInput);
    urlRow.appendChild(urlError);
    if (CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
      const scopeHelp = CHECK_HELP.createHelpButton(doc, urlRow, 'scope_target_vs_access', options.checkCatalogLang);
      urlRow.appendChild(scopeHelp);
    }
    header.appendChild(urlRow);

    // Mode Selector & Presets row
    const controlsRow = doc.createElement('div');
    controlsRow.className = 'setup-controls-row';

    // Mode selector
    const modeSection = doc.createElement('div');
    modeSection.className = 'setup-mode-section';
    const modeTitle = doc.createElement('span');
    modeTitle.className = 'setup-section-label';
    modeTitle.setAttribute('data-context-help', 'setup.scan_mode');
    modeTitle.textContent = 'スキャンモード:';
    const modeGroup = doc.createElement('div');
    modeGroup.className = 'setup-mode-group';
    modeGroup.setAttribute('role', 'radiogroup');
    modeGroup.setAttribute('aria-label', 'スキャンモード');

    const modeButtons = {};
    const modes = [
      { id: 'normal', label: '通常' },
      { id: 'agent', label: 'Agent' },
      { id: 'hybrid', label: 'Hybrid' },
    ];

    modes.forEach((m) => {
      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.className = 'setup-mode-btn' + (m.id === 'normal' ? ' active' : '');
      btn.setAttribute('role', 'radio');
      btn.setAttribute('aria-checked', m.id === 'normal' ? 'true' : 'false');
      btn.textContent = m.label;
      btn.dataset.mode = m.id;
      btn.setAttribute('data-help-topic', `mode_${m.id}`);
      modeButtons[m.id] = btn;
      modeGroup.appendChild(btn);
    });
    modeSection.appendChild(modeTitle);
    modeSection.appendChild(modeGroup);
    if (CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
      const modeHelpWrap = doc.createElement('span');
      modeHelpWrap.className = 'setup-mode-help-wrap';
      modeHelpWrap.style.cssText = 'display:inline-flex;gap:4px;align-items:center;margin-left:6px;';
      modes.forEach((m) => {
        const hBtn = CHECK_HELP.createHelpButton(doc, modeSection, `mode_${m.id}`, options.checkCatalogLang);
        modeHelpWrap.appendChild(hBtn);
      });
      modeSection.appendChild(modeHelpWrap);
    }
    controlsRow.appendChild(modeSection);

    // Presets Row
    const presetsSection = doc.createElement('div');
    presetsSection.className = 'setup-presets-section';
    const presetsTitle = doc.createElement('span');
    presetsTitle.className = 'setup-section-label';
    presetsTitle.textContent = 'Scan Profile:';
    const presetsList = doc.createElement('div');
    presetsList.className = 'setup-presets-list';

    const presetButtons = {};
    const profiles = schema.profiles || {};
    for (const [profId, profData] of Object.entries(profiles)) {
      const pBtn = doc.createElement('button');
      pBtn.type = 'button';
      pBtn.className = 'setup-preset-btn';
      pBtn.dataset.profile = profId;
      pBtn.textContent = profData.label || profId;
      presetButtons[profId] = pBtn;
      presetsList.appendChild(pBtn);
    }
    const presetNote = doc.createElement('span');
    presetNote.className = 'setup-preset-note';
    presetsSection.appendChild(presetsTitle);
    presetsSection.appendChild(presetsList);
    presetsSection.appendChild(presetNote);
    controlsRow.appendChild(presetsSection);

    // Start Scan Button
    const startSection = doc.createElement('div');
    startSection.className = 'setup-start-section setup-primary-action';

    const startBtn = doc.createElement('button');
    startBtn.type = 'button';
    startBtn.id = 'setupStartScanBtn';
    startBtn.className = 'setup-start-btn';
    startBtn.textContent = '▶ スキャン開始';
    startSection.appendChild(startBtn);

    const preflightBtn = doc.createElement('button');
    preflightBtn.type = 'button';
    preflightBtn.id = 'setupPreflightBtn';
    preflightBtn.className = 'history-btn setup-preflight-btn setup-preflight-alias';
    preflightBtn.hidden = true;
    preflightBtn.setAttribute('aria-hidden', 'true');
    preflightBtn.tabIndex = -1;
    preflightBtn.textContent = '⚡ スキャン準備チェック';
    startSection.appendChild(preflightBtn);

    // Pre-launch Readiness Summary container
    const prelaunchSummary = doc.createElement('div');
    prelaunchSummary.id = 'setupPrelaunchSummary';
    prelaunchSummary.className = 'setup-prelaunch-summary';
    prelaunchSummary.setAttribute('role', 'region');
    prelaunchSummary.setAttribute('aria-label', 'スキャン準備状態サマリー');

    const prelaunchHeader = doc.createElement('div');
    prelaunchHeader.className = 'setup-prelaunch-header';

    const prelaunchTitleGroup = doc.createElement('div');
    prelaunchTitleGroup.className = 'setup-prelaunch-title-group';

    const prelaunchTitle = doc.createElement('span');
    prelaunchTitle.className = 'setup-prelaunch-title';
    prelaunchTitle.setAttribute('data-context-help', 'setup.preflight_readiness');
    prelaunchTitle.textContent = 'スキャン準備状態:';

    const prelaunchBadge = doc.createElement('span');
    prelaunchBadge.id = 'setupPrelaunchVerdictBadge';
    prelaunchBadge.className = 'setup-prelaunch-badge setup-status-not-checked';
    prelaunchBadge.textContent = '未確認';

    prelaunchTitleGroup.appendChild(prelaunchTitle);
    prelaunchTitleGroup.appendChild(prelaunchBadge);
    if (CHECK_HELP && typeof CHECK_HELP.createHelpButton === 'function') {
      const pfHelp = CHECK_HELP.createHelpButton(doc, prelaunchSummary, 'preflight_gate', options.checkCatalogLang);
      prelaunchTitleGroup.appendChild(pfHelp);
    }

    const prelaunchRerunBtn = doc.createElement('button');
    prelaunchRerunBtn.type = 'button';
    prelaunchRerunBtn.id = 'setupPrelaunchRerunBtn';
    prelaunchRerunBtn.className = 'setup-prelaunch-rerun-btn setup-preflight-alias';
    prelaunchRerunBtn.hidden = true;
    prelaunchRerunBtn.setAttribute('aria-hidden', 'true');
    prelaunchRerunBtn.tabIndex = -1;
    prelaunchRerunBtn.textContent = '⚡ 準備チェック実行';

    prelaunchHeader.appendChild(prelaunchTitleGroup);
    prelaunchHeader.appendChild(prelaunchRerunBtn);

    const prelaunchMessage = doc.createElement('div');
    prelaunchMessage.id = 'setupPrelaunchMessage';
    prelaunchMessage.className = 'setup-prelaunch-message';
    prelaunchMessage.hidden = true;

    const prelaunchChecksList = doc.createElement('div');
    prelaunchChecksList.id = 'setupPrelaunchChecksList';
    prelaunchChecksList.className = 'setup-prelaunch-checks';

    prelaunchSummary.appendChild(prelaunchHeader);
    prelaunchSummary.appendChild(prelaunchMessage);
    prelaunchSummary.appendChild(prelaunchChecksList);

    startSection.appendChild(prelaunchSummary);
    controlsRow.appendChild(startSection);

    header.appendChild(controlsRow);

    // Search row (filters fields across all five tabs by key or label)
    const searchRow = doc.createElement('div');
    searchRow.className = 'setup-search-row';
    const searchInput = doc.createElement('input');
    searchInput.type = 'search';
    searchInput.id = 'setupSearchInput';
    searchInput.className = 'setup-search-input';
    searchInput.placeholder = '設定項目を検索 (キー・ラベル)...';
    searchInput.setAttribute('aria-label', '設定項目検索');
    const searchCount = doc.createElement('span');
    searchCount.id = 'setupSearchCount';
    searchCount.className = 'setup-search-count';
    searchCount.hidden = true;
    searchRow.appendChild(searchInput);
    searchRow.appendChild(searchCount);
    header.appendChild(searchRow);

    // Preset Diff & Effective Config Section
    const effectiveSection = doc.createElement('div');
    effectiveSection.id = 'setupEffectiveSection';
    effectiveSection.className = 'setup-effective-section';
    effectiveSection.hidden = true;
    header.appendChild(effectiveSection);

    // Readiness / Preflight Panel Section
    const readinessSection = doc.createElement('div');
    readinessSection.id = 'setupReadinessSection';
    readinessSection.className = 'setup-readiness-section setup-readiness-primary';

    const readinessHeader = doc.createElement('div');
    readinessHeader.className = 'setup-readiness-header';

    const readinessTitleRow = doc.createElement('div');
    readinessTitleRow.className = 'setup-readiness-title-row';

    const readinessTitle = doc.createElement('h3');
    readinessTitle.className = 'setup-readiness-title';
    readinessTitle.textContent = 'スキャン準備チェック (readiness)';

    const runPreflightBtn = doc.createElement('button');
    runPreflightBtn.type = 'button';
    runPreflightBtn.id = 'setupRunPreflightBtn';
    runPreflightBtn.className = 'history-btn setup-preflight-btn';
    runPreflightBtn.setAttribute('aria-label', 'スキャン開始前の準備チェックを実行');
    runPreflightBtn.textContent = '⚡ 準備チェック実行';

    readinessTitleRow.appendChild(readinessTitle);
    readinessTitleRow.appendChild(runPreflightBtn);
    readinessHeader.appendChild(readinessTitleRow);

    const readinessDesc = doc.createElement('div');
    readinessDesc.className = 'setup-readiness-desc';
    readinessDesc.textContent = '現在の設定値に対して接続性・依存関係・前提条件の診断をオンデマンドで実行します。';
    readinessHeader.appendChild(readinessDesc);

    const readinessContent = doc.createElement('div');
    readinessContent.id = 'setupReadinessContent';
    readinessContent.className = 'setup-readiness-content';

    readinessSection.appendChild(readinessHeader);
    readinessSection.appendChild(readinessContent);
    header.appendChild(readinessSection);

    root.appendChild(header);

    // 自動設定・設定の書き出し/読み込み・中断した検査の再開。
    const transfer = global.VulixConfigTransfer?.create({
      document: doc, root, schema, api: options.api, setup: setupExport,
      getMode: () => currentMode, applyMode: (mode) => applyMode(mode),
      onResume: () => execution?.refresh(),
    });
    if (transfer) header.insertBefore(transfer.element, urlRow.nextSibling);

    // ─── Tab Bar (WAI-ARIA Tablist with roving tabindex) ─────────
    const tabBar = doc.createElement('div');
    tabBar.className = 'setup-tabs-bar';
    tabBar.setAttribute('role', 'tablist');
    tabBar.setAttribute('aria-label', '設定タブ');

    const tabButtons = [];
    const tabPanels = [];
    const panelContainers = {};

    const PANEL_CONTEXT_HELP_MAP = {
      crawl: 'setup.scope_and_exclusions',
      auth: 'setup.auth_configured_vs_authenticated',
      advanced: 'setup.concurrency_and_limits',
    };

    TAB_DEFINITIONS.forEach((tabDef, idx) => {
      const tabBtn = doc.createElement('button');
      tabBtn.type = 'button';
      tabBtn.className = 'setup-tab' + (idx === 0 ? ' active' : '');
      tabBtn.id = `setupTab-${tabDef.id}`;
      tabBtn.setAttribute('role', 'tab');
      tabBtn.setAttribute('aria-controls', `setupPanel-${tabDef.id}`);
      tabBtn.setAttribute('aria-selected', idx === 0 ? 'true' : 'false');
      tabBtn.setAttribute('tabindex', idx === 0 ? '0' : '-1');
      tabBtn.textContent = tabDef.label;
      tabButtons.push(tabBtn);
      tabBar.appendChild(tabBtn);

      const panel = doc.createElement('div');
      panel.className = 'setup-panel' + (idx === 0 ? ' active' : '');
      panel.id = `setupPanel-${tabDef.id}`;
      panel.setAttribute('role', 'tabpanel');
      panel.setAttribute('aria-labelledby', `setupTab-${tabDef.id}`);
      panel.setAttribute('tabindex', '0');
      if (idx !== 0) panel.hidden = true;

      if (PANEL_CONTEXT_HELP_MAP[tabDef.id]) {
        const panelHeading = doc.createElement('div');
        panelHeading.className = 'setup-panel-heading';
        const panelLabel = doc.createElement('span');
        panelLabel.className = 'setup-section-label';
        panelLabel.setAttribute('data-context-help', PANEL_CONTEXT_HELP_MAP[tabDef.id]);
        panelLabel.textContent = tabDef.label;
        panelHeading.appendChild(panelLabel);
        panel.appendChild(panelHeading);
      }

      // Basic fields grid
      const basicGrid = doc.createElement('div');
      basicGrid.className = 'setup-grid setup-basic-grid';
      panel.appendChild(basicGrid);

      // Advanced disclosure
      const details = doc.createElement('details');
      details.className = 'setup-disclosure';
      const summary = doc.createElement('summary');
      summary.className = 'setup-disclosure-summary';
      summary.textContent = '高度な設定 (詳細設定)';
      const advancedGrid = doc.createElement('div');
      advancedGrid.className = 'setup-grid setup-advanced-grid';
      details.appendChild(summary);
      details.appendChild(advancedGrid);
      panel.appendChild(details);

      panelContainers[tabDef.id] = { basic: basicGrid, advanced: advancedGrid };
      tabPanels.push(panel);
    });

    root.appendChild(tabBar);
    tabPanels.forEach((p) => root.appendChild(p));

    // 手動巡回・遠隔ブラウザ（manual-crawl-panel.js）
    const crawlTabIdx = TAB_DEFINITIONS.findIndex((t) => t.id === 'crawl');
    const manualCrawlPanel = global.VulixManualCrawlPanel
      ? global.VulixManualCrawlPanel.mount(tabPanels[crawlTabIdx], { document: doc, api: options.api })
      : null;

    function switchTab(targetIndex) {
      const idx = Math.max(0, Math.min(tabButtons.length - 1, targetIndex));
      tabButtons.forEach((btn, i) => {
        const isCurrent = i === idx;
        btn.classList.toggle('active', isCurrent);
        btn.setAttribute('aria-selected', isCurrent ? 'true' : 'false');
        btn.setAttribute('tabindex', isCurrent ? '0' : '-1');
        tabPanels[i].hidden = !isCurrent;
        tabPanels[i].classList.toggle('active', isCurrent);
      });
      tabButtons[idx].focus();
    }

    // Keyboard navigation between tabs (roving tabindex, arrow keys)
    tabBar.addEventListener('keydown', (e) => {
      const activeIdx = tabButtons.findIndex((b) => b.getAttribute('aria-selected') === 'true');
      if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
        e.preventDefault();
        switchTab((activeIdx + 1) % tabButtons.length);
      } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
        e.preventDefault();
        switchTab((activeIdx - 1 + tabButtons.length) % tabButtons.length);
      } else if (e.key === 'Home') {
        e.preventDefault();
        switchTab(0);
      } else if (e.key === 'End') {
        e.preventDefault();
        switchTab(tabButtons.length - 1);
      }
    });

    tabButtons.forEach((btn, idx) => {
      btn.addEventListener('click', () => switchTab(idx));
    });

    // ─── Render Each Declared Setting Field ─────────────────────
    (schema.fields || []).forEach((field) => {
      const key = field.key;
      // Skip top-level persistently placed fields
      if (key === 'url' || key === 'agent_mode' || key === 'hybrid_mode') return;
      // Skip fields explicitly declared as not exposed on screen
      if (field.ui_exposed === false || (field.metadata && field.metadata.ui_exposed === false)) return;

      const tabId = FIELD_TAB_MAP[key] || 'advanced';
      const targetGrid = ADVANCED_FIELDS.has(key)
        ? panelContainers[tabId].advanced
        : panelContainers[tabId].basic;

      renderSettingsSchemaForm(targetGrid, [field], {
        document: doc,
        currentMode: currentMode,
        onConfigChange: () => handleConfigChange(),
        fieldMap: fieldMap,
        fieldWrappers: fieldWrappers,
        checkCatalog: options.checkCatalog,
        checkCatalogLang: options.checkCatalogLang,
        capabilityReader: capabilityReader,
        capabilityManifest: options.capabilityManifest,
        permissions: getPermissions(),
      });
    });

    // ─── File Upload & TOTP QR Preview Controls ──────────────────
    let destroyed = false;
    let activeUploads = 0;
    let totpPreviewInFlight = false;
    let scanStartBusy = false;
    let transferGeneration = 0;
    const activeAbortControllers = new Set();
    const fieldUploadControls = new Map();

    function isSetupActive() {
      if (destroyed) return false;
      if (container && container.hidden) return false;
      if (typeof root.isConnected === 'boolean' && !root.isConnected) return false;
      return true;
    }

    function syncStartButtonState() {
      const blocked = scanStartBusy || activeUploads > 0 || totpPreviewInFlight || Boolean(execution?.blocked());
      startBtn.disabled = blocked;
      if (scanStartBusy) {
        startBtn.setAttribute('aria-busy', 'true');
      } else if (typeof startBtn.removeAttribute === 'function') {
        startBtn.removeAttribute('aria-busy');
      }
      if (blocked) {
        startBtn.setAttribute('aria-disabled', 'true');
      } else if (typeof startBtn.removeAttribute === 'function') {
        startBtn.removeAttribute('aria-disabled');
      }
      if (totpPreviewInFlight) {
        startBtn.title = 'TOTP QR を読み取り中はスキャンを開始できません';
      } else if (activeUploads > 0) {
        startBtn.title = 'ファイルをアップロード中はスキャンを開始できません';
      } else {
        startBtn.title = '';
      }
    }

    function cancelPendingTransfers() {
      transfer?.leave();
      transferGeneration += 1;
      activeAbortControllers.forEach((ctrl) => {
        try { ctrl.abort(); } catch (_) {}
      });
      activeAbortControllers.clear();
      activeUploads = 0;
      totpPreviewInFlight = false;
      fieldUploadControls.forEach((ctrl) => {
        ctrl.resetInFlight();
      });
      syncStartButtonState();
    }

    async function postMultipart(endpoint, file, extraOptions) {
      const fd = new FormData();
      fd.append('file', file);
      const abortCtrl = typeof AbortController === 'function' ? new AbortController() : null;
      if (abortCtrl) activeAbortControllers.add(abortCtrl);
      const reqOpts = Object.assign({}, extraOptions || {}, abortCtrl ? { signal: abortCtrl.signal } : {});
      try {
        if (options.api && typeof options.api.post === 'function') {
          return await options.api.post(endpoint, fd, reqOpts);
        }
        if (typeof fetch !== 'function') {
          return { ok: false, kind: 'network_error', status: 0, data: null, errorMessage: 'fetch unavailable' };
        }
        const fetchInit = {
          method: 'POST',
          body: fd,
          credentials: 'same-origin',
        };
        if (reqOpts.cache) fetchInit.cache = reqOpts.cache;
        if (reqOpts.signal) fetchInit.signal = reqOpts.signal;
        let resp;
        try {
          resp = await fetch(endpoint, fetchInit);
        } catch (err) {
          if (err && err.name === 'AbortError') {
            return { ok: false, kind: 'aborted', status: 0, data: null, errorMessage: 'aborted' };
          }
          return { ok: false, kind: 'network_error', status: 0, data: null, errorMessage: err && err.message ? err.message : 'network error' };
        }
        let parsed = null;
        try {
          parsed = await resp.json();
        } catch (_) {
          parsed = null;
        }
        if (resp.status === 401) {
          return { ok: false, kind: 'unauthorized', status: 401, data: parsed, errorMessage: 'Unauthorized' };
        }
        if (!resp.ok) {
          return { ok: false, kind: 'http_error', status: resp.status, data: parsed, errorMessage: resp.statusText || `HTTP ${resp.status}` };
        }
        return { ok: true, kind: 'success', status: resp.status, data: parsed, errorMessage: null };
      } finally {
        if (abortCtrl) activeAbortControllers.delete(abortCtrl);
      }
    }

    function setTransferStatus(el, kind, message) {
      if (!el) return;
      el.className = `setup-upload-status ${kind ? 'is-' + kind : ''}`.trim();
      el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
      el.textContent = message || '';
      el.hidden = !message;
    }

    function attachUploadControl(key, input, wrapper, labelText) {
      const accept = UPLOAD_FIELD_ACCEPTS[key];
      if (!accept || !input || !wrapper) return;
      const row = doc.createElement('div');
      row.className = 'setup-upload-row';

      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm setup-upload-btn';
      btn.dataset.uploadBtnFor = key;
      btn.textContent = 'ファイルを選択してアップロード';
      btn.setAttribute('aria-label', `${labelText || key} をアップロード`);

      const fileInput = doc.createElement('input');
      fileInput.type = 'file';
      fileInput.id = `up_${key}`;
      fileInput.dataset.uploadFor = key;
      fileInput.accept = accept;
      fileInput.hidden = true; // 操作はラベル付きのボタンから行う

      const statusEl = doc.createElement('div');
      statusEl.className = 'setup-upload-status';
      statusEl.dataset.uploadStatusFor = key;
      statusEl.setAttribute('role', 'status');
      statusEl.setAttribute('aria-live', 'polite');
      statusEl.hidden = true;

      row.appendChild(btn);
      row.appendChild(fileInput);
      row.appendChild(statusEl);
      if (input.nextSibling && typeof wrapper.insertBefore === 'function') {
        wrapper.insertBefore(row, input.nextSibling);
      } else {
        wrapper.appendChild(row);
      }

      let inFlight = false;
      let localSeq = 0;

      const syncControlDisabled = () => {
        const locked = wrapper.dataset.notApplicable === 'true' || input.dataset?.envLocked === 'true';
        const dis = Boolean(inFlight || locked);
        btn.disabled = dis;
        fileInput.disabled = dis;
      };

      btn.addEventListener('click', () => {
        if (inFlight || btn.disabled || !isSetupActive()) return;
        fileInput.click();
      });

      fileInput.addEventListener('change', async () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file || inFlight || !isSetupActive()) return;
        const valueAtStart = input.value;
        inFlight = true;
        localSeq += 1;
        const mySeq = localSeq;
        const myGen = transferGeneration;
        activeUploads += 1;
        syncControlDisabled();
        syncStartButtonState();
        setTransferStatus(statusEl, 'loading', 'アップロード中…');
        try {
          const res = await postMultipart('/api/v1/upload', file, {});
          if (!isSetupActive() || mySeq !== localSeq || myGen !== transferGeneration || (res && res.kind === 'aborted')) {
            return;
          }
          if (res && res.ok && res.data && typeof res.data.path === 'string') {
            const safeName = String(res.data.name || file.name || 'file');
            const sizeText = formatByteSize(res.data.size != null ? res.data.size : file.size);
            if (input.value === valueAtStart) {
              input.value = res.data.path;
              markSource(key, 'screen');
              handleConfigChange();
              setTransferStatus(statusEl, 'success', `✓ ${safeName} (${sizeText})`);
            } else {
              // アップロード中に利用者が欄を書き換えた場合は上書きせず、アップロード先パスを状態欄へ示す。
              setTransferStatus(
                statusEl,
                'success',
                `✓ ${safeName} (${sizeText}) をアップロード済み（手入力を保持。保存先: ${res.data.path}）`,
              );
            }
          } else {
            // 失敗時は前の値を消さない。
            setTransferStatus(statusEl, 'error', `✗ ${describeTransferError(res, 'アップロードに失敗しました')}`);
          }
        } finally {
          inFlight = false;
          if (myGen === transferGeneration) {
            activeUploads = Math.max(0, activeUploads - 1);
          }
          if (!destroyed) {
            try { fileInput.value = ''; } catch (_) {}
            syncControlDisabled();
            syncStartButtonState();
          }
        }
      });

      fieldUploadControls.set(key, {
        syncDisabled: syncControlDisabled,
        resetInFlight: () => {
          inFlight = false;
          try { fileInput.value = ''; } catch (_) {}
          if (statusEl.className && statusEl.className.includes('is-loading')) {
            setTransferStatus(statusEl, '', '');
          }
          syncControlDisabled();
        },
      });
    }

    function attachTotpQrPreview(input, wrapper) {
      if (!input || !wrapper) return;
      const row = doc.createElement('div');
      row.className = 'setup-upload-row';

      const btn = doc.createElement('button');
      btn.type = 'button';
      btn.id = 'upMfaTotpQrBtn';
      btn.className = 'btn btn-secondary btn-sm setup-upload-btn';
      btn.dataset.totpQrBtn = 'true';
      btn.textContent = 'QR 画像を読み取って確認';
      btn.setAttribute('aria-label', 'TOTP QR 画像を読み取って登録情報を確認');

      const fileInput = doc.createElement('input');
      fileInput.type = 'file';
      fileInput.id = 'upMfaTotpQr';
      fileInput.dataset.totpQrInput = 'true';
      fileInput.accept = '.png,.jpg,.jpeg,.webp,.bmp,.gif';
      fileInput.hidden = true; // 操作はラベル付きのボタンから行う

      const statusEl = doc.createElement('div');
      statusEl.id = 'upMfaTotpQrStatus';
      statusEl.className = 'setup-upload-status';
      statusEl.setAttribute('role', 'status');
      statusEl.setAttribute('aria-live', 'polite');
      statusEl.hidden = true;

      row.appendChild(btn);
      row.appendChild(fileInput);
      row.appendChild(statusEl);
      if (input.nextSibling && typeof wrapper.insertBefore === 'function') {
        wrapper.insertBefore(row, input.nextSibling);
      } else {
        wrapper.appendChild(row);
      }

      let inFlight = false;
      let localSeq = 0;

      const syncControlDisabled = () => {
        const locked = wrapper.dataset.notApplicable === 'true' || input.dataset?.envLocked === 'true';
        const dis = Boolean(inFlight || locked);
        btn.disabled = dis;
        fileInput.disabled = dis;
      };

      btn.addEventListener('click', () => {
        if (inFlight || btn.disabled || !isSetupActive()) return;
        fileInput.click();
      });

      fileInput.addEventListener('change', async () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file || inFlight || !isSetupActive()) return;
        inFlight = true;
        totpPreviewInFlight = true;
        localSeq += 1;
        const mySeq = localSeq;
        const myGen = transferGeneration;
        syncControlDisabled();
        syncStartButtonState();
        setTransferStatus(statusEl, 'loading', 'QR を読み取り、TOTP 登録情報を確認中…');
        try {
          const res = await postMultipart('/api/v1/mfa/totp/preview', file, { cache: 'no-store' });
          if (!isSetupActive() || mySeq !== localSeq || myGen !== transferGeneration || (res && res.kind === 'aborted')) {
            return;
          }
          if (res && res.ok && res.data && typeof res.data.secret === 'string' && res.data.secret) {
            const d = res.data;
            const mfaTypeEl = fieldMap['mfa_type'];
            const secretEl = fieldMap['mfa_totp_secret'];
            const uriEl = fieldMap['mfa_totp_uri'];
            const qrEl = fieldMap['mfa_totp_qr'];
            const digitsEl = fieldMap['mfa_totp_digits'];
            const periodEl = fieldMap['mfa_totp_period'];
            const algoEl = fieldMap['mfa_totp_algorithm'];
            if (mfaTypeEl) mfaTypeEl.value = 'totp';
            if (secretEl) secretEl.value = d.secret;
            if (uriEl) uriEl.value = '';
            if (qrEl) qrEl.value = '';
            if (digitsEl && d.digits != null) digitsEl.value = String(d.digits);
            if (periodEl && d.period != null) periodEl.value = String(d.period);
            if (algoEl && d.algorithm != null) algoEl.value = String(d.algorithm);
            markSource('mfa_totp_secret', 'screen');
            handleConfigChange();
            // 画面には発行者・桁数・周期・方式だけを出す（秘密は password 欄のみ）。
            const issuerText = d.issuer ? `発行者: ${String(d.issuer)} / ` : '';
            const digitsText = String(d.digits != null ? d.digits : 6);
            const periodText = String(d.period != null ? d.period : 30);
            const algoText = String(d.algorithm || 'SHA1');
            setTransferStatus(
              statusEl,
              'success',
              `✓ TOTP 確認済み（${issuerText}${digitsText}桁・${periodText}秒・${algoText}）。秘密はパスワード欄へ反映しました。`,
            );
          } else {
            // 失敗時は前の値を消さない。
            setTransferStatus(statusEl, 'error', `✗ ${describeTransferError(res, 'QR を読み取れませんでした')}`);
          }
        } finally {
          inFlight = false;
          if (myGen === transferGeneration) {
            totpPreviewInFlight = false;
          }
          if (!destroyed) {
            try { fileInput.value = ''; } catch (_) {}
            syncControlDisabled();
            syncStartButtonState();
          }
        }
      });

      fieldUploadControls.set('mfa_totp_qr', {
        syncDisabled: syncControlDisabled,
        resetInFlight: () => {
          inFlight = false;
          try { fileInput.value = ''; } catch (_) {}
          if (statusEl.className && statusEl.className.includes('is-loading')) {
            setTransferStatus(statusEl, '', '');
          }
          syncControlDisabled();
        },
      });
    }

    fieldWrappers.forEach((wrapper) => {
      const key = wrapper.dataset.fieldKey;
      const input = fieldMap[key];
      if (!key || !input) return;
      if (UPLOAD_FIELD_ACCEPTS[key]) {
        attachUploadControl(key, input, wrapper, fieldsByKey[key]?.label || key);
      } else if (key === 'mfa_totp_qr') {
        attachTotpQrPreview(input, wrapper);
      }
    });

    // ─── Server-Side State (fixed / configured values) ───────────
    (function showServerState() {
      const server = options.serverDefaults;
      if (!server) return;
      const isEn = isEnglish;
      const wrapperOf = (key) => fieldWrappers.find((item) => item.dataset.fieldKey === key);
      const addNote = (wrapper, className, text) => {
        const note = doc.createElement('div');
        note.className = `${className} setup-readiness-desc`;
        note.textContent = text;
        wrapper.appendChild(note);
      };

      const scopeNote = doc.createElement('div');
      scopeNote.id = 'setupScopeNote';
      scopeNote.className = 'setup-readiness-desc';
      scopeNote.textContent = isEn
        ? 'Changes on this page apply to this scan only. The config file is not modified.'
        : 'この画面の変更は、この検査だけに適用します。設定ファイルは書き換えません。';
      header.appendChild(scopeNote);

      fieldWrappers.forEach((wrapper) => {
        const key = wrapper.dataset.fieldKey;
        // 一覧の入力（アカウント・フロー）は単一の初期値を持たない。
        if (!key || key === 'accounts' || key === 'flows') return;
        const note = doc.createElement('div');
        note.className = 'setup-field-source setup-readiness-desc';
        sourceNotes.set(key, note);
        wrapper.appendChild(note);
        markSource(key, (server.env_locked || {})[key] ? 'env' : ((server.setting_sources || {})[key] || 'default'));
        if (typeof wrapper.addEventListener === 'function') {
          ['input', 'change'].forEach((type) => wrapper.addEventListener(type, () => markSource(key, 'screen')));
        }
      });

      // 環境変数で固定されている項目は、実際に使う値を読み取り専用で見せる。
      Object.entries(server.env_locked || {}).forEach(([key, lock]) => {
        const control = fieldMap[key];
        const wrapper = wrapperOf(key);
        if (!control || !wrapper) return;
        if (typeof lock.value === 'boolean') control.checked = lock.value;
        else control.value = lock.value;
        control.disabled = true;
        control.dataset.envLocked = 'true';
        addNote(wrapper, 'setup-env-lock', isEn ? `Fixed by ${lock.env}` : `環境変数 ${lock.env} で固定`);
      });

      // 設定ファイルの除外は外せない。入力欄は追加分だけ。
      Object.entries(server.locked_exclusions || {}).forEach(([key, lines]) => {
        const wrapper = wrapperOf(key);
        if (!wrapper || !lines.length) return;
        addNote(wrapper, 'setup-locked-exclusions', isEn
          ? `Always excluded by the config file (edit the file to remove): ${lines.join(', ')}. Add more above.`
          : `設定ファイルの除外（画面では外せません。外すには設定ファイルを編集）: ${lines.join(', ')}。上の欄には追加分を入力します。`);
      });

      // 秘密の値は受け取らない。設定ファイルにあることだけを示す（空欄ならサーバーが補う）。
      (server.configured_secrets || []).forEach((key) => {
        const control = fieldMap[key];
        if (control) {
          control.placeholder = isEn ? 'Set in the config file (leave blank to use it)' : '設定ファイルに設定あり（空欄ならその値を使う）';
        }
      });

      Object.entries(server.role_models || {}).forEach(([role, model]) => {
        const grid = fieldMap.role_models;
        const id = 'cfg' + role.charAt(0).toUpperCase() + role.slice(1) + 'Model';
        const input = grid && typeof grid.querySelector === 'function' ? grid.querySelector(`#${id}`) : null;
        if (input) input.value = model;
      });
    })();

    // ─── LLM Connection Test & Model Discovery (AI Tab) ──────────
    (function setupLlmProbeControls() {
      const aiPanel = panelContainers && panelContainers.ai && panelContainers.ai.basic;
      if (!aiPanel || typeof doc.createElement !== 'function') return;

      const DISCOVERY_SUPPORTED = new Set(['ollama', 'openai', 'openai_compatible']);
      const llmModelsCache = new Map(); // memory-only, keyed by "provider::baseUrl"
      let activeFetchedKey = null;
      let activeFetchedModels = null;
      let llmTestInFlight = false;
      let llmModelsInFlight = false;

      const isEn = () => String((doc.documentElement && doc.documentElement.lang) || 'ja').toLowerCase().startsWith('en');
      const byId = (id) => (typeof root.querySelector === 'function' ? root.querySelector(`#${id}`) : null) ||
        (typeof container.querySelector === 'function' ? container.querySelector(`#${id}`) : null) ||
        (typeof doc.getElementById === 'function' ? doc.getElementById(id) : null);
      const getControlValue = (id) => {
        const el = byId(id);
        return el && typeof el.value === 'string' ? el.value : '';
      };
      const getCheckboxValue = (id) => {
        const el = byId(id);
        return Boolean(el && el.checked);
      };
      const activeModelInputFor = (provider) => {
        if (currentMode === 'agent') {
          const ag = byId('agentModel');
          if (ag) return ag;
        }
        if (currentMode === 'hybrid') {
          const hy = byId('hybridModel');
          if (hy) return hy;
        }
        if (provider === 'ollama') return byId('cfgOllamaModel');
        if (provider === 'openai' || provider === 'openai_compatible') return byId('cfgOpenaiModel');
        if (provider === 'gemini') return byId('cfgGeminiModel');
        if (provider === 'claude') return byId('cfgClaudeModel');
        return null;
      };
      const getEffectiveLlmConnection = () => {
        let provider;
        let ollamaUrl = 'http://localhost:11434';
        if (currentMode === 'agent') {
          provider = getControlValue('agentLlm') || getControlValue('cfgLlm') || 'ollama';
          ollamaUrl = getControlValue('agentOllamaUrl').trim() || 'http://localhost:11434';
        } else if (currentMode === 'hybrid') {
          provider = getControlValue('hybridLlm') || getControlValue('cfgLlm') || 'claude';
          ollamaUrl = getControlValue('hybridOllamaUrl').trim() || 'http://localhost:11434';
        } else {
          provider = getControlValue('cfgLlm') || 'ollama';
        }
        const openaiBaseUrl = provider === 'openai_compatible' ? getControlValue('cfgLlmBaseUrl').trim() : '';
        return { mode: currentMode, provider, ollamaUrl, openaiBaseUrl };
      };
      const connectionCacheKey = (conn) => {
        const c = conn || getEffectiveLlmConnection();
        if (c.provider === 'openai_compatible') return `${c.mode}::${c.provider}::${c.openaiBaseUrl}`;
        if (c.provider === 'ollama') return `${c.mode}::${c.provider}::${c.ollamaUrl}`;
        return `${c.mode}::${c.provider}::`;
      };
      const buildLlmProbePayload = () => {
        const { provider, ollamaUrl, openaiBaseUrl } = getEffectiveLlmConnection();
        const sendPolicy = getControlValue('cfgLlmSendPolicy') || 'local_only';
        const allowExternal = getCheckboxValue('cfgAllowExternalLlm');
        const rawAllowed = getControlValue('cfgAllowedLlmEndpoints').trim();
        const allowedEndpoints = rawAllowed ? rawAllowed.split(/[\s,]+/).filter(Boolean) : [];
        const payload = {
          provider,
          llm_send_policy: sendPolicy,
          allow_external_llm: allowExternal,
          allowed_llm_endpoints: allowedEndpoints,
        };
        if (provider === 'ollama') payload.ollama_url = ollamaUrl;
        if (provider === 'openai_compatible' && openaiBaseUrl) payload.openai_base_url = openaiBaseUrl;
        return payload;
      };

      const probeBox = doc.createElement('div');
      probeBox.className = 'setup-llm-probe';
      probeBox.id = 'setupLlmProbeBox';

      const actionsRow = doc.createElement('div');
      actionsRow.className = 'setup-llm-probe-actions';

      const testBtn = doc.createElement('button');
      testBtn.type = 'button';
      testBtn.id = 'setupLlmTestBtn';
      testBtn.className = 'history-btn setup-llm-probe-btn';
      testBtn.textContent = isEn() ? 'Test connection' : '接続テスト';

      const fetchBtn = doc.createElement('button');
      fetchBtn.type = 'button';
      fetchBtn.id = 'setupLlmFetchModelsBtn';
      fetchBtn.className = 'history-btn setup-llm-probe-btn';
      fetchBtn.textContent = isEn() ? 'Fetch models' : 'モデル一覧を取得';

      actionsRow.appendChild(testBtn);
      actionsRow.appendChild(fetchBtn);
      probeBox.appendChild(actionsRow);

      const unsupportedNote = doc.createElement('div');
      unsupportedNote.id = 'setupLlmModelsUnsupportedNote';
      unsupportedNote.className = 'setup-llm-probe-note';
      unsupportedNote.setAttribute('role', 'status');
      unsupportedNote.setAttribute('aria-live', 'polite');
      unsupportedNote.hidden = true;
      probeBox.appendChild(unsupportedNote);

      const testStatus = doc.createElement('div');
      testStatus.id = 'setupLlmTestStatus';
      testStatus.className = 'setup-llm-probe-status';
      testStatus.setAttribute('role', 'status');
      testStatus.setAttribute('aria-live', 'polite');
      testStatus.hidden = true;
      probeBox.appendChild(testStatus);

      const modelsStatus = doc.createElement('div');
      modelsStatus.id = 'setupLlmModelsStatus';
      modelsStatus.className = 'setup-llm-probe-status';
      modelsStatus.setAttribute('role', 'status');
      modelsStatus.setAttribute('aria-live', 'polite');
      modelsStatus.hidden = true;
      probeBox.appendChild(modelsStatus);

      const modelWarning = doc.createElement('div');
      modelWarning.id = 'setupLlmModelWarning';
      modelWarning.className = 'setup-llm-probe-warning';
      modelWarning.setAttribute('role', 'status');
      modelWarning.setAttribute('aria-live', 'polite');
      modelWarning.hidden = true;
      probeBox.appendChild(modelWarning);

      const datalist = doc.createElement('datalist');
      datalist.id = 'setupLlmModelsDatalist';
      probeBox.appendChild(datalist);

      const candidatesBox = doc.createElement('div');
      candidatesBox.id = 'setupLlmModelCandidates';
      candidatesBox.className = 'setup-llm-model-candidates';
      candidatesBox.hidden = true;

      const filterLabel = doc.createElement('label');
      filterLabel.setAttribute('for', 'setupLlmModelFilter');
      filterLabel.className = 'setup-llm-filter-label';
      filterLabel.textContent = isEn() ? 'Filter fetched models' : 'モデル候補を絞り込み';

      const filterInput = doc.createElement('input');
      filterInput.type = 'search';
      filterInput.id = 'setupLlmModelFilter';
      filterInput.className = 'setup-llm-filter-input';
      filterInput.placeholder = isEn() ? 'Filter by model name...' : 'モデル名で絞り込み...';

      const chipList = doc.createElement('div');
      chipList.id = 'setupLlmModelChipList';
      chipList.className = 'setup-llm-model-chip-list';

      candidatesBox.appendChild(filterLabel);
      candidatesBox.appendChild(filterInput);
      candidatesBox.appendChild(chipList);
      probeBox.appendChild(candidatesBox);
      aiPanel.appendChild(probeBox);

      ['cfgOllamaModel', 'cfgOpenaiModel', 'agentModel', 'hybridModel'].forEach((id) => {
        const inp = byId(id);
        if (inp && typeof inp.setAttribute === 'function') {
          inp.setAttribute('list', 'setupLlmModelsDatalist');
        }
      });

      const formatPolicyGuidance = (reason) => {
        const r = String(reason || '');
        if (isEn()) {
          if (r === 'invalid_endpoint_scheme' || r === 'invalid_endpoint') {
            return 'Blocked: invalid endpoint URL or scheme (must use http or https). Check the base URL format.';
          }
          const serverHint = 'Update config/wscan.yaml (llm.send_policy / llm.allow_external_llm / llm.allowed_endpoints) and restart the server; form values alone cannot widen permissions.';
          if (r === 'external_blocked_local_only') {
            return `Blocked by egress policy (protection, not a failure; local_only). ${serverHint}`;
          }
          if (r === 'external_llm_not_enabled') {
            return `Blocked by egress policy (protection, not a failure; external LLM not enabled). ${serverHint}`;
          }
          if (r === 'endpoint_not_allowed') {
            return `Blocked by egress policy (protection, not a failure; endpoint not in allowlist). ${serverHint}`;
          }
          if (r === 'policy_disabled') {
            return `Blocked by egress policy (protection, not a failure; send_policy is disabled). ${serverHint}`;
          }
          return `Blocked by egress policy (protection, not a failure; reason: ${r || 'policy'}). ${serverHint}`;
        }
        if (r === 'invalid_endpoint_scheme' || r === 'invalid_endpoint') {
          return 'URL の形式またはスキーム（http/https）が不正なため送信を止めました。正しいベース URL を入力してください。';
        }
        const serverHintJa = 'サーバー側設定（config/wscan.yaml の llm.send_policy / llm.allow_external_llm / llm.allowed_endpoints）を変更してサーバーを再起動してください。フォームの値では許可範囲を広げられません。';
        if (r === 'external_blocked_local_only') {
          return `ポリシーにより送信を保護・停止しました（失敗ではありません、local_only）。${serverHintJa}`;
        }
        if (r === 'external_llm_not_enabled') {
          return `ポリシーにより送信を保護・停止しました（失敗ではありません、外部 LLM 未許可）。${serverHintJa}`;
        }
        if (r === 'endpoint_not_allowed') {
          return `ポリシーにより送信を保護・停止しました（失敗ではありません、許可エンドポイント外）。${serverHintJa}`;
        }
        if (r === 'policy_disabled') {
          return `ポリシーにより送信を保護・停止しました（失敗ではありません、send_policy=disabled）。${serverHintJa}`;
        }
        return `ポリシーにより送信を保護・停止しました（失敗ではありません、理由: ${r || 'policy'}）。${serverHintJa}`;
      };

      const formatUpstreamError = (prefixJa, prefixEn, status, data) => {
        const parts = [];
        if (data && data.status_code) parts.push(`HTTP ${data.status_code}`);
        else if (status) parts.push(`HTTP ${status}`);
        if (data && (data.reason || data.error)) parts.push(String(data.reason || data.error));
        const detail = parts.length ? parts.join(' / ') : 'network_error';
        return isEn() ? `${prefixEn} (${detail}).` : `${prefixJa}（${detail}）。`;
      };

      const setStatusBox = (el, state, text) => {
        el.dataset.state = state;
        el.className = `setup-llm-probe-status setup-llm-probe-${state}`;
        el.textContent = text;
        el.hidden = !text;
      };

      const updateMissingModelWarning = () => {
        const conn = getEffectiveLlmConnection();
        const key = connectionCacheKey(conn);
        if (!activeFetchedModels || activeFetchedKey !== key || activeFetchedModels.length === 0) {
          modelWarning.hidden = true;
          modelWarning.textContent = '';
          return;
        }
        const inp = activeModelInputFor(conn.provider);
        const current = inp && typeof inp.value === 'string' ? inp.value.trim() : '';
        if (current && !activeFetchedModels.includes(current)) {
          modelWarning.textContent = isEn()
            ? `Configured model "${current}" was not found in the fetched list (kept unchanged).`
            : `設定済みモデル「${current}」は取得一覧に見つかりませんでした（自動変更はしません）。`;
          modelWarning.hidden = false;
        } else {
          modelWarning.hidden = true;
          modelWarning.textContent = '';
        }
      };

      const renderModelChips = (models, query) => {
        const q = String(query || '').trim().toLowerCase();
        if (typeof chipList.replaceChildren === 'function') chipList.replaceChildren();
        else while (chipList.firstChild) chipList.removeChild(chipList.firstChild);

        const filtered = (models || []).filter((m) => !q || String(m).toLowerCase().includes(q));
        filtered.forEach((modelName) => {
          const chip = doc.createElement('button');
          chip.type = 'button';
          chip.className = 'setup-llm-model-chip';
          chip.textContent = modelName;
          chip.addEventListener('click', () => {
            const { provider } = getEffectiveLlmConnection();
            const inp = activeModelInputFor(provider);
            if (inp) {
              inp.value = modelName;
              if (typeof inp.dispatchEvent === 'function' && typeof Event === 'function') {
                inp.dispatchEvent(new Event('input', { bubbles: true }));
                inp.dispatchEvent(new Event('change', { bubbles: true }));
              }
            }
            updateMissingModelWarning();
          });
          chipList.appendChild(chip);
        });
      };

      const invalidateDisplayedModels = () => {
        activeFetchedKey = null;
        activeFetchedModels = null;
        if (typeof datalist.replaceChildren === 'function') datalist.replaceChildren();
        else while (datalist.firstChild) datalist.removeChild(datalist.firstChild);
        if (typeof chipList.replaceChildren === 'function') chipList.replaceChildren();
        else while (chipList.firstChild) chipList.removeChild(chipList.firstChild);
        filterInput.value = '';
        candidatesBox.hidden = true;
        modelWarning.hidden = true;
        modelWarning.textContent = '';
        modelsStatus.hidden = true;
        modelsStatus.textContent = '';
      };

      const syncProbeControlsForProvider = () => {
        const { provider } = getEffectiveLlmConnection();
        const en = isEn();
        testBtn.textContent = en ? 'Test connection' : '接続テスト';
        fetchBtn.textContent = en ? 'Fetch models' : 'モデル一覧を取得';
        filterLabel.textContent = en ? 'Filter fetched models' : 'モデル候補を絞り込み';
        filterInput.placeholder = en ? 'Filter by model name...' : 'モデル名で絞り込み...';

        const canTest = provider !== 'none';
        testBtn.disabled = llmTestInFlight || !canTest;
        testBtn.setAttribute('aria-disabled', testBtn.disabled ? 'true' : 'false');

        const canDiscover = DISCOVERY_SUPPORTED.has(provider);
        fetchBtn.disabled = llmModelsInFlight || !canDiscover;
        fetchBtn.setAttribute('aria-disabled', fetchBtn.disabled ? 'true' : 'false');

        if (!canDiscover) {
          unsupportedNote.textContent = provider === 'none'
            ? (en ? 'Model discovery is unavailable when LLM is set to none.' : 'LLM が none のためモデル取得は利用できません。')
            : (en ? `Model discovery is not supported for ${provider}. Enter the model name manually.` : `このプロバイダ（${provider}）はモデル一覧の自動取得に非対応です。モデル名を手動入力してください。`);
          unsupportedNote.hidden = false;
        } else {
          unsupportedNote.hidden = true;
          unsupportedNote.textContent = '';
        }
      };

      const applyFetchedModels = (key, models) => {
        if (connectionCacheKey() !== key) return;
        activeFetchedKey = key;
        activeFetchedModels = models;
        if (typeof datalist.replaceChildren === 'function') datalist.replaceChildren();
        else while (datalist.firstChild) datalist.removeChild(datalist.firstChild);
        models.forEach((m) => {
          const opt = doc.createElement('option');
          opt.value = m;
          datalist.appendChild(opt);
        });
        filterInput.value = '';
        renderModelChips(models, '');
        candidatesBox.hidden = models.length === 0;
        updateMissingModelWarning();
      };

      filterInput.addEventListener('input', () => {
        if (activeFetchedModels) renderModelChips(activeFetchedModels, filterInput.value);
      });

      const postProbeJson = async (path, payload) => {
        if (typeof fetch !== 'function') {
          return { status: 0, data: { ok: false, reason: 'fetch_unavailable' } };
        }
        const resp = await fetch(path, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        let data = {};
        try {
          data = await resp.json();
        } catch (_) {
          data = {};
        }
        return { status: resp.status, data };
      };

      testBtn.addEventListener('click', async () => {
        if (llmTestInFlight) return;
        const conn = getEffectiveLlmConnection();
        if (conn.provider === 'none') return;
        const reqKey = connectionCacheKey(conn);
        llmTestInFlight = true;
        syncProbeControlsForProvider();
        setStatusBox(testStatus, 'loading', isEn() ? 'Testing connection...' : '接続テスト中...');
        try {
          const { status, data } = await postProbeJson('/api/v1/settings/llm/test', buildLlmProbePayload());
          if (connectionCacheKey() !== reqKey) return;
          if (status === 200 && data && data.ok) {
            if (data.reason === 'api_key_configured') {
              setStatusBox(
                testStatus,
                'ok',
                isEn()
                  ? `API key is configured on the server for ${conn.provider} (live endpoint connectivity not verified).`
                  : `サーバー側に API キーが設定済みです（${conn.provider}、実通信は未確認）。`
              );
            } else {
              const dest = data.destination || conn.provider;
              setStatusBox(testStatus, 'ok', isEn() ? `Connection succeeded (${dest}).` : `接続成功（${dest}）。`);
            }
          } else if (status === 403) {
            setStatusBox(testStatus, 'policy', formatPolicyGuidance(data && data.reason));
          } else if (status === 400 && data && data.reason === 'missing_api_key') {
            setStatusBox(
              testStatus,
              'missing_key',
              isEn()
                ? 'API key is not configured (set via environment variable; keys are not entered in the UI).'
                : 'API キーが未設定です（環境変数を確認してください。画面には入力しません）。'
            );
          } else {
            setStatusBox(
              testStatus,
              'error',
              formatUpstreamError('接続先に到達できないか上流エラーが発生しました', 'Endpoint unreachable or upstream error', status, data)
            );
          }
        } catch (err) {
          if (connectionCacheKey() !== reqKey) return;
          setStatusBox(
            testStatus,
            'error',
            formatUpstreamError(
              '接続先に到達できないか上流エラーが発生しました',
              'Endpoint unreachable or upstream error',
              0,
              { reason: err && err.message ? err.message : 'network_error' }
            )
          );
        } finally {
          llmTestInFlight = false;
          syncProbeControlsForProvider();
        }
      });

      fetchBtn.addEventListener('click', async () => {
        if (llmModelsInFlight) return;
        const conn = getEffectiveLlmConnection();
        if (!DISCOVERY_SUPPORTED.has(conn.provider)) return;
        const reqKey = connectionCacheKey(conn);
        llmModelsInFlight = true;
        syncProbeControlsForProvider();
        setStatusBox(modelsStatus, 'loading', isEn() ? 'Fetching models...' : 'モデル一覧を取得中...');
        try {
          const { status, data } = await postProbeJson('/api/v1/settings/llm/models', buildLlmProbePayload());
          if (connectionCacheKey() !== reqKey) return;
          if (status === 200 && data && data.ok && Array.isArray(data.models)) {
            const models = data.models.map((m) => String(m)).filter(Boolean);
            llmModelsCache.set(reqKey, models);
            applyFetchedModels(reqKey, models);
            setStatusBox(
              modelsStatus,
              'ok',
              isEn() ? `Loaded ${models.length} model(s).` : `${models.length} 件のモデル候補を取得しました。`
            );
          } else if (status === 403) {
            invalidateDisplayedModels();
            setStatusBox(modelsStatus, 'policy', formatPolicyGuidance(data && data.reason));
          } else if (status === 400 && data && data.reason === 'missing_api_key') {
            invalidateDisplayedModels();
            setStatusBox(
              modelsStatus,
              'missing_key',
              isEn()
                ? 'API key is not configured (set via environment variable; keys are not entered in the UI).'
                : 'API キーが未設定です（環境変数を確認してください。画面には入力しません）。'
            );
          } else {
            invalidateDisplayedModels();
            setStatusBox(
              modelsStatus,
              'error',
              formatUpstreamError('モデル一覧の取得に失敗しました', 'Failed to fetch models', status, data)
            );
          }
        } catch (err) {
          if (connectionCacheKey() !== reqKey) return;
          invalidateDisplayedModels();
          setStatusBox(
            modelsStatus,
            'error',
            formatUpstreamError(
              'モデル一覧の取得に失敗しました',
              'Failed to fetch models',
              0,
              { reason: err && err.message ? err.message : 'network_error' }
            )
          );
        } finally {
          llmModelsInFlight = false;
          syncProbeControlsForProvider();
        }
      });

      const onConnectionChanged = () => {
        testStatus.hidden = true;
        testStatus.textContent = '';
        const conn = getEffectiveLlmConnection();
        const key = connectionCacheKey(conn);
        if (DISCOVERY_SUPPORTED.has(conn.provider) && llmModelsCache.has(key)) {
          modelsStatus.hidden = true;
          modelsStatus.textContent = '';
          applyFetchedModels(key, llmModelsCache.get(key));
        } else {
          invalidateDisplayedModels();
        }
        syncProbeControlsForProvider();
      };
      onSetupModeChangedForProbe = onConnectionChanged;
      ['cfgLlm', 'cfgLlmBaseUrl', 'agentLlm', 'hybridLlm', 'agentOllamaUrl', 'hybridOllamaUrl'].forEach((id) => {
        const el = byId(id);
        if (el && typeof el.addEventListener === 'function') {
          el.addEventListener('change', onConnectionChanged);
          if (el.tagName === 'INPUT') el.addEventListener('input', onConnectionChanged);
        }
      });
      ['cfgOllamaModel', 'cfgOpenaiModel', 'agentModel', 'hybridModel'].forEach((id) => {
        const el = byId(id);
        if (el && typeof el.addEventListener === 'function') {
          el.addEventListener('input', updateMissingModelWarning);
        }
      });

      syncProbeControlsForProvider();
    })();

    // ─── Role-Effective LLM Read-Only Table ───────────────────────
    (function setupLlmEffectiveRolesTable() {
      const aiPanel = panelContainers && panelContainers.ai && panelContainers.ai.basic;
      if (!aiPanel || typeof doc.createElement !== 'function') return;
      const isEn = () => String((doc.documentElement && doc.documentElement.lang) || 'ja').toLowerCase().startsWith('en');

      const box = doc.createElement('div');
      box.id = 'setupLlmEffectiveBox';
      box.className = 'setup-llm-effective-box';

      const heading = doc.createElement('div');
      heading.className = 'setup-llm-effective-title';
      heading.textContent = isEn()
        ? 'Effective LLM by Role (read-only)'
        : '役割別の実効 LLM 接続（読み取り専用）';
      box.appendChild(heading);

      const wrap = doc.createElement('div');
      wrap.className = 'setup-llm-effective-table-wrap';
      const table = doc.createElement('table');
      table.id = 'setupLlmEffectiveTable';
      table.className = 'setup-llm-effective-table';

      const thead = doc.createElement('thead');
      const headRow = doc.createElement('tr');
      const headers = isEn()
        ? ['Role', 'Connection ID', 'Provider', 'Model', 'Source', 'Fallbacks (in order)']
        : ['役割', '接続 ID', 'プロバイダ', 'モデル', '出所', 'フォールバック候補（順）'];
      headers.forEach((label) => {
        const th = doc.createElement('th');
        th.setAttribute('scope', 'col');
        th.textContent = label;
        headRow.appendChild(th);
      });
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = doc.createElement('tbody');
      tbody.id = 'setupLlmEffectiveTbody';
      table.appendChild(tbody);
      wrap.appendChild(table);
      box.appendChild(wrap);
      aiPanel.appendChild(box);

      const renderRows = (rows) => {
        tbody.textContent = '';
        const list = Array.isArray(rows) ? rows : [];
        if (list.length === 0) {
          const tr = doc.createElement('tr');
          const td = doc.createElement('td');
          td.setAttribute('colspan', '6');
          td.textContent = isEn() ? 'No role mappings available.' : '役割別の接続情報はありません。';
          tr.appendChild(td);
          tbody.appendChild(tr);
          return;
        }
        list.forEach((item) => {
          if (!item || typeof item !== 'object') return;
          const tr = doc.createElement('tr');
          tr.dataset.role = String(item.role || '');
          ['role', 'connection_id', 'provider', 'model', 'source'].forEach((col) => {
            const td = doc.createElement('td');
            td.dataset.col = col;
            td.textContent = String(item[col] || '-');
            tr.appendChild(td);
          });
          const cell = doc.createElement('td');
          cell.dataset.col = 'fallbacks';
          const fallbacks = Array.isArray(item.fallbacks) ? item.fallbacks : [];
          if (!fallbacks.length) cell.textContent = '-';
          fallbacks.forEach((fb, index) => {
            const line = doc.createElement('div');
            const where = fb.external ? (isEn() ? 'external' : '外部') : (isEn() ? 'local' : 'ローカル');
            const verdict = fb.allowed ? (isEn() ? 'allowed' : '許可') : (isEn() ? 'blocked by policy' : '送信ポリシーで拒否');
            line.textContent = `${index + 1}. ${fb.connection_id} (${fb.provider} / ${fb.model || '-'}, ${where}, ${verdict})`;
            cell.appendChild(line);
          });
          tr.appendChild(cell);
          tbody.appendChild(tr);
        });
      };

      const loadEffectiveRoles = async () => {
        try {
          let data = null;
          if (options.api && typeof options.api.get === 'function') {
            const res = await options.api.get('/api/config/defaults');
            data = res && res.ok ? res.data : (res && Array.isArray(res.llm_effective_roles) ? res : null);
          } else if (typeof fetch === 'function') {
            const resp = await fetch('/api/config/defaults', { credentials: 'same-origin' });
            if (resp && resp.ok) data = await resp.json();
          }
          if (data && Array.isArray(data.llm_effective_roles)) {
            renderRows(data.llm_effective_roles);
          } else {
            renderRows([]);
          }
        } catch (_err) {
          renderRows([]);
        }
      };

      loadEffectiveRoles();
    })();

    // ─── Search Filtering Logic ──────────────────────────────────
    function filterFields(query) {
      const q = (query || '').trim().toLowerCase();
      let matchCount = 0;
      let totalFields = 0;

      fieldWrappers.forEach((wrapper) => {
        const key = wrapper.dataset.fieldKey || '';
        const field = fieldsByKey[key];
        const label = (field && field.label ? field.label : '').toLowerCase();
        const matches = !q || key.toLowerCase().includes(q) || label.includes(q);

        totalFields++;
        if (matches) {
          matchCount++;
          wrapper.classList.remove('setup-search-hidden');
          delete wrapper.dataset.searchFiltered;
        } else {
          wrapper.classList.add('setup-search-hidden');
          wrapper.dataset.searchFiltered = 'true';
        }
      });

      if (q) {
        searchCount.textContent = `${matchCount} / ${totalFields} 件一致`;
        searchCount.hidden = false;
        tabPanels.forEach((panel) => {
          const details = (panel.querySelector ? panel.querySelector('details') : null) ||
            Array.from(panel.children || []).find((c) => c && c.tagName === 'details');
          if (details) {
            const children = Array.from(details.children || []);
            const hasMatch = children.some((c) => {
              if (c && c.classList && (typeof c.classList.contains === 'function' ? c.classList.contains('setup-grid') : c.className?.includes('setup-grid'))) {
                const subChildren = Array.from(c.children || []);
                return subChildren.some((w) => w && w.dataset && !w.dataset.searchFiltered);
              }
              return c && c.dataset && !c.dataset.searchFiltered;
            });
            if (hasMatch) details.open = true;
          }
        });
      } else {
        searchCount.hidden = true;
        searchCount.textContent = '';
      }
      return matchCount;
    }

    searchInput.addEventListener('input', () => {
      filterFields(searchInput.value);
    });

    // ─── Preset Diff & Effective Config Display ──────────────────
    let currentPreset = null;

    function renderEffectiveUnavailable(reason) {
      if (typeof effectiveSection.replaceChildren === 'function') {
        effectiveSection.replaceChildren();
      } else {
        while (effectiveSection.firstChild) effectiveSection.removeChild(effectiveSection.firstChild);
      }
      effectiveSection.hidden = false;

      const unavail = doc.createElement('div');
      unavail.className = 'setup-effective-unavailable';
      unavail.setAttribute('role', 'alert');
      unavail.id = 'setupEffectiveUnavailable';
      unavail.textContent = `実効設定・プロファイル差分を取得できませんでした (${reason || 'unavailable'})`;
      effectiveSection.appendChild(unavail);
    }

    function renderEffectiveDiff(effectiveData, profile) {
      if (typeof effectiveSection.replaceChildren === 'function') {
        effectiveSection.replaceChildren();
      } else {
        while (effectiveSection.firstChild) effectiveSection.removeChild(effectiveSection.firstChild);
      }
      effectiveSection.hidden = false;

      const diff = (effectiveData && effectiveData.diff) || {};
      const diffKeys = Object.keys(diff);
      const profLabel = (profile && profile.label) || (effectiveData && effectiveData.profile) || 'プロファイル';

      const secHeader = doc.createElement('div');
      secHeader.className = 'setup-effective-header';
      const titleSpan = doc.createElement('span');
      titleSpan.className = 'setup-effective-title';
      titleSpan.textContent = `プロファイル変更差分: ${profLabel}`;
      const badgeSpan = doc.createElement('span');
      badgeSpan.className = 'setup-effective-badge';
      badgeSpan.textContent = `${diffKeys.length} 項目変更`;
      secHeader.appendChild(titleSpan);
      secHeader.appendChild(badgeSpan);
      effectiveSection.appendChild(secHeader);

      if (Array.isArray(effectiveData.invalid_keys) && effectiveData.invalid_keys.length > 0) {
        const incompNote = doc.createElement('div');
        incompNote.className = 'setup-incompatible-note';
        incompNote.textContent = `※ 宣言の制約に適合しない現在設定 (${effectiveData.invalid_keys.length} 件: ${effectiveData.invalid_keys.join(', ')}) は宣言既定値に置き換えて解決しました`;
        effectiveSection.appendChild(incompNote);
      }

      const diffList = doc.createElement('div');
      diffList.id = 'setupEffectiveDiffList';
      diffList.className = 'setup-effective-diff-list';

      if (diffKeys.length === 0) {
        const empty = doc.createElement('div');
        empty.className = 'setup-effective-empty';
        empty.textContent = '既定値からの変更項目はありません';
        diffList.appendChild(empty);
      } else {
        diffKeys.forEach((key) => {
          const item = diff[key] || {};
          const field = fieldsByKey[key];
          const label = field && field.label ? field.label : key;

          const row = doc.createElement('div');
          row.className = 'setup-effective-diff-item';
          row.dataset.fieldKey = key;

          const keyEl = doc.createElement('span');
          keyEl.className = 'setup-diff-key';
          keyEl.textContent = `${label} (${key}):`;

          const beforeEl = doc.createElement('span');
          beforeEl.className = 'setup-diff-before';
          beforeEl.textContent = formatValue(item.before);

          const arrowEl = doc.createElement('span');
          arrowEl.className = 'setup-diff-arrow';
          arrowEl.textContent = ' → ';

          const afterEl = doc.createElement('span');
          afterEl.className = 'setup-diff-after';
          afterEl.textContent = formatValue(item.after);

          row.appendChild(keyEl);
          row.appendChild(beforeEl);
          row.appendChild(arrowEl);
          row.appendChild(afterEl);
          diffList.appendChild(row);
        });
      }
      effectiveSection.appendChild(diffList);

      const values = (effectiveData && effectiveData.values) || {};
      const valKeys = Object.keys(values);
      if (valKeys.length > 0) {
        const details = doc.createElement('details');
        details.className = 'setup-effective-config-details';
        const summary = doc.createElement('summary');
        summary.textContent = `実効設定値 (${valKeys.length} 項目)`;
        const grid = doc.createElement('div');
        grid.className = 'setup-effective-config-grid';

        valKeys.forEach((k) => {
          const v = values[k];
          const field = fieldsByKey[k];
          const label = field && field.label ? field.label : k;

          const valItem = doc.createElement('div');
          valItem.className = 'setup-effective-val-item';
          valItem.dataset.fieldKey = k;
          valItem.textContent = `${label}: ${formatValue(v)}`;
          grid.appendChild(valItem);
        });

        details.appendChild(summary);
        details.appendChild(grid);
        effectiveSection.appendChild(details);
      }
    }

    async function applyPreset(profId, updateFields = true) {
      if (currentMode === 'agent') return false;
      const profile = profiles[profId];
      if (!profile) return false;
      currentPreset = profId;

      Object.entries(presetButtons).forEach(([id, b]) => {
        if (typeof b.classList?.toggle === 'function') {
          b.classList.toggle('active', id === profId);
        }
      });

      if (updateFields && profile.overrides) {
        for (const [key, value] of Object.entries(profile.overrides)) {
          markSource(key, 'preset');
          if (key.startsWith('toggles.')) {
            const toggleKey = key.slice(8);
            const cb = (typeof doc.querySelector === 'function') ? doc.querySelector(`input[data-toggle="${toggleKey}"]`) : null;
            if (cb) cb.checked = Boolean(value);
          } else if (key === 'checks') {
            const cbs = (typeof doc.querySelectorAll === 'function') ? doc.querySelectorAll('#setupChecks input[type=checkbox]') : [];
            cbs.forEach((cb) => {
              cb.checked = Array.isArray(value) && value.includes(cb.value);
            });
          } else {
            const elId = KEY_TO_ID_MAP[key];
            const el = (elId && typeof doc.getElementById === 'function') ? doc.getElementById(elId) : null;
            if (el) {
              const previous = el.value; el.value = value != null ? String(value) : '';
              if (el.value !== previous && /llm|model/i.test(key)) doc.getElementById('cfgLlmConnection')?.useScreen?.();
            }
          }
        }
      }

      presetNote.textContent = `適用中: ${profile.label || profId}`;

      try {
        let data = null;
        if (options.effectiveConfig && options.effectiveConfig.profile === profId && options.effectiveConfig.mode === currentMode) {
          data = options.effectiveConfig;
        } else if (typeof options.fetchEffectiveConfig === 'function') {
          data = await options.fetchEffectiveConfig(currentMode, profId);
        } else if (options.api && typeof options.api.get === 'function') {
          const endpoint = options.effectiveEndpoint || '/api/v1/settings/effective';
          const params = `mode=${encodeURIComponent(currentMode)}&profile=${encodeURIComponent(profId)}&schema_version=${encodeURIComponent(SCHEMA_VERSION)}`;
          const res = await options.api.get(`${endpoint}?${params}`);
          if (!res || !res.ok || !res.data) {
            throw new Error(res && res.error ? res.error : 'unavailable');
          }
          data = res.data;
        } else if (typeof fetch === 'function') {
          const endpoint = options.effectiveEndpoint || '/api/v1/settings/effective';
          const params = `mode=${encodeURIComponent(currentMode)}&profile=${encodeURIComponent(profId)}&schema_version=${encodeURIComponent(SCHEMA_VERSION)}`;
          const res = await fetch(`${endpoint}?${params}`);
          if (!res.ok) {
            throw new Error(`HTTP ${res.status}`);
          }
          data = await res.json();
        } else {
          throw new Error('API client unavailable');
        }

        if (!data || typeof data !== 'object' ||
            data.schema_version !== SCHEMA_VERSION || data.manifest_kind !== 'effective_config' ||
            data.mode !== currentMode || data.profile !== profId ||
            !data.values || typeof data.values !== 'object' || Array.isArray(data.values) ||
            !data.diff || typeof data.diff !== 'object' || Array.isArray(data.diff)) {
          throw new Error('設定宣言と一致しない応答です');
        }

        renderEffectiveDiff(data, profile);
        presetNote.textContent = `適用済み: ${profile.label || profId}`;
        handleConfigChange();
        return true;
      } catch (err) {
        renderEffectiveUnavailable(err ? (err.message || String(err)) : 'unavailable');
        presetNote.textContent = `適用失敗: ${profile.label || profId}`;
        handleConfigChange();
        return false;
      }
    }

    // ─── Mode Switching Logic ────────────────────────────────────
    function applyMode(mode) {
      currentMode = mode;
      if (typeof onSetupModeChangedForProbe === 'function') onSetupModeChangedForProbe();
      modes.forEach((m) => {
        const btn = modeButtons[m.id];
        const isSelected = m.id === mode;
        if (typeof btn.classList?.toggle === 'function') {
          btn.classList.toggle('active', isSelected);
        }
        btn.setAttribute('aria-checked', isSelected ? 'true' : 'false');
      });

      const isAgent = mode === 'agent';
      Object.entries(presetButtons).forEach(([profId, btn]) => {
        btn.disabled = isAgent;
        if (isAgent && typeof btn.classList?.remove === 'function') {
          btn.classList.remove('active');
        }
      });

      if (isAgent) {
        currentPreset = null;
        effectiveSection.hidden = true;
        presetNote.textContent = '※ Agent モードではプロファイルは指定できません';
      } else {
        presetNote.textContent = currentPreset ? `適用済み: ${profiles[currentPreset]?.label || currentPreset}` : '';
        if (currentPreset) {
          applyPreset(currentPreset, false);
        }
      }

      // Start scan button label
      if (mode === 'agent') {
        startBtn.textContent = '▶ Agent スキャン開始';
      } else if (mode === 'hybrid') {
        startBtn.textContent = '▶ ハイブリッドスキャン開始';
      } else {
        startBtn.textContent = '▶ スキャン開始';
      }

      const tvModeNote = doc && typeof doc.getElementById === 'function' ? doc.getElementById('cfgTestValueModeNote') : null;
      if (tvModeNote) {
        if (mode === 'agent') {
          tvModeNote.textContent = 'Agent モード: 共有解決器からの任意提案として利用します（Agent が別の値を選ぶことは妨げません）。';
        } else if (mode === 'hybrid') {
          tvModeNote.textContent = 'Hybrid モード: Phase 1 偵察は Agent 提案、Phase 2 は同じ開始スナップショットの確定値を使用します。';
        } else {
          tvModeNote.textContent = '通常モード: 開始時に確定した正常入力値を決定論的に使用します。';
        }
      }

      // 入れ子の操作部品（アカウント/フローの追加・削除ボタン、検査一覧など）も同じ有効/無効に揃える。
      const setNestedControlsDisabled = (control, disabled) => {
        const subs = typeof control.querySelectorAll === 'function'
          ? Array.from(control.querySelectorAll('input,select,textarea,button'))
          : (Array.isArray(control.children)
            ? control.children.map((c) => (c.children && c.children[0]) || c)
            : []);
        subs.forEach((sub) => {
          if (!sub || sub.disabled === undefined) return;
          sub.disabled = disabled;
          if (disabled) {
            if (typeof sub.setAttribute === 'function') sub.setAttribute('aria-disabled', 'true');
          } else if (typeof sub.removeAttribute === 'function') {
            sub.removeAttribute('aria-disabled');
          }
        });
      };

      // Mode applicability: fields not applicable to the selected mode
      // are shown as not applicable with the reason from the declaration.
      fieldWrappers.forEach((wrapper) => {
        const key = wrapper.dataset.fieldKey;
        const field = fieldsByKey[key];
        let fieldModes = [];
        try {
          fieldModes = JSON.parse(wrapper.dataset.modes || '[]');
        } catch (_) {
          fieldModes = field && Array.isArray(field.applicable_modes) ? field.applicable_modes : [];
        }
        const isApplicable = !fieldModes.length || fieldModes.includes(mode);

        let naBadge = (typeof wrapper.querySelector === 'function' ? wrapper.querySelector('.setup-na-badge') : null) ||
          (Array.isArray(wrapper.children) ? wrapper.children.find((c) => c && c.className && c.className.includes('setup-na-badge')) : null);

        if (!isApplicable) {
          if (typeof wrapper.classList?.add === 'function') wrapper.classList.add('not-applicable');
          wrapper.dataset.notApplicable = 'true';
          if (!naBadge) {
            naBadge = doc.createElement('span');
            naBadge.className = 'setup-na-badge';
            naBadge.setAttribute('role', 'note');
            wrapper.appendChild(naBadge);
          }
          const modeName = MODE_LABELS[mode] || mode;
          const allowedNames = fieldModes.map((m) => MODE_LABELS[m] || m).join('・');
          naBadge.textContent = `${modeName}非対応（適用対象: ${allowedNames}）`;
          naBadge.dataset.reason = `${modeName}非対応（適用対象: ${allowedNames}）`;
          naBadge.hidden = false;

          const control = fieldMap[key];
          if (control) {
            if (control.disabled !== undefined) {
              control.disabled = true;
              if (typeof control.setAttribute === 'function') control.setAttribute('aria-disabled', 'true');
            } else {
              setNestedControlsDisabled(control, true);
            }
          }
          const uploadCtrl = fieldUploadControls.get(key);
          if (uploadCtrl) uploadCtrl.syncDisabled();
        } else {
          if (typeof wrapper.classList?.remove === 'function') wrapper.classList.remove('not-applicable');
          delete wrapper.dataset.notApplicable;
          if (naBadge) {
            naBadge.hidden = true;
          }

          const control = fieldMap[key];
          if (control) {
            if (control.disabled !== undefined) {
              // 環境変数で固定した欄や再開スナップショット凍結中の欄は、モードを切り替えても有効に戻さない。
              control.disabled = control.dataset?.envLocked === 'true' || control.dataset?.resumeFrozen === 'true';
              if (control.disabled) {
                if (typeof control.setAttribute === 'function') control.setAttribute('aria-disabled', 'true');
              } else if (typeof control.removeAttribute === 'function') {
                control.removeAttribute('aria-disabled');
              }
            } else {
              setNestedControlsDisabled(control, false);
            }
          }
          const uploadCtrl = fieldUploadControls.get(key);
          if (uploadCtrl) uploadCtrl.syncDisabled();
        }
      });

      // Update check items applicability for mode
      const checkItems = (typeof doc.querySelectorAll === 'function')
        ? doc.querySelectorAll('#setupChecks .setup-check-item')
        : [];
      if (checkItems.length > 0 && capabilityReader && capabilityReader.isReady()) {
        const perms = getPermissions();
        checkItems.forEach((item) => {
          const checkId = item.dataset.checkId;
          const cb = (typeof item.querySelector === 'function')
            ? item.querySelector('input[type=checkbox]')
            : null;
          let gatedBadge = (typeof item.querySelector === 'function')
            ? item.querySelector('.setup-check-gated-badge')
            : null;
          const applicable = capabilityReader.isScannerApplicable(checkId, mode, perms);
          const reason = capabilityReader.getGatedReason(checkId, mode, perms);

          if (!applicable) {
            if (typeof item.classList?.add === 'function') item.classList.add('gated');
            if (cb) {
              cb.disabled = true;
              if (typeof cb.setAttribute === 'function') cb.setAttribute('aria-disabled', 'true');
            }
            if (!gatedBadge) {
              gatedBadge = doc.createElement('span');
              gatedBadge.className = 'setup-check-gated-badge setup-na-badge';
              gatedBadge.setAttribute('role', 'note');
              item.appendChild(gatedBadge);
            }
            gatedBadge.textContent = reason;
            gatedBadge.title = reason;
            gatedBadge.hidden = false;
          } else {
            if (typeof item.classList?.remove === 'function') item.classList.remove('gated');
            if (cb) {
              cb.disabled = false;
              if (typeof cb.removeAttribute === 'function') cb.removeAttribute('aria-disabled');
            }
            if (gatedBadge) {
              gatedBadge.hidden = true;
            }
          }
        });
      }

      handleConfigChange();
    }

    Object.keys(modeButtons).forEach((m) => {
      modeButtons[m].addEventListener('click', () => applyMode(m));
    });

    // ─── Preset Application Logic ────────────────────────────────
    Object.entries(presetButtons).forEach(([profId, btn]) => {
      btn.addEventListener('click', () => {
        applyPreset(profId);
      });
    });

    // ─── Start Scan Click Validation & Submission ────────────────
    startBtn.addEventListener('click', async () => {
      const ready = doc.getElementById('cfgLlmConnection')?.llmReady;
      if (ready) { await ready; if (!isSetupActive()) return; }
      if (totpPreviewInFlight) {
        showStartError('TOTP QR の読み取りが完了するまでスキャンを開始できません。');
        return;
      }
      if (activeUploads > 0) {
        showStartError('ファイルのアップロードが完了するまでスキャンを開始できません。');
        return;
      }
      urlError.hidden = true;
      urlError.textContent = '';
      urlInput.removeAttribute('aria-invalid');

      const checksErrorEl = typeof doc.getElementById === 'function' ? doc.getElementById('setupChecksError') : null;
      if (checksErrorEl) {
        checksErrorEl.hidden = true;
        checksErrorEl.textContent = '';
      }
      const checkListEl = typeof doc.getElementById === 'function' ? doc.getElementById('setupChecks') : null;
      if (checkListEl && typeof checkListEl.removeAttribute === 'function') {
        checkListEl.removeAttribute('aria-invalid');
      }

      const url = urlInput.value.trim();
      if (!url || !url.startsWith('http')) {
        urlInput.setAttribute('aria-invalid', 'true');
        urlError.textContent = '有効な URL を入力してください (例: https://example.com)';
        urlError.hidden = false;
        urlInput.focus();
        return;
      }

      // Validate capability manifest availability in normal and hybrid modes
      if (currentMode !== 'agent' && capabilityReader && capabilityReader.isUnavailable()) {
        const reason = capabilityReader.errorMessage || capabilityReader.errorReason || 'unavailable';
        if (checksErrorEl) {
          checksErrorEl.textContent = `機能マニフェストが利用できないため、スキャンを開始できません: ${reason}`;
          checksErrorEl.hidden = false;
        }
        if (checkListEl && typeof checkListEl.setAttribute === 'function') {
          checkListEl.setAttribute('aria-invalid', 'true');
        }
        const checksTabIdx = TAB_DEFINITIONS.findIndex((t) => t.id === 'checks');
        if (checksTabIdx >= 0) switchTab(checksTabIdx);
        if (checkListEl && typeof checkListEl.focus === 'function') {
          checkListEl.focus();
        }
        return;
      }

      // 検査項目の空選択は 3 モード共通で開始前に拒否する（既定へ黙って戻さない）。
      // Agent では決定論スキャナが全て非対応（無効表示）で、選択済みの項目が Agent の探索対象になる。
      // そのため「適用可能」ではなく「選択済み」を数える。
      {
        const allCheckInputs = (typeof doc.querySelectorAll === 'function')
          ? doc.querySelectorAll('#setupChecks input[type=checkbox][data-check]')
          : [];
        if (allCheckInputs.length > 0) {
          const checked = Array.from(allCheckInputs).filter((cb) => Boolean(cb.checked));
          const applicableChecked = checked.filter((cb) => {
            if (currentMode === 'agent') return true;
            const checkId = cb.dataset.check || cb.value;
            if (capabilityReader && capabilityReader.isReady()) {
              return capabilityReader.isScannerApplicable(checkId, currentMode, getPermissions());
            }
            return true;
          });
          if (applicableChecked.length === 0) {
            if (checksErrorEl) {
              checksErrorEl.textContent = '検査項目を1つ以上選択してください。' + (currentMode === 'agent' ? ' Agent は選択済みの項目を探索対象にします。通常または Hybrid に切り替えて選択してください。' : '');
              checksErrorEl.hidden = false;
            }
            if (checkListEl && typeof checkListEl.setAttribute === 'function') {
              checkListEl.setAttribute('aria-invalid', 'true');
            }
            const checksTabIdx = TAB_DEFINITIONS.findIndex((t) => t.id === 'checks');
            if (checksTabIdx >= 0) switchTab(checksTabIdx);
            if (checkListEl && typeof checkListEl.focus === 'function') {
              checkListEl.focus();
            }
            return;
          }
        }
      }

      // Validate all number inputs in the view
      let hasError = false;
      let firstInvalidInput = null;
      for (const field of (schema.fields || [])) {
        if (field.type === 'integer' || field.type === 'number') {
          const elId = KEY_TO_ID_MAP[field.key];
          const input = (elId && typeof doc.getElementById === 'function') ? doc.getElementById(elId) : null;
          if (input) {
            const err = validateFieldConstraint(input.value, field);
            const errorElem = input.parentElement?.querySelector('.setup-field-error');
            if (err) {
              hasError = true;
              input.setAttribute('aria-invalid', 'true');
              if (errorElem) {
                errorElem.textContent = err;
                errorElem.hidden = false;
              }
              if (!firstInvalidInput) firstInvalidInput = input;
            } else {
              input.removeAttribute('aria-invalid');
              if (errorElem) errorElem.hidden = true;
            }
          }
        }
      }

      if (hasError && firstInvalidInput) {
        // Switch to the tab containing the invalid input
        const parentPanel = firstInvalidInput.closest('.setup-panel');
        if (parentPanel) {
          const tabIdx = tabPanels.indexOf(parentPanel);
          if (tabIdx >= 0) switchTab(tabIdx);
        }
        firstInvalidInput.focus();
        return;
      }

      const blocked = transfer?.blockReason();
      if (blocked) {
        showStartError(blocked);
        return;
      }

      // 深さを指定した開始は、承認と command ID を持つ型付きの要求で送る。
      if (execution?.active()) {
        execution.submit();
        return;
      }

      // Build byte-for-byte equivalent payload
      const payload = buildScanPayload(currentMode, { document: doc });

      executeStartScan(transfer ? transfer.decorate(payload) : payload);
    });

    if (schema.execution && global.VulixPhaseControls) {
      execution = global.VulixPhaseControls.createStartSection({
        document: doc,
        capability: schema.execution,
        getPayload: () => {
          const payload = buildScanPayload(currentMode, { document: doc });
          return transfer ? transfer.decorate(payload) : payload;
        },
        getRerun: () => transfer?.rerunPhase?.() || '',
        onChange: () => syncStartButtonState(),
        onAccepted: (scanId) => {
          transfer?.scanAccepted();
          execution.refresh(); // やり直しの固定を解く
          clearStartError();
          navigateOnAccepted(`#/monitor?scan=${encodeURIComponent(scanId)}`, scanId);
        },
      });
      root.insertBefore(execution.element, header.nextSibling);
      for (const type of ['input', 'change', 'click']) root.addEventListener(type, () => execution.refresh());
    }

    const consistencyMod = options.stateConsistency || global.VulixStateConsistency || STATE_CONSISTENCY;
    const startScanHandshake = consistencyMod && typeof consistencyMod.createStartScanHandshake === 'function'
      ? consistencyMod.createStartScanHandshake({
        timeoutMs: options.startTimeoutMs || 10000,
        requireScanId: options.requireScanId !== false,
      })
      : null;

    function getOrCreateStartErrorEl() {
      let errBox = typeof doc.getElementById === 'function' ? doc.getElementById('setupStartError') : null;
      if (!errBox && typeof container.querySelector === 'function') {
        errBox = container.querySelector('#setupStartError');
      }
      if (!errBox) {
        errBox = doc.createElement('div');
        errBox.id = 'setupStartError';
        errBox.className = 'setup-start-error ui-status error';
        errBox.setAttribute('role', 'alert');
        errBox.hidden = true;
        if (header.parentNode && typeof header.parentNode.insertBefore === 'function') {
          header.parentNode.insertBefore(errBox, header.nextSibling);
        } else {
          root.appendChild(errBox);
        }
      }
      return errBox;
    }

    function showStartError(text) {
      const errBox = getOrCreateStartErrorEl();
      errBox.textContent = text || '';
      errBox.hidden = !text;
    }

    function clearStartError() {
      const errBox = (typeof doc.getElementById === 'function' ? doc.getElementById('setupStartError') : null) ||
        (typeof container.querySelector === 'function' ? container.querySelector('#setupStartError') : null);
      if (errBox) {
        errBox.textContent = '';
        errBox.hidden = true;
      }
    }

    function navigateOnAccepted(targetRoute, scanId) {
      if (typeof options.onNavigate === 'function') {
        options.onNavigate(targetRoute, scanId);
        return;
      }
      const loc = options.location || (doc && doc.defaultView && doc.defaultView.location) || (global && global.location) || null;
      if (loc) {
        loc.hash = targetRoute;
      }
    }

    function setStartButtonBusy(busy) {
      scanStartBusy = Boolean(busy);
      syncStartButtonState();
    }

    function applyHandshakeFailure(snap, prefix) {
      setStartButtonBusy(false);
      const msg = (snap && snap.error && snap.error.message) || 'スキャンを開始できませんでした。';
      showStartError(prefix ? `${prefix}: ${msg}` : msg);
    }

    function executeStartScan(payload) {
      if (startScanHandshake && startScanHandshake.isInFlight()) {
        return false;
      }

      // Synchronous custom callback compatibility when no async/API start path is wired
      if (typeof options.onStartScan === 'function' && !options.startScanRequest) {
        if (!startScanHandshake) {
          options.onStartScan(payload);
          return true;
        }
        clearStartError();
        const begun = startScanHandshake.beginRequest();
        if (!begun.allowed) return false;
        setStartButtonBusy(true);

        const controller = {
          accept: (resp) => {
            const snap = startScanHandshake.accept(resp);
            setStartButtonBusy(false);
            if (snap.canNavigate) {
              transfer?.scanAccepted();
              clearStartError();
            } else {
              applyHandshakeFailure(snap);
            }
            return snap;
          },
          reject: (reason) => {
            const snap = startScanHandshake.reject(reason);
            applyHandshakeFailure(snap, 'スキャン開始が拒否されました');
            return snap;
          },
          fail: (reason) => {
            const snap = startScanHandshake.fail(reason);
            applyHandshakeFailure(snap);
            return snap;
          },
          timeout: (reason) => {
            const snap = startScanHandshake.timeout(reason);
            applyHandshakeFailure(snap);
            return snap;
          },
          disconnect: (reason) => {
            const snap = startScanHandshake.disconnect(reason);
            applyHandshakeFailure(snap);
            return snap;
          },
          reset: () => {
            setStartButtonBusy(false);
            return startScanHandshake.reset();
          },
        };

        let result;
        try {
          result = options.onStartScan(payload, controller);
        } catch (err) {
          controller.fail(err && err.message ? err.message : 'スキャン開始処理中にエラーが発生しました。');
          return false;
        }

        if (result && typeof result.then === 'function') {
          result.then((res) => {
            if (!startScanHandshake.isInFlight()) return;
            if (res && typeof res === 'object' && (res.ok === false || res.rejected || (typeof res.status === 'number' && res.status >= 400))) {
              controller.reject(res);
              return;
            }
            const snap = controller.accept(res);
            if (snap.canNavigate && options.navigateOnAccept !== false) {
              navigateOnAccepted(snap.targetRoute, snap.scanId);
            }
          }, (err) => {
            if (!startScanHandshake.isInFlight()) return;
            controller.fail(err && err.message ? err.message : String(err));
          });
          return true;
        }

        // Legacy synchronous onStartScan(payload) callers settle immediately unless they keep controller in-flight
        if (startScanHandshake.isInFlight() && options.onStartScan.length < 2) {
          setStartButtonBusy(false);
          startScanHandshake.reset();
        }
        return true;
      }

      // Managed handshake path (startScanRequest or options.api.post('/api/v1/scan'))
      const wsDisconnected = typeof options.isTransportConnected === 'function' && !options.isTransportConnected();
      if (startScanHandshake) {
        const begun = startScanHandshake.beginRequest({
          wsConnected: !wsDisconnected,
          onTimeout: (snap) => {
            applyHandshakeFailure(snap);
          },
        });
        if (!begun.allowed) {
          if (begun.blockedReason === 'ws_disconnected') {
            applyHandshakeFailure(begun);
          }
          return false;
        }
      } else if (wsDisconnected) {
        showStartError('WebSocket未接続。スキャンを開始できませんでした。');
        return false;
      }

      clearStartError();
      setStartButtonBusy(true);

      const performRequest = typeof options.startScanRequest === 'function'
        ? () => Promise.resolve().then(() => options.startScanRequest(payload))
        : (options.api && typeof options.api.post === 'function'
          ? () => Promise.resolve().then(() => options.api.post(options.scanEndpoint || '/api/v1/scan', { config: payload }))
          : null);

      if (!performRequest) {
        if (startScanHandshake) {
          const snap = startScanHandshake.disconnect('スキャン開始クライアントが接続されていません。');
          applyHandshakeFailure(snap);
        } else {
          setStartButtonBusy(false);
          showStartError('スキャン開始クライアントが接続されていません。');
        }
        return false;
      }

      performRequest().then((res) => {
        if (startScanHandshake && !startScanHandshake.isInFlight()) return;
        const isApiFailure = !res || res.ok === false || res.rejected === true ||
          (typeof res.status === 'number' && res.status >= 400) ||
          (typeof res.httpStatus === 'number' && res.httpStatus >= 400);
        if (isApiFailure) {
          const errPayload = res && typeof res === 'object'
            ? {
              httpStatus: typeof res.httpStatus === 'number' ? res.httpStatus : (typeof res.status === 'number' ? res.status : null),
              message: res.errorMessage || res.message || (res.data && (res.data.error || res.data.message)) || res.error || '',
              code: res.kind || res.code || '',
            }
            : 'スキャン開始リクエストが拒否されました。';
          if (startScanHandshake) {
            const kind = res && res.kind;
            const snap = (kind === 'network_error' || (errPayload.httpStatus && errPayload.httpStatus >= 500))
              ? startScanHandshake.fail(errPayload)
              : startScanHandshake.reject(errPayload);
            applyHandshakeFailure(snap, snap.state === 'rejected' ? 'スキャン開始が拒否されました' : '');
          } else {
            setStartButtonBusy(false);
            showStartError(typeof errPayload === 'string' ? errPayload : (errPayload.message || 'スキャン開始に失敗しました。'));
          }
          return;
        }

        const body = (res && typeof res.data === 'object' && res.data !== null) ? res.data : res;
        if (startScanHandshake) {
          const snap = startScanHandshake.accept(body);
          setStartButtonBusy(false);
          if (snap.canNavigate) {
            transfer?.scanAccepted();
            clearStartError();
            if (typeof options.onScanAccepted === 'function') {
              options.onScanAccepted(snap.scanId, snap);
            }
            navigateOnAccepted(snap.targetRoute, snap.scanId);
          } else {
            applyHandshakeFailure(snap);
          }
        } else {
          setStartButtonBusy(false);
          clearStartError();
          const rawId = body && (body.scanId || body.scan_id);
          const route = rawId ? `#/monitor?scan=${encodeURIComponent(String(rawId))}` : '#/monitor';
          navigateOnAccepted(route, rawId || null);
        }
      }, (err) => {
        if (startScanHandshake && !startScanHandshake.isInFlight()) return;
        const msg = err && err.message ? err.message : 'スキャン開始リクエストに失敗しました。';
        if (startScanHandshake) {
          const isTimeout = /timeout|timed\s*out|タイムアウト/i.test(msg);
          const isDisc = /disconnect|websocket|closed|未接続/i.test(msg);
          const snap = isTimeout
            ? startScanHandshake.timeout(msg)
            : (isDisc ? startScanHandshake.disconnect(msg) : startScanHandshake.fail(msg));
          applyHandshakeFailure(snap);
        } else {
          setStartButtonBusy(false);
          showStartError(msg);
        }
      });

      return true;
    }

    // ─── Readiness / Preflight On-Demand Handlers ─────────────────
    let lastPreflightPayload = null;
    let lastPreflightResult = null;
    let currentPrelaunchState = null;

    function renderPrelaunchSummary(stateDescriptor) {
      currentPrelaunchState = stateDescriptor;

      if (prelaunchBadge) {
        prelaunchBadge.className = `setup-prelaunch-badge ${stateDescriptor.badgeClass}`;
        prelaunchBadge.textContent = stateDescriptor.badgeLabel;
      }

      if (prelaunchRerunBtn) {
        prelaunchRerunBtn.textContent = stateDescriptor.buttonLabel;
        prelaunchRerunBtn.disabled = stateDescriptor.state === 'running';
      }

      if (prelaunchMessage) {
        if (stateDescriptor.message) {
          prelaunchMessage.textContent = stateDescriptor.message;
          prelaunchMessage.hidden = false;
        } else {
          prelaunchMessage.textContent = '';
          prelaunchMessage.hidden = true;
        }
      }

      if (prelaunchChecksList) {
        if (typeof prelaunchChecksList.replaceChildren === 'function') {
          prelaunchChecksList.replaceChildren();
        } else {
          while (prelaunchChecksList.firstChild) {
            prelaunchChecksList.removeChild(prelaunchChecksList.firstChild);
          }
        }

        const nonPass = stateDescriptor.nonPassChecks || [];
        if (nonPass.length > 0) {
          nonPass.forEach((chk) => {
            const item = doc.createElement('div');
            item.className = 'setup-prelaunch-check-item';
            if (chk.id) item.dataset.checkId = chk.id;

            const idSpan = doc.createElement('span');
            idSpan.className = 'setup-prelaunch-check-id ui-code';
            idSpan.textContent = chk.id || '(check)';

            const stInfo = preflightStatusLabel(chk.status);
            const chip = doc.createElement('span');
            chip.className = `setup-prelaunch-check-chip ${stInfo.cssClass}`;
            chip.dataset.status = chk.status;
            chip.textContent = stInfo.label;

            const detailSpan = doc.createElement('span');
            detailSpan.className = 'setup-prelaunch-check-detail';
            detailSpan.textContent = chk.detail || chk.reason_code || '';

            item.appendChild(idSpan);
            item.appendChild(chip);
            item.appendChild(detailSpan);
            prelaunchChecksList.appendChild(item);
          });
        } else {
          const empty = doc.createElement('div');
          empty.className = 'setup-prelaunch-empty';
          if (stateDescriptor.state === 'pass') {
            empty.textContent = 'すべてのチェックを通過しました (問題なし)';
          } else if (stateDescriptor.state === 'never_run') {
            empty.textContent = 'スキャン準備チェックはまだ実行されていません';
          } else if (stateDescriptor.state === 'running') {
            empty.className = 'setup-prelaunch-empty ui-status loading';
            empty.textContent = '準備チェックを実行しています...';
          } else if (stateDescriptor.state === 'unavailable') {
            empty.textContent = '準備チェック結果を取得できませんでした (利用不可)';
          } else if (stateDescriptor.state === 'stale') {
            empty.textContent = '前回のチェック後に設定が変更されました';
          } else {
            empty.textContent = '該当するチェック項目はありません';
          }
          prelaunchChecksList.appendChild(empty);
        }
      }
    }

    function updatePrelaunchSummary(opts = {}) {
      const stateDescriptor = computePrelaunchSummaryState(opts);
      renderPrelaunchSummary(stateDescriptor);
      return stateDescriptor;
    }

    function handleConfigChange() {
      if (!lastPreflightPayload || !lastPreflightResult) return;
      if (currentPrelaunchState && currentPrelaunchState.state === 'running') return;
      const currentPayload = buildScanPayload(currentMode, { document: doc });
      const stale = isConfigStale(lastPreflightPayload, currentPayload);
      updatePrelaunchSummary({
        status: 'completed',
        verdict: lastPreflightResult.verdict,
        checks: lastPreflightResult.checks,
        isStale: stale,
      });
    }

    root.addEventListener('input', handleConfigChange);
    root.addEventListener('change', handleConfigChange);

    function renderReadinessUnavailable(reason) {
      if (typeof readinessContent.replaceChildren === 'function') {
        readinessContent.replaceChildren();
      } else {
        while (readinessContent.firstChild) readinessContent.removeChild(readinessContent.firstChild);
      }
      const unavail = doc.createElement('div');
      unavail.className = 'setup-readiness-unavailable';
      unavail.setAttribute('role', 'alert');
      unavail.id = 'setupReadinessUnavailable';
      unavail.textContent = `readiness を取得できませんでした (利用不可)${reason ? ' (' + reason + ')' : ''}`;
      readinessContent.appendChild(unavail);
    }

    function renderReadinessSuccess(report) {
      if (typeof readinessContent.replaceChildren === 'function') {
        readinessContent.replaceChildren();
      } else {
        while (readinessContent.firstChild) readinessContent.removeChild(readinessContent.firstChild);
      }

      const verdict = report && report.verdict;
      const vInfo = preflightVerdictLabel(verdict);

      const verdictBar = doc.createElement('div');
      verdictBar.className = 'setup-readiness-verdict-bar';
      verdictBar.id = 'setupReadinessVerdictBar';

      const verdictTitle = doc.createElement('span');
      verdictTitle.className = 'setup-readiness-verdict-title';
      verdictTitle.textContent = '総合判定:';

      const verdictBadge = doc.createElement('span');
      verdictBadge.id = 'setupReadinessVerdictBadge';
      verdictBadge.className = `setup-readiness-verdict-badge ${vInfo.cssClass}`;
      verdictBadge.dataset.verdict = verdict || '';
      verdictBadge.textContent = vInfo.label;

      verdictBar.appendChild(verdictTitle);
      verdictBar.appendChild(verdictBadge);
      readinessContent.appendChild(verdictBar);

      const checksList = doc.createElement('div');
      checksList.id = 'setupReadinessChecksList';
      checksList.className = 'setup-readiness-checks-list';

      const checks = Array.isArray(report.checks) ? report.checks : [];
      checks.forEach((chk) => {
        const row = doc.createElement('div');
        row.className = 'setup-readiness-check-item';
        row.dataset.checkId = chk.id;

        const idSpan = doc.createElement('span');
        idSpan.className = 'setup-readiness-check-id ui-code';
        idSpan.textContent = chk.id;

        const stInfo = preflightStatusLabel(chk.status);
        const chip = doc.createElement('span');
        chip.className = `setup-readiness-status-chip ${stInfo.cssClass}`;
        chip.dataset.status = chk.status;
        chip.textContent = stInfo.label;

        const detailSpan = doc.createElement('span');
        detailSpan.className = 'setup-readiness-check-detail';
        detailSpan.textContent = chk.detail || chk.reason_code || '';

        row.appendChild(idSpan);
        row.appendChild(chip);
        row.appendChild(detailSpan);
        checksList.appendChild(row);
      });

      readinessContent.appendChild(checksList);
    }

    async function runPreflight() {
      const llmReady = doc.getElementById('cfgLlmConnection')?.llmReady;
      if (llmReady) await llmReady;
      if (runPreflightBtn) runPreflightBtn.disabled = true;
      if (preflightBtn) preflightBtn.disabled = true;
      if (prelaunchRerunBtn) prelaunchRerunBtn.disabled = true;
      if (runPreflightBtn) runPreflightBtn.textContent = '準備チェック実行中...';
      if (preflightBtn) preflightBtn.textContent = '準備チェック実行中...';

      updatePrelaunchSummary({
        status: 'running',
        checks: lastPreflightResult ? lastPreflightResult.checks : [],
      });

      if (typeof readinessContent.replaceChildren === 'function') {
        readinessContent.replaceChildren();
      } else {
        while (readinessContent.firstChild) readinessContent.removeChild(readinessContent.firstChild);
      }
      const loading = doc.createElement('div');
      loading.className = 'ui-status loading';
      loading.textContent = '準備チェックを実行しています...';
      readinessContent.appendChild(loading);

      try {
        let data = null;
        const payload = buildScanPayload(currentMode, { document: doc });
        if (options.preflightResult) {
          data = options.preflightResult;
        } else if (typeof options.fetchPreflight === 'function') {
          data = await options.fetchPreflight(payload);
        } else if (options.api && typeof options.api.post === 'function') {
          const endpoint = options.preflightEndpoint || '/api/v1/preflight';
          const res = await options.api.post(endpoint, payload);
          if (!res || !res.ok || !res.data) {
            const msg = (res && (res.errorMessage || (res.data && res.data.error))) || (res ? `HTTP ${res.status}` : '利用不可');
            throw new Error(msg);
          }
          data = res.data;
        } else if (typeof fetch === 'function') {
          const endpoint = options.preflightEndpoint || '/api/v1/preflight';
          const res = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          if (!res.ok) {
            let errText = `HTTP ${res.status}`;
            try {
              const errJson = await res.json();
              if (errJson && errJson.error) errText = errJson.error;
            } catch (_) {}
            throw new Error(errText);
          }
          data = await res.json();
        } else {
          throw new Error('API client unavailable');
        }

        if (!data || typeof data !== 'object' || !Array.isArray(data.checks) || typeof data.verdict !== 'string') {
          throw new Error('無効なレスポンス形式です');
        }

        lastPreflightPayload = JSON.parse(JSON.stringify(payload));
        lastPreflightResult = data;
        renderReadinessSuccess(data);
        const currentPayload = buildScanPayload(currentMode, { document: doc });
        const stale = isConfigStale(lastPreflightPayload, currentPayload);
        updatePrelaunchSummary({
          status: 'completed',
          verdict: data.verdict,
          checks: data.checks,
          isStale: stale,
        });
      } catch (err) {
        lastPreflightPayload = null;
        lastPreflightResult = null;
        const reason = err && err.message ? err.message : '利用不可';
        renderReadinessUnavailable(reason);
        updatePrelaunchSummary({
          status: 'unavailable',
          errorMessage: reason,
          isStale: false,
        });
      } finally {
        if (runPreflightBtn) {
          runPreflightBtn.disabled = false;
          runPreflightBtn.textContent = '⚡ 準備チェック実行';
        }
        if (preflightBtn) {
          preflightBtn.disabled = false;
          preflightBtn.textContent = '⚡ スキャン準備チェック';
        }
        if (prelaunchRerunBtn) {
          prelaunchRerunBtn.disabled = false;
        }
      }
    }

    if (runPreflightBtn) {
      runPreflightBtn.addEventListener('click', runPreflight);
    }
    if (preflightBtn) {
      preflightBtn.addEventListener('click', runPreflight);
    }
    if (prelaunchRerunBtn) {
      prelaunchRerunBtn.addEventListener('click', runPreflight);
    }

    if (options.preflightResult) {
      lastPreflightPayload = buildScanPayload(currentMode, { document: doc });
      lastPreflightResult = options.preflightResult;
      renderReadinessSuccess(options.preflightResult);
      updatePrelaunchSummary({
        status: 'completed',
        verdict: options.preflightResult.verdict,
        checks: options.preflightResult.checks,
        isStale: false,
      });
    } else {
      updatePrelaunchSummary({ status: 'never_run' });
    }

    container.appendChild(root);
    applyMode('normal');
    if (global.VulixContextHelp && typeof global.VulixContextHelp.attachContextHelp === 'function') {
      global.VulixContextHelp.attachContextHelp(container, {
        locale: (doc.documentElement && doc.documentElement.lang) || 'ja',
      });
    }

    return {
      root: root,
      switchTab: switchTab,
      manualCrawlPanel: manualCrawlPanel,
      focusManualCrawl: () => {
        switchTab(crawlTabIdx);
        if (manualCrawlPanel) manualCrawlPanel.focus();
      },
      applyMode: applyMode,
      applyPreset: applyPreset,
      filterFields: filterFields,
      getMode: () => currentMode,
      buildPayload: () => buildScanPayload(currentMode, { document: doc }),
      transfer: transfer,
      effectiveSection: effectiveSection,
      readinessSection: readinessSection,
      prelaunchSummary: prelaunchSummary,
      runPreflight: runPreflight,
      renderReadinessSuccess: renderReadinessSuccess,
      renderReadinessUnavailable: renderReadinessUnavailable,
      updatePrelaunchSummary: updatePrelaunchSummary,
      getPrelaunchState: () => currentPrelaunchState,
      markConfigDirty: handleConfigChange,
      getHandshakeState: () => (startScanHandshake ? startScanHandshake.getState() : null),
      cancelPendingTransfers: cancelPendingTransfers,
      destroy: () => {
        destroyed = true;
        cancelPendingTransfers();
        if (manualCrawlPanel) manualCrawlPanel.destroy();
      },
      resetHandshake: () => {
        setStartButtonBusy(false);
        clearStartError();
        return startScanHandshake ? startScanHandshake.reset() : null;
      },
    };
  }

  /**
   * Load schema declaration and render Setup View.
   * On failure or invalid declaration, calls onUnavailable and returns false.
   */
  async function loadAndRenderSetup(container, options = {}) {
    const doc = options.document || (typeof document !== 'undefined' ? document : null);
    if (!doc || !container) return false;

    let schema = null;
    try {
      if (options.schema) {
        schema = options.schema;
      } else if (options.api && typeof options.api.get === 'function') {
        const resp = await options.api.get(options.endpoint || '/api/v1/settings/schema');
        if (!resp || !resp.ok || !resp.data) {
          if (typeof options.onUnavailable === 'function') {
            options.onUnavailable('設定宣言を取得できませんでした');
          }
          return false;
        }
        schema = resp.data;
      } else if (typeof fetch === 'function') {
        const resp = await fetch(options.endpoint || '/api/v1/settings/schema');
        if (!resp.ok) {
          if (typeof options.onUnavailable === 'function') {
            options.onUnavailable('設定宣言を取得できませんでした');
          }
          return false;
        }
        schema = await resp.json();
      } else {
        if (typeof options.onUnavailable === 'function') {
          options.onUnavailable('設定宣言クライアントが初期化されていません');
        }
        return false;
      }

      // Version and kind check
      if (!schema || typeof schema !== 'object' ||
          schema.schema_version !== SCHEMA_VERSION ||
          schema.manifest_kind !== MANIFEST_KIND ||
          !Array.isArray(schema.fields) || schema.fields.length === 0) {
        if (typeof options.onUnavailable === 'function') {
          options.onUnavailable('設定宣言のバージョンまたは形式が一致しません');
        }
        return false;
      }

      const lang = doc.documentElement && doc.documentElement.lang;
      const language = lang && lang.toLowerCase().startsWith('en') ? 'en' : 'ja';
      let catalogData = { checks: {}, lang: language };
      if (CHECK_HELP && typeof CHECK_HELP.loadCatalog === 'function') {
        catalogData = await CHECK_HELP.loadCatalog(options.api, language);
      }

      let capabilityReader = options.capabilityReader || null;
      let capabilityManifest = options.capabilityManifest || null;
      if (!capabilityReader && !capabilityManifest) {
        const readerMod = options.capabilityReaderModule || CAPABILITY_READER_MODULE;
        if (readerMod && typeof readerMod.CapabilityReader === 'function') {
          capabilityReader = new readerMod.CapabilityReader({
            apiClient: options.api,
            endpoint: options.capabilityEndpoint || '/api/capability-manifest',
          });
          try {
            await capabilityReader.loadCapabilities();
          } catch (_) {}
        } else if (typeof fetch === 'function') {
          try {
            const cmRes = await fetch(options.capabilityEndpoint || '/api/capability-manifest');
            if (cmRes.ok) {
              capabilityManifest = await cmRes.json();
            }
          } catch (_) {}
        }
      }

      const serverDefaults = await fetchServerDefaults(options);
      if (!serverDefaults) {
        renderDefaultsUnavailable(container, doc, () => loadAndRenderSetup(container, options));
        return true; // エラーを描画したので、画面は表示させる。
      }

      const instance = renderSetupView(container, withServerDefaults(schema, serverDefaults), Object.assign({}, options, {
        serverDefaults: serverDefaults,
        checkCatalog: catalogData.checks,
        checkCatalogLang: catalogData.lang,
        capabilityReader: capabilityReader,
        capabilityManifest: capabilityManifest,
      }));
      // Settings selection is ephemeral. The server applies saved roles when the provider controls are omitted.
      const llmPanel = doc.getElementById('setupPanel-ai') || doc.getElementById('cfgTab-llm');
      if (llmPanel && !doc.getElementById('cfgLlmConnection')) {
        const row = doc.createElement('div'); row.className = 'cfg-field';
        const label = doc.createElement('label'); label.htmlFor = 'cfgLlmConnection'; label.textContent = '検査で使う LLM 設定'; row.appendChild(label);
        const select = doc.createElement('select'); select.id = 'cfgLlmConnection'; select.className = 'ui-input';
        const saved = doc.createElement('option'); saved.value = 'saved'; saved.textContent = '保存した設定を使う'; select.appendChild(saved);
        const legacy = doc.createElement('option'); legacy.value = 'legacy'; legacy.textContent = 'この画面のプロバイダー指定を使う'; select.appendChild(legacy);
        select.value = 'legacy';
        let chosen = false, hasAssignments = false, loadFailed = false;
        row.appendChild(select);
        const help = doc.createElement('p'); help.className = 'cfg-field-hint'; help.textContent = '接続を選ぶと、画面のプロバイダー・URL・モデル指定は送信しません。無効な接続と読めない接続は選べません。'; row.appendChild(help);
        llmPanel.prepend(row);
        const updateChoice = () => {
          if (loadFailed) { select.value = 'legacy'; select.dataset.loadFailed = 'true'; saved.disabled = true; }
          const manual = select.value === 'legacy';
          const table = doc.getElementById('setupLlmEffectiveTable');
          const effectiveBox = doc.getElementById('setupLlmEffectiveBox');
          if (effectiveBox) effectiveBox.hidden = !manual;
          if (table) table.hidden = !manual;
          const probe = doc.getElementById('setupLlmProbeBox');
          if (probe) probe.hidden = !manual;
          help.removeAttribute('role');
          if (loadFailed) { help.textContent = '接続一覧を読み込めません。保存した設定は使われません。この画面の指定を使います。サーバーと認証を確認して画面を読み直してください。'; help.setAttribute('role', 'alert'); return; }
          help.textContent = select.value === 'saved' && !hasAssignments ? '画面で保存した役割の割り当てがありません。LLM を使わない検査になります。使う接続をこの一覧から選ぶか、Settings で役割に割り当ててください。' : manual ? 'この画面のプロバイダー・URL・モデル指定を使います。'
            : '下のプロバイダー・URL・モデルの入力値と役割別の表は使いません。実効の接続・モデルは保存設定からサーバーが決定します。接続のテストとモデル一覧は Settings で確認できます。変更するには「この画面のプロバイダー指定を使う」を選んでください。';
        };
        select.useScreen = () => { chosen = true; select.value = 'legacy'; updateChoice(); };
        select.addEventListener('change', () => { chosen = true; updateChoice(); }); updateChoice();
        ['cfgLlm', 'cfgLlmBaseUrl', 'cfgOllamaUrl', 'agentOllamaUrl', 'hybridOllamaUrl', 'cfgOllamaModel', 'cfgOpenaiModel', 'cfgGeminiModel', 'cfgClaudeModel',
          'agentLlm', 'agentModel', 'hybridLlm', 'hybridModel', 'cfgPlannerModel', 'cfgPayloadModel',
          'cfgAdaptiveModel', 'cfgTriageModel', 'cfgReportModel', 'cfgLlmSendPolicy', 'cfgAllowExternalLlm',
          'cfgAllowedLlmEndpoints'].forEach((id) => {
          const control = doc.getElementById(id);
          if (!control) return;
          const changed = () => { chosen = true; if (select.value !== 'legacy') { select.value = 'legacy'; updateChoice(); } };
          control.addEventListener('change', changed);

        });
        const llmScope = options.api && typeof options.api.createScope === 'function' ? options.api.createScope() : options.api;
        if (llmScope && typeof llmScope.get === 'function') {
          select.llmReady = llmScope.get('/api/v1/settings/llm').then((res) => {
            if (!select.isConnected) return;
            if (!res?.ok) { loadFailed = true; updateChoice(); return; }
            hasAssignments = Boolean(res.data?.has_assignments);
            select.dataset.hasAssignments = String(hasAssignments);
            if (!chosen) select.value = hasAssignments ? 'saved' : 'legacy';
            updateChoice();
            (res.data?.connections || []).filter((c) => c.enabled && c.active && !c.unreadable).forEach((c) => {
              const option = doc.createElement('option'); option.value = c.id; option.textContent = `${c.name || c.id} (${c.provider}, ${{saved:'画面で保存',yaml:'設定ファイル',env:'環境変数'}[c.source] || '内蔵'})`; select.appendChild(option);
            });
          }).catch(() => { if (select.isConnected) { loadFailed = true; updateChoice(); } });
        }
        if (instance && typeof instance.destroy === 'function' && llmScope?.cancelAll) {
          const originalDestroy = instance.destroy.bind(instance);
          instance.destroy = () => { llmScope.cancelAll('Scan Setup left'); originalDestroy(); };
        }
      }

      // Per-scan Test Values profile list (selection is ephemeral; never saved into Inspection defaults).
      const tvSelect = doc.getElementById('cfgTestValueProfile');
      const tvHint = doc.getElementById('cfgTestValueProfileHint');
      if (tvSelect) {
        const tvScope = options.api && typeof options.api.createScope === 'function' ? options.api.createScope() : options.api;
        if (tvScope && typeof tvScope.get === 'function') {
          tvSelect.testValuesReady = tvScope.get('/api/v1/settings/test-values').then((res) => {
            if (!tvSelect.isConnected) return;
            if (!res?.ok || !res.data?.config) {
              tvSelect.dataset.loadFailed = 'true';
              if (tvHint) {
                tvHint.textContent = '保存済みの正常入力値プロファイル一覧を取得できませんでした。未指定のときはサーバー側の保存設定を継承します。';
              }
              return;
            }
            const cfg = res.data.config;
            const src = res.data.effective_source === 'yaml' ? '設定ファイル (YAML)' : '画面で保存';
            const isYaml = res.data.effective_source === 'yaml';
            const profiles = isYaml && Array.isArray(res.data.yaml_profiles) ? res.data.yaml_profiles : (cfg.profiles || []);
            const activeId = isYaml ? (res.data.yaml_active_profile || '') : (cfg.active_profile || '');
            const activeObj = profiles.find((p) => p.id === activeId);
            const activeLabel = activeId
              ? `${activeObj ? `${activeObj.name} ` : ''}[${activeId}]`
              : 'なし（全体規則と既定値）';
            const prevVal = tvSelect.value;
            tvSelect.replaceChildren();
            const inheritOpt = doc.createElement('option');
            inheritOpt.value = '';
            inheritOpt.textContent = `保存設定を継承（有効プロファイル: ${activeLabel} · 出所: ${src}）`;
            tvSelect.appendChild(inheritOpt);
            profiles.forEach((p) => {
              const opt = doc.createElement('option');
              opt.value = p.id;
              opt.textContent = `${p.name} (${p.id})`;
              tvSelect.appendChild(opt);
            });
            tvSelect.dataset.loaded = 'true';
            tvSelect.dataset.activeProfile = activeId;
            tvSelect.dataset.effectiveSource = res.data.effective_source || 'saved';
            tvSelect.dataset.knownProfiles = JSON.stringify(profiles.map((p) => p.id));
            if (prevVal && profiles.some((p) => p.id === prevVal)) tvSelect.value = prevVal;
            else tvSelect.value = '';
            if (tvHint) {
              tvHint.textContent = `未指定時は保存設定を継承します（現在の有効プロファイル: ${activeLabel} / 出所: ${src}）。個別プロファイルを選ぶと、その検査のみ ID で適用します。`;
            }
          }).catch(() => {
            if (tvSelect.isConnected) tvSelect.dataset.loadFailed = 'true';
          });
        }
        if (instance && typeof instance.destroy === 'function' && tvScope?.cancelAll) {
          const prevDestroy = instance.destroy.bind(instance);
          instance.destroy = () => { tvScope.cancelAll('Scan Setup left (test-values)'); prevDestroy(); };
        }
      }
      return instance || true;
    } catch (err) {
      if (typeof options.onUnavailable === 'function') {
        options.onUnavailable(err && err.message ? err.message : '設定宣言の読み込みに失敗しました');
      }
      return false;
    }
  }

  /**
   * App shell module factory.
   */
  function createSetupModule(options = {}) {
    let currentInstance = null;
    return {
      id: 'setup',
      title: 'Scan Setup',
      route: '#/setup',
      capabilities: ['scan-setup'],
      runPreflight() {
        return currentInstance && currentInstance.runPreflight && currentInstance.runPreflight();
      },
      getPrelaunchState() {
        return currentInstance && currentInstance.getPrelaunchState && currentInstance.getPrelaunchState();
      },
      mount(route) {
        const doc = options.document || (typeof document !== 'undefined' ? document : null);
        const container = options.container || (doc ? doc.getElementById('setupSurface') : null);
        if (container) {
          container.hidden = false;
          loadAndRenderSetup(container, Object.assign({}, options, {
            document: doc,
            onUnavailable: (reason) => {
              container.hidden = true;
              if (typeof options.onUnavailable === 'function') {
                options.onUnavailable(reason);
              }
            },
          })).then((res) => {
            if (!res && container) container.hidden = true;
            if (res && typeof res === 'object') currentInstance = res;
          });
        }
      },
      unmount() {
        if (currentInstance && typeof currentInstance.destroy === 'function') {
          currentInstance.destroy();
        }
        currentInstance = null;
        const doc = options.document || (typeof document !== 'undefined' ? document : null);
        const container = options.container || (doc ? doc.getElementById('setupSurface') : null);
        if (container) {
          container.hidden = true;
          if (typeof container.replaceChildren === 'function') {
            container.replaceChildren();
          } else {
            while (container.firstChild) container.removeChild(container.firstChild);
          }
        }
      },
    };
  }

  const setupExport = {
    SCHEMA_VERSION: SCHEMA_VERSION,
    MANIFEST_KIND: MANIFEST_KIND,
    TAB_DEFINITIONS: TAB_DEFINITIONS,
    FIELD_TAB_MAP: FIELD_TAB_MAP,
    ADVANCED_FIELDS: ADVANCED_FIELDS,
    KEY_TO_ID_MAP: KEY_TO_ID_MAP,
    buildScanPayload: buildScanPayload,
    validateFieldConstraint: validateFieldConstraint,
    preflightStatusLabel: preflightStatusLabel,
    preflightVerdictLabel: preflightVerdictLabel,
    filterAndSortNonPassChecks: filterAndSortNonPassChecks,
    isConfigStale: isConfigStale,
    computePrelaunchSummaryState: computePrelaunchSummaryState,
    renderSetupView: renderSetupView,
    loadAndRenderSetup: loadAndRenderSetup,
    withServerDefaults: withServerDefaults,
    createSetupModule: createSetupModule,
    getAccounts: getAccounts,
    getFlows: getFlows,
    renderSettingsSchemaForm: renderSettingsSchemaForm,
    getScannerSupportInfo: getScannerSupportInfo,
    resolveCapabilityReader: resolveCapabilityReader,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = setupExport;
  }
  if (global) {
    global.VulixSetupModule = setupExport;
  }
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this));
