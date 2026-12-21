/* Typed non-check context help metadata and shared accessible popover. */
(function (global) {
  'use strict';

  const HELP_METADATA_VERSION = '1.0';
  const SCREENS = new Set(['portal', 'setup', 'monitor', 'findings', 'crawl_traffic', 'skills_settings', 'shell']);
  const PRIORITIES = new Set(['P1', 'P2', 'P3']);
  const CAPABILITY_STATES = new Set(['available', 'unavailable', 'unsupported', 'not_implemented', 'prerequisite_missing']);
  const SENSITIVE_KEY = /(?:token|secret|password|cookie|authorization|api[_-]?key)/i;
  const SAFE_DOC_URL = /^(?:https:\/\/|\/(?!\/))[^\s"'<>]*$/i;

  const ITEMS = [
    ['portal.scan_id', 'portal', 'P1', 'Current scan identity', 'Scan identifiers keep live and saved views attached to one execution.'],
    ['portal.progress_denominator', 'portal', 'P1', 'Progress denominator', 'Progress is measured against the work known to the current plan.'],
    ['portal.confirmed_vs_total_findings', 'portal', 'P1', 'Confirmed vs total findings', 'Total findings include items still awaiting verification.'],
    ['portal.latest_vs_history', 'portal', 'P1', 'Latest vs history', 'Latest is the current result; history contains prior saved scans.'],
    ['setup.scan_mode', 'setup', 'P1', 'Scan mode', 'Normal, Agent, and Hybrid modes have different execution and evidence expectations.'],
    ['setup.scope_and_exclusions', 'setup', 'P1', 'Scope and exclusions', 'Scope defines where active tests may run and which areas remain access-only.'],
    ['setup.auth_configured_vs_authenticated', 'setup', 'P1', 'Configured vs authenticated', 'Configured credentials are inputs; authenticated means the target accepted them.'],
    ['setup.preflight_readiness', 'setup', 'P1', 'Preflight readiness', 'Readiness reports whether prerequisites are known before execution starts.'],
    ['setup.concurrency_and_limits', 'setup', 'P1', 'Concurrency and limits', 'Limits balance completion time, target load, and scan budget.'],
    ['monitor.scan_state_vs_ws_state', 'monitor', 'P1', 'Scan state vs connection state', 'Backend execution and dashboard WebSocket state are independent.'],
    ['monitor.eta_uncertainty', 'monitor', 'P1', 'ETA uncertainty', 'An ETA is an estimate and can change as the plan and throughput change.'],
    ['monitor.pause_resume_stop', 'monitor', 'P1', 'Pause, resume, and stop', 'Controls affect execution lifecycle and do not imply that a connection is healthy.'],
    ['monitor.partial_or_unexecuted', 'monitor', 'P1', 'Partial or unexecuted work', 'Unexecuted work is not evidence that the target is safe.'],
    ['findings.severity_confidence_verification', 'findings', 'P1', 'Severity, confidence, and verification', 'These are separate dimensions and should not be read as interchangeable.'],
    ['findings.hypothesis_vs_confirmed', 'findings', 'P1', 'Hypothesis vs confirmed', 'Agent hypotheses remain visible while confirmed findings have reproducible evidence.'],
    ['findings.reverify_and_evidence', 'findings', 'P1', 'Reverify and evidence', 'Reverification adds current evidence and can change the displayed verification state.'],
    ['crawl.scope_and_auth_boundary', 'crawl_traffic', 'P1', 'Crawl scope and auth boundary', 'Crawl reachability and authentication boundaries determine what can be observed.'],
    ['traffic.empty_vs_failed_capture', 'crawl_traffic', 'P1', 'Empty vs failed capture', 'No captured traffic is different from a capture that failed to execute.'],
    ['skills.available_enabled_executed', 'skills_settings', 'P1', 'Available, enabled, and executed', 'A skill may be declared available without being enabled or run.'],
    ['settings.secret_scope_and_audit', 'skills_settings', 'P1', 'Secret scope and audit', 'Secrets are scoped to execution and are redacted from explanatory UI.'],
    ['shell.navigation_groups', 'shell', 'P1', 'Navigation groups', 'Navigation groups organize views without changing scan scope.'],
    ['shell.active_scan_context', 'shell', 'P1', 'Active scan context', 'The shell context identifies which scan the current view describes.'],
    ['setup.exploration_only_profile', 'setup', 'P2', 'Exploration-only profile', 'Opt-in read-only exploration boundary (GET/HEAD/OPTIONS within approved scope); active scanning remains an explicit human action.'],
    ['setup.passive_observation', 'setup', 'P2', 'Passive observation', 'Passively records in-scope traffic with zero additional target requests; disabled by default (fail-closed).'],
    ['shell.workspace_views_and_assistance', 'shell', 'P2', 'Workspace views and assistance', 'Observe, explore, inspect, and review views are independent of manual, rule-based, and AI assistance and never sum permissions.'],
    ['shell.advisor_readonly', 'shell', 'P2', 'Read-only Advisor', 'Advisor cards, context chat, and notifications read local evidence only with zero target network traffic and never start scans.'],
  ];

  const LOCALE_OVERRIDES = {
    'monitor.scan_state_vs_ws_state': {
      ja: {
        label: '実行状態と接続状態',
        short_description: 'バックエンドのスキャン実行状態と、ダッシュボードの WebSocket 接続状態は独立しています。',
        purpose: 'スキャンの実行状態（running / done / aborted / error）と、ブラウザ〜サーバ間のリアルタイム接続状態（connected / reconnecting / disconnected / 再ログインが必要 / unknown）を分けて示します。',
        effect_or_scope: 'ヘッダーの実行状態バッジと接続状態バッジに適用されます。一時的なネットワーク切断（disconnected）が発生しても、バックエンドのスキャンは中断されずに継続するため、完了と誤認するのを防ぎます。',
        prerequisites: '現在のスキャンコンテキストに表示される実行状態と接続状態の両方を確認してください。',
        risk_and_caveats: 'disconnected 状態の間はダッシュボードの表示メトリクスが一時停止しますが、バックエンドのスキャンは継続しています。再接続成功時に最新スナップショットへ自動的に同期されます。',
        status_meanings: '実行状態: running / done / aborted / error。接続状態: connected / reconnecting / disconnected / 再ログインが必要 / unknown。unknown は一度も接続できていない状態、再ログインが必要は認証が失効して再接続を止めた状態です。',
      },
      en: {
        label: 'Scan state vs connection state',
        short_description: 'Backend scan execution state and dashboard WebSocket connection state are independent.',
        purpose: 'Separates backend scan execution status (running / done / aborted / error) from frontend WebSocket connection state (connected / reconnecting / disconnected / login required / unknown).',
        effect_or_scope: 'Applies to the scan header execution and connection badges. Temporary network loss (disconnected) does not interrupt backend scan execution, preventing operators from mistaking disconnects for scan completion.',
        prerequisites: 'Check both the execution state badge and the connection state badge in the current scan context.',
        risk_and_caveats: 'Displayed metrics pause while disconnected even though backend scanning continues; metrics automatically resynchronize with the latest snapshot once the WebSocket reconnects.',
        status_meanings: 'Execution: running / done / aborted / error. Connection: connected / reconnecting / disconnected / login required / unknown. unknown means never connected; login required means authentication expired and reconnecting has stopped.',
      },
    },
  };

  function localeEntry(id, label, description, lang) {
    const suffix = lang === 'en' ? '' : '。';
    const base = {
      label,
      short_description: description,
      purpose: description + suffix,
      effect_or_scope: lang === 'en' ? 'Applies only to the current view and execution context.' : '現在の画面と実行コンテキストに適用されます。',
      prerequisites: lang === 'en' ? 'Use the current scan context and its declared runtime status.' : '現在のスキャンコンテキストと実行時ステータスを確認してください。',
      risk_and_caveats: lang === 'en' ? 'Unavailable or incomplete state must not be interpreted as safe.' : '利用不可または未完了の状態を安全と解釈しないでください。',
      status_meanings: lang === 'en' ? 'available means usable; other states explain why it is not ready.' : 'available は利用可能、それ以外は利用できない理由を示します。',
      related_help_ids: [],
      docs_url: '/docs/ui-context-help-inventory.md',
    };
    const override = LOCALE_OVERRIDES[id] && LOCALE_OVERRIDES[id][lang];
    return override ? Object.assign(base, override) : base;
  }

  const HELP_METADATA = Object.freeze(ITEMS.reduce((out, [id, screen, priority, label, description]) => {
    out[id] = Object.freeze({
      help_id: id,
      screen,
      target_key: id,
      priority,
      placement_reason: 'Place beside the corresponding non-check label, status, or control.',
      locales: {
        ja: localeEntry(id, label, description, 'ja'),
        en: localeEntry(id, label, description, 'en'),
      },
    });
    return out;
  }, {}));

  const FALLBACK = {
    ja: { label: '説明準備中', short_description: 'この項目の説明は準備中です。' },
    en: { label: 'Help details are being prepared', short_description: 'Help details are being prepared.' },
  };

  function redact(value, key, seen) {
    if (key && SENSITIVE_KEY.test(String(key))) return '[redacted]';
    if (typeof value === 'string' && /(?:bearer\s+|basic\s+)/i.test(value)) return '[redacted]';
    if (!value || typeof value !== 'object') return value;
    const visited = seen || new WeakSet();
    if (visited.has(value)) return '[Circular]';
    visited.add(value);
    if (Array.isArray(value)) return value.map(item => redact(item, '', visited));
    const clean = Object.create(null);
    Object.keys(value).forEach(name => {
      if (name === '__proto__' || name === 'constructor' || name === 'prototype') return;
      Object.defineProperty(clean, name, {
        value: redact(value[name], name, visited),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    });
    return clean;
  }

  function localeFor(locale) {
    return String(locale || 'ja').toLowerCase().startsWith('en') ? 'en' : 'ja';
  }

  function validDocsUrl(url) {
    return url === undefined || url === null || (typeof url === 'string' && SAFE_DOC_URL.test(url));
  }

  function validateHelpRegistry(registry, options) {
    const source = registry || HELP_METADATA;
    const errors = [];
    const entries = Array.isArray(source) ? source : Object.values(source);
    const ids = new Set();
    const scannerIds = new Set((options && options.scannerCheckIds) || []);
    entries.forEach(entry => {
      if (!entry || typeof entry !== 'object') { errors.push('invalid_entry'); return; }
      if (ids.has(entry.help_id)) errors.push('duplicate_help_id:' + entry.help_id);
      ids.add(entry.help_id);
      if (!SCREENS.has(entry.screen)) errors.push('invalid_screen:' + entry.help_id);
      if (!PRIORITIES.has(entry.priority)) errors.push('invalid_priority:' + entry.help_id);
      if (!entry.placement_reason) errors.push('missing_placement_reason:' + entry.help_id);
      if (scannerIds.has(entry.help_id) || scannerIds.has(entry.target_key)) errors.push('scanner_overlap:' + entry.help_id);
      ['ja', 'en'].forEach(lang => {
        const loc = entry.locales && entry.locales[lang];
        if (!loc || !loc.label || !loc.short_description || !loc.purpose || !loc.effect_or_scope ||
            !loc.prerequisites || !loc.risk_and_caveats || !loc.status_meanings) errors.push('invalid_locale:' + entry.help_id + ':' + lang);
        if (loc && !validDocsUrl(loc.docs_url)) errors.push('unsafe_docs_url:' + entry.help_id + ':' + lang);
      });
    });
    entries.forEach(entry => {
      const related = entry && entry.locales && entry.locales.ja && entry.locales.ja.related_help_ids;
      (Array.isArray(related) ? related : []).forEach(id => { if (!ids.has(id)) errors.push('broken_related_help_id:' + id); });
    });
    return errors;
  }

  function resolveContextHelp(helpId, options) {
    const opts = options || {};
    const locale = localeFor(opts.locale);
    const entry = HELP_METADATA[helpId];
    const staticCopy = entry && entry.locales[locale] ? entry.locales[locale] : FALLBACK[locale];
    const runtime = {
      capabilityStatus: CAPABILITY_STATES.has(opts.capabilityStatus) ? opts.capabilityStatus : 'unavailable',
      unavailableReason: redact(opts.unavailableReason, 'reason') || '',
      effectiveValue: redact(opts.effectiveValue, 'effectiveValue'),
      mode: redact(opts.mode, 'mode'),
      state: redact(opts.runtimeState || {}, 'runtimeState'),
    };
    return {
      help_id: entry ? entry.help_id : String(helpId || ''),
      screen: entry ? entry.screen : 'shell',
      target_key: entry ? entry.target_key : String(helpId || ''),
      priority: entry ? entry.priority : 'P3',
      label: staticCopy.label,
      short_description: staticCopy.short_description,
      purpose: staticCopy.purpose,
      effect_or_scope: staticCopy.effect_or_scope,
      prerequisites: staticCopy.prerequisites,
      risk_and_caveats: staticCopy.risk_and_caveats,
      status_meanings: staticCopy.status_meanings,
      related_help_ids: staticCopy.related_help_ids || [],
      docs_url: validDocsUrl(staticCopy.docs_url) ? staticCopy.docs_url : undefined,
      runtime,
      isFallback: !entry,
    };
  }

  function element(doc, tag, text) {
    const node = doc.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function createContextHelpTrigger(doc, helpId, options) {
    const opts = options || {};
    const button = element(doc, 'button', 'i');
    button.type = 'button';
    button.className = 'context-help-trigger';
    button.setAttribute('aria-label', (resolveContextHelp(helpId, opts).label || 'Help') + ' の説明');
    button.setAttribute('data-context-help-id', helpId);
    button.title = resolveContextHelp(helpId, opts).short_description;
    button.addEventListener('click', event => {
      event.preventDefault();
      event.stopPropagation();
      if (typeof button._openContextHelp === 'function') button._openContextHelp(true);
    });
    button.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        event.stopPropagation();
        if (typeof button._openContextHelp === 'function') button._openContextHelp(true);
      }
    });
    button.addEventListener('mouseenter', () => {
      if (typeof button._openContextHelp === 'function') button._openContextHelp(false);
    });
    button.addEventListener('focus', () => {
      if (button._suppressNextFocusHelp) {
        button._suppressNextFocusHelp = false;
        return;
      }
      if (typeof button._openContextHelp === 'function') button._openContextHelp(false);
    });
    return button;
  }

  function positionPopover(trigger, popover, doc) {
    if (!trigger || !popover || !popover.style ||
        typeof trigger.getBoundingClientRect !== 'function' ||
        typeof popover.getBoundingClientRect !== 'function') {
      return;
    }
    const anchor = trigger.getBoundingClientRect();
    const box = popover.getBoundingClientRect();
    const viewportWidth = (global && global.innerWidth) || (doc.documentElement && doc.documentElement.clientWidth) || 1024;
    const viewportHeight = (global && global.innerHeight) || (doc.documentElement && doc.documentElement.clientHeight) || 768;
    const margin = 8;
    let left = anchor.left;
    if (left + box.width > viewportWidth - margin) {
      left = viewportWidth - box.width - margin;
    }
    if (left < margin) left = margin;
    const belowSpace = viewportHeight - anchor.bottom - 6;
    let top;
    if (belowSpace < box.height && anchor.top - box.height - 6 >= margin) {
      top = anchor.top - box.height - 6;
    } else {
      top = Math.min(anchor.bottom + 6, viewportHeight - box.height - margin);
    }
    if (top < margin) top = margin;
    popover.style.position = 'fixed';
    popover.style.left = `${Math.round(left)}px`;
    popover.style.top = `${Math.round(top)}px`;
  }

  function attachContextHelp(root, helpIdOrOptions, maybeOptions) {
    if (!root) return [];
    const singleTarget = typeof helpIdOrOptions === 'string';
    const options = singleTarget ? (maybeOptions || {}) : (helpIdOrOptions || {});
    const doc = root.ownerDocument || (typeof document !== 'undefined' ? document : null);
    if (!doc) return [];
    const buttons = [];
    const closeCurrent = () => {
      if (doc.__vulixContextHelpClose) doc.__vulixContextHelpClose();
    };
    const attachOne = (host, explicitId) => {
      if (!host) return;
      const id = explicitId || host.getAttribute('data-context-help');
      if (!id) return;
      // label 内に trigger/popover を入れない（クリックでチェックボックス等が切り替わるのを防ぐ）
      const labelAncestor = (typeof host.closest === 'function') ? host.closest('label') : null;
      const anchor = (labelAncestor && labelAncestor.parentNode) ? labelAncestor : host;
      const sibling = anchor.nextSibling;
      if (sibling && sibling.className === 'context-help-trigger' &&
          sibling.getAttribute('data-context-help-for') === id) {
        buttons.push(sibling);
        return;
      }
      const parent = anchor.parentElement || anchor.parentNode;
      const existing = parent && parent.querySelector
        ? parent.querySelector(`[data-context-help-for="${id}"]`)
        : null;
      if (existing && (existing.parentNode === parent || existing.previousSibling === anchor)) {
        buttons.push(existing);
        return;
      }
      const trigger = createContextHelpTrigger(doc, id, options);
      trigger.setAttribute('data-context-help-for', id);
      const open = pinned => {
        closeCurrent();
        const context = resolveContextHelp(id, options);
        const dialogId = 'context-help-' + Math.random().toString(36).slice(2);
        const popover = element(doc, 'aside');
        popover.className = 'context-help-popover';
        popover.id = dialogId;
        popover.setAttribute('role', pinned ? 'dialog' : 'tooltip');
        popover.setAttribute('aria-label', context.label);
        const heading = element(doc, 'h3', context.label);
        const summary = element(doc, 'p', context.short_description);
        popover.append(heading, summary);
        let closeBtn = null;
        if (pinned) {
          [['purpose', context.purpose], ['effect_or_scope', context.effect_or_scope], ['prerequisites', context.prerequisites],
            ['risk_and_caveats', context.risk_and_caveats], ['status_meanings', context.status_meanings]].forEach(([key, value]) => {
            const section = element(doc, 'section');
            section.append(element(doc, 'strong', key), element(doc, 'p', value));
            popover.appendChild(section);
          });
          const close = element(doc, 'button', options.locale === 'en' ? 'Close' : '閉じる');
          close.type = 'button';
          close.className = 'context-help-close';
          close.addEventListener('click', event => { event.preventDefault(); event.stopPropagation(); closePopover(true); });
          popover.appendChild(close);
          closeBtn = close;
        }
        const rawParent = anchor.parentElement || doc.body;
        const labelParent = (rawParent && typeof rawParent.closest === 'function') ? rawParent.closest('label') : null;
        // body へ出すことで opacity/transform 等で切られた親の stacking context に閉じ込められないようにする
        const hostParent = doc.body || (labelParent && labelParent.parentElement) || rawParent;
        hostParent.appendChild(popover);
        positionPopover(trigger, popover, doc);
        trigger.setAttribute('aria-controls', dialogId);
        trigger.setAttribute('aria-describedby', dialogId);
        trigger.setAttribute('aria-expanded', 'true');
        if (pinned && closeBtn && typeof closeBtn.focus === 'function') {
          closeBtn.focus();
        }
        let closed = false;
        const win = doc.defaultView || (global && typeof global.addEventListener === 'function' ? global : null);
        const triggerRoot = (typeof trigger.getRootNode === 'function') ? trigger.getRootNode() : doc;
        const HOVER_CLOSE_DELAY_MS = 150;
        let hoverCloseTimer = null;
        const clearHoverCloseTimer = () => {
          if (hoverCloseTimer !== null) {
            const clearFn = (win && typeof win.clearTimeout === 'function') ? win.clearTimeout.bind(win) : clearTimeout;
            clearFn(hoverCloseTimer);
            hoverCloseTimer = null;
          }
        };
        const scheduleHoverClose = () => {
          clearHoverCloseTimer();
          const setFn = (win && typeof win.setTimeout === 'function') ? win.setTimeout.bind(win) : setTimeout;
          hoverCloseTimer = setFn(() => {
            hoverCloseTimer = null;
            closePopover(false);
          }, HOVER_CLOSE_DELAY_MS);
        };
        const isTriggerVisible = () => {
          if (trigger.isConnected === false) return false;
          if (typeof trigger.getClientRects === 'function' && trigger.getClientRects().length === 0) return false;
          return true;
        };
        const reposition = () => {
          if (closed) return;
          if (!isTriggerVisible()) {
            closePopover(false);
            return;
          }
          positionPopover(trigger, popover, doc);
        };
        const onHashChange = () => closePopover(false);
        const onTooltipBlur = () => closePopover(false);
        const onPopoverMouseEnter = () => clearHoverCloseTimer();
        const onPopoverMouseLeave = () => scheduleHoverClose();
        const closePopover = (restoreFocus) => {
          if (closed) return;
          closed = true;
          clearHoverCloseTimer();
          if (popover.remove) popover.remove();
          doc.removeEventListener('pointerdown', outside);
          doc.removeEventListener('keydown', onKeyDown);
          doc.removeEventListener('scroll', reposition, true);
          if (triggerRoot && triggerRoot !== doc && typeof triggerRoot.removeEventListener === 'function') {
            triggerRoot.removeEventListener('scroll', reposition, true);
          }
          if (win && typeof win.removeEventListener === 'function') {
            win.removeEventListener('resize', reposition);
            win.removeEventListener('hashchange', onHashChange);
          }
          if (!pinned) {
            if (typeof trigger.removeEventListener === 'function') {
              trigger.removeEventListener('mouseleave', scheduleHoverClose);
              trigger.removeEventListener('mouseenter', clearHoverCloseTimer);
              trigger.removeEventListener('blur', onTooltipBlur);
            }
            if (typeof popover.removeEventListener === 'function') {
              popover.removeEventListener('mouseenter', onPopoverMouseEnter);
              popover.removeEventListener('mouseleave', onPopoverMouseLeave);
            }
          }
          trigger.setAttribute('aria-expanded', 'false');
          if (restoreFocus && typeof trigger.focus === 'function') {
            const activeEl = (triggerRoot && 'activeElement' in triggerRoot)
              ? triggerRoot.activeElement
              : doc.activeElement;
            if (activeEl !== trigger) {
              trigger._suppressNextFocusHelp = true;
              trigger.focus();
            }
          }
          if (doc.__vulixContextHelpClose === closePopover) doc.__vulixContextHelpClose = null;
        };
        const outside = event => {
          const path = typeof event.composedPath === 'function' ? event.composedPath() : [event.target];
          if (!popover.contains(event.target) && !path.includes(trigger)) closePopover(false);
        };
        const onKeyDown = event => {
          if (event.key === 'Escape') {
            closePopover(true);
            return;
          }
          if (pinned && event.key === 'Tab') {
            const focusables = typeof popover.querySelectorAll === 'function'
              ? Array.from(popover.querySelectorAll('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
                  .filter(el => !el.disabled)
              : (closeBtn ? [closeBtn] : []);
            const first = focusables[0];
            const last = focusables[focusables.length - 1];
            const active = doc.activeElement;
            if (!focusables.length || (event.shiftKey ? active === first : active === last) || !popover.contains(active)) {
              event.preventDefault();
              closePopover(true);
            }
          }
        };
        doc.addEventListener('pointerdown', outside);
        doc.addEventListener('keydown', onKeyDown);
        doc.addEventListener('scroll', reposition, true);
        if (triggerRoot && triggerRoot !== doc && typeof triggerRoot.addEventListener === 'function') {
          triggerRoot.addEventListener('scroll', reposition, true);
        }
        if (win && typeof win.addEventListener === 'function') {
          win.addEventListener('resize', reposition);
          win.addEventListener('hashchange', onHashChange);
        }
        if (!pinned) {
          if (typeof trigger.addEventListener === 'function') {
            trigger.addEventListener('mouseleave', scheduleHoverClose);
            trigger.addEventListener('mouseenter', clearHoverCloseTimer);
            trigger.addEventListener('blur', onTooltipBlur);
          }
          if (typeof popover.addEventListener === 'function') {
            popover.addEventListener('mouseenter', onPopoverMouseEnter);
            popover.addEventListener('mouseleave', onPopoverMouseLeave);
          }
        }
        popover.closeContextHelp = closePopover;
        doc.__vulixContextHelpClose = closePopover;
      };
      trigger._openContextHelp = open;
      if (anchor.parentNode && anchor.parentNode.insertBefore) {
        anchor.parentNode.insertBefore(trigger, anchor.nextSibling);
      } else if (anchor.appendChild) {
        anchor.appendChild(trigger);
      }
      buttons.push(trigger);
    };
    if (singleTarget) {
      attachOne(root, helpIdOrOptions);
    } else {
      if (root.matches && root.matches('[data-context-help]')) attachOne(root);
      root.querySelectorAll('[data-context-help]').forEach(host => attachOne(host));
    }
    return buttons;
  }

  const exported = {
    HELP_METADATA_VERSION, HELP_METADATA, validateHelpRegistry, resolveContextHelp,
    createContextHelpTrigger, attachContextHelp, redact,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = exported;
  global.VulixContextHelp = exported;
})(typeof window !== 'undefined' ? window : globalThis);
