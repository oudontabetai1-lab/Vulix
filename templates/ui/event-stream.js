/**
 * event-stream.js — Shared Single EventStream & Cursor Projection for Vulix UI
 *
 * Responsibilities:
 *  1. WebSocket lifecycle management (single socket, deterministic 3000ms auto-reconnect).
 *  2. Socket identity & generation tracking to eliminate late-event / close races.
 *  3. Close code 4401 (unauthorized) interception to halt retry storm and prompt login.
 *  4. In-flight message buffering and RAF batching (up to 50 events per frame).
 *  5. Cursor & snapshot projection boundary (sequence gaps, duplicates, new run vs same run,
 *     server instance matching) before dispatching to legacy event handlers.
 *  6. Safe disposal, queue cleanup, and timer cancellation without ghost reconnections.
 *
 * Invariant Preservation:
 *  - Preserves exact 3000ms reconnect timing (no random/exponential backoff).
 *  - Preserves requestAnimationFrame 50-event batching.
 *  - Dispatches validated events to existing legacy handlers without rewriting DOM logic.
 *  - Single state of truth: coordinates with existing `state` object.
 */
(function (global) {
  'use strict';

  const STATE_CONSISTENCY = global.VulixStateConsistency || (typeof require === 'function' && typeof process !== 'undefined' ? (function () {
    try {
      return require(process.cwd() + '/templates/ui/state-consistency.js');
    } catch (_) {
      return null;
    }
  })() : null);

  function _raf(cb) {
    if (typeof requestAnimationFrame === 'function') {
      return requestAnimationFrame(cb);
    }
    return setTimeout(cb, 16);
  }

  function _cancelRaf(id) {
    if (typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(id);
    } else {
      clearTimeout(id);
    }
  }

  /**
   * Safely derive an on-origin return URL for login redirects.
   * Prevents open-redirect and protocol-relative vulnerabilities.
   *
   * @param {Object|Location} [loc]
   * @returns {string}
   */
  function getSafeReturnUrl(loc) {
    const l = loc || (typeof location !== 'undefined' ? location : null);
    if (!l) return '/monitor';
    const path = l.pathname || '/';
    // Reject non-relative or protocol-relative paths
    if (!path.startsWith('/') || path.startsWith('//')) {
      return '/monitor';
    }
    const search = l.search || '';
    const hash = l.hash || '';
    return path + search + hash;
  }

  /**
   * Build login URL with safe return reference.
   * @param {Object|Location} [loc]
   * @returns {string}
   */
  function getLoginUrl(loc) {
    return `/login?next=${encodeURIComponent(getSafeReturnUrl(loc))}`;
  }

  // Backend-owned payloads stay opaque here (notably scan config and findings).
  // The references are the server contracts; keep this layer to the wire envelope
  // and the fields the dashboard directly dereferences.
  const BACKEND_WIRE_REFS = Object.freeze({
    envelope: 'wscan.monitor.MonitorServer.emit',
    snapshot: 'wscan.monitor.MonitorServer._scan_snapshot_event',
    config: 'wscan.monitor.MonitorServer.emit_scan_config',
    finding: 'wscan.scanners.base.Finding',
    probeAttempt: 'wscan.verification_model.ProbeAttempt',
  });

  const KNOWN_EVENTS = new Set([
    'status', 'page_start', 'scan_config', 'payload_test', 'phase', 'page_graph_update',
    'page_graph_vuln', 'subphase', 'phase_timing', 'url_start', 'url_complete',
    'screenshot', 'finding', 'finding_update', 'scan_gap', 'request', 'response',
    'progress', 'scan_complete', 'plan_review', 'crawl_review', 'intervention_state',
    'manual_crawl_status', 'manual_crawl_frame', 'ai_analysis', 'waf_detected',
    'awaiting_config', 'scan_rejected', 'scan_started', 'scan_snapshot', 'ping',
  ]);

  function _isRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
  }

  function _validKnownPayload(type, data) {
    if (!_isRecord(data)) return false;
    const stringFields = {
      status: ['message'], page_start: ['url'], phase: ['phase'],
      page_graph_update: ['url'], page_graph_vuln: ['url'], subphase: ['subphase'],
      phase_timing: ['phase'], url_start: ['url'], url_complete: ['url'],
      screenshot: ['image'], progress: [], ai_analysis: ['text'],
      manual_crawl_frame: ['data'],
    }[type] || [];
    if (stringFields.some((key) => typeof data[key] !== 'string')) return false;
    if (type === 'scan_config' && data.checks !== undefined &&
        (!Array.isArray(data.checks) || data.checks.some((item) => typeof item !== 'string'))) return false;
    if (type === 'payload_test' &&
        ['field', 'payload', 'check_type'].some((key) => typeof data[key] !== 'string')) return false;
    if (type === 'page_graph_update' && data.depth !== undefined && !Number.isFinite(data.depth)) return false;
    if (type === 'phase_timing' && data.elapsed_sec !== undefined && !Number.isFinite(data.elapsed_sec)) return false;
    if (type === 'progress') {
      if (['percent', 'current', 'total', 'eta_seconds', 'progress_percent'].some((key) =>
        data[key] !== undefined && data[key] !== null && !Number.isFinite(data[key]))) return false;
      if (data.eta !== undefined && data.eta !== null) {
        if (!_isRecord(data.eta)) return false;
        if (['elapsed_seconds', 'eta_seconds', 'progress_percent'].some((key) =>
          data.eta[key] !== undefined && data.eta[key] !== null && !Number.isFinite(data.eta[key]))) return false;
        if (['confidence', 'status_label', 'reason_code'].some((key) =>
          data.eta[key] !== undefined && data.eta[key] !== null && typeof data.eta[key] !== 'string')) return false;
        if (data.eta.eta_range_seconds !== undefined && data.eta.eta_range_seconds !== null) {
          if (!Array.isArray(data.eta.eta_range_seconds) ||
              data.eta.eta_range_seconds.some((item) => typeof item !== 'number' || !Number.isFinite(item))) return false;
        }
      }
    }
    if (type === 'scan_complete' && (typeof data.status !== 'string' ||
        !Number.isSafeInteger(data.total_findings) || !Array.isArray(data.findings))) return false;
    if (type === 'intervention_state' && typeof data.paused !== 'boolean') return false;
    if (type === 'plan_review' && data.plans !== undefined && !Array.isArray(data.plans)) return false;
    if (type === 'crawl_review' && data.pages !== undefined && !Array.isArray(data.pages)) return false;
    if (type === 'scan_snapshot' && (typeof data.status !== 'string' || !Array.isArray(data.findings) ||
        !Number.isSafeInteger(data.findings_count) || !Number.isSafeInteger(data.confirmed_findings_count) ||
        !Number.isSafeInteger(data.hypothesis_count))) return false;
    if ((type === 'finding' || type === 'finding_update') &&
        ['check_type', 'severity', 'url', 'field_name', 'payload', 'evidence'].some((key) =>
          typeof data[key] !== 'string')) return false;
    return true;
  }

  /** Validate an event before it reaches the cursor or legacy UI handlers. */
  function validateWireEvent(event, options = {}) {
    const cursorDeclared = _isRecord(event) && ['server_id', 'run_id', 'sequence']
      .some((key) => event[key] !== undefined);
    if (!_isRecord(event) || typeof event.type !== 'string' || !event.type) {
      return { valid: false, durable: cursorDeclared, reason: 'invalid_envelope' };
    }
    // keep-alive の ping は data も版も持たない。届いたこと自体は受信時刻に数えている。
    if (event.type === 'ping') return { valid: true, durable: false, known: true };
    if (!_isRecord(event.data)) {
      return { valid: false, durable: cursorDeclared, reason: 'invalid_data' };
    }
    if (options.requireBackendVersion) {
      const version = options.backendVersion;
      if (typeof version !== 'string' || !version) {
        return { valid: false, durable: cursorDeclared, reason: 'backend_version_unavailable' };
      }
      if (version !== event.backend_version) {
        return { valid: false, durable: cursorDeclared, reason: 'backend_version_mismatch' };
      }
    }
    const hasCursorPart = ['server_id', 'run_id', 'sequence'].some((key) => event[key] !== undefined);
    const durable = hasCursorPart;
    // /ws の開始拒否はその接続だけへの通知で、カーソルを持たない。
    const rejection = event.type === 'status' && event.data.state === 'warning';
    if (options.requireDurable && !rejection && event.type !== 'manual_crawl_frame' && !durable) {
      return { valid: false, durable: true, reason: 'missing_cursor' };
    }
    if (durable && (typeof event.server_id !== 'string' || !event.server_id ||
        typeof event.run_id !== 'string' || !Number.isSafeInteger(event.sequence) || event.sequence < 0 ||
        (event.type !== 'scan_snapshot' && event.sequence === 0))) {
      return { valid: false, durable: true, reason: 'invalid_cursor' };
    }
    if (event.timestamp !== undefined && !Number.isFinite(event.timestamp)) {
      return { valid: false, durable, reason: 'invalid_timestamp' };
    }
    if (KNOWN_EVENTS.has(event.type) && !_validKnownPayload(event.type, event.data)) {
      return { valid: false, durable, reason: 'invalid_known_payload' };
    }
    if (!KNOWN_EVENTS.has(event.type) && !durable) {
      return { valid: false, durable: false, reason: 'unknown_unsequenced_event' };
    }
    return { valid: true, durable, known: KNOWN_EVENTS.has(event.type) };
  }

  /**
   * CursorProjection: Validates event envelope against scan cursor state.
   * Evaluates sequence gaps, deduplication, server identity, and new run resets.
   */
  class CursorProjection {
    /**
     * @param {Function|Object} stateAccessor - function returning current state or state object
     * @param {Object} [options]
     */
    constructor(stateAccessor, options = {}) {
      this._stateAccessor = typeof stateAccessor === 'function' ? stateAccessor : (() => stateAccessor);
      const consistencyMod = (options && options.stateConsistency) || global.VulixStateConsistency || STATE_CONSISTENCY;
      this.monotonicGuard = (options && options.monotonicGuard) || (
        consistencyMod && typeof consistencyMod.createMonotonicScanStateGuard === 'function'
          ? consistencyMod.createMonotonicScanStateGuard(options.guardOptions || {})
          : null
      );
    }

    _syncGuardFromState(state) {
      if (!this.monotonicGuard || !state) return;
      const guardState = this.monotonicGuard.getState();
      const stateScanId = typeof state.scanId === 'string' && state.scanId ? state.scanId : null;
      if (stateScanId && guardState.activeScanId !== stateScanId) {
        this.monotonicGuard.setActiveScanId(stateScanId);
      }
      const stateSeq = Number.isSafeInteger(state.lastEventSequence) && state.lastEventSequence >= 0
        ? state.lastEventSequence
        : null;
      const updated = this.monotonicGuard.getState();
      if (stateSeq !== null && updated.lastSequence === null && stateSeq > 0) {
        this.monotonicGuard.applySnapshot({
          scan_id: stateScanId || updated.activeScanId,
          sequence: stateSeq,
        });
      }
    }

    /**
     * Inspect an incoming event against the current cursor state.
     * Returns an evaluation outcome:
     *  - { action: 'ignore', reason: string }
     *  - { action: 'apply_snapshot' }
     *  - { action: 'drop', reason: string, ... }
     *  - { action: 'reset_and_process', incomingRunId: string|null }
     *  - { action: 'reconnect_on_gap', expected: number, actual: number }
     *  - { action: 'process', advanceCursor?: boolean, advanceCount?: boolean }
     *
     * @param {Object} event
     * @returns {Object}
     */
    evaluate(event) {
      if (!event || typeof event !== 'object' || Array.isArray(event)) {
        return { action: 'drop', reason: 'invalid_event' };
      }

      const type = event.type;
      if (type === 'ping') {
        return { action: 'ignore', reason: 'ping' };
      }

      if (type === 'scan_snapshot') {
        return { action: 'apply_snapshot' };
      }

      const state = this._stateAccessor();
      if (!state) {
        return { action: 'process', advanceCount: type !== 'manual_crawl_frame' };
      }

      this._syncGuardFromState(state);

      // Cross-scan isolation when active scanId is known (except scan_started transitioning to a new scan)
      const eventScanId = (typeof event.scanId === 'string' && event.scanId) ? event.scanId
        : ((typeof event.scan_id === 'string' && event.scan_id) ? event.scan_id : null);
      if (eventScanId && state.scanId && eventScanId !== state.scanId && type !== 'scan_started') {
        if (this.monotonicGuard) {
          this.monotonicGuard.evaluate(event);
          state.consistencyAudit = this.monotonicGuard.getAuditCounts();
        }
        return {
          action: 'drop',
          reason: 'cross_scan_mismatch',
          expected: state.scanId,
          actual: eventScanId,
        };
      }

      // Event-ID deduplication via VulixStateConsistency monotonic guard when eventId metadata is present
      const hasEventId = (event.eventId !== undefined && event.eventId !== null) ||
        (event.event_id !== undefined && event.event_id !== null) ||
        (event.data && typeof event.data === 'object' && (
          (event.data.eventId !== undefined && event.data.eventId !== null) ||
          (event.data.event_id !== undefined && event.data.event_id !== null)
        ));

      if (event.server_id && typeof event.sequence === 'number' && Number.isSafeInteger(event.sequence)) {
        if (state.serverInstanceId && event.server_id !== state.serverInstanceId) {
          return { action: 'drop', reason: 'server_instance_mismatch', expected: state.serverInstanceId, actual: event.server_id };
        }

        const incomingRunId = event.run_id || null;
        const newRun = incomingRunId !== state.scanRunId;
        if (newRun) {
          if (type !== 'scan_started') {
            return { action: 'drop', reason: 'new_run_not_started', expected: state.scanRunId, actual: incomingRunId };
          }
          if (event.sequence <= 0) {
            return { action: 'drop', reason: 'duplicate', sequence: event.sequence, lastSeq: 0 };
          }
          if (event.sequence !== 1) {
            state.needsResync = true;
            return {
              action: 'reconnect_on_gap',
              expected: 1,
              actual: event.sequence,
              needsResync: true,
            };
          }
          if (this.monotonicGuard) {
            this.monotonicGuard.reset();
            if (eventScanId) this.monotonicGuard.setActiveScanId(eventScanId);
            const gRes = this.monotonicGuard.evaluate(event);
            state.consistencyAudit = gRes.audit;
            if (!gRes.accept) {
              return { action: 'drop', reason: gRes.reason };
            }
          }
          return { action: 'reset_and_process', incomingRunId: incomingRunId, advanceCursor: true };
        }

        const lastSeq = Number.isInteger(state.lastEventSequence) ? state.lastEventSequence : 0;
        if (event.sequence <= lastSeq) {
          if (this.monotonicGuard) {
            this.monotonicGuard.evaluate(event);
            state.consistencyAudit = this.monotonicGuard.getAuditCounts();
          }
          return { action: 'drop', reason: 'duplicate', sequence: event.sequence, lastSeq: lastSeq };
        }

        if (event.sequence !== lastSeq + 1) {
          // A sequence gap means some live state was missed; reconnect for a fresh snapshot.
          state.needsResync = true;
          if (this.monotonicGuard) {
            this.monotonicGuard.evaluate(event);
            state.consistencyAudit = this.monotonicGuard.getAuditCounts();
          }
          return {
            action: 'reconnect_on_gap',
            expected: lastSeq + 1,
            actual: event.sequence,
            needsResync: true,
          };
        }

        if (this.monotonicGuard) {
          const gRes = this.monotonicGuard.evaluate(event);
          state.consistencyAudit = gRes.audit;
          if (!gRes.accept) {
            if (gRes.action === 'resync_required') {
              state.needsResync = true;
              return {
                action: 'reconnect_on_gap',
                expected: gRes.expectedSequence,
                actual: gRes.actualSequence,
                needsResync: true,
              };
            }
            const dropResult = {
              action: 'drop',
              reason: gRes.reason === 'out_of_order_sequence' ? 'duplicate' : (gRes.reason || 'rejected'),
            };
            if (gRes.eventId !== undefined) dropResult.eventId = gRes.eventId;
            return dropResult;
          }
        }

        return { action: 'process', advanceCursor: true, incomingRunId: incomingRunId };
      }

      // Guard standalone sequence / scanId / eventId metadata when server_id is omitted
      if (this.monotonicGuard && (event.sequence !== undefined || eventScanId || hasEventId)) {
        const gRes = this.monotonicGuard.evaluate(event);
        state.consistencyAudit = gRes.audit;
        if (gRes.action === 'resync_required') {
          state.needsResync = true;
          return {
            action: 'reconnect_on_gap',
            expected: gRes.expectedSequence,
            actual: gRes.actualSequence,
            needsResync: true,
          };
        }
        if (!gRes.accept) {
          return {
            action: 'drop',
            reason: gRes.reason === 'out_of_order_sequence' ? 'duplicate' : gRes.reason,
          };
        }
        if (typeof event.sequence === 'number' && Number.isSafeInteger(event.sequence)) {
          return { action: 'process', advanceCursor: true, incomingRunId: state.scanRunId || null };
        }
      }

      return {
        action: 'process',
        advanceCount: type !== 'manual_crawl_frame',
      };
    }

    /**
     * Mutate cursor fields on the target state object.
     * @param {Object} event
     * @param {Object} evaluation
     */
    applyCursor(event, evaluation) {
      const state = this._stateAccessor();
      if (!state) return;

      const resolvedScanId = event.scan_id || event.scanId || state.scanId || null;
      if (evaluation.action === 'reset_and_process') {
        state.serverInstanceId = event.server_id;
        state.scanRunId = evaluation.incomingRunId;
        state.scanId = event.scan_id || event.scanId || null;
        state.lastEventSequence = event.sequence;
        state.eventCount = event.sequence;
        state.needsResync = false;
      } else if (evaluation.advanceCursor) {
        if (event.server_id !== undefined) state.serverInstanceId = event.server_id;
        state.scanRunId = evaluation.incomingRunId !== undefined ? evaluation.incomingRunId : (event.run_id || null);
        state.scanId = event.scan_id !== undefined ? (event.scan_id || null) : (event.scanId !== undefined ? (event.scanId || null) : resolvedScanId);
        state.lastEventSequence = event.sequence;
        state.eventCount = event.sequence;
        state.needsResync = false;
      } else if (evaluation.advanceCount) {
        state.eventCount = (Number(state.eventCount) || 0) + 1;
      }
    }

    applySnapshot(snapshot) {
      const state = this._stateAccessor();
      if (state) {
        state.needsResync = false;
      }
      if (this.monotonicGuard) {
        const res = this.monotonicGuard.applySnapshot(snapshot);
        if (state) {
          state.consistencyAudit = this.monotonicGuard.getAuditCounts();
        }
        return res;
      }
      return { applied: true };
    }
  }

  /**
   * EventStreamClient: Single WebSocket connection and event dispatching manager.
   */
  class EventStreamClient {
    /**
     * @param {Object} [options]
     */
    constructor(options = {}) {
      this.options = options;
      this.host = options.host || (typeof location !== 'undefined' ? location.host : '127.0.0.1:8000');
      this.protocol = options.protocol || (typeof location !== 'undefined' && location.protocol === 'https:' ? 'wss' : 'ws');
      this.path = options.path || '/ws';
      this.reconnectDelay = options.reconnectDelay != null ? options.reconnectDelay : 3000;
      this.batchSize = options.batchSize || 50;
      this.maxQueueSize = options.maxQueueSize || 1000;
      this.deltaResync = Boolean(options.deltaResync);

      this.onEvent = typeof options.onEvent === 'function' ? options.onEvent : null;
      this.onStatusChange = typeof options.onStatusChange === 'function' ? options.onStatusChange : null;
      this.onAuthRequired = typeof options.onAuthRequired === 'function' ? options.onAuthRequired : null;
      this.onResetLiveScan = typeof options.onResetLiveScan === 'function' ? options.onResetLiveScan : null;
      this.onApplySnapshot = typeof options.onApplySnapshot === 'function' ? options.onApplySnapshot : null;
      this.onWireStale = typeof options.onWireStale === 'function' ? options.onWireStale : null;

      this.stateAccessor = options.stateAccessor || (() => options.state || (global.state || null));
      this.cursorProjection = options.cursorProjection || new CursorProjection(this.stateAccessor);

      this.ws = null;
      this.connected = false;
      this.everConnected = false;
      this.authRequired = false;
      this._generation = 0;
      this._reconnectTimer = null;
      this._msgQueue = [];
      this.droppedMessages = 0;
      this.resyncCount = 0;
      this.lastReceivedAt = null;
      this._queueOverflow = false;
      this._pendingOutgoing = [];
      this._rafId = null;
      this._rafPending = false;
      this._stopped = false;
      this._disposed = false;
      this._wireStale = false;
      this.backendVersion = options.backendVersion || (() => {
        const reader = global.VulixCapabilityReader && global.VulixCapabilityReader.defaultReader;
        return reader && reader.status === 'ready' && reader.manifest ? reader.manifest.schema_version : null;
      });

      this._flushBound = this._flushMsgQueue.bind(this);
    }

    /**
     * Connect or reconnect the WebSocket.
     */
    connect() {
      if (this._disposed) return;
      this._stopped = false;
      this.authRequired = false;
      this._clearReconnectTimer();

      if (this.ws && (this.ws.readyState === 0 || this.ws.readyState === 1)) {
        return;
      }

      this._msgQueue.length = 0;
      this._queueOverflow = false;
      this._generation++;
      const currentGen = this._generation;
      let path = this.path;
      if (this.deltaResync && !this._wireStale) {
        const st = this.stateAccessor();
        const lastSeq = st && Number.isInteger(st.lastEventSequence) ? st.lastEventSequence : 0;
        const runId = st && st.scanRunId ? String(st.scanRunId) : '';
        if (lastSeq > 0 && runId) {
          const sep = path.includes('?') ? '&' : '?';
          path = `${path}${sep}since_seq=${encodeURIComponent(String(lastSeq))}&run_id=${encodeURIComponent(runId)}`;
        }
      }
      const url = `${this.protocol}://${this.host}${path}`;

      const WebSocketCtor = this.options.WebSocket || (typeof WebSocket !== 'undefined' ? WebSocket : null);
      if (!WebSocketCtor) {
        throw new Error('WebSocket constructor is not available');
      }

      const ws = new WebSocketCtor(url);
      this.ws = ws;

      const state = this.stateAccessor();
      if (state) {
        state.ws = ws;
      }

      ws.onopen = () => {
        if (this._disposed || this._generation !== currentGen || this.ws !== ws) return;
        this.connected = true;
        this.everConnected = true;
        if (state) state.connected = true;
        if (this.onStatusChange) {
          this.onStatusChange({ connected: true });
        }
      };

      ws.onclose = (evt) => {
        if (this._disposed || this._generation !== currentGen || this.ws !== ws) return;
        this.connected = false;
        if (state) state.connected = false;

        const code = evt ? evt.code : 1000;
        this.authRequired = code === 4401;
        if (this.onStatusChange) {
          this.onStatusChange({ connected: false, code: code, reason: evt ? evt.reason : '' });
        }

        // Close code 4401: Unauthorized session expiry from wscan/monitor.py
        if (code === 4401) {
          this._stopped = true;
          this._clearReconnectTimer();
          if (this.onAuthRequired) {
            this.onAuthRequired(evt);
          }
          return;
        }

        // If stopped or disposed, do NOT schedule reconnect
        if (this._stopped || this._disposed) {
          return;
        }

        this._scheduleReconnect();
      };

      ws.onerror = () => {
        if (this._disposed || this._generation !== currentGen || this.ws !== ws) return;
        try {
          ws.close();
        } catch (_) {}
      };

      ws.onmessage = (evt) => {
        if (this._disposed || this._generation !== currentGen || this.ws !== ws) return;
        // 未認証の接続も一度 open してから 4401 で閉じられる。保留分は、サーバーが
        // 何か送ってきた（＝認証を通った）後にだけ送る。
        this._flushPendingOutgoing(ws);
        try {
          const raw = evt && evt.data;
          const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
          this.enqueueMessage(parsed);
        } catch (_) {
          this._markWireStale('invalid_json', null);
        }
      };
    }

    _flushPendingOutgoing(ws) {
      const pending = this._pendingOutgoing.splice(0);
      for (let i = 0; i < pending.length; i++) {
        try {
          ws.send(pending[i].wire);
          if (typeof pending[i].onSent === 'function') {
            pending[i].onSent();
          }
        } catch (_) {}
      }
    }

    /** 読み取り専用: 切断後、自動再接続（待機中または接続試行中）が続いているか。 */
    get reconnecting() {
      return !this.connected && !this._stopped && !this._disposed && !this.authRequired && (!!this.ws || this._reconnectTimer !== null);
    }

    /**
     * Enqueue a message for batch processing via requestAnimationFrame.
     * @param {Object} message
     */
    enqueueMessage(message) {
      if (this._disposed) return;
      if (this._queueOverflow) { this.droppedMessages++; return; }
      this.lastReceivedAt = Date.now();
      if (this._msgQueue.length >= this.maxQueueSize) {
        this.droppedMessages += this._msgQueue.length + 1;
        this._msgQueue.length = 0;
        this._queueOverflow = true;
        this.resyncCount += 1;
        const staleWs = this.ws;
        this.ws = null;
        this.connected = false;
        const st = this.stateAccessor();
        if (st) st.connected = false;
        this._generation++;
        this._markWireStale('queue_overflow', null, false);
        if (staleWs) {
          staleWs.onopen = null;
          staleWs.onmessage = null;
          staleWs.onclose = null;
          staleWs.onerror = null;
          if (typeof staleWs.close === 'function') {
            // ブラウザ WebSocket.close は 1000 または 3000-4999 のみ許可される。
            try {
              staleWs.close(4000, 'Resync required');
            } catch (_) {
              try { staleWs.close(); } catch (_2) {}
            }
          }
        }
        if (!this._stopped && !this._disposed) {
          this._scheduleReconnect();
        }
        return;
      }
      this._msgQueue.push(message);
      if (!this._rafPending) {
        this._rafPending = true;
        this._rafId = _raf(this._flushBound);
      }
    }

    /**
     * Process up to batchSize messages per frame.
     */
    _flushMsgQueue() {
      this._rafPending = false;
      this._rafId = null;
      if (this._disposed) {
        this._msgQueue.length = 0;
        return;
      }

      const batch = this._msgQueue.splice(0, this.batchSize);
      for (let i = 0; i < batch.length; i++) {
        this.processEvent(batch[i], true);
      }

      if (this._msgQueue.length > 0 && !this._disposed) {
        this._rafPending = true;
        this._rafId = _raf(this._flushBound);
      }
    }

    /**
     * Process a single event through the cursor projection gate, then dispatch to legacy handler.
     * @param {Object} event
     */
    processEvent(event, fromWire = false) {
      if (!event || typeof event !== 'object') {
        if (fromWire) this._markWireStale('invalid_envelope', null);
        return;
      }
      const ingress = fromWire
        ? validateWireEvent(event, { requireDurable: true, requireBackendVersion: true,
          backendVersion: typeof this.backendVersion === 'function' ? this.backendVersion() : this.backendVersion })
        : { valid: true, durable: false };
      if (!ingress.valid) {
        if (fromWire || ingress.durable) {
          // A version mismatch is a client/server compatibility state, not a broken
          // socket; reconnecting cannot repair it and would close the Agent send path.
          this._markWireStale(ingress.reason, event.type || null, !ingress.reason.startsWith('backend_version_'));
        }
        return;
      }
      if (this._wireStale && event.type !== 'scan_snapshot') return;
      const evaluation = this.cursorProjection.evaluate(event);

      if (evaluation.action === 'ignore' || evaluation.action === 'drop') {
        return;
      }

      if (evaluation.action === 'apply_snapshot') {
        this._wireStale = false;
        this._queueOverflow = false;
        const state = this.stateAccessor();
        if (state) {
          state.eventStreamStale = null;
          state.needsResync = false;
        }
        if (this.cursorProjection && typeof this.cursorProjection.applySnapshot === 'function') {
          this.cursorProjection.applySnapshot(event);
        }
        if (this.onApplySnapshot) {
          this.onApplySnapshot(event);
        }
        return;
      }

      if (evaluation.action === 'reconnect_on_gap') {
        // Sequence gap means live state was missed; flag needsResync and reconnect for fresh snapshot
        const state = this.stateAccessor();
        if (state) {
          state.needsResync = true;
        }
        this.reconnect();
        return;
      }

      if (evaluation.action === 'reset_and_process') {
        if (this.onResetLiveScan) {
          this.onResetLiveScan();
        }
        this.cursorProjection.applyCursor(event, evaluation);
      } else if (evaluation.action === 'process') {
        this.cursorProjection.applyCursor(event, evaluation);
      }

      const state = this.stateAccessor();
      if (state && typeof document !== 'undefined') {
        const el = document.getElementById('eventCount');
        if (el) el.textContent = state.eventCount;
      }

      if (this.onEvent) {
        this.onEvent(event);
      }
    }

    _markWireStale(reason, type, reconnect = true) {
      this._wireStale = true;
      const state = this.stateAccessor();
      if (state) state.eventStreamStale = { reason: reason, type: type };
      if (this.onWireStale) this.onWireStale({ reason: reason, type: type });
      if (reconnect && this.ws) this.reconnect();
    }

    /**
     * Force reconnection to retrieve a fresh snapshot (e.g. after a sequence gap).
     */
    reconnect() {
      if (this._disposed) return;
      this._clearReconnectTimer();
      const staleWs = this.ws;
      this.ws = null;
      this.connected = false;
      if (staleWs && (staleWs.readyState === 0 || staleWs.readyState === 1)) {
        staleWs.onopen = null;
        staleWs.onmessage = null;
        staleWs.onclose = null;
        staleWs.onerror = null;
        try {
          staleWs.close(4000, 'Resync required');
        } catch (_) {
          try { staleWs.close(); } catch (_2) {}
        }
      }
      this.connect();
    }

    /**
     * Send payload through active WebSocket.
     * @param {Object|string} obj
     * @returns {boolean}
     */
    send(obj) {
      if (!this.ws || this.ws.readyState !== 1) {
        return false;
      }
      try {
        this.ws.send(typeof obj === 'string' ? obj : JSON.stringify(obj));
        return true;
      } catch (_) {
        return false;
      }
    }

    /**
     * Send payload immediately if WebSocket is OPEN, or buffer and send as soon as it opens.
     * Guarantees buffered start_scan actions are sent at most once (no duplicates on reconnect).
     * @param {Object|string} payload
     * @param {Function} [onSent]
     * @returns {boolean}
     */
    sendWhenConnected(payload, onSent) {
      if (this._disposed) return false;
      const wire = typeof payload === 'string' ? payload : JSON.stringify(payload);
      const action = (payload && typeof payload === 'object') ? payload.action : null;

      if (this.ws && this.ws.readyState === 1) {
        try {
          this.ws.send(wire);
          if (typeof onSent === 'function') onSent();
          return true;
        } catch (_) {
          // fall through to queue
        }
      }

      // If action is start_scan, deduplicate: replace any existing pending start_scan in queue
      if (action === 'start_scan') {
        const existingIdx = this._pendingOutgoing.findIndex(item => item.action === 'start_scan');
        if (existingIdx >= 0) {
          this._pendingOutgoing[existingIdx] = { wire, onSent, action };
          if (!this.ws || this.ws.readyState > 1) {
            this.connect();
          }
          return true;
        }
      }

      this._pendingOutgoing.push({ wire, onSent, action });
      if (!this.ws || this.ws.readyState > 1) {
        this.connect();
      }
      return true;
    }

    _scheduleReconnect() {
      this._clearReconnectTimer();
      if (this._stopped || this._disposed) return;
      this._reconnectTimer = setTimeout(() => {
        this._reconnectTimer = null;
        this.connect();
      }, this.reconnectDelay);
    }

    _clearReconnectTimer() {
      if (this._reconnectTimer) {
        clearTimeout(this._reconnectTimer);
        this._reconnectTimer = null;
      }
    }

    _clearRaf() {
      if (this._rafId != null) {
        _cancelRaf(this._rafId);
        this._rafId = null;
      }
      this._rafPending = false;
    }

    /**
     * Explicitly stop the event stream and cancel auto-reconnect.
     */
    stop() {
      this._stopped = true;
      this._clearReconnectTimer();
      if (this.ws) {
        try {
          this.ws.close();
        } catch (_) {}
      }
    }

    /**
     * Completely dispose this instance, cleaning up queues, RAF, timers, and active socket.
     */
    dispose() {
      this._disposed = true;
      this._stopped = true;
      this._clearReconnectTimer();
      this._clearRaf();
      this._msgQueue.length = 0;
      if (this._pendingOutgoing) {
        this._pendingOutgoing.length = 0;
      }
      const state = this.stateAccessor();
      const ownedSocket = this.ws;
      if (ownedSocket) {
        try {
          ownedSocket.close();
        } catch (_) {}
        this.ws = null;
      }
      this.connected = false;
      // state.ws は legacy コマンド送信 (_wsSend) の参照元なので、
      // 自分が所有していた socket のときだけ解放し、他インスタンスの socket は触らない。
      if (state && ownedSocket && state.ws === ownedSocket) {
        state.ws = null;
        state.connected = false;
      }
    }
  }

  const exportsObj = {
    CursorProjection,
    EventStreamClient,
    BACKEND_WIRE_REFS,
    validateWireEvent,
    getSafeReturnUrl,
    getLoginUrl,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportsObj;
  }
  Object.assign(global, exportsObj);
})(typeof window !== 'undefined' ? window : globalThis);
