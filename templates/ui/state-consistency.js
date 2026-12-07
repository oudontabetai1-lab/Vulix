/**
 * state-consistency.js — Canonical State Consistency & Start-Scan Handshake Contract
 *
 * Provides deterministic, pure-state primitives for Vulix dashboard surfaces:
 *  1. createStartScanHandshake: explicit scan-launch handshake state machine
 *     (idle -> start_requested -> accepted | rejected | failed | timeout | disconnected)
 *     preventing duplicate in-flight submissions and gating #/monitor navigation
 *     on explicit backend acceptance.
 *  2. createMonotonicScanStateGuard: active scanId, monotonic integer sequence,
 *     bounded eventId deduplication, planVersion tracking, and atomic snapshot resync.
 *  3. classifyCanonicalProgress: strict separation of activity volume from plan
 *     completion, truthful zero-findings vs incomplete/skipped/unexecuted classification,
 *     and pending control-request separation from backend-confirmed scanState.
 *
 * Security invariants:
 *  - Zero dynamic HTML serialization (strictly plain data / textContent consumers).
 *  - Prototype-safe records (Object.create(null) for untrusted maps/counters).
 *  - Fail-closed handling of boolean, NaN, Infinity, negative numbers, and secrets.
 */
(function (global) {
  'use strict';

  const HANDSHAKE_STATES = Object.freeze([
    'idle',
    'start_requested',
    'accepted',
    'rejected',
    'failed',
    'timeout',
    'disconnected',
  ]);

  const SAFE_SCAN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;
  const UNSAFE_SCAN_ID_VALUES = new Set(['__proto__', 'constructor', 'prototype', '—', 'null', 'undefined']);

  const SECRET_KEY_RE = /(?:^key$|(?:api|access|auth|client)[_-]?key|password|passwd|pwd|secret|token|auth[_-]?token|cookie|session[_-]?id|csrf|xsrf|credentials?|signature|samlresponse|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer|otp|ticket)(?:$|[._-])|(?:^|[._-])(?:auth|authentication|authorization|session)$)/i;

  const CONTROL_ACTIONS = new Set(['pause', 'resume', 'stop', 'abort']);

  function isPlainRecord(value) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return false;
    }
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
  }

  function hasOwn(obj, key) {
    return isPlainRecord(obj) && Object.prototype.hasOwnProperty.call(obj, key);
  }

  function isSafeKey(key) {
    return typeof key === 'string' && key.length > 0 && key.length <= 256 &&
      key !== '__proto__' && key !== 'constructor' && key !== 'prototype';
  }

  function isNonNegativeSafeInt(value) {
    return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
  }

  function isPositiveFiniteNumber(value) {
    return typeof value === 'number' && Number.isFinite(value) && value > 0;
  }

  function isNonNegativeFiniteNumber(value) {
    return typeof value === 'number' && Number.isFinite(value) && value >= 0;
  }

  function isValidScanId(value) {
    if (typeof value !== 'string') return false;
    const trimmed = value.trim();
    if (!trimmed || UNSAFE_SCAN_ID_VALUES.has(trimmed)) return false;
    return SAFE_SCAN_ID_RE.test(trimmed);
  }

  function normalizeScanId(value) {
    if (!isValidScanId(value)) return null;
    return value.trim();
  }

  function isValidEventId(value) {
    if (typeof value !== 'string') return false;
    const trimmed = value.trim();
    if (!trimmed || trimmed.length > 256) return false;
    if (trimmed === '__proto__' || trimmed === 'constructor' || trimmed === 'prototype') return false;
    return true;
  }

  /**
   * Redact credentials, bearer tokens, URL userinfo, and sensitive key=value pairs
   * from error or status messages before exposing them to UI state.
   *
   * @param {unknown} raw
   * @returns {string}
   */
  function redactDiagnosticText(raw) {
    if (typeof raw !== 'string') return '';
    let text = raw.trim();
    if (!text) return '';
    if (text.length > 512) {
      text = text.slice(0, 512) + '…';
    }
    // Redact scheme://user:pass@host
    text = text.replace(/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/?#@]+@/gi, '$1<redacted>@');
    // Redact Bearer / Basic header values
    text = text.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, '$1 <redacted>');
    // Redact Cookie / Set-Cookie / Authorization header lines through end-of-line
    text = text.replace(/\b(Cookie|Set-Cookie|Authorization|X-API-Key)\s*:\s*[^\r\n]+/gi, '$1: <redacted>');
    // Redact query or free-text key=value pairs for sensitive keys
    text = text.replace(/([?&#\s]|^)([A-Za-z0-9_.-]+)\s*=\s*([^\s&#;]+)/g, (match, prefix, key) => {
      if (SECRET_KEY_RE.test(key)) {
        return `${prefix}${key}=<redacted>`;
      }
      return match;
    });
    return text;
  }

  /**
   * Build safe navigation target for an accepted scan.
   * Navigates to `#/monitor?scan=<encodedScanId>` when a valid scanId is present,
   * or `#/monitor` only when requireScanId is false and backend confirmed acceptance.
   *
   * @param {string|null} scanId
   * @returns {string}
   */
  function buildMonitorRoute(scanId) {
    const clean = normalizeScanId(scanId);
    if (clean) {
      return `#/monitor?scan=${encodeURIComponent(clean)}`;
    }
    return '#/monitor';
  }

  function classifyRejectionStatus(httpStatus, code) {
    const status = isNonNegativeSafeInt(httpStatus) ? httpStatus : null;
    const reasonCode = typeof code === 'string' && isSafeKey(code) ? code : '';

    if (status === 401) {
      return { state: 'rejected', reasonCode: reasonCode || 'unauthorized', retryable: false, httpStatus: 401 };
    }
    if (status === 403) {
      return { state: 'rejected', reasonCode: reasonCode || 'forbidden_scope', retryable: false, httpStatus: 403 };
    }
    if (status === 409) {
      return { state: 'rejected', reasonCode: reasonCode || 'scan_already_running', retryable: true, httpStatus: 409 };
    }
    if (status === 400 || status === 422) {
      return { state: 'rejected', reasonCode: reasonCode || 'validation_rejected', retryable: false, httpStatus: status };
    }
    if (status !== null && status >= 500 && status <= 599) {
      return { state: 'failed', reasonCode: reasonCode || 'server_error', retryable: true, httpStatus: status };
    }
    if (status !== null && status >= 400 && status <= 499) {
      return { state: 'rejected', reasonCode: reasonCode || 'client_rejected', retryable: false, httpStatus: status };
    }
    return null;
  }

  /**
   * 1. Scan Start Handshake State Machine
   *
   * States:
   *  `idle` -> `start_requested` -> `accepted` | `rejected` | `failed` | `timeout` | `disconnected`
   */
  function createStartScanHandshake(options = {}) {
    const requireScanId = options.requireScanId !== false;
    const defaultTimeoutMs = isNonNegativeSafeInt(options.timeoutMs) && options.timeoutMs > 0
      ? options.timeoutMs
      : 10000;

    let currentState = 'idle';
    let attemptId = 0;
    let activeScanId = null;
    let lastError = null;
    let timerId = null;

    function clearTimer() {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
    }

    function snapshot() {
      const canNavigate = currentState === 'accepted' && (!requireScanId || Boolean(activeScanId));
      return {
        state: currentState,
        attemptId: attemptId,
        inFlight: currentState === 'start_requested',
        scanId: activeScanId,
        canNavigate: canNavigate,
        targetRoute: canNavigate ? buildMonitorRoute(activeScanId) : null,
        stayOnSetup: !canNavigate,
        error: lastError ? Object.assign({}, lastError) : null,
      };
    }

    function isInFlight() {
      return currentState === 'start_requested';
    }

    function beginRequest(meta = {}) {
      if (currentState === 'start_requested') {
        return Object.assign(snapshot(), {
          allowed: false,
          blockedReason: 'duplicate_in_flight',
        });
      }

      clearTimer();
      attemptId += 1;
      const thisAttempt = attemptId;

      if (isPlainRecord(meta) && meta.wsConnected === false) {
        currentState = 'disconnected';
        activeScanId = null;
        lastError = {
          state: 'disconnected',
          reasonCode: 'ws_disconnected',
          message: redactDiagnosticText(meta.message) || 'WebSocket未接続。スキャンを開始できませんでした。',
          httpStatus: null,
          retryable: true,
        };
        return Object.assign(snapshot(), { allowed: false, blockedReason: 'ws_disconnected' });
      }

      currentState = 'start_requested';
      activeScanId = null;
      lastError = null;

      const timeoutMs = isPlainRecord(meta) && isNonNegativeSafeInt(meta.timeoutMs) && meta.timeoutMs > 0
        ? meta.timeoutMs
        : defaultTimeoutMs;

      if (isPlainRecord(meta) && typeof meta.onTimeout === 'function') {
        const cb = meta.onTimeout;
        timerId = setTimeout(() => {
          if (currentState === 'start_requested' && attemptId === thisAttempt) {
            markTimeout();
            try {
              cb(snapshot());
            } catch (_) {}
          }
        }, timeoutMs);
      }

      return Object.assign(snapshot(), { allowed: true, blockedReason: null });
    }

    function accept(response) {
      if (currentState !== 'start_requested') {
        return Object.assign(snapshot(), { transitioned: false, reason: 'not_in_flight' });
      }

      clearTimer();

      let candidateId = null;
      let statusConfirmed = false;
      let httpStatus = null;

      if (typeof response === 'string') {
        candidateId = normalizeScanId(response);
        statusConfirmed = Boolean(candidateId);
      } else if (isPlainRecord(response)) {
        httpStatus = isNonNegativeSafeInt(response.httpStatus) ? response.httpStatus :
          (isNonNegativeSafeInt(response.status) ? response.status : null);
        if (httpStatus !== null && httpStatus >= 400) {
          return reject(response);
        }
        const statusStr = typeof response.status === 'string' ? response.status.trim().toLowerCase() : '';
        const explicitNegativeStatuses = new Set([
          'rejected', 'failed', 'error', 'canceled', 'cancelled', 'aborted',
          'denied', 'forbidden', 'unauthorized', 'timeout', 'disconnected',
        ]);
        if (response.accepted === false || response.ok === false || explicitNegativeStatuses.has(statusStr)) {
          return reject(response);
        }
        const rawId = response.scanId !== undefined ? response.scanId : response.scan_id;
        candidateId = normalizeScanId(rawId);
        if (response.accepted === true || statusStr === 'accepted' || statusStr === 'scanning' || statusStr === 'started') {
          statusConfirmed = true;
        } else if (candidateId && (httpStatus === null || (httpStatus >= 200 && httpStatus < 300))) {
          statusConfirmed = true;
        }
      }

      if (requireScanId && !candidateId) {
        currentState = 'failed';
        activeScanId = null;
        lastError = {
          state: 'failed',
          reasonCode: 'invalid_acceptance_scan_id',
          message: 'サーバー応答に有効な scan_id が含まれていないため開始を確定できません。',
          httpStatus: httpStatus,
          retryable: true,
        };
        return Object.assign(snapshot(), { transitioned: false, reason: 'invalid_acceptance_scan_id' });
      }

      if (!statusConfirmed && !candidateId) {
        currentState = 'failed';
        activeScanId = null;
        lastError = {
          state: 'failed',
          reasonCode: 'unconfirmed_acceptance',
          message: 'サーバーからスキャン受理の確認を取得できませんでした。',
          httpStatus: httpStatus,
          retryable: true,
        };
        return Object.assign(snapshot(), { transitioned: false, reason: 'unconfirmed_acceptance' });
      }

      currentState = 'accepted';
      activeScanId = candidateId;
      lastError = null;
      return Object.assign(snapshot(), { transitioned: true });
    }

    function reject(reasonInput) {
      clearTimer();
      activeScanId = null;

      let httpStatus = null;
      let rawMessage = '';
      let rawCode = '';
      let explicitRetryable = null;

      if (typeof reasonInput === 'string') {
        rawMessage = reasonInput;
      } else if (isPlainRecord(reasonInput)) {
        if (isNonNegativeSafeInt(reasonInput.httpStatus)) {
          httpStatus = reasonInput.httpStatus;
        } else if (isNonNegativeSafeInt(reasonInput.status)) {
          httpStatus = reasonInput.status;
        }
        if (typeof reasonInput.code === 'string') rawCode = reasonInput.code;
        else if (typeof reasonInput.reasonCode === 'string') rawCode = reasonInput.reasonCode;
        if (typeof reasonInput.message === 'string') rawMessage = reasonInput.message;
        else if (typeof reasonInput.error === 'string') rawMessage = reasonInput.error;
        if (typeof reasonInput.retryable === 'boolean') explicitRetryable = reasonInput.retryable;
      }

      const classified = classifyRejectionStatus(httpStatus, rawCode);
      if (classified) {
        currentState = classified.state;
        lastError = {
          state: classified.state,
          reasonCode: classified.reasonCode,
          message: redactDiagnosticText(rawMessage) || (
            classified.httpStatus === 401 ? '認証が必要です。再ログインしてください。' :
            classified.httpStatus === 403 ? '対象スコープ外または権限不足のため拒否されました。' :
            classified.httpStatus === 409 ? 'スキャンが既に実行中です。完了後に再試行してください。' :
            classified.httpStatus === 422 || classified.httpStatus === 400 ? 'スキャン設定が不正なため拒否されました。' :
            'サーバーエラーのためスキャンを開始できませんでした。'
          ),
          httpStatus: classified.httpStatus,
          retryable: explicitRetryable !== null ? explicitRetryable : classified.retryable,
        };
        return Object.assign(snapshot(), { transitioned: true });
      }

      const conflictHint = /既に実行中|already\s+running|in\s+progress/i.test(rawMessage);
      currentState = 'rejected';
      lastError = {
        state: 'rejected',
        reasonCode: (isSafeKey(rawCode) ? rawCode : '') || (conflictHint ? 'scan_already_running' : 'scan_rejected'),
        message: redactDiagnosticText(rawMessage) || 'スキャン開始が拒否されました。',
        httpStatus: httpStatus,
        retryable: explicitRetryable !== null ? explicitRetryable : conflictHint,
      };
      return Object.assign(snapshot(), { transitioned: true });
    }

    function fail(reasonInput) {
      clearTimer();
      activeScanId = null;
      let httpStatus = null;
      let rawMessage = '';
      let rawCode = '';
      let explicitRetryable = null;

      if (typeof reasonInput === 'string') {
        rawMessage = reasonInput;
      } else if (isPlainRecord(reasonInput)) {
        if (isNonNegativeSafeInt(reasonInput.httpStatus)) httpStatus = reasonInput.httpStatus;
        else if (isNonNegativeSafeInt(reasonInput.status)) httpStatus = reasonInput.status;
        if (typeof reasonInput.code === 'string') rawCode = reasonInput.code;
        else if (typeof reasonInput.reasonCode === 'string') rawCode = reasonInput.reasonCode;
        if (typeof reasonInput.message === 'string') rawMessage = reasonInput.message;
        else if (typeof reasonInput.error === 'string') rawMessage = reasonInput.error;
        if (typeof reasonInput.retryable === 'boolean') explicitRetryable = reasonInput.retryable;
      }

      currentState = 'failed';
      lastError = {
        state: 'failed',
        reasonCode: (isSafeKey(rawCode) ? rawCode : '') || 'request_failed',
        message: redactDiagnosticText(rawMessage) || 'スキャン開始リクエストが失敗しました。',
        httpStatus: httpStatus,
        retryable: explicitRetryable !== null ? explicitRetryable : true,
      };
      return Object.assign(snapshot(), { transitioned: true });
    }

    function markTimeout(reasonInput) {
      clearTimer();
      activeScanId = null;
      const rawMessage = typeof reasonInput === 'string'
        ? reasonInput
        : (isPlainRecord(reasonInput) && typeof reasonInput.message === 'string' ? reasonInput.message : '');
      currentState = 'timeout';
      lastError = {
        state: 'timeout',
        reasonCode: 'start_timeout',
        message: redactDiagnosticText(rawMessage) || 'スキャン開始リクエストがタイムアウトしました。',
        httpStatus: null,
        retryable: true,
      };
      return Object.assign(snapshot(), { transitioned: true });
    }

    function markDisconnected(reasonInput) {
      clearTimer();
      activeScanId = null;
      const rawMessage = typeof reasonInput === 'string'
        ? reasonInput
        : (isPlainRecord(reasonInput) && typeof reasonInput.message === 'string' ? reasonInput.message : '');
      currentState = 'disconnected';
      lastError = {
        state: 'disconnected',
        reasonCode: 'ws_disconnected',
        message: redactDiagnosticText(rawMessage) || 'WebSocket未接続。スキャンを開始できませんでした。',
        httpStatus: null,
        retryable: true,
      };
      return Object.assign(snapshot(), { transitioned: true });
    }

    function reset() {
      clearTimer();
      currentState = 'idle';
      activeScanId = null;
      lastError = null;
      return snapshot();
    }

    return {
      getState: snapshot,
      isInFlight: isInFlight,
      beginRequest: beginRequest,
      accept: accept,
      reject: reject,
      fail: fail,
      timeout: markTimeout,
      disconnect: markDisconnected,
      reset: reset,
    };
  }

  /**
   * 2. Sequence & Scan-ID Monotonic State Guard
   *
   * Enforces:
   *  - Active scanId isolation (drops cross-scan events).
   *  - Strictly monotonic integer sequences (rejects bool, NaN, Infinity, float, negative, <= lastSeq).
   *  - Sequence gap detection (`seq > lastSeq + 1` -> `needsResync: true`).
   *  - Bounded `eventId` FIFO deduplication window so retries / parallel workers never double-count.
   *  - Monotonic `planVersion` tracking.
   *  - Atomic `applySnapshot(snapshot)` reset/resync without carrying stale metrics from prior scans.
   */
  function createMonotonicScanStateGuard(options = {}) {
    const maxSeenEventIds = isNonNegativeSafeInt(options.maxSeenEventIds) && options.maxSeenEventIds > 0
      ? Math.min(options.maxSeenEventIds, 10000)
      : 512;

    let activeScanId = normalizeScanId(options.scanId !== undefined ? options.scanId : options.activeScanId);
    let lastSequence = isNonNegativeSafeInt(options.initialSequence) ? options.initialSequence : null;
    let planVersion = isNonNegativeSafeInt(options.planVersion) ? options.planVersion : null;
    let needsResync = false;

    const seenSet = new Set();
    const seenQueue = [];

    const audit = Object.create(null);
    audit.accepted = 0;
    audit.droppedCrossScan = 0;
    audit.droppedOutOfOrder = 0;
    audit.droppedDuplicate = 0;
    audit.droppedInvalid = 0;
    audit.sequenceGaps = 0;
    audit.snapshotsApplied = 0;

    let metrics = createCleanMetrics();

    function createCleanMetrics() {
      const m = Object.create(null);
      m.requestsCount = 0;
      m.urlsDiscovered = 0;
      m.payloadsSent = 0;
      m.agentSteps = 0;
      m.findingsCount = 0;
      return m;
    }

    function clearSeenEventIds() {
      seenSet.clear();
      seenQueue.length = 0;
    }

    function rememberEventId(eventId) {
      if (!eventId) return;
      if (seenSet.has(eventId)) return;
      if (seenQueue.length >= maxSeenEventIds) {
        const oldest = seenQueue.shift();
        seenSet.delete(oldest);
      }
      seenQueue.push(eventId);
      seenSet.add(eventId);
    }

    function extractScanId(record) {
      if (!isPlainRecord(record)) return { present: false, valid: false, value: null };
      const hasCamel = hasOwn(record, 'scanId') && record.scanId !== undefined && record.scanId !== null && record.scanId !== '';
      const hasSnake = hasOwn(record, 'scan_id') && record.scan_id !== undefined && record.scan_id !== null && record.scan_id !== '';
      if (!hasCamel && !hasSnake) {
        return { present: false, valid: true, value: null };
      }
      const raw = hasCamel ? record.scanId : record.scan_id;
      const norm = normalizeScanId(raw);
      return { present: true, valid: norm !== null, value: norm };
    }

    function extractEventId(record) {
      if (!isPlainRecord(record)) return { present: false, valid: false, value: null };
      const hasTop = (hasOwn(record, 'eventId') && record.eventId !== undefined && record.eventId !== null) ||
                     (hasOwn(record, 'event_id') && record.event_id !== undefined && record.event_id !== null);
      const data = isPlainRecord(record.data) ? record.data : null;
      const hasData = data && ((hasOwn(data, 'eventId') && data.eventId !== undefined && data.eventId !== null) ||
                               (hasOwn(data, 'event_id') && data.event_id !== undefined && data.event_id !== null));
      if (!hasTop && !hasData) {
        return { present: false, valid: true, value: null };
      }
      const raw = hasTop
        ? (hasOwn(record, 'eventId') && record.eventId !== undefined ? record.eventId : record.event_id)
        : (hasOwn(data, 'eventId') && data.eventId !== undefined ? data.eventId : data.event_id);
      if (!isValidEventId(raw)) {
        return { present: true, valid: false, value: null };
      }
      return { present: true, valid: true, value: raw.trim() };
    }

    function extractPlanVersion(record) {
      if (!isPlainRecord(record)) return { present: false, valid: true, value: null };
      const data = isPlainRecord(record.data) ? record.data : null;
      const raw = hasOwn(record, 'planVersion') ? record.planVersion
        : (hasOwn(record, 'plan_version') ? record.plan_version
          : (data && hasOwn(data, 'planVersion') ? data.planVersion
            : (data && hasOwn(data, 'plan_version') ? data.plan_version : undefined)));
      if (raw === undefined || raw === null) {
        return { present: false, valid: true, value: null };
      }
      if (!isNonNegativeSafeInt(raw)) {
        return { present: true, valid: false, value: null };
      }
      return { present: true, valid: true, value: raw };
    }

    function accumulateEventMetrics(event) {
      const type = typeof event.type === 'string' ? event.type : '';
      const data = isPlainRecord(event.data) ? event.data : null;
      if (type === 'request') metrics.requestsCount += 1;
      else if (type === 'page_start' || type === 'url_start') metrics.urlsDiscovered += 1;
      else if (type === 'payload_test') metrics.payloadsSent += 1;
      else if (type === 'agent_step') metrics.agentSteps += 1;
      else if (type === 'finding') metrics.findingsCount += 1;

      if (data) {
        if (isNonNegativeSafeInt(data.requestsCount)) metrics.requestsCount = Math.max(metrics.requestsCount, data.requestsCount);
        if (isNonNegativeSafeInt(data.urlsDiscovered)) metrics.urlsDiscovered = Math.max(metrics.urlsDiscovered, data.urlsDiscovered);
        if (isNonNegativeSafeInt(data.payloadsSent)) metrics.payloadsSent = Math.max(metrics.payloadsSent, data.payloadsSent);
        if (isNonNegativeSafeInt(data.agentSteps)) metrics.agentSteps = Math.max(metrics.agentSteps, data.agentSteps);
      }
    }

    function getAuditSnapshot() {
      return {
        accepted: audit.accepted,
        droppedCrossScan: audit.droppedCrossScan,
        droppedOutOfOrder: audit.droppedOutOfOrder,
        droppedDuplicate: audit.droppedDuplicate,
        droppedInvalid: audit.droppedInvalid,
        sequenceGaps: audit.sequenceGaps,
        snapshotsApplied: audit.snapshotsApplied,
        needsResync: needsResync,
      };
    }

    function getState() {
      return {
        activeScanId: activeScanId,
        lastSequence: lastSequence,
        planVersion: planVersion,
        needsResync: needsResync,
        seenEventCount: seenSet.size,
        metrics: {
          requestsCount: metrics.requestsCount,
          urlsDiscovered: metrics.urlsDiscovered,
          payloadsSent: metrics.payloadsSent,
          agentSteps: metrics.agentSteps,
          findingsCount: metrics.findingsCount,
        },
        audit: getAuditSnapshot(),
      };
    }

    function evaluateEvent(event) {
      if (!isPlainRecord(event)) {
        audit.droppedInvalid += 1;
        return { accept: false, action: 'drop', reason: 'invalid_event', needsResync: needsResync, audit: getAuditSnapshot() };
      }

      if (event.type === 'ping') {
        return { accept: false, action: 'ignore', reason: 'ping', needsResync: needsResync, audit: getAuditSnapshot() };
      }

      if (event.type === 'scan_snapshot') {
        return { accept: true, action: 'apply_snapshot', reason: 'snapshot', needsResync: false, audit: getAuditSnapshot() };
      }

      // 1. Validate scanId isolation
      const scanInfo = extractScanId(event);
      if (scanInfo.present && !scanInfo.valid) {
        audit.droppedInvalid += 1;
        return { accept: false, action: 'drop', reason: 'invalid_scan_id', needsResync: needsResync, audit: getAuditSnapshot() };
      }
      if (activeScanId && scanInfo.present && scanInfo.value !== activeScanId) {
        audit.droppedCrossScan += 1;
        return {
          accept: false,
          action: 'drop',
          reason: 'cross_scan_mismatch',
          expectedScanId: activeScanId,
          actualScanId: scanInfo.value,
          needsResync: needsResync,
          audit: getAuditSnapshot(),
        };
      }

      // 2. Validate sequence if declared
      const hasSeq = hasOwn(event, 'sequence') && event.sequence !== undefined;
      let seqValue = null;
      if (hasSeq) {
        if (!isNonNegativeSafeInt(event.sequence) || (event.type !== 'scan_snapshot' && event.sequence === 0 && lastSequence !== null)) {
          audit.droppedInvalid += 1;
          return {
            accept: false,
            action: 'drop',
            reason: 'invalid_sequence',
            needsResync: needsResync,
            audit: getAuditSnapshot(),
          };
        }
        seqValue = event.sequence;
      }

      // 3. Validate eventId deduplication BEFORE advancing cursor
      const evtIdInfo = extractEventId(event);
      if (evtIdInfo.present && !evtIdInfo.valid) {
        audit.droppedInvalid += 1;
        return { accept: false, action: 'drop', reason: 'invalid_event_id', needsResync: needsResync, audit: getAuditSnapshot() };
      }
      if (evtIdInfo.present && seenSet.has(evtIdInfo.value)) {
        audit.droppedDuplicate += 1;
        return {
          accept: false,
          action: 'drop',
          reason: 'duplicate_event_id',
          eventId: evtIdInfo.value,
          needsResync: needsResync,
          audit: getAuditSnapshot(),
        };
      }

      // 4. Validate planVersion monotonicity if declared
      const planInfo = extractPlanVersion(event);
      if (planInfo.present && !planInfo.valid) {
        audit.droppedInvalid += 1;
        return { accept: false, action: 'drop', reason: 'invalid_plan_version', needsResync: needsResync, audit: getAuditSnapshot() };
      }
      if (planInfo.present && planVersion !== null && planInfo.value < planVersion) {
        audit.droppedOutOfOrder += 1;
        return {
          accept: false,
          action: 'drop',
          reason: 'stale_plan_version',
          expectedPlanVersion: planVersion,
          actualPlanVersion: planInfo.value,
          needsResync: needsResync,
          audit: getAuditSnapshot(),
        };
      }

      // 5. Monotonic sequence & gap checks
      if (seqValue !== null) {
        if (seqValue === 0) {
          audit.droppedOutOfOrder += 1;
          return {
            accept: false,
            action: 'drop',
            reason: 'out_of_order_sequence',
            lastSequence: lastSequence,
            sequence: seqValue,
            needsResync: needsResync,
            audit: getAuditSnapshot(),
          };
        }
        if (lastSequence !== null) {
          if (seqValue <= lastSequence) {
            audit.droppedOutOfOrder += 1;
            return {
              accept: false,
              action: 'drop',
              reason: 'out_of_order_sequence',
              lastSequence: lastSequence,
              sequence: seqValue,
              needsResync: needsResync,
              audit: getAuditSnapshot(),
            };
          }
          if (seqValue > lastSequence + 1) {
            needsResync = true;
            audit.sequenceGaps += 1;
            return {
              accept: false,
              action: 'resync_required',
              reason: 'sequence_gap',
              expectedSequence: lastSequence + 1,
              actualSequence: seqValue,
              needsResync: true,
              audit: getAuditSnapshot(),
            };
          }
        } else if (seqValue > 1) {
          needsResync = true;
          audit.sequenceGaps += 1;
          return {
            accept: false,
            action: 'resync_required',
            reason: 'sequence_gap',
            expectedSequence: 1,
            actualSequence: seqValue,
            needsResync: true,
            audit: getAuditSnapshot(),
          };
        }
      }

      // Event is valid and monotonic; commit state
      if (!activeScanId && scanInfo.present && scanInfo.value) {
        activeScanId = scanInfo.value;
      }
      if (seqValue !== null) {
        lastSequence = seqValue;
      }
      if (planInfo.present && planInfo.value !== null) {
        planVersion = planInfo.value;
      }
      if (evtIdInfo.present && evtIdInfo.value) {
        rememberEventId(evtIdInfo.value);
      }
      accumulateEventMetrics(event);
      audit.accepted += 1;

      return {
        accept: true,
        action: 'process',
        reason: 'ok',
        sequence: lastSequence,
        activeScanId: activeScanId,
        planVersion: planVersion,
        needsResync: needsResync,
        audit: getAuditSnapshot(),
      };
    }

    function applySnapshot(snapshot) {
      if (!isPlainRecord(snapshot)) {
        audit.droppedInvalid += 1;
        return { applied: false, reason: 'invalid_snapshot', state: getState() };
      }

      const data = isPlainRecord(snapshot.data) ? snapshot.data : snapshot;
      const scanInfo = extractScanId(snapshot);
      const dataScanInfo = !scanInfo.present ? extractScanId(data) : scanInfo;
      if (dataScanInfo.present && !dataScanInfo.valid) {
        audit.droppedInvalid += 1;
        return { applied: false, reason: 'invalid_snapshot_scan_id', state: getState() };
      }

      const rawSeq = hasOwn(snapshot, 'sequence') ? snapshot.sequence
        : (hasOwn(data, 'sequence') ? data.sequence : 0);
      if (!isNonNegativeSafeInt(rawSeq)) {
        audit.droppedInvalid += 1;
        return { applied: false, reason: 'invalid_snapshot_sequence', state: getState() };
      }

      const planInfo = extractPlanVersion(snapshot);
      if (planInfo.present && !planInfo.valid) {
        audit.droppedInvalid += 1;
        return { applied: false, reason: 'invalid_snapshot_plan_version', state: getState() };
      }

      const incomingScanId = dataScanInfo.present ? dataScanInfo.value : null;
      const switchingScan = incomingScanId !== activeScanId;

      // Atomic reset: never carry stale metrics, plan versions, or resync flags across snapshots/scans
      activeScanId = incomingScanId;
      lastSequence = rawSeq;
      planVersion = planInfo.present ? planInfo.value : null;
      needsResync = false;
      clearSeenEventIds();

      if (Array.isArray(data.seen_event_ids)) {
        for (let i = 0; i < data.seen_event_ids.length; i += 1) {
          if (isValidEventId(data.seen_event_ids[i])) {
            rememberEventId(data.seen_event_ids[i].trim());
          }
        }
      }

      metrics = createCleanMetrics();
      if (isNonNegativeSafeInt(data.requests_count)) metrics.requestsCount = data.requests_count;
      else if (isNonNegativeSafeInt(data.requestsCount)) metrics.requestsCount = data.requestsCount;

      if (isNonNegativeSafeInt(data.page_count)) metrics.urlsDiscovered = data.page_count;
      else if (isNonNegativeSafeInt(data.urlsDiscovered)) metrics.urlsDiscovered = data.urlsDiscovered;

      if (isNonNegativeSafeInt(data.payloads_sent)) metrics.payloadsSent = data.payloads_sent;
      else if (isNonNegativeSafeInt(data.payloadsSent)) metrics.payloadsSent = data.payloadsSent;
      else if (isPlainRecord(data.check_counts)) {
        let sum = 0;
        for (const k of Object.keys(data.check_counts)) {
          if (isSafeKey(k) && isNonNegativeSafeInt(data.check_counts[k])) {
            sum += data.check_counts[k];
          }
        }
        metrics.payloadsSent = sum;
      }

      if (isNonNegativeSafeInt(data.agent_steps)) metrics.agentSteps = data.agent_steps;
      else if (isNonNegativeSafeInt(data.agentSteps)) metrics.agentSteps = data.agentSteps;

      if (isNonNegativeSafeInt(data.findings_count)) metrics.findingsCount = data.findings_count;
      else if (isNonNegativeSafeInt(data.total_findings_count)) metrics.findingsCount = data.total_findings_count;
      else if (Array.isArray(data.findings)) metrics.findingsCount = data.findings.length;

      audit.snapshotsApplied += 1;
      return {
        applied: true,
        switchedScan: switchingScan,
        state: getState(),
      };
    }

    function setActiveScanId(nextScanId) {
      if (nextScanId === null || nextScanId === '') {
        activeScanId = null;
        lastSequence = null;
        planVersion = null;
        needsResync = false;
        clearSeenEventIds();
        metrics = createCleanMetrics();
        return { ok: true, state: getState() };
      }
      const norm = normalizeScanId(nextScanId);
      if (!norm) {
        return { ok: false, reason: 'invalid_scan_id', state: getState() };
      }
      if (norm !== activeScanId) {
        activeScanId = norm;
        lastSequence = null;
        planVersion = null;
        needsResync = false;
        clearSeenEventIds();
        metrics = createCleanMetrics();
      }
      return { ok: true, state: getState() };
    }

    function reset() {
      activeScanId = null;
      lastSequence = null;
      planVersion = null;
      needsResync = false;
      clearSeenEventIds();
      metrics = createCleanMetrics();
      return getState();
    }

    return {
      evaluate: evaluateEvent,
      applySnapshot: applySnapshot,
      setActiveScanId: setActiveScanId,
      reset: reset,
      getState: getState,
      getAuditCounts: getAuditSnapshot,
    };
  }

  /**
   * 3. Control ACK Separation Tracker
   *
   * Separates UI-requested operator actions (`pause`, `resume`, `stop`) from
   * backend-confirmed `scanState`, so reload/freeze/disconnect never misreports
   * requested control actions as already executed.
   */
  function createControlStateTracker(initialScanState = 'idle') {
    let confirmedScanState = normalizeExecStatus(initialScanState);
    let pendingControl = null;

    function requestControl(action) {
      const clean = typeof action === 'string' ? action.trim().toLowerCase() : '';
      if (!CONTROL_ACTIONS.has(clean)) {
        return { accepted: false, reason: 'invalid_control_action', state: getState() };
      }
      const canonicalAction = clean === 'abort' ? 'stop' : clean;
      pendingControl = {
        action: canonicalAction,
        acknowledged: false,
      };
      return { accepted: true, state: getState() };
    }

    function confirmBackendState(backendInput) {
      if (!isPlainRecord(backendInput) && typeof backendInput !== 'string') {
        return getState();
      }
      const rawStatus = typeof backendInput === 'string'
        ? backendInput
        : (typeof backendInput.scanState === 'string' ? backendInput.scanState
          : (typeof backendInput.status === 'string' ? backendInput.status : confirmedScanState));
      const pausedFlag = isPlainRecord(backendInput) && typeof backendInput.paused === 'boolean'
        ? backendInput.paused
        : null;

      let nextState = normalizeExecStatus(rawStatus);
      if (pausedFlag === true && nextState === 'running') {
        nextState = 'paused';
      } else if (pausedFlag === false && nextState === 'paused') {
        nextState = 'running';
      }
      confirmedScanState = nextState;

      if (pendingControl) {
        const act = pendingControl.action;
        if (act === 'pause' && confirmedScanState === 'paused') {
          pendingControl = null;
        } else if (act === 'resume' && confirmedScanState === 'running') {
          pendingControl = null;
        } else if (act === 'stop' && (
          confirmedScanState === 'aborting' ||
          confirmedScanState === 'aborted' ||
          confirmedScanState === 'canceled' ||
          confirmedScanState === 'done' ||
          confirmedScanState === 'failed' ||
          confirmedScanState === 'incomplete'
        )) {
          pendingControl = null;
        } else if (['done', 'failed', 'aborted', 'canceled', 'incomplete'].includes(confirmedScanState)) {
          pendingControl = null;
        }
      }

      return getState();
    }

    function clearPendingControl() {
      pendingControl = null;
      return getState();
    }

    function getState() {
      return {
        scanState: confirmedScanState,
        pendingControl: pendingControl ? pendingControl.action : null,
        controlPendingAck: Boolean(pendingControl),
        isConfirmedPaused: confirmedScanState === 'paused',
        isConfirmedStopped: ['aborted', 'canceled', 'done', 'failed', 'incomplete'].includes(confirmedScanState),
      };
    }

    return {
      requestControl: requestControl,
      confirmBackendState: confirmBackendState,
      clearPendingControl: clearPendingControl,
      getState: getState,
    };
  }

  function normalizeExecStatus(raw) {
    if (typeof raw !== 'string') return 'unknown';
    const clean = raw.trim().toLowerCase();
    if (!clean) return 'unknown';
    if (clean === 'scanning' || clean === 'active' || clean === 'running') return 'running';
    if (clean === 'complete' || clean === 'completed' || clean === 'done' || clean === 'success') return 'done';
    if (clean === 'cancelled' || clean === 'canceled') return 'canceled';
    if (clean === 'error' || clean === 'failed') return 'failed';
    if ([
      'idle', 'paused', 'aborting', 'aborted', 'partial', 'incomplete',
      'interrupted', 'stale', 'disconnected', 'skipped', 'blocked', 'unexecuted', 'unknown', 'unavailable',
    ].includes(clean)) {
      return clean;
    }
    return 'unknown';
  }

  function safeActivityCount(value) {
    return isNonNegativeSafeInt(value) ? value : 0;
  }

  /**
   * 4. Truthful Progress & Completion Classifier
   *
   * Strictly separates:
   *  - Activity volume (`requestsCount`, `urlsDiscovered`, `payloadsSent`, `agentSteps`, `findingsCount`)
   *  - Plan completion (`completedUnits` / `plannedUnits`)
   *  - Findings completion semantics (`0 findings (verified completed)` vs `partial` / `skipped` / `blocked` / `unexecuted` / `unknown`)
   *  - Requested control action (`pendingControl` / `requestedControl`) vs backend-confirmed `scanState`
   */
  function classifyCanonicalProgress(input) {
    const src = isPlainRecord(input) ? input : Object.create(null);

    const activity = {
      requestsCount: safeActivityCount(src.requestsCount !== undefined ? src.requestsCount : src.requests_count),
      urlsDiscovered: safeActivityCount(src.urlsDiscovered !== undefined ? src.urlsDiscovered : src.page_count),
      payloadsSent: safeActivityCount(src.payloadsSent !== undefined ? src.payloadsSent : src.payloads_sent),
      agentSteps: safeActivityCount(src.agentSteps !== undefined ? src.agentSteps : src.agent_steps),
      findingsCount: hasOwn(src, 'findingsCount')
        ? (isNonNegativeSafeInt(src.findingsCount) ? src.findingsCount : null)
        : (hasOwn(src, 'findings_count')
          ? (isNonNegativeSafeInt(src.findings_count) ? src.findings_count : null)
          : (Array.isArray(src.findings) ? src.findings.length : null)),
    };

    const rawStatus = hasOwn(src, 'scanState') ? src.scanState : src.status;
    const connection = typeof src.connection === 'string' ? src.connection.trim().toLowerCase() : 'connected';
    const freshness = typeof src.freshness === 'string' ? src.freshness.trim().toLowerCase() : 'fresh';

    let scanState = normalizeExecStatus(rawStatus);
    if (src.paused === true && scanState === 'running') {
      scanState = 'paused';
    }

    const isDisconnected = scanState === 'disconnected' || connection === 'disconnected' || connection === 'reconnecting' || connection === 'auth_required';
    const isStale = scanState === 'stale' || freshness === 'stale';

    // Control ACK separation: requested control never mutates confirmed scanState
    const rawPendingCtrl = hasOwn(src, 'pendingControl') ? src.pendingControl : src.requestedControl;
    const cleanCtrl = typeof rawPendingCtrl === 'string' ? rawPendingCtrl.trim().toLowerCase() : '';
    const pendingControl = CONTROL_ACTIONS.has(cleanCtrl) ? (cleanCtrl === 'abort' ? 'stop' : cleanCtrl) : null;
    const controlAcknowledged = pendingControl === null
      ? null
      : (
        (pendingControl === 'pause' && scanState === 'paused') ||
        (pendingControl === 'resume' && scanState === 'running') ||
        (pendingControl === 'stop' && ['aborting', 'aborted', 'canceled', 'done', 'failed', 'incomplete'].includes(scanState))
      );

    // Extract plan denominator & numerator strictly (never from activity counts!)
    const rawPlanned = hasOwn(src, 'plannedUnits') ? src.plannedUnits
      : (isPlainRecord(src.progress) && hasOwn(src.progress, 'total') ? src.progress.total : undefined);
    const rawCompleted = hasOwn(src, 'completedUnits') ? src.completedUnits
      : (isPlainRecord(src.progress) && hasOwn(src.progress, 'current') ? src.progress.current : undefined);
    const totalKnown = isPlainRecord(src.progress) && src.progress.total_known === false
      ? false
      : (src.totalKnown !== false);

    const hasValidDenominator = isPositiveFiniteNumber(rawPlanned) && Number.isSafeInteger(rawPlanned) && totalKnown;
    const completedUnits = isNonNegativeFiniteNumber(rawCompleted) && Number.isSafeInteger(rawCompleted)
      ? rawCompleted
      : (hasValidDenominator ? 0 : null);

    function isInvalidOptionalNonNegInt(present, value) {
      return present && value !== undefined && value !== null && !isNonNegativeSafeInt(value);
    }

    const hasPendingUnits = hasOwn(src, 'pendingUnits');
    const hasVerificationPending = hasOwn(src, 'verificationPending');
    const hasSkippedUnits = hasOwn(src, 'skippedUnits') || hasOwn(src, 'skipped_units');
    const hasFailedUnits = hasOwn(src, 'failedUnits') || hasOwn(src, 'failed_units');
    const hasBlockedUnits = hasOwn(src, 'blockedUnits') || hasOwn(src, 'blocked_units');
    const hasScanGapCount = hasOwn(src, 'scanGapCount') || hasOwn(src, 'scan_gap_count');

    const rawSkipped = hasOwn(src, 'skippedUnits') ? src.skippedUnits : src.skipped_units;
    const rawFailed = hasOwn(src, 'failedUnits') ? src.failedUnits : src.failed_units;
    const rawBlocked = hasOwn(src, 'blockedUnits') ? src.blockedUnits : src.blocked_units;
    const rawScanGap = hasOwn(src, 'scanGapCount') ? src.scanGapCount : src.scan_gap_count;

    const hasInvalidProgressField = (
      isInvalidOptionalNonNegInt(hasPendingUnits, src.pendingUnits) ||
      isInvalidOptionalNonNegInt(hasVerificationPending, src.verificationPending) ||
      isInvalidOptionalNonNegInt(hasSkippedUnits, rawSkipped) ||
      isInvalidOptionalNonNegInt(hasFailedUnits, rawFailed) ||
      isInvalidOptionalNonNegInt(hasBlockedUnits, rawBlocked) ||
      isInvalidOptionalNonNegInt(hasScanGapCount, rawScanGap)
    );

    const explicitPendingUnits = hasPendingUnits
      ? (isNonNegativeSafeInt(src.pendingUnits) ? src.pendingUnits : null)
      : (hasValidDenominator && completedUnits !== null ? Math.max(0, rawPlanned - completedUnits) : null);

    const verificationPending = hasVerificationPending
      ? (isNonNegativeSafeInt(src.verificationPending) ? src.verificationPending : null)
      : 0;

    const skippedUnits = safeActivityCount(rawSkipped);
    const failedUnits = safeActivityCount(rawFailed);
    const blockedUnits = safeActivityCount(rawBlocked);
    const scanGapCount = safeActivityCount(rawScanGap);

    const hasIncompleteWork = (
      hasInvalidProgressField ||
      (explicitPendingUnits !== null && explicitPendingUnits > 0) ||
      (verificationPending === null || verificationPending > 0) ||
      skippedUnits > 0 ||
      failedUnits > 0 ||
      blockedUnits > 0 ||
      scanGapCount > 0
    );

    const nonCompletedStatuses = new Set([
      'failed', 'aborted', 'aborting', 'canceled', 'paused', 'partial',
      'incomplete', 'interrupted', 'stale', 'disconnected', 'unknown',
      'unavailable', 'skipped', 'blocked', 'unexecuted', 'idle',
    ]);

    const blockedFromCompletion = (
      hasInvalidProgressField ||
      nonCompletedStatuses.has(scanState) ||
      isDisconnected ||
      isStale ||
      hasIncompleteWork
    );

    let mode = 'indeterminate';
    let percent = null;

    if (!hasInvalidProgressField && hasValidDenominator && completedUnits !== null) {
      mode = 'determinate';
      const clampedCompleted = Math.min(completedUnits, rawPlanned);
      const rawPct = (clampedCompleted / rawPlanned) * 100;
      if (scanState === 'done' && !blockedFromCompletion && clampedCompleted === rawPlanned) {
        percent = 100;
      } else {
        // Never report 100% while running, pending, verifying, partial, failed, stale, or disconnected
        percent = Math.min(99.9, Math.round(rawPct * 10) / 10);
      }
    }

    const isVerifiedCompleted = (
      !hasInvalidProgressField &&
      scanState === 'done' &&
      !blockedFromCompletion &&
      (hasValidDenominator ? completedUnits === rawPlanned : src.checksExecuted !== false)
    );

    // Explicit classification of completion & zero-findings truth
    let completionState = 'in_progress';
    if (hasInvalidProgressField) {
      completionState = 'invalid_progress';
    } else if (scanState === 'idle' || scanState === 'unexecuted' || (scanState === 'done' && src.checksExecuted === false) || (hasValidDenominator && completedUnits === 0 && scanState !== 'running' && scanState !== 'paused')) {
      completionState = 'unexecuted';
    } else if (isVerifiedCompleted) {
      completionState = 'completed';
    } else if (isDisconnected) {
      completionState = 'disconnected';
    } else if (isStale) {
      completionState = 'stale';
    } else if (scanState === 'paused') {
      completionState = 'paused';
    } else if (scanState === 'failed') {
      completionState = 'failed';
    } else if (scanState === 'aborted' || scanState === 'canceled' || scanState === 'aborting') {
      completionState = 'aborted';
    } else if (blockedUnits > 0 || scanState === 'blocked') {
      completionState = 'blocked';
    } else if (skippedUnits > 0 && completedUnits === 0 && scanState !== 'running') {
      completionState = 'skipped';
    } else if (
      scanState === 'partial' ||
      scanState === 'incomplete' ||
      scanState === 'interrupted' ||
      (scanState === 'done' && hasIncompleteWork)
    ) {
      completionState = skippedUnits > 0 && failedUnits === 0 && scanGapCount === 0 && (explicitPendingUnits === 0 || explicitPendingUnits === null) && verificationPending === 0
        ? 'skipped'
        : 'partial';
    } else if (scanState === 'unknown' || scanState === 'unavailable') {
      completionState = 'unknown';
    }

    let findingsDisposition = 'unknown';
    if (activity.findingsCount !== null && activity.findingsCount > 0) {
      findingsDisposition = isVerifiedCompleted ? 'findings_present_completed' : 'findings_present_incomplete';
    } else if (activity.findingsCount === 0) {
      if (completionState === 'completed') {
        findingsDisposition = 'zero_findings_completed';
      } else if (completionState === 'unexecuted') {
        findingsDisposition = 'unexecuted';
      } else if (completionState === 'skipped') {
        findingsDisposition = 'skipped';
      } else if (completionState === 'blocked') {
        findingsDisposition = 'blocked';
      } else if (['partial', 'aborted', 'failed', 'paused', 'stale', 'disconnected', 'in_progress'].includes(completionState)) {
        findingsDisposition = completionState === 'in_progress' ? 'in_progress' : 'partial';
      } else {
        findingsDisposition = 'unknown';
      }
    }

    return {
      mode: mode,
      percent: percent,
      plannedUnits: hasValidDenominator ? rawPlanned : null,
      completedUnits: hasValidDenominator ? completedUnits : null,
      pendingUnits: explicitPendingUnits,
      verificationPending: verificationPending,
      completionState: completionState,
      isCompleted: completionState === 'completed',
      findingsDisposition: findingsDisposition,
      activity: activity,
      scanState: scanState,
      control: {
        requestedAction: pendingControl,
        acknowledged: controlAcknowledged,
        confirmedScanState: scanState,
      },
    };
  }

  const exportsObj = {
    HANDSHAKE_STATES: HANDSHAKE_STATES,
    isValidScanId: isValidScanId,
    normalizeScanId: normalizeScanId,
    redactDiagnosticText: redactDiagnosticText,
    buildMonitorRoute: buildMonitorRoute,
    createStartScanHandshake: createStartScanHandshake,
    createMonotonicScanStateGuard: createMonotonicScanStateGuard,
    createControlStateTracker: createControlStateTracker,
    classifyCanonicalProgress: classifyCanonicalProgress,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportsObj;
  }
  if (global) {
    global.VulixStateConsistency = exportsObj;
  }
})(typeof window !== 'undefined' ? window : globalThis);
