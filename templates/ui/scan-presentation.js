/* Monitor 表示の純粋関数。実行状態・接続状態・鮮度は互いに独立に導く。 */
(function (global) {
  'use strict';

  // 接続中でもこの時間イベントが無ければ stale とする。
  const STALE_AFTER_MS = 30000;
  const TERMINAL_STATES = ['done', 'completed', 'aborted', 'error', 'failed', 'partial', 'incomplete'];

  /** 実行状態。接続状態は参照しない。incomplete は非成功として見えるままにする。 */
  function deriveExecState(status, terminalOutcome) {
    if (terminalOutcome && terminalOutcome.status) return terminalOutcome.status;
    const raw = String(status || 'idle').toLowerCase();
    if (/running|scanning|active/.test(raw)) return 'running';
    if (/paused/.test(raw)) return 'paused';
    if (/done|completed|success/.test(raw)) return 'done';
    if (/incomplete/.test(raw)) return 'incomplete';
    if (/aborted|cancelled|canceled/.test(raw)) return 'aborted';
    if (/error|failed/.test(raw)) return 'error';
    if (/partial/.test(raw)) return 'partial';
    if (/stale/.test(raw)) return 'stale';
    if (/unverified/.test(raw)) return 'unverified';
    if (/unknown/.test(raw)) return 'unknown';
    return raw;
  }

  /** EventStreamClient の読み取り状態から接続状態を導く。 */
  function deriveConnectionState(stream) {
    if (!stream) return 'unknown';
    if (stream.authRequired) return 'disconnected'; // 4401: 再接続しない
    if (stream.connected) return 'connected';
    if (!stream.everConnected) return 'unknown';
    return stream.reconnecting ? 'reconnecting' : 'disconnected';
  }

  /** 戻り値の reason は fresh/stale/unknown の根拠。 */
  function deriveFreshness({ execState, connection, lastEventAt, now }) {
    if (TERMINAL_STATES.includes(execState)) return { freshness: 'snapshot', reason: 'terminal' };
    if (!(Number.isFinite(lastEventAt) && lastEventAt > 0)) return { freshness: 'unknown', reason: 'no_event' };
    if (connection !== 'connected') return { freshness: 'stale', reason: 'not_connected' };
    if (now - lastEventAt >= STALE_AFTER_MS) return { freshness: 'stale', reason: 'no_recent_event' };
    return { freshness: 'fresh', reason: 'recent_event' };
  }

  const api = { STALE_AFTER_MS, deriveExecState, deriveConnectionState, deriveFreshness };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.VulixScanPresentation = api;
})(typeof window !== 'undefined' ? window : globalThis);
