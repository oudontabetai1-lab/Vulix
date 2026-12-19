/* Monitor 表示の純粋関数。実行状態・接続状態・鮮度は互いに独立に導く。 */
(function (global) {
  'use strict';

  // 接続中でもこの時間イベントが無ければ stale とする。
  const STALE_AFTER_MS = 30000;
  const TERMINAL_STATES = ['done', 'completed', 'aborted', 'error', 'failed', 'partial', 'incomplete', 'interrupted'];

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
    if (stream.authRequired) return 'auth_required'; // 4401: 再接続せず、再ログインを求める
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

  const RESYNC_NOTES = {
    not_connected: '接続が切れています。表示中の値は確定ではありません',
    no_recent_event: '更新が止まっています。表示中の値は確定ではありません',
  };
  /** 古い値を確定に見せないための注記と、再同期を促すか。
      再ログインが要る切断(auth_required)は再接続では直らないので促さない。 */
  function deriveResyncPrompt({ freshness, reason, connection }) {
    if (freshness !== 'stale' || connection === 'auth_required') return { show: false, note: '' };
    return { show: true, note: RESYNC_NOTES[reason] || '表示中の値は確定ではありません' };
  }

  // 実行状態の記号と表示語。色が無くても取り違えないよう、紛らわしい状態には意味を添える。
  const STATE_VIEWS = {
    running: ['⟳'], paused: ['⏸'], done: ['✓'], completed: ['✓'],
    aborting: ['⏳', 'aborting（停止処理中）'], aborted: ['⏹'],
    error: ['✗'], failed: ['✗'], incomplete: ['!'],
    interrupted: ['⋯', 'interrupted（終了記録なし・途中経過）'],
    partial: ['⟲'], stale: ['⟲'], unverified: ['?'], idle: ['—'], unknown: ['—'],
    unavailable: ['?', 'unavailable（状態を取得できません）'],
    snapshot: ['■', 'snapshot（保存記録・状態は不明）'],
  };
  function describeState(execState) {
    const [glyph, label] = STATE_VIEWS[execState] || [''];
    const text = label || execState;
    return glyph ? `${glyph} ${text}` : text;
  }

  const UNIT_LABELS = { field: '入力欄', finding: 'Finding' };

  /** 進捗率の表示と、その分母・単位。% は scan 全体の推定値、件数は報告元 phase のもので分母が異なる。
      総数が分からないときは % を確定値にせず、「推定」と理由を付ける。 */
  function describeProgress({ progress, percent, execState }) {
    const p = progress || {};
    const unit = UNIT_LABELS[p.unit] || p.unit || '件';
    const where = p.phase ? `${p.phase}: ` : '';
    const hasCount = Number.isFinite(p.current);
    const known = hasCount && Number.isFinite(p.total) && p.total > 0 && p.total_known !== false;
    const counts = known ? `${where}処理済み ${p.current} / ${p.total} ${unit}` : '';
    const value = Number.isFinite(percent) ? (execState === 'done' ? 100 : Math.min(99.9, percent)) : null;
    const format = (n) => `${n % 1 === 0 ? n.toFixed(0) : n.toFixed(1)}%`;
    if (value === null && !progress) return { percent: '', basis: '' };
    if (execState === 'done') return { percent: '100%', basis: counts ? `完了 · ${counts}` : '完了' };
    if (known) {
      return { percent: value === null ? '' : format(value), basis: value === null ? counts : `全体の推定 · ${counts}` };
    }
    let reason = '分母不明: 件数を未受信';
    if (hasCount) {
      const provisional = p.total > 0 ? `（暫定の総数 ${p.total}）` : '';
      reason = `分母不明: 総数が未確定 · ${where}処理済み ${p.current} ${unit}${provisional}`;
    }
    return { percent: value ? `推定 ${format(value)}` : '', basis: value ? reason : `進捗率: —（${reason}）` };
  }

  const api = { STALE_AFTER_MS, deriveExecState, deriveConnectionState, deriveFreshness, deriveResyncPrompt, describeState, describeProgress };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.VulixScanPresentation = api;
})(typeof window !== 'undefined' ? window : globalThis);
