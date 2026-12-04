"""/app ヘッダーの実行状態・接続状態・鮮度の分離（合成データと WS/API モックのみ）。"""
import json
import subprocess
import time
from pathlib import Path

import pytest

from tests.ui_harness import UIHarness
from wscan.capability_manifest import SCHEMA_VERSION

ROOT = Path(__file__).resolve().parents[1]
SCAN_ID = "20261202_100000"


def _node(script: str):
    prelude = (
        "const P = require('./templates/ui/scan-presentation.js');"
        "const { EventStreamClient } = require('./templates/ui/event-stream.js');"
    )
    res = subprocess.run(["node", "-"], cwd=ROOT, check=True, capture_output=True,
                         text=True, input=prelude + script)
    return json.loads(res.stdout)


def test_exec_state_does_not_depend_on_connection():
    assert _node("""console.log(JSON.stringify([
      P.deriveExecState('scanning'), P.deriveExecState('done'), P.deriveExecState('error'),
      P.deriveExecState('aborted'), P.deriveExecState('paused'), P.deriveExecState('unavailable'),
      P.deriveExecState('done', { status: 'incomplete' }), P.deriveExecState('')]));""") == [
        "running", "done", "error", "aborted", "paused", "unavailable", "incomplete", "idle"]


def test_connection_state_from_event_stream_client():
    """open / close / 再接続の試行 / 4401 / stop を、実クライアントと偽 WebSocket でたどる。"""
    out = _node("""
    const sockets = [];
    class FakeWS { constructor() { this.readyState = 0; sockets.push(this); } send() {} close() {} }
    const seen = [];
    const make = () => {
      const c = new EventStreamClient({ WebSocket: FakeWS, host: 'mock.invalid', reconnectDelay: 100000,
        state: {}, onStatusChange: () => seen.push(P.deriveConnectionState(c)) });
      return c;
    };
    const open = () => { const w = sockets.at(-1); w.readyState = 1; w.onopen(); };
    const close = (code) => { const w = sockets.at(-1); w.readyState = 3; w.onclose({ code }); };
    const out = {};
    const run = (name, steps) => { seen.length = 0; const c = make(); steps(c);
      out[name] = [...seen, P.deriveConnectionState(c)]; c.dispose(); };
    out.none = P.deriveConnectionState(null);
    run('initial', (c) => c.connect());
    run('never_reached', (c) => { c.connect(); close(1006); });
    run('reconnect', (c) => { c.connect(); open(); close(1001); c.connect(); close(1006); c.connect(); open(); });
    run('unauthorized', (c) => { c.connect(); open(); close(4401); });
    run('unauthorized_first', (c) => { c.connect(); close(4401); });
    run('stopped', (c) => { c.connect(); open(); c.stop(); close(1000); });
    console.log(JSON.stringify(out));
    """)
    assert out == {
        "none": "unknown",
        "initial": ["unknown"],
        "never_reached": ["unknown", "unknown"],
        "reconnect": ["connected", "reconnecting", "reconnecting", "connected", "connected"],
        "unauthorized": ["connected", "disconnected", "disconnected"],
        "unauthorized_first": ["disconnected", "disconnected"],
        "stopped": ["connected", "disconnected", "disconnected"],
    }


def test_freshness_rules():
    out = _node("""
    const f = (execState, connection, lastEventAt, age = 0) =>
      P.deriveFreshness({ execState, connection, lastEventAt, now: (lastEventAt || 0) + age }).freshness;
    const T = P.STALE_AFTER_MS;
    console.log(JSON.stringify([
      f('running', 'unknown', null), f('running', 'connected', null),
      f('running', 'connected', 1000), f('running', 'connected', 1000, T - 1), f('running', 'connected', 1000, T),
      f('running', 'reconnecting', 1000), f('running', 'disconnected', 1000), f('paused', 'connected', 1000, T),
      ...['done', 'error', 'aborted', 'failed', 'incomplete'].map((s) => f(s, 'disconnected', 1000, T))]));
    """)
    assert out == ["unknown", "unknown", "fresh", "fresh", "stale", "stale", "stale", "stale"] + ["snapshot"] * 5


# ── /app 結合（Chromium） ─────────────────────────────────────────

class MockStream:
    """/ws をモックする。route のソケットは開いた扱いになるため、接続拒否は REFUSE_JS で再現する。"""

    def __init__(self, refuse=False, status="scanning", scan_id=SCAN_ID):
        self.refuse, self.status, self.scan_id, self.sockets = refuse, status, scan_id, []

    def handle(self, ws):
        self.sockets.append(ws)
        ws.send(self.envelope("scan_snapshot", 1, {
            "status": self.status, "terminal_outcome": None, "status_message": self.status, "paused": False,
            "aborted": False, "target": "http://mock.invalid", "phase": "attack", "progress": {}, "eta": {},
            "findings": [], "findings_count": 0, "total_findings_count": 0, "confirmed_findings_count": 0,
            "hypothesis_count": 0, "scan_gap_count": 0, "scan_gaps": [], "page_count": 0, "check_counts": {},
            "url_order": [], "url_statuses": {}, "scan_config": {}, "started_config": {}, "complete": None,
            "pending_interactive": []}, self.scan_id))

    @staticmethod
    def envelope(type_, sequence, data, scan_id=SCAN_ID):
        return json.dumps({"type": type_, "server_id": "srv_mock", "run_id": "run_mock", "scan_id": scan_id,
                           "sequence": sequence, "timestamp": time.time(),
                           "backend_version": SCHEMA_VERSION, "data": data})

    def drop(self, code=1001):
        self.sockets[-1].close(code=code)


# refuse 中の新規接続は閉じたポートへ向け、実ブラウザの接続失敗（open が来ない）にする。
REFUSE_JS = """(() => { const Routed = window.WebSocket;
  window.WebSocket = function (url) {
    return new Routed(window.top.__refuseWs ? 'ws://127.0.0.1:1/refused' : url);
  };
})()"""


def _refuse(page, value):
    page.evaluate("v => { window.__refuseWs = v; }", value)


@pytest.fixture(scope="module")
def harness():
    pytest.importorskip("playwright")
    try:
        with UIHarness(seed_fixtures=False) as h:
            yield h
    except Exception as exc:  # Chromium 不在
        if "Executable doesn't exist" in str(exc):
            pytest.skip("Chromium not available")
        raise


@pytest.fixture
def open_monitor(harness):
    pages = []

    def _open(stream, width=1440):
        page = harness.new_page(width=width, height=900)
        pages.append(page)
        page.context.clock.install()
        page.context.route_web_socket("**/ws", stream.handle)
        page.context.add_init_script(REFUSE_JS)
        if stream.refuse:
            page.context.add_init_script("window.__refuseWs = true;")
        page.route("**/api/v1/scans", lambda r: r.fulfill(json={"scans": [{"id": SCAN_ID}]}))
        page.goto(f"{harness.server_url}/app#/monitor?scan={SCAN_ID}", wait_until="domcontentloaded")
        return page

    yield _open
    for page in pages:
        page.close()


HEADER_JS = """() => {
  const bar = document.querySelector('#scanContext');
  const q = (s) => bar.querySelector(s);
  return { conn: q('.scan-conn-badge')?.dataset.conn, fresh: q('.scan-freshness-badge')?.dataset.freshness,
    exec: q('.scan-state-badge')?.dataset.state, updated: q('.scan-updated-at')?.textContent,
    connText: q('.scan-conn-badge')?.textContent, freshText: q('.scan-freshness-badge')?.textContent };
}"""


def _expect(page, stream, conn, fresh, exec_state):
    deadline = time.monotonic() + 15
    while True:
        header = page.evaluate(HEADER_JS)
        if (header["conn"], header["fresh"], header["exec"]) == (conn, fresh, exec_state):
            # 色に頼らず、文字でも区別できる。
            assert conn in header["connText"] and fresh in header["freshText"]
            return header
        assert time.monotonic() < deadline, header
        page.wait_for_timeout(100)


def _assert_time(header):
    assert header["updated"].startswith("最終更新: ") and "—" not in header["updated"], header


@pytest.mark.parametrize("width", [1440, 768])
def test_drop_and_reconnect(open_monitor, width):
    stream = MockStream()
    page = open_monitor(stream, width)
    before = _expect(page, stream, "connected", "fresh", "running")
    _assert_time(before)

    page.context.clock.fast_forward(31000)  # 接続中でもイベントが無ければ stale
    assert _expect(page, stream, "connected", "stale", "running")["updated"] == before["updated"]

    _refuse(page, True)
    stream.drop()
    dropped = _expect(page, stream, "reconnecting", "stale", "running")
    assert dropped["updated"] == before["updated"]
    page.wait_for_timeout(3500)  # 再接続の失敗を1回以上挟んでも connected に戻らない
    _expect(page, stream, "reconnecting", "stale", "running")
    assert page.evaluate("() => document.documentElement.scrollWidth - innerWidth") <= 0

    _refuse(page, False)
    after = _expect(page, stream, "connected", "fresh", "running")
    assert after["updated"] != before["updated"]


def test_drop_without_reconnect(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    page.evaluate("() => document.querySelector('#monitorFrame').contentWindow._eventStream.stop()")
    _assert_time(_expect(page, stream, "disconnected", "stale", "running"))


def test_unauthorized_close(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.drop(code=4401)
    _assert_time(_expect(page, stream, "disconnected", "stale", "running"))
    page.wait_for_timeout(3500)
    assert len(stream.sockets) == 1  # 再接続しない
    _expect(page, stream, "disconnected", "stale", "running")


def test_never_connected(open_monitor):
    stream = MockStream(refuse=True)
    page = open_monitor(stream)
    page.wait_for_function("() => document.querySelector('#scanContext .scan-conn-badge')")
    for _ in range(2):
        header = _expect(page, stream, "unknown", "unknown", "unavailable")
        assert header["updated"] == "最終更新: —（イベント未受信）"
        page.wait_for_timeout(3500)


@pytest.mark.parametrize("status", ["done", "error", "aborted"])
def test_terminal_stays_snapshot(open_monitor, status):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("scan_complete", 2, {
        "status": status, "message": status, "findings": [], "total_findings": 0}))
    _assert_time(_expect(page, stream, "connected", "snapshot", status))
    _refuse(page, True)
    stream.drop()
    _assert_time(_expect(page, stream, "reconnecting", "snapshot", status))


def test_other_route_follows_connection(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    page.evaluate(f"() => {{ location.hash = '#/settings?scan={SCAN_ID}'; }}")
    # Monitor 以外の画面の実行状態・鮮度は、従来どおり保存済み記録(snapshot)の扱い。
    _expect(page, stream, "connected", "snapshot", "snapshot")
    _refuse(page, True)
    stream.drop()
    _expect(page, stream, "reconnecting", "snapshot", "snapshot")


def test_idle_stream_time_is_not_shown_for_a_past_scan(open_monitor):
    """scan_id の無い idle サーバーの受信時刻を、過去 scan の最終更新にしない。"""
    stream = MockStream(status="idle", scan_id=None)
    page = open_monitor(stream)
    page.wait_for_function("() => document.querySelector('#scanContext .scan-updated-at')?.textContent.includes(':')"
                           " && !document.querySelector('#scanContext .scan-updated-at').textContent.includes('—')")
    page.evaluate(f"() => {{ location.hash = '#/settings?scan={SCAN_ID}'; }}")
    header = _expect(page, stream, "connected", "snapshot", "snapshot")
    assert header["updated"] == "最終更新: —（この scan のイベントは未受信）"
