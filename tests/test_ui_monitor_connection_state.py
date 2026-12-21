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
        "unauthorized": ["connected", "auth_required", "auth_required"],
        "unauthorized_first": ["auth_required", "auth_required"],
        "stopped": ["connected", "disconnected", "disconnected"],
    }


def test_pending_send_waits_for_first_server_message():
    """4401 で閉じられる接続は一度 open する。保留中の開始要求を送信済みにしない。"""
    out = _node("""
    const sockets = [], sent = [], marks = [];
    class FakeWS { constructor() { this.readyState = 0; sockets.push(this); } send(m) { sent.push(m); } close() {} }
    const c = new EventStreamClient({ WebSocket: FakeWS, host: 'mock.invalid', reconnectDelay: 100000, state: {} });
    c.sendWhenConnected({ action: 'start_scan' }, () => marks.push('sent'));
    const first = sockets.at(-1); first.readyState = 1; first.onopen(); first.readyState = 3; first.onclose({ code: 4401 });
    const rejected = [sent.length, marks.length];
    c.connect();
    const next = sockets.at(-1); next.readyState = 1; next.onopen();
    next.onmessage({ data: '{"type":"ping"}' }); next.onmessage({ data: '{"type":"ping"}' });
    console.log(JSON.stringify({ rejected, accepted: [sent.length, marks.length] }));
    c.dispose();
    """)
    assert out == {"rejected": [0, 0], "accepted": [1, 1]}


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
        self.received = []

    def handle(self, ws):
        self.sockets.append(ws)
        ws.on_message(lambda message: self.received.append(message))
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
  Object.assign(window.WebSocket, { CONNECTING: 0, OPEN: 1, CLOSING: 2, CLOSED: 3 });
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
            label = "⊘ 再ログインが必要" if conn == "auth_required" else conn
            assert label in header["connText"] and fresh in header["freshText"]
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
    _assert_time(_expect(page, stream, "auth_required", "stale", "running"))
    login = page.locator("#message a[href='/login']")
    assert login.is_visible() and login.inner_text() == "ログイン"
    page.wait_for_timeout(3500)
    assert len(stream.sockets) == 1  # 再接続しない
    _expect(page, stream, "auth_required", "stale", "running")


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
    # 配信中の scan は、Monitor 以外の画面でも同じ実行状態・鮮度で表示する。
    _expect(page, stream, "connected", "fresh", "running")
    _refuse(page, True)
    stream.drop()
    _expect(page, stream, "reconnecting", "stale", "running")


def test_idle_stream_time_is_not_shown_for_a_past_scan(open_monitor):
    """scan_id の無い idle サーバーの受信時刻を、過去 scan の最終更新にしない。"""
    stream = MockStream(status="idle", scan_id=None)
    page = open_monitor(stream)
    page.wait_for_function("() => document.querySelector('#scanContext .scan-updated-at')?.textContent"
                           " === '最終更新: —（この scan のイベントは未受信）'")
    page.evaluate(f"() => {{ location.hash = '#/settings?scan={SCAN_ID}'; }}")
    header = _expect(page, stream, "connected", "snapshot", "snapshot")
    assert header["updated"] == "最終更新: —（この scan のイベントは未受信）"


# ── ヘッダーの正本・遷移・所属 ───────────────────────────────────

DUPLICATES = [".hdr-brand img", "#headerTitle", "#statusText", "#wsBadge", "#statPct", "#statRemain", "#statETA", "#hdrAppDashboardLink"]


def test_embedded_monitor_shows_state_only_in_shared_header(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("progress", 2, {
        "current": 1, "total": 10, "percent": 10,
        "eta": {"eta_seconds": 90, "progress_percent": 33.3, "confidence": "medium", "status_label": "estimating"}}))
    eta = page.locator("#scanContext .scan-eta-badge")
    eta.wait_for()
    assert "完了予定: " in eta.get_attribute("title")
    for selector in DUPLICATES:
        assert page.locator(f"#monitorModule {selector}").is_hidden(), selector
    # 旧ヘッダーにしか無い値と操作は残る。
    for selector in ["#statPages", "#statCurrent", "#statFindings", "#statElapsed",
                     ".layout-preset-btn[data-preset='log_focus']", "a[title='管理画面(ポータル)へ戻る']"]:
        assert page.locator(f"#monitorModule {selector}").is_visible(), selector
    assert page.locator("#scanContext .scan-status-message").inner_text() == "スキャン中: http://mock.invalid"
    assert page.locator("#scanContext .scan-target-url").inner_text() == "http://mock.invalid"
    assert page.locator("#scanContext .scan-phase-badge").inner_text() == "phase: attack"
    stream.sockets[-1].send(stream.envelope("phase", 3, {"phase": "report"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-phase-badge').textContent === 'phase: report'")


def test_status_message_masks_credentials(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("status", 2, {
        "state": "running", "message": "検査中: http://user:PW_SECRET@mock.invalid/a?token=TK_SECRET"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message')?.textContent.startsWith('検査中')")
    html = page.locator("#scanContext").inner_html()
    assert "PW_SECRET" not in html and "TK_SECRET" not in html


def test_embedded_monitor_operations_reach_the_stream(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    module = page.locator("#monitorModule")

    def sent():
        return [m.get("command") for m in map(json.loads, stream.received) if m.get("action") == "intervention"]

    def wait_sent(command):
        deadline = time.monotonic() + 10
        while command not in sent():
            assert time.monotonic() < deadline, stream.received
            page.wait_for_timeout(100)

    module.locator("#ibPause").click()
    wait_sent("pause")
    stream.sockets[-1].send(stream.envelope("intervention_state", 2, {"paused": True}))
    _expect(page, stream, "connected", "fresh", "paused")
    module.locator("#ibResume").click()
    wait_sent("resume")
    for command in ["skip_field", "skip_page"]:
        module.locator(f"button[onclick=\"sendIntervention('{command}')\"]").click()
        wait_sent(command)
    page.once("dialog", lambda dialog: dialog.accept())
    module.locator(".ib-btn.abort").click()
    wait_sent("abort")
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message')?.textContent === '中断処理中...'")
    module.locator(".layout-preset-btn[data-preset='log_focus']").click()
    assert module.locator(".layout-preset-btn[data-preset='log_focus']").get_attribute("aria-pressed") == "true"
    stream.sockets[-1].send(stream.envelope("scan_complete", 3, {
        "status": "done", "scan_id": SCAN_ID, "findings": [], "total_findings": 0}))
    for selector in ["#openReportBtn", "#downloadZipBtn"]:
        module.locator(selector).wait_for(state="visible")


def test_standalone_monitor_keeps_legacy_header(harness):
    page = harness.new_page(width=1440, height=900)
    try:
        page.context.route_web_socket("**/ws", MockStream().handle)
        page.goto(f"{harness.server_url}/monitor", wait_until="domcontentloaded")
        page.wait_for_function("() => document.getElementById('wsBadge')?.textContent === 'WS: Connected'")
        for selector in ["#headerTitle", "#statusText", "#wsBadge", "#statPct", "#hdrAppDashboardLink"]:
            assert page.locator(selector).is_visible(), selector
        assert page.locator("#statusText").inner_text() == "スキャン中: http://mock.invalid"
    finally:
        page.close()


LAYOUT_JS = """() => {
  const items = [...document.querySelectorAll('#scanContext .scan-status-meta > *:not(.scan-progress-group), '
      + '#scanContext .scan-progress-group > *, #scanContext .scan-status-message')]
    .filter((el) => el.offsetParent).map((el) => ({ name: el.className, r: el.getBoundingClientRect() }));
  const bad = [];
  items.forEach((a, i) => {
    if (a.r.left < 0 || a.r.right > innerWidth + 0.5) bad.push(['out', a.name]);
    items.slice(i + 1).forEach((b) => {
      if (Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left) > 1 &&
          Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top) > 1) bad.push(['overlap', a.name, b.name]);
    });
  });
  const root = document.querySelector('#monitorModule').shadowRoot;
  const header = root.querySelector('.header');
  const clipped = [...root.querySelectorAll('.panel, .panel-header select')]
    .filter((el) => el.offsetParent && el.getBoundingClientRect().right > (el.closest('.panel').getBoundingClientRect().right + 0.5)
      || el.getBoundingClientRect().right > innerWidth + 0.5).map((el) => el.id || el.className);
  return { bad, clipped, page: document.documentElement.scrollWidth - innerWidth, legacy: header.scrollWidth - header.clientWidth };
}"""


@pytest.mark.parametrize("width", [768, 390])
def test_narrow_header_does_not_clip_or_overlap(open_monitor, width, tmp_path):
    stream = MockStream()
    page = open_monitor(stream, width)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("status", 2, {
        "state": "running", "message": "検査中: http://mock.invalid/" + "long-segment/" * 20}))
    stream.sockets[-1].send(stream.envelope("progress", 3, {
        "current": 12345, "total": 67890, "percent": 18, "phase": "attack", "unit": "field", "total_known": False,
        "eta": ETA}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-eta-finish')")
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message')?.textContent.startsWith('検査中')")
    for selector in [".scan-progress-badge", ".scan-progress-basis", ".scan-eta-badge", ".scan-eta-finish"]:
        assert page.locator(f"#scanContext {selector}").is_visible(), selector
    assert page.evaluate(LAYOUT_JS) == {"bad": [], "clipped": [], "page": 0, "legacy": 0}


def test_selection_and_states_survive_navigation_and_reload(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    before = _expect(page, stream, "connected", "fresh", "running")

    def check(route):
        page.wait_for_function("r => location.hash.startsWith('#/' + r)", arg=route)
        page.wait_for_function("id => document.querySelector('#scanContext .scan-status-main')?.textContent.includes(id)", arg=SCAN_ID)
        _expect(page, stream, "connected", "fresh", "running")

    for route in ["portal", "monitor", "findings", "crawl", "history", "findings", "audit", "monitor"]:
        page.locator(f"button.history-btn[data-route='{route}']").click()
        check(route)
    for route in ["monitor", "findings", "crawl"]:
        page.locator(f"button.history-btn[data-route='{route}']").click()
        page.reload(wait_until="domcontentloaded")
        check(route)
    assert _expect(page, stream, "connected", "fresh", "running")["exec"] == before["exec"]


def test_other_scan_stream_is_not_mixed_into_selected_scan(open_monitor):
    """選択中の scan と別の scan が配信中でも、状態・対象・phase を持ち込まない。"""
    stream = MockStream(scan_id="20261203_999999")
    page = open_monitor(stream)  # URL は SCAN_ID を選択
    for route in ["monitor", "findings", "setup", "agent-skills", "monitor"]:
        page.locator(f"button.history-btn[data-route='{route}']").click()
        page.wait_for_function("() => document.querySelector('#scanContext .scan-conn-badge')?.dataset.conn === 'connected'")
        page.wait_for_timeout(500)
        text = page.locator("#scanContext").inner_text()
        assert SCAN_ID in text and "999999" not in text, (route, text)
        assert "running" not in text and "mock.invalid" not in text and "phase:" not in text, (route, text)


def test_unknown_ownership_and_mode_are_not_invented(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    owner = page.locator("#scanContext .scan-owner-badge")
    assert owner.inner_text() == "所属: 不明（サーバー未提供）"
    assert "提供していません" in owner.get_attribute("title")
    assert page.locator("#scanContext .scan-mode-badge").count() == 0


# ── ETA の完了予定・差分更新・マスク ───────────────────────────

ETA = {"eta_seconds": 600, "progress_percent": 20, "confidence": "medium", "status_label": "estimating"}


def _eta_title(page):
    return page.locator("#scanContext .scan-eta-badge").get_attribute("title")


def test_finish_time_does_not_move_on_unrelated_events(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("progress", 2, {"current": 2, "total": 10, "percent": 20, "eta": ETA}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-eta-badge')?.title.includes('完了予定')")
    before = _eta_title(page)
    page.context.clock.fast_forward(20 * 60 * 1000)
    stream.sockets[-1].send(stream.envelope("status", 3, {"state": "running", "message": "後続の状態"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message').textContent === '後続の状態'")
    assert _eta_title(page) == before
    # 一時停止を挟んだ ETA は根拠が崩れるので、再開しても完了予定を出さない。
    stream.sockets[-1].send(stream.envelope("intervention_state", 4, {"paused": True}))
    _expect(page, stream, "connected", "fresh", "paused")
    stream.sockets[-1].send(stream.envelope("intervention_state", 5, {"paused": False}))
    _expect(page, stream, "connected", "fresh", "running")
    badge = page.locator("#scanContext .scan-eta-badge")
    assert badge.count() == 0 or "完了予定" not in badge.get_attribute("title")


# aria-live="off" の外で起きた変更だけを数える（＝#scanContext の読み上げ対象）。
OBSERVE_JS = """() => {
  window.__announced = [];
  const root = document.querySelector('#scanContext');
  new MutationObserver((records) => records.forEach((r) => {
    const el = r.target.nodeType === 1 ? r.target : r.target.parentElement;
    if (el.closest('[aria-live="off"]')) return;
    if (r.type === 'characterData') window.__announced.push(r.target.textContent);
    r.addedNodes.forEach((n) => {
      if (n.nodeType !== 1 || n.getAttribute('aria-live') !== 'off') window.__announced.push(n.textContent);
    });
  })).observe(root, { childList: true, characterData: true, subtree: true });
}"""


@pytest.mark.parametrize("route", ["findings", "settings"])
def test_live_updates_keep_focus_and_announce_only_state_changes(open_monitor, route):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    page.evaluate(f"() => {{ location.hash = '#/{route}?scan={SCAN_ID}'; }}")
    page.wait_for_function("r => document.querySelector('#viewTitle').textContent.toLowerCase() === r", arg=route)
    _expect(page, stream, "connected", "fresh", "running")
    page.locator('#scanContext [data-context-help-id="monitor.scan_state_vs_ws_state"]').focus()
    page.evaluate(OBSERVE_JS)
    for i in range(5):
        stream.sockets[-1].send(stream.envelope("progress", 2 + i * 2, {
            "current": i + 1, "total": 10, "percent": 10 * (i + 1),
            "eta": {**ETA, "eta_seconds": 600 - i, "progress_percent": 10 * (i + 1), "elapsed_seconds": i}}))
        stream.sockets[-1].send(stream.envelope("status", 3 + i * 2, {"state": "running", "message": f"step {i}"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message').textContent === 'step 4'")
    assert page.locator("#scanContext .scan-progress-badge").inner_text() == "50%"
    assert page.evaluate("() => window.__announced") == []
    assert page.evaluate("() => document.activeElement.getAttribute('data-context-help-id') === 'monitor.scan_state_vs_ws_state'")
    stream.sockets[-1].send(stream.envelope("intervention_state", 12, {"paused": True}))
    _expect(page, stream, "connected", "fresh", "paused")
    assert any("paused" in text for text in page.evaluate("() => window.__announced"))
    assert page.evaluate("() => document.activeElement.getAttribute('data-context-help-id') === 'monitor.scan_state_vs_ws_state'")


def test_status_message_masks_other_schemes_and_bare_pairs(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("status", 2, {
        "state": "running",
        "message": "接続: ws://user:WS_SECRET@mock.invalid/s a=1 b=2 c=3 password=PW_SECRET 完了"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message').textContent.startsWith('接続')")
    html = page.locator("#scanContext").inner_html()
    assert "WS_SECRET" not in html and "PW_SECRET" not in html
    assert "password=" in html and "完了" in html


def test_crawl_completeness_is_not_shown_as_execution_state(open_monitor):
    stream = MockStream(scan_id="20261203_999999")
    page = open_monitor(stream)
    page.route("**/crawl-graph", lambda r: r.fulfill(json={
        "scan_id": SCAN_ID, "completeness": "partial", "completeness_reasons": [], "nodes": [], "edges": []}))
    page.evaluate(f"() => {{ location.hash = '#/crawl?scan={SCAN_ID}'; }}")
    page.wait_for_function("() => document.querySelector('#crawlSurface .crawl-badge-partial')")
    header = _expect(page, stream, "connected", "snapshot", "snapshot")
    assert "partial" not in page.locator("#scanContext").inner_text().lower(), header


def test_aborting_is_shown_as_text(open_monitor):
    stream = MockStream(status="aborting")
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "aborting")
    assert "aborting" in page.locator("#scanContext .scan-state-badge").inner_text()


# ── 状態の表示語と進捗の分母（純粋関数） ─────────────────────────

BACKEND_STATES = ["idle", "scanning", "aborting", "paused", "done", "incomplete", "aborted", "failed", "error",
                  "interrupted"]


def test_every_backend_state_has_distinct_wording():
    out = _node(f"""console.log(JSON.stringify({json.dumps(BACKEND_STATES)}.map((s) => {{
      const e = P.deriveExecState(s);
      return [e, P.describeState(e), P.deriveFreshness({{ execState: e, connection: 'connected', lastEventAt: 1, now: 1 }}).freshness];
    }})));""")
    views = {e: (text, fresh) for e, text, fresh in out}
    assert views["aborting"] == ("⏳ aborting（停止処理中）", "fresh")
    assert views["interrupted"] == ("⋯ interrupted（終了記録なし・途中経過）", "snapshot")
    assert views["aborted"][0] == "⏹ aborted"
    # error と failed は同じ意味。それ以外は記号と語の組が重ならない。
    texts = [text for e, (text, _) in views.items() if e != "error"]
    assert len(set(texts)) == len(texts)
    assert all(text.split(" ", 1)[0] != text for text in texts), texts


def test_progress_percent_needs_a_denominator():
    out = _node("""
    const d = (progress, percent, execState = 'running') => P.describeProgress({ progress, percent, execState });
    console.log(JSON.stringify([
      d({ current: 3, total: 10, unit: 'finding', phase: 'verify', total_known: true }, 33.3),
      d({ current: 5, total: 10, unit: 'field', phase: 'attack', total_known: false }, 41),
      d({ current: 0, total: 0 }, 0),
      d(null, 25),
      d(null, null),
      d({ current: 10, total: 10, unit: 'field' }, 100, 'done'),
      d({ current: 10, total: 10 }, 100),
    ]));""")
    assert out == [
        {"percent": "33.3%", "basis": "全体の推定 · verify: 処理済み 3 / 10 Finding"},
        {"percent": "推定 41%", "basis": "分母不明: 総数が未確定 · attack: 処理済み 5 入力欄（暫定の総数 10）"},
        {"percent": "", "basis": "進捗率: —（分母不明: 総数が未確定 · 処理済み 0 件）"},
        {"percent": "推定 25%", "basis": "分母不明: 件数を未受信"},
        {"percent": "", "basis": ""},
        {"percent": "100%", "basis": "完了 · 処理済み 10 / 10 入力欄"},
        {"percent": "99.9%", "basis": "全体の推定 · 処理済み 10 / 10 件"},
    ]


# ── 実行状態の追従と停止の遷移 ──────────────────────────────────

def _run_event(stream, type_, sequence, data, run="run_next"):
    message = json.loads(stream.envelope(type_, sequence, data))
    message["run_id"] = run
    stream.sockets[-1].send(json.dumps(message))


def _text(page, selector):
    return page.locator(f"#scanContext {selector}").inner_text()


def _wait_text(page, selector, part):
    page.wait_for_function("([s, t]) => document.querySelector('#scanContext ' + s)?.textContent.includes(t)",
                           arg=[selector, part])


@pytest.mark.parametrize("before", ["idle", "done"])
def test_new_run_on_open_connection_is_shown_as_running(harness, before):
    stream = MockStream(status=before)
    page = harness.new_page(width=1440, height=900)
    try:
        page.context.route_web_socket("**/ws", stream.handle)
        page.goto(f"{harness.server_url}/app#/monitor", wait_until="domcontentloaded")
        _wait_text(page, ".scan-state-badge", before)
        _run_event(stream, "scan_started", 1, {"url": "http://next.invalid"})
        _expect(page, stream, "connected", "fresh", "running")
        # scan_complete を待たず、終端の status だけでも実行中のままにしない。
        _run_event(stream, "status", 2, {"state": "failed", "message": "失敗", "terminal_outcome": {
            "status": "failed", "label": "Scan failed"}})
        _expect(page, stream, "connected", "snapshot", "error")  # failed はヘッダーでは error
        assert _text(page, ".scan-state-badge") == "✗ error"
    finally:
        page.close()


def test_stop_request_to_end_transition(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#monitorModule .ib-btn.abort").click()
    _wait_text(page, ".scan-status-message", "中断処理中")
    # サーバーが受理を知らせるまで、実行状態は書き換えない。
    _expect(page, stream, "connected", "fresh", "running")
    stream.status = "aborting"
    stream.drop()
    _expect(page, stream, "connected", "fresh", "aborting")
    assert _text(page, ".scan-state-badge") == "⏳ aborting（停止処理中）"
    assert _text(page, ".scan-status-message") == "中断処理中..."
    # 停止処理中に一時停止が重なっても、停止処理中のままにする。
    stream.sockets[-1].send(stream.envelope("intervention_state", 2, {"paused": True}))
    page.wait_for_timeout(500)
    _expect(page, stream, "connected", "fresh", "aborting")
    stream.sockets[-1].send(stream.envelope("scan_complete", 3, {
        "status": "aborted", "findings": [], "total_findings": 0}))
    _expect(page, stream, "connected", "snapshot", "aborted")
    assert _text(page, ".scan-state-badge") == "⏹ aborted"


@pytest.mark.parametrize("status, eta_text", [("incomplete", "ETA: 未完了で終了"), ("failed", "ETA: エラー")])
def test_terminal_eta_does_not_call_other_endings_aborted(open_monitor, status, eta_text):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    # サーバーの推定器は done 以外の終端をすべて aborted と報告する。
    stream.sockets[-1].send(stream.envelope("progress", 2, {
        "current": 1, "total": 2, "percent": 50, "eta": {"status_label": "aborted", "progress_percent": 50}}))
    stream.sockets[-1].send(stream.envelope("scan_complete", 3, {"status": status, "findings": [], "total_findings": 0}))
    _expect(page, stream, "connected", "snapshot", "error" if status == "failed" else status)
    assert _text(page, ".scan-eta-badge") == eta_text


def test_progress_basis_follows_wire_progress(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("progress", 2, {
        "current": 3, "total": 8, "percent": 37, "phase": "verify", "unit": "finding", "total_known": True,
        "eta": {**ETA, "progress_percent": 96}}))
    _wait_text(page, ".scan-progress-basis", "verify: 処理済み 3 / 8 Finding")
    assert _text(page, ".scan-progress-badge") == "96%"
    assert _text(page, ".scan-eta-finish").startswith("完了予定: ")
    stream.sockets[-1].send(stream.envelope("progress", 3, {
        "current": 4, "total": 9, "percent": 44, "phase": "attack", "unit": "field", "total_known": False,
        "eta": {"status_label": "indeterminate", "progress_percent": 0}}))
    _wait_text(page, ".scan-progress-basis", "分母不明")
    assert page.locator("#scanContext .scan-progress-badge").count() == 0
    assert page.locator("#scanContext .scan-eta-finish").count() == 0
    assert "%" not in _text(page, ".scan-progress-group")


# ── 保存済みの scan・複数の scan・再読み込み ────────────────────

OLD_A, OLD_B, OLD_C = "20261101_000000", "20261102_000000", "20261103_000000"
RECORDS = [
    {"id": OLD_A, "target": "http://u:REC_SECRET@a.invalid/p?token=REC_TOKEN", "status": "done", "findings_count": 0},
    {"id": OLD_B, "target": "http://b.invalid", "status": "interrupted", "findings_count": 2, "partial": True},
    {"id": OLD_C, "target": "", "status": "incomplete", "findings_count": None},
]


@pytest.fixture
def open_saved(harness):
    pages = []

    def _open(path, scans=RECORDS):
        page = harness.new_page(width=1440, height=900)
        pages.append(page)
        stream = MockStream(status="idle", scan_id=None)
        page.context.route_web_socket("**/ws", stream.handle)
        page.route("**/api/v1/scans", lambda r: r.fulfill(status=500, json={}) if scans is None
                   else r.fulfill(json={"scans": scans}))
        page.goto(f"{harness.server_url}/app#{path}", wait_until="domcontentloaded")
        return page

    yield _open
    for page in pages:
        page.close()


def _go(page, path, scan_id):
    page.evaluate(f"() => {{ location.hash = '#{path}?scan={scan_id}'; }}")
    _wait_text(page, ".scan-status-main", scan_id)


def test_saved_scans_show_their_own_record(open_saved):
    page = open_saved(f"/settings?scan={OLD_A}")
    _wait_text(page, ".scan-state-badge", "done")
    assert _text(page, ".scan-target-url").startswith("http://<redacted>@a.invalid")
    html = page.locator("#scanContext").inner_html()
    assert "REC_SECRET" not in html and "REC_TOKEN" not in html
    assert _text(page, ".scan-phase-badge") == "フェーズ: 保存記録に無し"
    _go(page, "/portal", OLD_B)
    _wait_text(page, ".scan-state-badge", "interrupted（終了記録なし・途中経過）")
    assert _text(page, ".scan-target-url") == "http://b.invalid"
    assert "a.invalid" not in page.locator("#scanContext").inner_text()
    _go(page, "/settings", OLD_C)
    _wait_text(page, ".scan-state-badge", "incomplete")
    assert _text(page, ".scan-target-url") == "対象: 保存記録に無し"
    assert "b.invalid" not in page.locator("#scanContext").inner_text()
    assert page.locator("#scanContext .scan-progress-badge").count() == 0


@pytest.mark.parametrize("scans, note", [([], "保存記録が見つかりません"), (None, "保存記録を取得できません")])
def test_saved_scan_without_record_says_why(open_saved, scans, note):
    page = open_saved(f"/settings?scan={OLD_A}", scans)
    _wait_text(page, ".scan-target-url", note)
    assert _text(page, ".scan-phase-badge") == f"フェーズ: {note}"
    assert _text(page, ".scan-state-badge") == "■ snapshot（保存記録・状態は不明）"


@pytest.mark.parametrize("route", ["history", "audit"])
def test_history_and_audit_reload_keep_selection(open_saved, route):
    page = open_saved(f"/settings?scan={OLD_B}")
    _wait_text(page, ".scan-status-main", OLD_B)
    page.locator(f"button.history-btn[data-route='{route}']").click()
    page.wait_for_function("h => location.hash === h", arg=f"#/{route}?scan={OLD_B}")
    page.reload(wait_until="domcontentloaded")
    _wait_text(page, ".scan-target-url", "b.invalid")
    # scan 指定の無いリンクから来ても、選択を URL に残す。
    page.evaluate(f"() => {{ location.hash = '#/{route}'; }}")
    page.wait_for_function("h => location.hash === h", arg=f"#/{route}?scan={OLD_B}")
    _wait_text(page, ".scan-status-main", OLD_B)


@pytest.mark.parametrize("status, expected", [
    ("done", "このスキャンで検出された脆弱性はありません (0 件)。0 件は、全対象を検査したことや安全を保証しません。"),
    ("incomplete", "検出は 0 件です（スキャン状態: 未完了）。検査が完了していないため、未検査の対象が残っている可能性があります。"),
])
def test_empty_scan_is_not_shown_as_fully_tested(open_saved, status, expected):
    page = open_saved("/portal")
    page.route("**/api/v1/scans/*/findings", lambda r: r.fulfill(json={
        "scan_id": OLD_A, "status": status, "findings": [], "findings_count": 0, "findings_available": True}))
    page.evaluate(f"() => {{ location.hash = '#/findings?scan={OLD_A}'; }}")
    empty = page.locator("#findingsSurface .findings-empty-state")
    empty.wait_for()
    assert empty.inner_text() == expected


# ── マスク・読み上げ・隠し iframe ────────────────────────────────

def test_status_message_masks_raw_at_and_spaced_pairs(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("status", 2, {
        "state": "running",
        "message": "接続: ws://u:pa@AT_SECRET@mock.invalid/s password = SP_SECRET token =TK_SECRET 件数 = 3 完了"}))
    _wait_text(page, ".scan-status-message", "接続")
    html = page.locator("#scanContext").inner_html()
    for secret in ["AT_SECRET", "SP_SECRET", "TK_SECRET"]:
        assert secret not in html, secret
    assert "件数 = 3 完了" in html


def test_stale_change_is_announced_once(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    page.evaluate(OBSERVE_JS)
    page.context.clock.fast_forward(31000)
    _expect(page, stream, "connected", "stale", "running")
    page.context.clock.fast_forward(60000)
    announced = [t for t in page.evaluate("() => window.__announced") if t]
    assert announced == ["表示が古くなっています: 30秒以上イベントを受信していません"]
    # 切断は接続バッジが伝えるので、重ねて読み上げない。
    page.evaluate("() => { window.__announced = []; }")
    _refuse(page, True)
    stream.drop()
    _expect(page, stream, "reconnecting", "stale", "running")
    assert [t for t in page.evaluate("() => window.__announced") if "古く" in t] == []


def test_hidden_transport_frame_is_inert(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    assert page.evaluate("() => document.querySelector('#monitorFrame').inert") is True
    for _ in range(40):
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.activeElement.id") != "monitorFrame"


def test_preloaded_frame_without_bridge_is_reloaded(harness):
    page = harness.new_page(width=1440, height=900)
    try:
        page.context.route_web_socket("**/ws", MockStream().handle)
        loads = []

        def monitor_page(route):
            loads.append(1)
            if len(loads) == 1:
                route.fulfill(status=503, content_type="text/html", body="<p>unavailable</p>")
            else:
                route.continue_()

        page.route("**/monitor", monitor_page)
        page.route("**/api/v1/scans", lambda r: r.fulfill(json={"scans": [{"id": SCAN_ID}]}))
        page.goto(f"{harness.server_url}/app#/settings?scan={SCAN_ID}", wait_until="domcontentloaded")
        page.wait_for_function("() => document.querySelector('#monitorFrame').dataset.loaded === 'true'")
        page.locator("button.history-btn[data-route='monitor']").click()
        page.wait_for_function("() => document.querySelector('#monitorFrame').dataset.ready === 'true'")
        assert len(loads) == 2
    finally:
        page.close()


@pytest.mark.parametrize("move", ["server_restart", "next_run"])
def test_stopped_stream_leaves_no_live_values_on_saved_record(open_monitor, move):
    stream = MockStream()
    page = open_monitor(stream)
    page.route("**/api/v1/scans", lambda r: r.fulfill(json={"scans": [
        {"id": SCAN_ID, "target": "", "status": "interrupted"}]}))
    _expect(page, stream, "connected", "fresh", "running")
    stream.sockets[-1].send(stream.envelope("progress", 2, {
        "current": 3, "total": 12, "percent": 41, "phase": "attack", "unit": "field", "total_known": False,
        "eta": {**ETA, "progress_percent": 41}}))
    stream.sockets[-1].send(stream.envelope("status", 3, {"state": "running", "message": "OLD-LIVE-MESSAGE"}))
    _wait_text(page, ".scan-status-message", "OLD-LIVE-MESSAGE")
    if move == "server_restart":
        message = json.loads(stream.envelope("scan_snapshot", 0, {
            "status": "idle", "findings": [], "findings_count": 0, "confirmed_findings_count": 0,
            "hypothesis_count": 0}, None))
        message.update(server_id="srv_restarted", run_id="")
        stream.sockets[-1].send(json.dumps(message))
    else:
        message = json.loads(stream.envelope("scan_started", 1, {"url": "http://next.invalid"}, "20261203_999999"))
        message["run_id"] = "run_next"
        stream.sockets[-1].send(json.dumps(message))

    def check():
        _wait_text(page, ".scan-state-badge", "interrupted")
        assert _text(page, ".scan-target-url") == "対象: 保存記録に無し"
        assert _text(page, ".scan-phase-badge") == "フェーズ: 保存記録に無し"
        for selector in [".scan-progress-badge", ".scan-progress-basis", ".scan-eta-badge", ".scan-eta-finish"]:
            assert page.locator(f"#scanContext {selector}").count() == 0, selector
        text = page.locator("#scanContext").inner_text()
        assert "OLD-LIVE-MESSAGE" not in text and "invalid" not in text, text

    check()
    for route in ["findings", "settings"]:
        page.locator(f"button.history-btn[data-route='{route}']").click()
        page.wait_for_function("r => location.hash.startsWith('#/' + r)", arg=route)
        page.wait_for_timeout(500)
        check()


RESYNC_JS = """() => {
  const bar = document.querySelector('#scanContext .scan-status-bar');
  const btn = bar && bar.querySelector('.scan-resync-btn');
  return { stale: bar ? bar.dataset.stale || '' : null, shown: Boolean(btn && !btn.hidden),
    text: btn ? btn.textContent : '', name: btn ? btn.tagName : '', type: btn ? btn.type : '' };
}"""


def _resync_state(page, shown, timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        state = page.evaluate(RESYNC_JS)
        if state["shown"] == shown:
            return state
        assert time.monotonic() < deadline, state
        page.wait_for_timeout(100)


def test_stale_values_offer_resync_on_every_scan_screen(open_monitor):
    """古い値は確定に見せず、どの画面でも同じ再同期操作を出す。再同期は再接続で snapshot を取り直す。"""
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    assert _resync_state(page, False)["stale"] == ""

    page.context.clock.fast_forward(31000)
    _expect(page, stream, "connected", "stale", "running")
    state = _resync_state(page, True)
    assert state["stale"] == "true" and state["name"] == "BUTTON" and state["type"] == "button"
    assert "未確定" in state["text"]

    for route in ("findings", "crawl", "traffic", "history", "audit", "settings", "agent-skills"):
        page.evaluate(f"() => {{ location.hash = '#/{route}?scan={SCAN_ID}'; }}")
        _expect(page, stream, "connected", "stale", "running")
        assert _resync_state(page, True)["stale"] == "true", route

    # キーボードで押せる。押すと再接続し、届いた snapshot で fresh に戻る。
    sockets = len(stream.sockets)
    page.focus("#scanContext .scan-resync-btn")
    page.keyboard.press("Enter")
    deadline = time.monotonic() + 15
    while len(stream.sockets) <= sockets:
        assert time.monotonic() < deadline, "resync did not reconnect"
        page.wait_for_timeout(100)
    _expect(page, stream, "connected", "fresh", "running")
    assert _resync_state(page, False)["stale"] == ""


def test_resync_is_not_offered_when_login_is_required(open_monitor):
    stream = MockStream()
    page = open_monitor(stream)
    _expect(page, stream, "connected", "fresh", "running")
    stream.drop(code=4401)
    _expect(page, stream, "auth_required", "stale", "running")
    assert _resync_state(page, False)["shown"] is False
