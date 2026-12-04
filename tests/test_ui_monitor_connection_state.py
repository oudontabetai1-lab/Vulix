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
                     ".layout-preset-btn[data-preset='log-focused']", "a[title='管理画面(ポータル)へ戻る']"]:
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
    module.locator(".layout-preset-btn[data-preset='log-focused']").click()
    assert module.locator(".layout-preset-btn[data-preset='log-focused']").get_attribute("aria-pressed") == "true"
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
  const items = [...document.querySelectorAll('#scanContext .scan-status-meta > *, #scanContext .scan-status-message')]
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
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message')?.textContent.startsWith('検査中')")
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
    assert owner.inner_text() == "所属: 不明"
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
    page.locator("#scanContext .setup-check-info").focus()
    page.evaluate(OBSERVE_JS)
    for i in range(5):
        stream.sockets[-1].send(stream.envelope("progress", 2 + i * 2, {
            "current": i + 1, "total": 10, "percent": 10 * (i + 1),
            "eta": {**ETA, "eta_seconds": 600 - i, "progress_percent": 10 * (i + 1), "elapsed_seconds": i}}))
        stream.sockets[-1].send(stream.envelope("status", 3 + i * 2, {"state": "running", "message": f"step {i}"}))
    page.wait_for_function("() => document.querySelector('#scanContext .scan-status-message').textContent === 'step 4'")
    assert page.locator("#scanContext .scan-progress-badge").inner_text() == "50%"
    assert page.evaluate("() => window.__announced") == []
    assert page.evaluate("() => document.activeElement.classList.contains('setup-check-info')")
    stream.sockets[-1].send(stream.envelope("intervention_state", 12, {"paused": True}))
    _expect(page, stream, "connected", "fresh", "paused")
    assert any("paused" in text for text in page.evaluate("() => window.__announced"))
    assert page.evaluate("() => document.activeElement.classList.contains('setup-check-info')")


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
