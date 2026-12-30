"""実行設定・確認・操作の画面を、実 serve と実 engine で通す（loopback だけ。WSCAN_E2E=1）。

対象も画面も 127.0.0.1。WSCAN_SHOTS を指定すると画面の画像を残す。
"""
import asyncio
import json
import os
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import uvicorn

import main
from tests.test_phase_start_wiring_e2e import Target
from wscan import phase_api, phase_contract as pc
from wscan.monitor import MonitorServer

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 で実ブラウザ")

WAIT = 90_000  # 別の browser 実行と重なっても落ちない長さ
LOOPBACK_ONLY = "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"


@pytest.fixture
def serve(tmp_path, monkeypatch):
    """run_serve を別 thread で動かし、base URL と出力先を返す。"""
    import wscan.monitor as monitor_module

    output = tmp_path / "output"
    output.mkdir()
    monkeypatch.setattr(monitor_module, "OUTPUT_BASE", output)
    monkeypatch.setattr(phase_api, "start_enabled", lambda: True)
    monkeypatch.setenv("WSCAN_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("WSCAN_NO_AUTO_OPEN", "1")
    monkeypatch.chdir(tmp_path)
    made = []

    class Server(uvicorn.Server):
        def __init__(self, config):
            super().__init__(config)
            made.append(self)

    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(MonitorServer, "send_scan_complete_notification", AsyncMock())
    monkeypatch.setattr(main, "_CFG", {"report_lang": "ja", "llm_provider": "none"})
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    args = SimpleNamespace(
        port=port, host="127.0.0.1", auth_token="", insecure=False, no_open_browser=True,
        open_browser=False, allowed_hosts=[], denied_hosts=[], retention_days=0,
        retention_max_scans=0, scan_timeout_minutes=0, trust_proxy=False, allowed_ws_origins=[])
    errors = []

    def run():
        try:
            asyncio.run(main.run_serve(args))
        except BaseException as exc:  # thread の失敗を試験へ返す
            errors.append(exc)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 30
    while not (made and made[0].started):
        assert time.monotonic() < deadline and not errors, errors
        time.sleep(0.05)
    yield SimpleNamespace(base=f"http://127.0.0.1:{port}", output=output)
    made[0].should_exit = True
    thread.join(60)
    assert not errors, errors


@pytest.fixture
def browser():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True, args=[LOOPBACK_ONLY])
        yield browser
        browser.close()


@pytest.fixture
def target():
    made = Target()
    yield made
    made.close()


def expect(locator):
    from playwright.sync_api import expect as playwright_expect

    playwright_expect.set_options(timeout=WAIT)
    return playwright_expect(locator)


def new_page(browser, width=1440):
    page = browser.new_context(viewport={"width": width, "height": 900}).new_page()
    page.set_default_timeout(WAIT)
    return page


def setup(page, serve, target, depth, *, limits=(20, 90, 40, 1), extras=(), boundary=None, query=""):
    page.goto(f"{serve.base}/app#/setup{query}")
    page.locator("#cfgExecDepth").wait_for()
    if not query:
        page.locator("#cfgInputUrl").fill(target.url)
    page.evaluate("""([extras]) => {
      const set = (id, value) => { const n = document.getElementById(id);
        if (n) { n.value = value; n.dispatchEvent(new Event('change', { bubbles: true })); } };
      for (const box of document.querySelectorAll('#setupChecks input[type=checkbox][data-check]')) {
        box.checked = box.dataset.check === 'security_headers';
        box.dispatchEvent(new Event('change', { bubbles: true }));
      }
      set('cfgLlm', 'none');
      set('cfgDepth', '1');
      if (extras) set('cfgTargetUrls', extras);
    }""", ["\n".join(target.url + path for path in extras)])
    page.locator("#cfgExecDepth").select_option(depth)
    if limits:
        for key, value in zip(("target_requests", "active_seconds", "work_steps", "concurrency"), limits):
            page.locator(f"#cfgExecMax-{key}").fill(str(value))
    if boundary:
        page.locator(f"#cfgExecBoundary-{boundary[0]}").select_option(boundary[1])


def approve_reads(page):
    page.locator("#cfgExecPreview").click()
    page.locator("#cfgExecApprove").check()


def start(page):
    page.locator("#setupStartScanBtn").click()
    page.wait_for_function("() => location.hash.startsWith('#/monitor')")
    page.locator("#phaseControlsPanel").wait_for()
    return page.url.split("scan=")[1]


def execution(page, serve, scan_id):
    return page.request.get(f"{serve.base}/api/v1/scans/{scan_id}/execution").json()


def wait_until(ready, timeout=WAIT / 1000):
    deadline = time.monotonic() + timeout
    while not ready():
        assert time.monotonic() < deadline, "条件が満たされない"
        time.sleep(0.1)


def shot(page, name, selector):
    directory = os.environ.get("WSCAN_SHOTS")
    if not directory:
        return
    for width in (1440, 768):
        page.set_viewport_size({"width": width, "height": 900})
        page.locator(selector).evaluate("(n) => n.scrollIntoView({ block: 'start' })")
        page.screenshot(path=str(Path(directory) / f"{name}-{width}.png"))
    page.set_viewport_size({"width": 1440, "height": 900})


def no_overflow(page, selector):
    for width in (1440, 1280, 768):
        page.set_viewport_size({"width": width, "height": 900})
        sizes = page.locator(selector).evaluate(
            "(n) => [n.scrollWidth, n.clientWidth, n.getBoundingClientRect().right, window.innerWidth]")
        assert sizes[0] <= sizes[1] + 1 and sizes[2] <= sizes[3] + 1, (width, sizes)
    page.set_viewport_size({"width": 1440, "height": 900})


def scans(serve):
    return sorted(serve.output.glob("*/checkpoint.json"))


# ── 軽量・適応型: 読み取りの承認 → 開始 → 一時停止 → 再開 ─────────────────


def test_quick_read_approval_start_pause_resume(serve, browser, target):
    target.delay = 4.0
    page = new_page(browser)
    setup(page, serve, target, "quick")
    start_button = page.locator("#setupStartScanBtn")
    expect(start_button).to_be_disabled()  # 承認の前は始められない
    approve_reads(page)
    expect(page.locator("#cfgExecReadTargets li")).to_have_text([target.url])
    expect(start_button).to_be_enabled()
    page.locator("#cfgExecMax-target_requests").fill("21")  # 変えたら取り直し
    expect(start_button).to_be_disabled()
    expect(page.locator("#cfgExecReadTargets")).to_be_hidden()
    approve_reads(page)
    expect(page.locator("#cfgExecSummary")).to_contain_text("巡回")
    no_overflow(page, "#setupExecution")
    shot(page, "setup-quick", "#setupExecution")
    assert not target.hits and not scans(serve)

    start(page)
    wait_until(lambda: target.hits)
    page.locator("#phaseCmd-pause").click()
    expect(page.locator("#phaseCommandLog")).to_contain_text("一時停止")
    expect(page.locator("#phaseStatus")).to_contain_text("一時停止（一時停止を適用済み）")
    expect(page.locator("#phaseCommandLog")).to_contain_text("適用済み")
    seen = list(target.hits)
    time.sleep(2)
    assert target.hits == seen
    page.locator("#phaseCmd-resume").click()
    expect(page.locator("#phaseStatus")).to_contain_text("一部完了 — 選んだ深さの範囲を終えました")
    assert target.hits.count("/") == 1
    expect(page.locator("#phaseCmd-pause")).to_be_hidden()
    expect(page.locator("#phaseBudget")).to_contain_text("要求数")


def test_adaptive_stop_here_leaves_reads_unsent_and_survives_reload(serve, browser, target):
    target.delay = 3.0
    page = new_page(browser)
    setup(page, serve, target, "adaptive", extras=("x", "y", "z"))
    approve_reads(page)
    expect(page.locator("#cfgExecReadTargets li")).to_have_count(4)
    scan_id = start(page)
    wait_until(lambda: target.hits)
    page.locator("#phaseCmd-stop_at_safe_boundary").click()
    expect(page.locator("#phaseStatus")).to_contain_text("一部完了 — 境界で停止しました")
    assert len(target.hits) < 4
    shown = page.locator("#phaseStatus").inner_text()
    page.reload()
    expect(page.locator("#phaseStatus")).to_have_text(shown)
    # 履歴からの再開は、区切りがあるときだけ押せる。自動では始めない。
    before = list(target.hits)
    resumable = execution(page, serve, scan_id)["operator"]["resumable"]
    page.goto(f"{serve.base}/app#/history")
    button = page.locator(f"[data-scan-resume='{scan_id}']")
    button.wait_for()
    assert button.is_enabled()  # 一覧は記録を読まない。続けられるかは押した先で分かる。
    button.click()
    if not resumable:
        expect(page.locator("body")).to_contain_text("続きから始められる区切りがありません")
    else:
        page.locator("[data-confirm-action='confirm']").click()  # 再開内容の確認
        expect(page.locator(".setup-resume-banner")).to_contain_text(scan_id)
        time.sleep(1)
        assert target.hits == before and len(scans(serve)) == 1
        page.locator("#cfgExecDepth").select_option("adaptive")
        page.locator("#cfgExecPreview").click()
        expect(page.locator("#cfgExecMax-target_requests")).to_have_value("20")
        page.locator("#cfgExecApprove").check()
        resumed = start(page)
        assert resumed != scan_id
        wait_until(lambda: (execution(page, serve, resumed).get("operator") or {}).get("status") == "partial")
        expect(page.locator("#phaseStatus")).to_contain_text("一部完了")
        assert sorted(target.hits) == ["/", "/x", "/y", "/z"]


# ── 二重押しと応答喪失 ────────────────────────────────────


def test_double_press_and_lost_response_start_one_scan(serve, browser, target):
    target.delay = 1.0
    page = new_page(browser)
    bodies = []

    def lose_first(route):
        bodies.append(json.loads(route.request.post_data))
        if len(bodies) == 1:
            route.fetch()  # サーバーは受け付ける
            route.abort()  # 画面には応答が届かない
        else:
            route.continue_()

    page.route("**/api/v1/scan", lose_first)
    setup(page, serve, target, "quick")
    approve_reads(page)
    page.locator("#setupStartScanBtn").dblclick()
    expect(page.locator("#cfgExecStatus")).to_contain_text("応答を確認できません")
    assert len(bodies) == 1
    start(page)
    assert len(bodies) == 2 and bodies[0]["command_id"] == bodies[1]["command_id"]
    expect(page.locator("#phaseStatus")).to_contain_text("一部完了")
    assert len(scans(serve)) == 1 and target.hits.count("/") == 1
    stored = page.evaluate("() => JSON.stringify([localStorage, sessionStorage, location.href])")
    assert bodies[0]["command_id"] not in stored


# ── 全網羅: 巡回の後の確認 ───────────────────────────────────


def start_full_confirm(page, serve, target):
    setup(page, serve, target, "full", limits=None, boundary=("discover", "confirm"))
    scan_id = start(page)
    expect(page.locator("#phaseConfirm")).to_be_visible()
    return scan_id


def test_full_confirmation_survives_reload_and_approves(serve, browser, target):
    page = new_page(browser)
    scan_id = start_full_confirm(page, serve, target)
    question = page.locator("#phaseConfirmText")
    expect(question).to_contain_text("1 回目")
    expect(question).to_contain_text("ページ")
    expect(page.locator("#phaseRemaining")).to_contain_text("秒")
    for legacy in ("#crawlReviewOverlay", "#interventionBar"):
        expect(page.locator(legacy)).to_be_hidden()
    confirmation = execution(page, serve, scan_id)["operator"]["confirmation"]
    page.reload()
    expect(page.locator("#phaseConfirm")).to_be_visible()  # 再読込は承認ではない
    restored = execution(page, serve, scan_id)["operator"]["confirmation"]
    assert restored["confirmation_id"] == confirmation["confirmation_id"]
    no_overflow(page, "#phaseControlsPanel")
    shot(page, "monitor-confirm", "#phaseControlsPanel")
    page.locator("#phaseCmd-confirm_boundary").click()
    expect(page.locator("#phaseConfirm")).to_be_hidden()
    expect(page.locator("#phaseStatus")).to_contain_text("一部完了")
    shot(page, "monitor-finished", "#phaseControlsPanel")


@pytest.mark.parametrize("after", ["prepare", "discover", "explore", "validate"])
def test_each_full_boundary_waits_with_no_target_requests(serve, browser, target, after):
    page = new_page(browser)
    setup(page, serve, target, "full", limits=(200, 90, 200, 1), boundary=(after, "confirm"))
    scan_id = start(page)
    expect(page.locator("#phaseConfirm")).to_be_visible()
    pending = execution(page, serve, scan_id)["operator"]["confirmation"]
    assert pending["from_phase"] == after
    seen = list(target.hits)
    if after == "prepare":
        assert seen == []
    time.sleep(0.4)
    assert target.hits == seen
    page.locator("#phaseCmd-confirm_boundary").click()
    wait_until(lambda: execution(page, serve, scan_id)["operator"]["status"] in ("partial", "completed"))
    assert execution(page, serve, scan_id)["operator"]["confirmation"] is None


def test_quick_confirmation_pause_then_continue_deeper(serve, browser, target):
    target.delay = 3.0
    page = new_page(browser)
    setup(page, serve, target, "quick", limits=(200, 90, 200, 1), boundary=("prepare", "confirm"))
    expect(page.locator("#cfgExecBoundary-prepare")).to_be_visible()
    approve_reads(page)
    scan_id = start(page)
    expect(page.locator("#phaseConfirm")).to_be_visible()
    assert target.hits == []
    page.locator("#phaseCmd-confirm_boundary").click()
    wait_until(lambda: target.hits)
    page.locator("#phaseCmd-pause").click()
    expect(page.locator("#phaseCmd-continue_with_depth-full")).to_be_visible()
    page.locator("#phaseCmd-continue_with_depth-full").click()
    wait_until(lambda: execution(page, serve, scan_id)["operator"]["depth"] == "full")
    wait_until(lambda: execution(page, serve, scan_id)["operator"]["status"] in ("partial", "completed"))
    view = execution(page, serve, scan_id)["operator"]
    assert view["visits"]["explore"] >= 1 and view["visits"]["validate"] >= 1
    assert view["budget"]["target_requests"]["used"] > 1


def test_full_refusal_sends_no_attack(serve, browser, target):
    page = new_page(browser)
    start_full_confirm(page, serve, target)
    before = list(target.hits)
    page.locator("#phaseCmd-refuse_boundary").click()
    expect(page.locator("#phaseStatus")).to_contain_text("取消 — 中止されました（確認が拒否されました）")
    expect(page.locator("#phaseConfirm")).to_be_hidden()
    assert target.hits == before


def test_expired_confirmation_is_shown_and_not_reapproved(serve, browser, target, monkeypatch):
    monkeypatch.setattr(pc, "DEFAULT_CONFIRMATION_TIMEOUT_SECONDS", 6)
    page = new_page(browser)
    start_full_confirm(page, serve, target)
    before = list(target.hits)
    expect(page.locator("#phaseStatus")).to_contain_text("中止されました（確認の期限が切れた")
    expect(page.locator("#phaseConfirm")).to_be_hidden()
    assert target.hits == before


def test_second_tab_gets_the_refusal_reason(serve, browser, target):
    first = new_page(browser)
    scan_id = start_full_confirm(first, serve, target)
    second = new_page(browser)
    second.goto(f"{serve.base}/app#/monitor?scan={scan_id}")
    expect(second.locator("#phaseConfirm")).to_be_visible()
    second.route("**/execution", lambda route: route.abort())  # 古い表示のまま
    first.locator("#phaseCmd-confirm_boundary").click()
    expect(first.locator("#phaseConfirm")).to_be_hidden()
    with second.expect_response("**/execution/commands") as response:
        second.locator("#phaseCmd-refuse_boundary").click()
    assert response.value.status == 409
    expect(second.locator("#phaseCommandLog")).to_contain_text("拒否:")
    second.unroute("**/execution")
    expect(second.locator("#phaseStatus")).to_contain_text("一部完了")


def test_cancel_asks_first_and_is_not_partial(serve, browser, target):
    page = new_page(browser)
    scan_id = start_full_confirm(page, serve, target)
    page.once("dialog", lambda dialog: dialog.dismiss())
    page.locator("#phaseCmd-cancel").click()
    assert execution(page, serve, scan_id)["operator"]["confirmation"]
    page.once("dialog", lambda dialog: dialog.accept())
    page.locator("#phaseCmd-cancel").click()
    expect(page.locator("#phaseStatus")).to_contain_text("全網羅 / 取消")
    assert execution(page, serve, scan_id)["operator"]["status"] == "canceled"
