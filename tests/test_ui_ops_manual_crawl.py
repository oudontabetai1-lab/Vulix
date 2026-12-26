"""/app の手動巡回・遠隔ブラウザのパネル（loopback のみ。手動巡回の API は route で差し替える）。"""
from __future__ import annotations

import json

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness  # noqa: F401

OUTPUT = "output/flows/manual_crawl.json"
TYPED = "dummy-typed-secret"
TOTP_SECRET = "JBSWY3DPEHPK3PXP"


def _status(**changes) -> dict:
    base = {
        "running": False, "streaming": False, "output_path": OUTPUT, "url_count": 1, "step_count": 0,
        "urls": ["https://user:dummy-pass@app.example.test/"], "stopped_at": 0,
        "stop_reason": "", "stop_reason_message": "",
    }
    return {**base, **changes}


def _mock_api(page, state: dict) -> None:
    """``state["<名前>"]`` は (HTTP status, 本文) または "abort" / "hold"。"""

    def handle(route):
        name = route.request.url.split("?")[0].rsplit("/", 1)[-1]
        state["calls"].append((name, route.request.post_data_json if route.request.method == "POST" else None))
        reply = state[name]
        if reply == "abort":
            route.abort("failed")
        elif reply == "hold":
            state["held"] = route
        else:
            if name == "start" and reply[0] == 200:
                state["status"] = reply  # 実サーバーと同じく、以後の状態取得は実行中を返す
            route.fulfill(status=reply[0], content_type="application/json", body=json.dumps(reply[1]))

    page.route("**/api/v1/manual-crawl/*", handle)


def _open_panel(harness: UIHarness, page) -> None:
    page.goto(f"{harness.server_url}/app#/setup?focus=manual-crawl", wait_until="domcontentloaded")
    page.wait_for_function("() => document.activeElement?.id === 'manualCrawlStartUrl'")


def _text(page, selector: str) -> str:
    return page.locator(selector).inner_text()


def _calls(state: dict, name: str) -> list:
    return [body for called, body in state["calls"] if called == name]


def _wait_text(page, selector: str, expected: str) -> None:
    try:
        page.wait_for_function(
            "([sel, text]) => document.querySelector(sel)?.textContent.includes(text)",
            arg=[selector, expected], timeout=10_000,
        )
    except Exception as exc:
        raise AssertionError(f"{selector}: {page.locator(selector).text_content()!r} に {expected!r} が無い") from exc


def test_manual_crawl_panel_start_stop_import_and_errors(ui_harness: UIHarness):
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[768])
    state = {"calls": [], "status": (200, {"running": False})}
    try:
        _mock_api(page, state)
        _open_panel(ui_harness, page)
        assert page.locator("#setupTab-crawl").get_attribute("aria-selected") == "true"
        cfg_file = page.locator("#cfgManualCrawlFile")
        initial = cfg_file.input_value()
        page.locator("#manualCrawlStartUrl").fill("https://app.example.test/login")

        # 失敗は理由を alert に出し、ボタンを戻す
        for reply, expected in (
            ((400, {"error": "保存先が不正です"}), "保存先が不正です"),
            ((403, {"error": "scope out"}), "403"),
            ((401, {"error": "unauthorized"}), "401"),
            ("abort", "通信できません"),
        ):
            state["start"] = reply
            page.locator("#manualCrawlStartBtn").click()
            _wait_text(page, "#manualCrawlError", expected)
            page.wait_for_function("() => !document.getElementById('manualCrawlStartBtn').disabled")

        # 409 は理由と今の状態の両方を出す
        state["start"] = (409, {"error": "manual crawl is already running",
                                "status": _status(running=True, url_count=7)})
        page.locator("#manualCrawlStartBtn").click()
        _wait_text(page, "#manualCrawlStatus", "7 URL")
        assert "409" in _text(page, "#manualCrawlError")
        assert page.locator("#manualCrawlStartBtn").is_disabled()
        assert cfg_file.input_value() == initial  # 記録中のファイルはまだ使わせない

        # 停止して保存 → パスが手動巡回ファイル欄へ入る。資格情報は伏せる
        state["stop"] = (200, _status(url_count=3, stopped_at=100, saved=True))
        page.locator("#manualCrawlStopBtn").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み: 3 URL")
        assert cfg_file.input_value() == OUTPUT
        assert "dummy-pass" not in _text(page, "#manualCrawlUrls")
        assert page.locator("#manualCrawlError").is_hidden()

        # 二度押しても開始は 1 回
        before = len(_calls(state, "start"))
        state["start"] = (200, _status(running=True))
        page.locator("#manualCrawlStartBtn").evaluate("el => { el.click(); el.click(); }")
        _wait_text(page, "#manualCrawlStatus", "記録中")
        assert len(_calls(state, "start")) == before + 1
        assert _calls(state, "start")[-1]["headless"] is False
        assert "stream" not in _calls(state, "start")[-1]

        # 利用者が直した値は、画面を開き直しても戻さない。状態はサーバーから取り直す
        state["status"] = (200, _status(url_count=3, stopped_at=100, saved=True))
        page.locator("[data-route='portal']").click()
        page.locator("[data-route='setup']").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み: 3 URL")
        cfg_file.evaluate("el => { el.value = 'output/flows/mine.json'; }")
        state["status"] = (200, _status(url_count=4, stopped_at=100, saved=True))
        page.locator("#manualCrawlRefreshBtn").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み: 4 URL")
        assert cfg_file.input_value() == "output/flows/mine.json"

        # 自動停止の理由は、次に開いた画面で分かる
        state["status"] = (200, _status(stopped_at=200, stop_reason="idle_timeout",
                                        stop_reason_message="最後の操作から15分経過したため停止しました。"))
        page.locator("#manualCrawlRefreshBtn").click()
        _wait_text(page, "#manualCrawlStatus", "15分経過")

        # URL 一覧の取り込み
        state["import"] = (200, _status(imported=True, url_count=2, output_path="output/flows/imported.json"))
        page.locator("#manualCrawlImportUrls").fill("https://app.example.test/a\nhttps://app.example.test/b")
        page.locator("#manualCrawlImportBtn").click()
        _wait_text(page, "#manualCrawlStatus", "URL取り込み完了: 2 URL")
        assert cfg_file.input_value() == "output/flows/imported.json"
        state["import"] = (403, {"error": "scope out"})
        page.locator("#manualCrawlImportBtn").click()
        _wait_text(page, "#manualCrawlError", "403")

        # 画面を離れた後の応答では書き換えない
        state["start"] = "hold"
        page.locator("#manualCrawlStartBtn").click()
        page.wait_for_function("() => document.getElementById('manualCrawlStartBtn').disabled")
        page.locator("[data-route='portal']").click()
        page.wait_for_function("() => document.getElementById('setupSurface').hidden")
        state["held"].fulfill(status=200, content_type="application/json",
                              body=json.dumps(_status(running=True, url_count=99)))
        page.wait_for_function("() => !document.getElementById('manualCrawlStartBtn').disabled")
        assert "99 URL" not in page.locator("#manualCrawlStatus").text_content()

        page.locator("[data-route='setup']").click()
        page.locator("#manualCrawlPanel").wait_for(state="visible")
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)

        # Monitor の「手動巡回を追加」から直接このパネルへ着く
        page.locator("[data-route='monitor']").click()
        page.wait_for_function(
            "() => document.getElementById('monitorModule')?.shadowRoot"
            "?.querySelector('[onclick=\"openManualCrawlAfterScan()\"]')"
        )
        page.evaluate(
            "() => document.getElementById('monitorModule').shadowRoot"
            ".querySelector('[onclick=\"openManualCrawlAfterScan()\"]').click()"
        )
        page.wait_for_function("() => location.hash === '#/setup?focus=manual-crawl'")
        page.wait_for_function("() => document.activeElement?.id === 'manualCrawlStartUrl'")
    finally:
        page.close()


def test_remote_browser_input_frames_and_cleanup(ui_harness: UIHarness):
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    running = _status(running=True, streaming=True)
    state = {
        "calls": [], "status": (200, {"running": False}), "start": (200, running),
        "stop": (200, _status(streaming=True, stopped_at=100)),
        "mfa-selector": (200, {"selector": "#otp", "filled": True, "digits": 6}),
        "fill-totp": (200, {"ok": True, "filled": True, "digits": 6}),
    }
    sent: list[dict] = []

    def watch(socket):
        def on_sent(payload):
            message = json.loads(payload)
            if message.get("action") == "manual_crawl_input":
                sent.append(message["event"])

        socket.on("framesent", on_sent)

    def wait_sent(count: int) -> dict:
        for _ in range(200):
            if len(sent) >= count:
                return sent[count - 1]
            page.wait_for_timeout(20)
        raise AssertionError(f"expected {count} inputs, got {sent}")

    def push_frame() -> None:
        frame = next(f for f in page.frames if f.url.endswith("/monitor"))
        frame.evaluate(
            "() => { const c = document.createElement('canvas'); c.width = 1280; c.height = 800;"
            " window._eventStream.processEvent({type: 'manual_crawl_frame',"
            " data: {data: c.toDataURL('image/jpeg').split(',')[1]}}); }"
        )

    has_image = "() => document.getElementById('manualCrawlRemoteScreen').hasAttribute('src')"
    screen = page.locator("#manualCrawlRemoteScreen")
    try:
        page.on("websocket", watch)
        _mock_api(page, state)
        _open_panel(ui_harness, page)
        page.locator("#manualCrawlStartUrl").fill("https://app.example.test/login")
        page.evaluate(
            "secret => { document.getElementById('cfgMfaType').value = 'totp';"
            " document.getElementById('cfgMfaTotpSecret').value = secret; }",
            TOTP_SECRET,
        )
        page.locator("#manualCrawlRemoteBtn").click()
        # 画像がまだ無いので、今の画面の送り直しを頼む
        assert wait_sent(1) == {"type": "refresh"}
        start = _calls(state, "start")[-1]
        assert (start["stream"], start["totp_secret"], start["totp_digits"]) == (True, TOTP_SECRET, "6")

        push_frame()
        page.wait_for_function(has_image)
        page.wait_for_function("() => document.getElementById('manualCrawlRemoteScreen').naturalWidth === 1280")
        sent.clear()

        # 縮小表示でも、表示上の 25% / 50% はそのまま 25% / 50%
        screen.scroll_into_view_if_needed()
        box = screen.bounding_box()
        assert box["width"] < 1280
        page.mouse.click(box["x"] + box["width"] * 0.25, box["y"] + box["height"] * 0.5)
        click = wait_sent(1)
        assert click["type"] == "click"
        assert abs(click["nx"] - 0.25) < 0.01 and abs(click["ny"] - 0.5) < 0.01

        # キー・文字・スクロール。Esc と Tab は送らずに抜ける
        page.keyboard.press("a")
        assert wait_sent(2) == {"type": "text", "text": "a"}
        page.keyboard.press("Enter")
        assert wait_sent(3) == {"type": "key", "key": "Enter"}
        page.mouse.wheel(0, 120)
        assert wait_sent(4)["type"] == "scroll"
        page.keyboard.press("Escape")
        assert page.evaluate("() => document.activeElement.id") == "manualCrawlRemoteExitKbdBtn"
        screen.focus()
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.activeElement.id") != "manualCrawlRemoteScreen"
        assert len(sent) == 4

        page.locator("#manualCrawlTextInput").fill(TYPED)
        page.keyboard.press("Enter")
        assert wait_sent(5) == {"type": "text", "text": TYPED}
        assert page.locator("#manualCrawlTextInput").input_value() == ""
        page.locator("#manualCrawlNavUrl").fill("https://app.example.test/account")
        page.locator("#manualCrawlNavBtn").click()
        assert wait_sent(6) == {"type": "navigate", "url": "https://app.example.test/account"}

        # OTP 欄の指定はクリックではなく API へ。コードと秘密は画面に出ない
        page.locator("#manualCrawlArmMfaBtn").click()
        assert page.locator("#manualCrawlArmMfaBtn").get_attribute("aria-pressed") == "true"
        screen.click(position={"x": 10, "y": 10})
        _wait_text(page, "#manualCrawlRemoteHint", "6桁")
        assert page.locator("#cfgMfaSelector").input_value() == "#otp"
        assert set(_calls(state, "mfa-selector")[-1]) == {"nx", "ny"}
        assert "記録中" in _text(page, "#manualCrawlStatus")  # 取得中の表示が残らない
        page.locator("#manualCrawlFillTotpBtn").click()
        page.wait_for_function("() => !document.getElementById('manualCrawlFillTotpBtn').disabled")
        assert _calls(state, "fill-totp")[-1] == {"selector": "#otp"}
        assert len(sent) == 6

        stored = page.evaluate("() => JSON.stringify([{...localStorage}, {...sessionStorage}])")
        panel = page.locator("#manualCrawlPanel").text_content()
        for secret in (TYPED, TOTP_SECRET):
            assert secret not in stored and secret not in panel

        # 画面を離れると画像が消え、届いた画像も描かない
        page.locator("[data-route='portal']").click()
        page.wait_for_function("() => document.getElementById('setupSurface').hidden")
        push_frame()
        assert page.evaluate(has_image) is False
        page.locator("[data-route='setup']").click()
        page.locator("#manualCrawlRemoteScreen").wait_for(state="visible")
        push_frame()
        page.wait_for_function(has_image)

        # 停止後に遅れて届いた画像で画面が戻らない
        page.locator("#manualCrawlStopBtn").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み")
        push_frame()
        assert page.evaluate(has_image) is False
        assert page.locator("#manualCrawlRemoteWrap").is_hidden()

        # 座標変換の端（余白つき表示と範囲外）
        assert page.evaluate(
            "() => { const f = VulixManualCrawlPanel.computeNormalizedPoint;"
            " const r = {left: 0, top: 0, width: 200, height: 200};"
            " return [f(100, 100, r, 200, 100, 'contain'), f(100, 25, r, 200, 100, 'contain'),"
            "         f(201, 100, r, 200, 200, 'fill')]; }"
        ) == [{"nx": 0.5, "ny": 0.5}, None, None]
        ui_harness.assert_no_errors(page)
    finally:
        page.close()


def _monitor_frame(page):
    # 親の URL（/app#/monitor）も "/monitor" で終わるので、子フレームに限る。
    return next(f for f in page.frames if f.parent_frame and f.url.endswith("/monitor"))


def _push(target, event_type: str, data: dict | None = None) -> None:
    """旧画面の受信口へ直接入れる。画像は ``data`` を省くとその場で作る。"""
    target.evaluate(
        "([type, data]) => { const c = document.createElement('canvas'); c.width = 64; c.height = 40;"
        " window._eventStream.processEvent({type,"
        " data: data || {data: c.toDataURL('image/jpeg').split(',')[1]}}); }",
        [event_type, data],
    )


def _wait_connected(target) -> None:
    # 非表示の iframe は描画の更新が止まるので、間隔で確かめる。
    target.wait_for_function("() => window._eventStream?.ws?.readyState === 1", polling=50)


def _wait_status_reads(page, state: dict, more_than: int) -> None:
    for _ in range(500):
        if len(_calls(state, "status")) > more_than:
            return
        page.wait_for_timeout(20)
    raise AssertionError(f"状態の取り直しが来ない: {state['calls']}")


def _drop_connection(target) -> None:
    _wait_connected(target)
    target.evaluate("() => window._eventStream.ws.close()")


def test_panel_uses_only_saved_records_seen_here_and_recovers_after_disconnect(ui_harness: UIHarness):
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    running = _status(running=True, streaming=True)
    previous = _status(url_count=5, stopped_at=50, saved=True, output_path="output/flows/previous.json")
    state = {"calls": [], "status": (200, previous), "start": (200, running)}
    has_image = "() => document.getElementById('manualCrawlRemoteScreen').hasAttribute('src')"
    no_image = "() => !document.getElementById('manualCrawlRemoteScreen').hasAttribute('src')"
    try:
        _mock_api(page, state)
        _open_panel(ui_harness, page)
        cfg_file = page.locator("#cfgManualCrawlFile")
        # 以前の記録は表示に留める
        _wait_text(page, "#manualCrawlStatus", "previous.json")
        assert cfg_file.input_value() != previous["output_path"]

        # 追い越された状態取得は、開始後の表示を戻さない
        state["status"] = "hold"
        page.locator("[data-route='portal']").click()
        page.locator("[data-route='setup']").click()
        for _ in range(200):
            if "held" in state:
                break
            page.wait_for_timeout(20)
        page.locator("#manualCrawlStartUrl").fill("https://app.example.test/login")
        page.locator("#manualCrawlRemoteBtn").click()
        _wait_text(page, "#manualCrawlStatus", "記録中")
        state["held"].fulfill(status=200, content_type="application/json", body=json.dumps(previous))
        page.wait_for_timeout(200)
        assert "記録中" in _text(page, "#manualCrawlStatus")
        assert page.locator("#manualCrawlStopBtn").is_enabled()

        # 切断で画像を消し、復帰で状態を取り直す
        frame = _monitor_frame(page)
        _wait_connected(frame)
        _push(frame, "manual_crawl_frame")
        page.wait_for_function(has_image)
        reads = len(_calls(state, "status"))
        _drop_connection(frame)
        page.wait_for_function(no_image)
        # 復帰後の取り直しを先に受け切る（残ると、後の確認を代わりに満たしてしまう）。
        _wait_status_reads(page, state, reads)

        state["status"] = (200, _status(streaming=True, stopped_at=200, saved=True,
                                        stop_reason_message="最後の操作から15分経過したため停止しました。"))
        _drop_connection(frame)
        _wait_text(page, "#manualCrawlStatus", "15分経過")
        assert page.locator("#manualCrawlStopBtn").is_disabled()
        assert cfg_file.input_value() == OUTPUT  # この画面で実行中を見た記録

        # 手動停止の保存失敗: 停止済みと表示し、欄は変えない
        state["status"] = (200, running)
        page.locator("#manualCrawlRemoteBtn").click()
        _wait_text(page, "#manualCrawlStatus", "記録中")
        cfg_file.evaluate("el => { el.value = 'output/flows/mine.json'; }")
        state["stop"] = (500, {"error": "disk full"})
        state["status"] = (200, _status(streaming=True, stopped_at=300, save_failed=True))
        page.locator("#manualCrawlStopBtn").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み・保存失敗")
        assert "disk full" in _text(page, "#manualCrawlError")
        assert page.locator("#manualCrawlStopBtn").is_disabled()
        assert page.evaluate(has_image) is False
        assert cfg_file.input_value() == "output/flows/mine.json"

        # 開始の応答前に離れて戻り、開始が失敗したら「記録中」を残さない
        state.pop("held")
        state["status"] = (200, {"running": False})
        state["start"] = "hold"
        page.locator("#manualCrawlRemoteBtn").click()
        for _ in range(200):
            if "held" in state:
                break
            page.wait_for_timeout(20)
        page.locator("[data-route='portal']").click()
        state["status"] = (200, running)
        page.locator("[data-route='setup']").click()
        _wait_text(page, "#manualCrawlStatus", "記録中")
        page.wait_for_timeout(500)  # 画面を開いたときの取り直しをすべて受け切る
        state["status"] = (200, {"running": False})
        state["held"].fulfill(status=500, content_type="application/json", body=json.dumps({"error": "boom"}))
        _wait_text(page, "#manualCrawlStatus", "未実行")

        # 開始失敗の応答より後に届いた状態で、「停止済み」に変えない
        state["start"] = (500, {"error": "boom"})
        page.locator("#manualCrawlRemoteBtn").click()
        _wait_text(page, "#manualCrawlStatus", "開始失敗")
        frame = _monitor_frame(page)
        _wait_connected(frame)
        _push(frame, "manual_crawl_status", _status(start_failed=True, url_count=99, urls=["https://app.example.test/late"]))
        _wait_text(page, "#manualCrawlUrls", "/late")
        assert "開始失敗" in _text(page, "#manualCrawlStatus")
    finally:
        page.close()


def test_legacy_screen_clears_the_remote_image_and_stays_blank_while_unseen(ui_harness: UIHarness):
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    running = _status(running=True, streaming=True)
    state = {"calls": [], "status": (200, running)}
    has_image = "() => document.getElementById('remoteScreen').hasAttribute('src')"
    no_image = "() => !document.getElementById('remoteScreen').hasAttribute('src')"
    sent: list[str] = []
    try:
        page.on("websocket", lambda socket: socket.on("framesent", lambda payload: sent.append(payload)))
        page.on("dialog", lambda dialog: dialog.accept())
        _mock_api(page, state)
        page.goto(f"{ui_harness.server_url}/monitor", wait_until="domcontentloaded")
        _wait_connected(page)
        initial = page.evaluate("() => document.getElementById('cfgManualCrawlFile').value")

        def show() -> None:
            _push(page, "manual_crawl_status", running)
            _push(page, "manual_crawl_frame")
            page.wait_for_function(has_image)

        show()
        _push(page, "manual_crawl_status", _status(stopped_at=10))
        assert page.evaluate(has_image) is False
        _push(page, "manual_crawl_status", _status(start_failed=True))
        assert page.evaluate("() => document.getElementById('manualCrawlStatus').value") == "開始失敗"

        show()
        sent.clear()
        _drop_connection(page)
        page.wait_for_function(no_image)
        # 静止した画面は次の画像が来ないので、復帰したら今の画面を頼む
        for _ in range(500):
            if any('"refresh"' in message for message in sent):
                break
            page.wait_for_timeout(20)
        assert any('"refresh"' in message for message in sent), sent

        # 停止の失敗でも、実際の状態（停止済み）を取り直す
        state["stop"] = (500, {"error": "disk full"})
        state["status"] = (200, _status(stopped_at=15, save_failed=True))
        page.evaluate("() => stopManualCrawl()")
        page.wait_for_function("() => document.getElementById('manualCrawlStatus').value.includes('保存に失敗')")
        state["status"] = (200, running)
        show()

        state["status"] = (200, _status(stopped_at=20, save_failed=True))
        _drop_connection(page)
        page.wait_for_function("() => document.getElementById('manualCrawlStatus').value.includes('保存に失敗')")
        assert page.evaluate("() => document.getElementById('cfgManualCrawlFile').value") == initial

        # /app で旧画面が見えない間（非表示の Setup、1px の受信専用 Monitor）は描かない
        state["status"] = (200, {"running": False})
        page.goto(f"{ui_harness.server_url}/app#/monitor", wait_until="domcontentloaded")
        page.wait_for_function(
            "() => document.getElementById('monitorFrame')?.classList.contains('transport-owner')"
        )
        for route in ("monitor", "setup", "portal"):
            page.locator(f"[data-route='{route}']").click()
            frame = _monitor_frame(page)
            _wait_connected(frame)
            _push(frame, "manual_crawl_frame")
            assert frame.evaluate(has_image) is False, route
    finally:
        page.close()


def test_uploaded_file_and_crawl_result_both_reach_the_manual_crawl_field(ui_harness: UIHarness):
    """アップロードと手動巡回の保存は同じ欄を書く。後から行った方が検査の設定に入る。"""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    uploaded = "output/uploads/u1_seed.json"
    state = {
        "calls": [], "status": (200, {"running": False}),
        "start": (200, _status(running=True)), "stop": (200, _status(stopped_at=100, saved=True)),
    }

    def payload_path() -> str:
        return page.evaluate(
            "() => window.VulixSetupModule.buildScanPayload('normal', { document }).manual_crawl_file"
        )

    def upload() -> None:
        page.locator("#up_manual_crawl_file").set_input_files(
            {"name": "seed.json", "mimeType": "application/json", "buffer": b"{}"}
        )
        page.wait_for_function(
            "path => document.getElementById('cfgManualCrawlFile').value === path", arg=uploaded,
        )

    try:
        _mock_api(page, state)
        page.route("**/api/v1/upload", lambda route: route.fulfill(
            status=200, content_type="application/json",
            body=json.dumps({"path": uploaded, "name": "seed.json", "size": 2}),
        ))
        _open_panel(ui_harness, page)
        upload()
        assert payload_path() == uploaded

        page.locator("#manualCrawlStartUrl").fill("https://app.example.test/login")
        page.locator("#manualCrawlStartBtn").click()
        _wait_text(page, "#manualCrawlStatus", "記録中")
        page.locator("#manualCrawlStopBtn").click()
        _wait_text(page, "#manualCrawlStatus", "停止済み")
        assert payload_path() == OUTPUT

        upload()
        assert payload_path() == uploaded
    finally:
        page.close()
