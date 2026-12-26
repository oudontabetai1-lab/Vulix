"""flow recorder のカスタム操作要素 click 記録と、再生側 actionability skip を実 Chromium で検証する（vault）。

Playwright Chromium が使えない環境では skip する（既存 E2E の skip 判定に倣う）。
"""
from __future__ import annotations

import unittest

from wscan.flow_recorder import _build_recorder_script, _make_navigate_step
from wscan.flow_runner import FlowRunner, FlowStep, ScanFlow


class MakeNavigateStepTests(unittest.TestCase):
    """click 起因遷移の via_click 相関（純粋関数・Chromium 不要）。"""

    def test_marks_via_click_when_prev_is_click(self):
        steps = [{"action": "click", "selector": "#go"}]
        self.assertTrue(_make_navigate_step(steps, "http://x/p2", 0.5).get("via_click"))

    def test_no_via_click_when_click_is_stale_or_age_unknown(self):
        """AJAX のみの click 後、時間窓外の遷移（アドレスバー等）は via_click にしない。"""
        steps = [{"action": "click", "selector": "#go"}]
        self.assertNotIn("via_click", _make_navigate_step(steps, "http://x/p2", 60.0))
        self.assertNotIn("via_click", _make_navigate_step(steps, "http://x/p2"))

    def test_click_was_dispatched_distinguishes_navigation_timeout(self):
        from wscan.flow_runner import _click_was_dispatched
        nav = Exception("Timeout 5000ms exceeded.\n  - click action done\n  - waiting for scheduled navigations to finish")
        act = Exception("Timeout 5000ms exceeded.\n  - waiting for locator\n  - element is not visible")
        self.assertTrue(_click_was_dispatched(nav))
        self.assertFalse(_click_was_dispatched(act))

    def test_no_via_click_when_prev_is_navigate_or_empty(self):
        self.assertNotIn("via_click", _make_navigate_step([], "http://x/p1"))
        prev = [{"action": "navigate", "url": "http://x/p1"}]
        self.assertNotIn("via_click", _make_navigate_step(prev, "http://x/p2", 0.1))

    def test_flowstep_roundtrips_pos_and_via_click(self):
        d = {"action": "click", "selector": "#c", "x": 12.5, "y": 7.0}
        s = FlowStep.from_dict(d)
        self.assertEqual((s.pos_x, s.pos_y), (12.5, 7.0))
        self.assertEqual(s.to_dict()["x"], 12.5)
        nav = FlowStep.from_dict({"action": "navigate", "url": "http://x", "via_click": True})
        self.assertTrue(nav.via_click)
        self.assertTrue(nav.to_dict()["via_click"])


def _chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            browser.close()
        return True
    except Exception:
        return False


# 記録テスト用 HTML: カスタム操作要素と、記録してはいけない装飾 span を混在させる。
_RECORD_HTML = (
    "data:text/html,"
    "<!doctype html><html><body>"
    "<div id='addcart' role='button'><span id='addcart-child'>Add to cart</span></div>"
    "<input id='btn' type='button' value='Btn'>"
    "<label id='lbl' for='chk'>Agree</label>"
    "<input id='chk' type='checkbox' style='display:none'>"
    "<label id='standalone'>Standalone action</label>"
    "<label id='upload-label' for='upload'>Upload</label>"
    "<input id='upload' type='file'>"
    "<div id='onc' onclick='void 0'>onclick div</div>"
    "<div id='plain'>plain child</div>"
    "<span id='deco'>decoration</span>"
    "</body></html>"
)


class _PageBrowser:
    """FlowRunner が必要とする最小の browser（page + navigate）だけを備えるラッパー。"""

    def __init__(self, page):
        self.page = page

    async def navigate(self, url: str) -> bool:
        await self.page.goto(url)
        return True


@unittest.skipUnless(
    _chromium_available(),
    "Playwright Chromium browser is not installed (run: playwright install chromium)",
)
class FlowRecorderCustomClickTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from playwright.async_api import async_playwright

        self._pw = await async_playwright().start()
        self._browser = await self._pw.chromium.launch(headless=True)
        self._context = await self._browser.new_context()

    async def asyncTearDown(self):
        await self._context.close()
        await self._browser.close()
        await self._pw.stop()

    async def test_records_custom_operation_elements(self):
        """role=button / input[type=button] / label / [onclick] は記録され、装飾 span は拾わない。"""
        steps: list[dict] = []
        page = await self._context.new_page()
        await page.expose_function("F", lambda selector, value: steps.append(
            {"action": "fill", "selector": selector, "value": value}))
        await page.expose_function("C", lambda selector, x=None, y=None: steps.append(
            {"action": "click", "selector": selector,
             **({"x": x, "y": y} if x is not None and y is not None else {})}))
        await page.expose_function("S", lambda selector: steps.append(
            {"action": "submit", "selector": selector}))
        notices: list[str] = []
        await page.expose_function("N", lambda message: notices.append(message))
        await page.add_init_script(_build_recorder_script("F", "C", "S", "N"))
        await page.goto(_RECORD_HTML)

        # BODY の inline handler は descendant click の closest 候補になるが、root は記録不能。
        await page.evaluate("() => document.body.setAttribute('onclick', 'void 0')")
        for sel in ("#addcart-child", "#btn", "#lbl", "#standalone", "#upload-label", "#onc", "#plain", "#deco"):
            await page.click(sel)
        await page.wait_for_timeout(150)  # expose_function IPC の到達待ち

        clicked = {s["selector"] for s in steps if s["action"] == "click"}
        self.assertIn("#addcart-child", clicked)
        self.assertNotIn("#addcart", clicked)
        self.assertIn("#btn", clicked)
        self.assertIn("#standalone", clicked)
        self.assertIn("#onc", clicked)
        # 関連 checkbox は change handler が状態を記録するため label click を重ねない。
        self.assertNotIn("#lbl", clicked)
        self.assertTrue(any(s.get("selector") == "#chk" for s in steps))
        # file label は replay 不能な chooser を開く step にせず通知する。
        self.assertNotIn("#upload-label", clicked)
        self.assertTrue(any("file input" in message for message in notices))
        # body[onclick] へ解決されても空 selector/root click は保存しない。
        self.assertNotIn("", clicked)
        # 装飾 span は操作要素セレクタに一致せず記録されない。
        self.assertNotIn("#deco", clicked)
        await page.close()

    async def _recording_page(self, html: str):
        steps: list[dict] = []
        notices: list[str] = []
        page = await self._context.new_page()
        await page.expose_function("F", lambda selector, value: steps.append(
            {"action": "fill", "selector": selector, "value": value}))
        await page.expose_function("C", lambda selector, x=None, y=None: steps.append(
            {"action": "click", "selector": selector,
             **({"x": x, "y": y} if x is not None and y is not None else {})}))
        await page.expose_function("S", lambda selector: steps.append(
            {"action": "submit", "selector": selector}))
        await page.expose_function("N", lambda message: notices.append(message))
        await page.add_init_script(_build_recorder_script("F", "C", "S", "N"))
        await page.goto(html)
        return page, steps, notices

    async def test_direct_checkbox_radio_file_and_image_are_not_click_steps(self):
        """直接一致する checkbox/radio/file/image input は click step を残さない。"""
        page, steps, notices = await self._recording_page(
            "data:text/html,<!doctype html><html><body><form onsubmit='return false'>"
            "<input id='chk' type='checkbox' tabindex='0' onclick='void 0'>"
            "<input id='rad' type='radio' name='r' tabindex='0' onclick='void 0'>"
            "<input id='file' type='file' tabindex='0' onclick='event.preventDefault()'>"
            "<input id='img' type='image' alt='go' tabindex='0'>"
            "</form></body></html>"
        )
        for sel in ("#chk", "#rad", "#file", "#img"):
            await page.click(sel)
        await page.wait_for_timeout(150)

        clicks = [s["selector"] for s in steps if s["action"] == "click"]
        self.assertEqual(clicks.count("#chk"), 1)
        self.assertEqual(clicks.count("#rad"), 1)
        self.assertNotIn("#file", clicks)
        self.assertNotIn("#img", clicks)
        self.assertTrue(any("file input" in message and "#file" in message for message in notices))
        self.assertTrue(any("image input" in message and "#img" in message for message in notices))
        await page.close()

    async def test_request_submit_from_click_records_only_click(self):
        """click handler 内の submitter なし requestSubmit は click と二重記録しない。"""
        page, steps, _notices = await self._recording_page(
            "data:text/html,<!doctype html><html><body>"
            "<form id='f' onsubmit='event.preventDefault()'>"
            "<input id='btn' type='button' value='Save' onclick='this.form.requestSubmit()'>"
            "<div id='role' role='button' onclick=\"document.getElementById('f').requestSubmit()\">Role</div>"
            "</form></body></html>"
        )
        await page.click("#btn")
        await page.click("#role")
        await page.wait_for_timeout(150)

        self.assertEqual([s["action"] for s in steps], ["click", "click"])
        self.assertEqual([s["selector"] for s in steps], ["#btn", "#role"])
        await page.press("body", "Enter")
        await page.evaluate("() => document.getElementById('f').requestSubmit()")
        await page.wait_for_timeout(150)
        self.assertEqual(steps[-1]["action"], "submit")
        await page.close()

    async def test_replay_preserves_delegated_child_target(self):
        """委譲ハンドラの子要素 click は子を再生し、祖先 handler の event.target を保つ。"""
        page, steps, _notices = await self._recording_page(
            "data:text/html,<!doctype html><html><body>"
            "<div id='menu' onclick=\"document.title=event.target.id\">"
            "<span id='first'>First</span><span id='second' style='margin-left:120px'>Second</span>"
            "</div></body></html>"
        )
        await page.click("#second")
        await page.wait_for_timeout(150)
        self.assertEqual(len(steps), 1)
        self.assertEqual(steps[0]["action"], "click")
        self.assertEqual(steps[0]["selector"], "#second")
        await page.close()

        replay_page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(replay_page))
        flow = ScanFlow.from_dict({
            "name": "delegated-child",
            "steps": [
                {"action": "navigate", "url": (
                    "data:text/html,<!doctype html><html><body>"
                    "<div id='menu' onclick=\"document.title=event.target.id\">"
                    "<span id='first'>First</span><span id='second' style='margin-left:120px'>Second</span>"
                    "</div></body></html>"
                )},
                steps[0],
            ],
        })
        self.assertTrue(await runner.run(flow))
        self.assertEqual(await replay_page.title(), "second")
        await replay_page.close()

    async def test_replay_clicks_custom_element(self):
        """記録した click ステップを FlowRunner が再生し、要素の onclick が実行される。"""
        page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(page))
        html = (
            "data:text/html,"
            "<!doctype html><html><body>"
            "<div id='addcart' role='button' onclick=\"document.title='CLICKED'\">Add</div>"
            "</body></html>"
        )
        flow = ScanFlow.from_dict({
            "name": "custom-click",
            "steps": [
                {"action": "navigate", "url": html},
                {"action": "click", "selector": "#addcart"},
            ],
        })
        ok = await runner.run(flow)
        self.assertTrue(ok)
        self.assertEqual(await page.title(), "CLICKED")
        await page.close()

    async def test_fill_accepts_a_bare_field_name_from_the_screen(self):
        """画面は対象を selector と field の両方に入れる。欄名だけでも入力し、無い欄は失敗にする。"""
        # 同じ名前の meta・囲みの div・要素名（title）は入力欄ではないので、値を入れた扱いにしない。
        html = ("data:text/html,<!doctype html><html><head><title>t</title><meta name='note'></head><body>"
                "<div id='username'><input name='username'></div><input id='mail'><input name='title'>"
                "<textarea name='note'></textarea><div id='wrapper'></div><x-field name='custom'></x-field>"
                "<x-box id='plain'></x-box><script>customElements.define('x-field', class extends HTMLElement {"
                "get value() { return this.v || ''; } set value(v) { this.v = v; }})</script></body></html>")
        for target, ok in (("username", True), ("mail", True), ("#mail", True), ("title", True),
                           ("note", True), ("custom", True), ("wrapper", False), ("plain", False),
                           ("missing", False), ('mis"sing', False)):
            # 旧画面のシナリオ編集は selector を持たず field だけを書く。
            for selector in {target, "" if target != "#mail" else target}:
                page = await self._context.new_page()
                flow = ScanFlow.from_dict({"name": "bare", "steps": [
                    {"action": "navigate", "url": html},
                    {"action": "fill", "selector": selector, "field": target, "value": "alice"},
                ]})
                self.assertEqual(await FlowRunner(_PageBrowser(page)).run(flow), ok, target)
                values = await page.evaluate("[...document.querySelectorAll('input,textarea,x-field')].map(e => e.value).join('')")
                self.assertEqual(values, "alice" if ok else "", target)
                await page.close()

    async def test_fill_never_prints_a_value_typed_into_a_custom_element(self):
        """独自要素は中のパスワード欄を外から判定できないので、値を伏せる。"""
        from unittest.mock import patch
        page = await self._context.new_page()
        html = ("data:text/html,<!doctype html><html><body><x-field name='pw'></x-field><script>"
                "customElements.define('x-field', class extends HTMLElement {"
                "get value() { return this.v || ''; } set value(v) { this.v = v; }})</script></body></html>")
        flow = ScanFlow.from_dict({"name": "custom", "steps": [
            {"action": "navigate", "url": html},
            {"action": "fill", "field": "pw", "value": "dummy-value-123"},
        ]})
        with patch("wscan.flow_runner.console") as console:
            self.assertTrue(await FlowRunner(_PageBrowser(page)).run(flow))
        printed = str(console.print.call_args_list)
        self.assertIn("***", printed)
        self.assertNotIn("dummy-value-123", printed)
        await page.close()

    async def test_replay_skips_unclickable_step(self):
        """actionability を通らない click は skip され flow 全体は落ちない（後続も継続）。"""
        page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(page))
        # overlay がポインタイベントを奪い、#target の click は timeout する。
        html = (
            "data:text/html,"
            "<!doctype html><html><body>"
            "<div id='target' role='button' onclick=\"window.__clicked=true\">T</div>"
            "<div id='overlay' style='position:fixed;top:0;left:0;right:0;bottom:0;z-index:9999'></div>"
            "</body></html>"
        )
        flow = ScanFlow.from_dict({
            "name": "unclickable",
            "steps": [
                {"action": "navigate", "url": html},
                {"action": "click", "selector": "#target", "timeout": 1.0},
                {"action": "wait", "timeout": 0.05},
            ],
        })
        ok = await runner.run(flow)
        # click 不能でも skip-notify で flow は成功（後続 wait も実行される）。
        self.assertTrue(ok)
        clicked = await page.evaluate("() => !!window.__clicked")
        self.assertFalse(clicked)
        await page.close()

    async def test_replay_rejects_invalid_selector(self):
        """actionability timeout 以外（selector 構文不正）は flow を失敗させる。"""
        page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(page))
        flow = ScanFlow.from_dict({
            "name": "invalid-selector",
            "steps": [
                {"action": "navigate", "url": "data:text/html,<button>ok</button>"},
                {"action": "click", "selector": "[", "timeout": 1.0},
            ],
        })
        self.assertFalse(await runner.run(flow))
        await page.close()

    async def test_label_independent_descendant_is_recorded(self):
        """label 内の独立操作要素（control でない a）への click は記録し、副作用を残す。"""
        page, steps, _notices = await self._recording_page(
            "data:text/html,<!doctype html><html><body>"
            "<label id='terms'><input id='chk' type='checkbox'>Agree "
            "<a id='tos' href='javascript:void 0' onclick=\"window.__tos=true\">Terms</a>"
            "</label></body></html>"
        )
        # label 内の独立リンク：control をトグルせずリンク自身の副作用が走る → 記録必須。
        await page.click("#tos")
        # label のテキスト部（control 活性化）：click は抑止し change で checkbox 状態を記録。
        await page.click("#terms", position={"x": 5, "y": 8})
        await page.wait_for_timeout(150)

        clicked = {s["selector"] for s in steps if s["action"] == "click"}
        self.assertIn("#tos", clicked)              # 独立リンクは記録
        self.assertNotIn("#terms", clicked)         # label 本体の control 活性化 click は抑止
        # checkbox は change 経由（click ではなく fill/click いずれかで状態記録）で拾われる。
        self.assertTrue(any(s.get("selector") == "#chk" for s in steps))
        await page.close()

    async def test_click_position_recorded_and_replayed(self):
        """座標依存要素（[onclick] div）は相対座標を記録し、replay が同座標で click する。"""
        page, steps, _notices = await self._recording_page(
            "data:text/html,<!doctype html><html><body>"
            "<div id='pad' style='width:200px;height:200px' "
            "onclick=\"document.title='x='+Math.round(event.offsetX)+',y='+Math.round(event.offsetY)\">pad</div>"
            "</body></html>"
        )
        await page.click("#pad", position={"x": 30, "y": 40})
        await page.wait_for_timeout(150)
        pad_steps = [s for s in steps if s.get("selector") == "#pad"]
        self.assertEqual(len(pad_steps), 1)
        self.assertIn("x", pad_steps[0])
        self.assertIn("y", pad_steps[0])
        self.assertAlmostEqual(pad_steps[0]["x"], 30, delta=1)
        self.assertAlmostEqual(pad_steps[0]["y"], 40, delta=1)
        await page.close()

        # 記録座標で replay → offset 依存の onclick が同じ座標で発火する。
        replay_page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(replay_page))
        html = (
            "data:text/html,<!doctype html><html><body>"
            "<div id='pad' style='width:200px;height:200px' "
            "onclick=\"document.title='x='+Math.round(event.offsetX)+',y='+Math.round(event.offsetY)\">pad</div>"
            "</body></html>"
        )
        flow = ScanFlow.from_dict({
            "name": "pos-click",
            "steps": [{"action": "navigate", "url": html}, pad_steps[0]],
        })
        self.assertTrue(await runner.run(flow))
        self.assertEqual(await replay_page.title(), "x=30,y=40")
        await replay_page.close()

    async def _routed_pages(self):
        """script からの data: トップレベル遷移は Chromium が block するため http を route で偽装する。"""
        await self._context.route("http://t.test/p1", lambda r: r.fulfill(
            content_type="text/html",
            body="<div id='go' role='button' onclick=\"location.href='/p2'\">go</div>"))
        await self._context.route("http://t.test/p2", lambda r: r.fulfill(
            content_type="text/html", body="<body>PAGE2</body>"))
        await self._context.route("http://t.test/p3", lambda r: r.fulfill(
            content_type="text/html", body="<div id='go' role='button' onclick='void 0'>go</div>"))

    async def test_via_click_navigate_is_not_re_executed_on_replay(self):
        """via_click navigate は click が遷移させるため replay で再実行せず二重ロードしない。"""
        await self._routed_pages()

        class _CountingBrowser(_PageBrowser):
            def __init__(self, pg):
                super().__init__(pg)
                self.nav_count = 0

            async def navigate(self, url: str) -> bool:
                self.nav_count += 1
                await self.page.goto(url)
                return True

        replay_page = await self._context.new_page()
        browser = _CountingBrowser(replay_page)
        flow = ScanFlow.from_dict({
            "name": "via-click",
            "steps": [
                {"action": "navigate", "url": "http://t.test/p1"},
                {"action": "click", "selector": "#go"},
                {"action": "navigate", "url": "http://t.test/p2", "via_click": True},
            ],
        })
        self.assertTrue(await FlowRunner(browser).run(flow))
        self.assertEqual(browser.nav_count, 1)  # 初期ページのみ。p2 は click が遷移させた
        self.assertEqual(replay_page.url, "http://t.test/p2")
        await replay_page.close()

    async def test_script_generated_click_is_not_recorded(self):
        """element.click()/dispatchEvent 由来（isTrusted=false）の click は記録しない。"""
        page, steps, _n = await self._recording_page(
            "data:text/html,<!doctype html><html><body>"
            "<div id='d' role='button' onclick='void 0'>d</div></body></html>"
        )
        await page.evaluate("() => document.getElementById('d').click()")
        await page.wait_for_timeout(150)
        self.assertEqual([s for s in steps if s["action"] == "click"], [])
        await page.click("#d")  # 実操作は記録される
        await page.wait_for_timeout(150)
        self.assertEqual([s["selector"] for s in steps if s["action"] == "click"], ["#d"])
        await page.close()

    async def test_via_click_navigate_falls_back_when_click_did_not_navigate(self):
        """click が遷移しなかった場合、via_click navigate は skip せず直接 navigate する。"""
        await self._routed_pages()
        replay_page = await self._context.new_page()
        flow = ScanFlow.from_dict({
            "name": "no-nav",
            "steps": [
                {"action": "navigate", "url": "http://t.test/p3"},
                {"action": "click", "selector": "#go"},
                {"action": "navigate", "url": "http://t.test/p2", "via_click": True},
            ],
        })
        self.assertTrue(await FlowRunner(_PageBrowser(replay_page)).run(flow))
        self.assertEqual(replay_page.url, "http://t.test/p2")
        await replay_page.close()

    async def test_replay_rejects_missing_click_target(self):
        """存在しない selector の timeout は actionability skip に丸めない。"""
        page = await self._context.new_page()
        runner = FlowRunner(_PageBrowser(page))
        flow = ScanFlow.from_dict({
            "name": "missing-selector",
            "steps": [
                {"action": "navigate", "url": "data:text/html,<button>ok</button>"},
                {"action": "click", "selector": "#missing", "timeout": 0.1},
            ],
        })
        self.assertFalse(await runner.run(flow))
        await page.close()


if __name__ == "__main__":
    unittest.main()
