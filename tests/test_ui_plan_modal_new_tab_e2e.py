"""プラン確認と停止ボタン（headless・loopback のみ、engine は差し替え）。

- 確定済みのプラン確認は、新しいタブで Monitor を開いても出し直さない。
- ログイン後の再巡回による 2 回目のプラン確認は、その理由を示し、確認画面から中断できる。
- 200% 拡大（幅 640px・倍率 2）でも、プラン表の見出しを 1 文字ずつ折らない。
"""
import asyncio
from pathlib import Path

from tests.test_scan_engine_arguments import TARGET, _isolate, _serve, _until
from tests.ui_harness import require_browser

PLANS = [{"url": TARGET, "page_purpose": "login", "planned_by": "heuristic", "fields": [
    {"name": "username", "risk_score": 5, "priority_checks": ["sqli", "xss"], "rationale": "login"}]}]

_FIND = """(sel) => {
  const roots = [document, ...[...document.querySelectorAll('*')].map(n => n.shadowRoot).filter(Boolean)];
  for (const r of roots) { const el = r.querySelector(sel); if (el) return el; }
  return null;
}"""


def _fake_engine(monkeypatch, tmp_path, holder):
    class PlanEngine:
        def __init__(self, **kwargs):
            self.monitor = kwargs.get("monitor")
            self.output_dir = Path(kwargs.get("output_dir") or tmp_path)
            self.output_dir.mkdir(parents=True, exist_ok=True)
            self.wave_errors = []
            holder["engine"] = self

        async def run(self):
            m = self.monitor
            await m.emit_phase("plan")
            await m.emit_plan_review(PLANS)
            holder["edits"] = await m.wait_for_plan_confirm(timeout=60)
            await m.emit_phase("attack")
            holder["attacking"] = True
            await _until(lambda: holder.get("second"), seconds=60)
            await m.emit_plan_review(PLANS, stage="post_auth")
            loop = asyncio.get_running_loop()
            t0 = loop.time()
            await m.wait_for_plan_confirm(timeout=60)
            holder["second_wait"] = loop.time() - t0
            holder["aborted"] = m.scan_abort_event.is_set()

        def _terminal_status(self):
            return "aborted" if holder.get("aborted") else "done"

    monkeypatch.setattr("wscan.engine.ScanEngine", PlanEngine)


async def _modal_state(page):
    return await page.evaluate(f"""() => {{
      const find = {_FIND};
      const overlay = find('#planModalOverlay');
      const note = find('#planModalStageNote');
      const stop = find('#planModalOverlay .pm-btn.pm-abort');
      const box = stop ? stop.getBoundingClientRect() : null;
      return {{
        open: !!(overlay && overlay.classList.contains('active') && overlay.getBoundingClientRect().width > 0),
        note: note && !note.hidden ? note.textContent : '',
        stopVisible: !!(box && box.width > 0 && box.bottom <= innerHeight && box.right <= innerWidth && box.top >= 0),
      }};
    }}""")


async def _header_lines(page):
    """プラン表の各見出しの行数（高さ ÷ 行の高さ）。"""
    return await page.evaluate(f"""() => {{
      const find = {_FIND};
      const table = find('#planModalOverlay .pm-fields-table');
      return [...table.querySelectorAll('th')].map(th => {{
        const cs = getComputedStyle(th);
        const lh = parseFloat(cs.lineHeight) || parseFloat(cs.fontSize) * 1.2;
        const h = th.getBoundingClientRect().height - parseFloat(cs.paddingTop) - parseFloat(cs.paddingBottom);
        return [th.textContent.trim(), Math.round(h / lh)];
      }});
    }}""")


async def _wait_open(page, want=True, seconds=30):
    async with asyncio.timeout(seconds):
        while (await _modal_state(page))["open"] != want:
            await asyncio.sleep(0.1)


def test_plan_review_new_tab_post_auth_notice_and_abort(tmp_path, monkeypatch):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    holder, result = {}, {}
    _fake_engine(monkeypatch, tmp_path, holder)

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            ctx = await browser.new_context()
            a = await ctx.new_page()
            await a.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
            await a.locator("#cfgInputUrl").fill(TARGET)
            await a.locator("#setupStartScanBtn").click()
            await _until(lambda: holder.get("engine"))
            await _wait_open(a)
            result["first"] = await _modal_state(a)
            await a.locator("#planModalOverlay button.pm-btn.confirm").click()
            await _until(lambda: holder.get("attacking"))
            await _wait_open(a, want=False)

            # 確定後に新しいタブで Monitor を開いても、プラン確認は出ない。
            b = await ctx.new_page()
            await b.goto(a.url, wait_until="domcontentloaded")
            await b.wait_for_timeout(3000)
            result["new_tab_after_confirm"] = await _modal_state(b)
            await b.close()

            # 攻撃中の 2 回目（ログイン後）。新しいタブでも理由が出て、確認画面から中断できる。
            holder["second"] = True
            await _wait_open(a)
            zoom = await browser.new_context(viewport={"width": 640, "height": 450}, device_scale_factor=2)
            c = await zoom.new_page()
            await c.goto(a.url, wait_until="domcontentloaded")
            await _wait_open(c)
            result["second_new_tab_200"] = await _modal_state(c)
            result["headers_200"] = await _header_lines(c)
            result["page_hscroll_200"] = await c.evaluate(
                "() => document.documentElement.scrollWidth > document.documentElement.clientWidth")
            await c.screenshot(path=str(tmp_path / "plan_200.png"))
            c.on("dialog", lambda d: asyncio.ensure_future(d.accept()))
            await c.locator("#planModalOverlay .pm-btn.pm-abort").click()
            await _until(lambda: "aborted" in holder, seconds=15)
            await browser.close()

    asyncio.run(scenario())
    print(result)
    assert result["first"]["open"] and result["first"]["note"] == ""
    assert result["first"]["stopVisible"]
    assert result["new_tab_after_confirm"]["open"] is False
    second = result["second_new_tab_200"]
    assert second["open"] and "ログイン後" in second["note"]
    assert second["stopVisible"]
    assert all(lines == 1 for _, lines in result["headers_200"]), result["headers_200"]
    assert result["page_hscroll_200"] is False
    assert holder["aborted"] is True
    assert holder["second_wait"] < 10  # 600 秒の確認待ちを待たずに停止へ進む
