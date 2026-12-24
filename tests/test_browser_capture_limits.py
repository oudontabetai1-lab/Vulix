"""ブラウザ内で集める文字列（DOM の sink の記録、リンクの表示文字列）を実ブラウザで確かめる。

ページはブラウザ内で差し替える（サーバー・通信なし）。
"""
from __future__ import annotations

import asyncio
import json

from playwright.async_api import async_playwright

from wscan import output_masks
from wscan.browser import BrowserManager
from wscan.engine import ScanEngine
from wscan.injection_point import InjectionPoint
from wscan.scanners.dom_xss import _HOOK_SCRIPT

MARK = "__WSCAN_DOMXSS__"
OLD, CURRENT = MARK + "aaaaaaaa", MARK + "bbbbbbbb"
ORIGIN = "http://capture.test/"


def _on_page(body: str, run):
    async def main():
        async with async_playwright() as playwright:
            browser = await playwright.chromium.launch()
            try:
                page = await browser.new_page()

                async def fulfill(route):
                    await route.fulfill(body=body, content_type="text/html")

                await page.route("**/*", fulfill)
                # 追加の payload を試すときは、同じ page に hook が重ねて入る。
                await page.add_init_script(_HOOK_SCRIPT)
                await page.add_init_script(_HOOK_SCRIPT)
                await page.goto(ORIGIN)
                return await run(page)
            finally:
                await browser.close()

    return asyncio.run(main())


def test_dom_sink_log_stays_small_and_keeps_every_marker_the_scanner_judges():
    async def run(page):
        return await page.evaluate("""([old, current, mark]) => {
            const el = document.createElement('template');
            for (let i = 0; i < 9000; i++) el.innerHTML = old + ' row ' + i + 'a'.repeat(5000);
            for (let i = 0; i < 100; i++) el.innerHTML = mark + i.toString(16).padStart(8, '0');
            el.innerHTML = 'x'.repeat(250) + current;          // 判定の範囲の外
            el.innerHTML = current + 'z'.repeat(65000);
            el.innerHTML = old + ' ' + current;
            const log = window.__wscan_domxss_log;
            const kept = log.map(e => e);
            for (let i = 0; i < 3000; i++) el.innerHTML = mark + (i + 4096).toString(16).padStart(8, '0');
            return [kept, window.__wscan_domxss_log];
        }""", [OLD, CURRENT, MARK])

    kept, full = _on_page("", run)
    assert len(kept) == 1 + 100 + 1 + 1
    first = next(entry for entry in kept if CURRENT in entry["data"][:200])
    assert first["data"] == CURRENT + "z" * (4000 - len(CURRENT))
    assert max(len(entry["data"]) for entry in kept) == 4000
    # 種類が多すぎるときは上限で止め、捨てたことを残す。
    assert len(full) == 2001 and full[-1]["dropped"] and not any(entry.get("dropped") for entry in full[:-1])


def test_dom_sink_log_keeps_each_sink_code_points_and_uppercase_hex():
    async def run(page):
        return await page.evaluate("""([current, mark]) => {
            const el = document.createElement('template');
            el.innerHTML = current;
            document.createElement('div').insertAdjacentHTML('beforeend', current);   // 同じ marker の別の sink
            el.innerHTML = '\\u{1F600}'.repeat(150) + mark + 'cccccccc';   // UTF-16 では 200 を超える
            el.innerHTML = mark + 'ABCDEF01';
            el.innerHTML = mark + 'ABCDEF02';
            return window.__wscan_domxss_log.map(e => [e.sink, e.data]);
        }""", [CURRENT, MARK])

    log = _on_page("", run)
    assert {sink for sink, data in log if data == CURRENT} == {"innerHTML", "insertAdjacentHTML"}
    for suffix in ("cccccccc", "ABCDEF01", "ABCDEF02"):
        assert any(MARK + suffix in data for _, data in log), suffix


def test_link_text_changed_by_css_is_masked():
    secret = "DumLinkTok-Zz9"
    link = f"{ORIGIN}?token={secret}"
    body = "".join(
        f'<a href="/{case}" style="text-transform:{case}">{link}</a>' for case in ("capitalize", "uppercase")
    ) + '<a href="/plain" style="text-transform:uppercase">plain <span hidden>hidden</span> words</a>'

    async def run(page):
        browser = BrowserManager.__new__(BrowserManager)
        browser.page = page

        async def no_links(*args, **kwargs):
            return []

        browser.collect_links = no_links
        with output_masks.scope({"target_urls": [link]}):
            return await browser.collect_links_rich(ORIGIN)

    entries = _on_page(body, run)
    texts = [entry["text"] for entry in entries]
    assert len(entries) == 3 and not any(secret.lower() in text.lower() for text in texts)
    assert all(text.startswith(ORIGIN + "?token=") for text in texts[:2])
    assert texts[2] == "PLAIN WORDS"  # 秘密の無いリンクの表示は画面の文字のまま
    assert not any("raw" in entry for entry in entries)


def test_link_text_sent_from_nested_elements_stays_bounded():
    depth = 50
    body = "".join(f'<div data-url="/n{i}">' for i in range(depth)) + "w " * 50_000 + "</div>" * depth

    async def run(page):
        browser = BrowserManager.__new__(BrowserManager)
        browser.page = page
        sizes, evaluate = [], page.evaluate

        async def measured(*args):
            result = await evaluate(*args)
            sizes.append(len(json.dumps(result)))
            return result

        async def no_links(*args, **kwargs):
            return []

        page.evaluate, browser.collect_links = measured, no_links
        return await browser.collect_links_rich(ORIGIN), sizes

    entries, sizes = _on_page(body, run)
    # 切らないと「深さ × 本文」の量になり、大きいページで driver が落ちる。
    assert len(entries) == depth and sizes[0] < depth * 10_000


def test_a_full_dom_sink_log_is_recorded_as_a_scan_note(tmp_path):
    class Page:
        async def evaluate(self, script, *args):
            return [{"sink": "innerHTML", "data": "", "dropped": True}]

    async def send(*args, **kwargs):
        return "", {}

    async def quiet(*args, **kwargs):
        return None

    engine = ScanEngine(url=ORIGIN, checks=["dom_xss"], output_dir=str(tmp_path), llm_provider="none")
    scanner = engine.scanners["dom_xss"]
    scanner.browser.page = Page()
    scanner._ensure_hook, scanner._apply_payload = quiet, send
    scanner._record_attempt = lambda *args, **kwargs: None
    asyncio.run(scanner._observe_payload(InjectionPoint.for_url_param(ORIGIN + "?q=1", "q"), "p", CURRENT))
    assert "dom_xss_log_full:q" in engine.wave_errors
