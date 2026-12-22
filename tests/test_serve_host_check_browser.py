"""許可していない接続先名では、実ブラウザから画面・API・WebSocket のどれも使えないことの回帰。

127.0.0.1 にサーバーを立て、Chromium の名前解決をそこへ向ける（外部への通信はしない）。
"""
from __future__ import annotations

import asyncio

import pytest

from wscan import monitor as monitor_mod
from wscan import url_scope
from wscan.monitor import MonitorServer


@pytest.fixture(autouse=True)
def _product_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(url_scope, "LOCAL_HOST_NAMES", frozenset({"localhost"}))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path / "output")


def test_real_browser_cannot_use_an_unlisted_name():
    """名前解決を 127.0.0.1 へ向けた Chromium で、画面・API・WebSocket を確かめる。"""
    playwright = pytest.importorskip("playwright.async_api")
    import uvicorn

    server = MonitorServer(port=0)
    server.allowed_ws_origins = ["http://listed.example"]

    async def scenario():
        web = uvicorn.Server(uvicorn.Config(server.app, host="127.0.0.1", port=0, log_level="error"))
        task = asyncio.create_task(web.serve())
        try:
            while not web.started:
                assert not task.done()
                await asyncio.sleep(0.05)
            port = web.servers[0].sockets[0].getsockname()[1]
            async with playwright.async_playwright() as p:
                try:
                    browser = await p.chromium.launch(
                        headless=True,
                        args=["--host-resolver-rules=MAP *.example 127.0.0.1", "--no-proxy-server"],
                    )
                except Exception as exc:  # Chromium 未導入
                    pytest.skip(f"Chromium を起動できません: {exc}")
                results = {}
                for name in ("unlisted.example", "listed.example", "127.0.0.1"):
                    page = await browser.new_page()
                    base = f"http://{name}:{port}"
                    screen = (await page.goto(f"{base}/app")).status
                    api = await page.evaluate("fetch('/api/v1/scan/status').then(r => r.status)")
                    socket = await page.evaluate(
                        """() => new Promise(done => {
                            const ws = new WebSocket(`ws://${location.host}/ws`);
                            ws.onmessage = () => done(true);
                            ws.onclose = () => done(false);
                        })"""
                    )
                    results[name] = (screen, api, socket)
                    await page.close()
                await browser.close()
                return results
        finally:
            web.should_exit = True
            await task

    results = asyncio.run(scenario())
    assert results["unlisted.example"] == (403, 403, False)
    assert results["listed.example"] == (200, 200, True)
    assert results["127.0.0.1"] == (200, 200, True)
