"""`/app` のサーバー設定カード（headless・loopback のみ、engine は差し替え）。"""
import asyncio
import os
from pathlib import Path

import pytest

from tests.test_scan_engine_arguments import _isolate, _serve, _until
from tests.ui_harness import require_browser
from wscan import server_settings as rules

URL = "/api/v1/settings/server"


@pytest.mark.parametrize("width", [1440, 768])
def test_card_saves_confirms_and_shows_fixed_values(tmp_path, monkeypatch, width):
    require_browser()
    refresh_images = os.environ.get("WSCAN_REFRESH_DOCS_IMAGES") == "1"  # _isolate が WSCAN_* を消す前に読む
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_ALLOWED_HOSTS", "fixed.example")
    monkeypatch.setenv("WSCAN_TRUST_PROXY", "false")
    seen, answers = [], []

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": width, "height": 900})
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))

            async def answer(dialog):
                seen.append(dialog.message)
                await (dialog.accept() if answers.pop(0) else dialog.dismiss())

            page.on("dialog", answer)
            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            status = page.locator("#serverStatus")
            save = page.locator("#saveServerBtn")
            hosts = page.locator("#server-allowed_target_hosts")
            memory = page.locator("#server-assessment_memory")
            await hosts.wait_for()

            async def saved():
                return {i["key"]: i for i in (await client.get(URL)).json()["settings"] if i["saved"]}

            async def says(text):
                await page.wait_for_function(
                    "(t) => document.getElementById('serverStatus').textContent.includes(t)", arg=text)

            # 宣言の全項目に、ラベルと効くタイミングが出る。
            for key, setting in rules.SETTINGS.items():
                group = page.locator(f'#serverFields [data-key="{key}"]')
                assert setting.label in await group.inner_text()
                assert rules.EFFECTS[setting.effect] in await group.inner_text()
            assert await page.locator("#server-trust_proxy").is_disabled()
            assert "fixed.example" in await page.locator("#server-allowed_target_hosts-note").inner_text()

            # 固定された制限を緩める保存は、理由を見せて断る。
            answers.append(True)
            await hosts.fill("other.example")
            await save.click()
            await _until(lambda: seen)
            assert "緩める" in seen[-1]
            await says("保存しませんでした")
            assert await saved() == {}

            # 厳しくする方向は確認なしで保存できる。
            await hosts.fill("sub.fixed.example")
            await save.click()
            await says("保存しました")
            assert (await saved())["allowed_target_hosts"]["saved_value"] == ["sub.fixed.example"]
            assert len(seen) == 1

            # 危険な側は、取り消すと保存せず、承認すると保存する。
            await memory.check()
            answers.append(False)
            await save.click()
            await says("保存しませんでした")
            assert "assessment_memory" not in await saved()
            answers.append(True)
            await save.click()
            await says("保存しました")
            assert "assessment_memory" in await saved()

            # 秘密は保存後も画面と応答に出ない。
            await page.locator("#server-nvd_api_key").fill("dummy-nvd-key")
            await save.click()
            await says("保存しました")
            assert await page.locator("#server-nvd_api_key").input_value() == ""
            assert "dummy-nvd-key" not in await page.content()
            assert "dummy-nvd-key" not in (await client.get(URL)).text

            # 削除: 固定の指定まで広がるので確認する。
            answers.append(True)
            await page.get_by_role("button", name="許可する対象ホストの保存値を削除").click()
            await says("削除しました")
            assert "allowed_target_hosts" not in await saved()
            assert await hosts.input_value() == "fixed.example"

            assert await page.evaluate(
                "() => document.documentElement.scrollWidth <= window.innerWidth")
            if refresh_images and width == 1440:
                image = Path(__file__).resolve().parents[1] / "docs/images/settings-server.png"
                await page.locator("#serverCard").screenshot(path=str(image))
            assert errors == []
            await browser.close()

    asyncio.run(scenario())
