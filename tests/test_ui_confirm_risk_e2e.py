"""危険な設定の確認ダイアログ（`/app` と旧 `/monitor`。headless・loopback のみ、engine は差し替え）。"""
import asyncio

import pytest

import main
from tests.test_scan_engine_arguments import TARGET, _isolate, _serve, _until
from tests.ui_harness import require_browser

# 設定ファイルが危険な側の値でも、画面で変えなければ確認は出ない。
CONFIGURED = {
    "allow_state_changing_probes": True, "skip_registration": False, "header_scope_enforce": False,
    "llm_send_policy": "external_explicit", "allow_external_llm": True,
    "ollama_url": "https://llm.example.invalid",
}


async def _open(browser, client, screen, answers, seen):
    page = await browser.new_page()

    async def answer(dialog):
        seen.append(dialog.message)
        await (dialog.accept() if answers.pop(0) else dialog.dismiss())

    page.on("dialog", answer)
    if screen == "app":
        await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
        button = page.locator("#setupStartScanBtn")
    else:
        async with page.expect_response("**/api/config/defaults"):
            await page.goto(f"{client.base_url}/monitor", wait_until="domcontentloaded")
        await page.wait_for_function("() => typeof state !== 'undefined' && state.ws?.readyState === 1")
        await page.wait_for_function("() => VulixCapabilityReader.defaultReader.isReady()")
        button = page.locator(".cfg-start-btn").first
    await page.locator("#cfgInputUrl").fill(TARGET)
    return page, button


@pytest.mark.parametrize("screen", ["app", "monitor"])
def test_unchanged_dangerous_configuration_starts_without_dialog(tmp_path, monkeypatch, screen):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    main._CFG.update(CONFIGURED)
    seen = []

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            _page, button = await _open(browser, client, screen, [False] * 5, seen)
            await button.click()
            await _until(lambda: captured)
            await browser.close()

    asyncio.run(scenario())
    assert seen == []
    assert captured[0]["allow_state_changing_probes"] is True
    assert captured[0]["header_scope_enforce"] is False


@pytest.mark.parametrize("screen", ["app", "monitor"])
def test_dangerous_change_is_sent_only_after_confirmation(tmp_path, monkeypatch, screen):
    require_browser()
    captured = _isolate(monkeypatch, tmp_path)
    seen, answers, frames = [], [False, True], []

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page, button = await _open(browser, client, screen, answers, seen)

            def record(socket):
                socket.on("framesent", lambda data: frames.append(data) if "start_scan" in str(data) else None)

            page.on("websocket", record)
            # 監視の後で繋ぎ直した WebSocket の送信を数える。
            await page.reload(wait_until="domcontentloaded")
            if screen == "monitor":
                await page.wait_for_function("() => typeof state !== 'undefined' && state.ws?.readyState === 1")
                await page.wait_for_function("() => VulixCapabilityReader.defaultReader.isReady()")
            await page.locator("#cfgInputUrl").fill(TARGET)
            # 折りたたみの中の切替なので、要素を直接押す。
            toggle = ("document.querySelector('input[data-toggle=\"allow_state_changing_probes\"]').click()"
                      if screen == "app" else "document.getElementById('tog-allow_state_changing_probes').click()")
            await page.locator("#tog-allow_state_changing_probes, input[data-toggle='allow_state_changing_probes']"
                               ).first.wait_for(state="attached")
            await page.evaluate(f"() => {toggle}")

            await button.click()
            await _until(lambda: seen)
            await asyncio.sleep(1)
            assert not captured and not frames
            await button.click()
            await _until(lambda: captured)
            await asyncio.sleep(1)
            await browser.close()

    asyncio.run(scenario())
    assert len(seen) == 2
    assert "allow_state_changing_probes" in seen[0] and "データを書き換える" in seen[0]
    assert len(captured) == 1 and len(frames) == 1
    assert captured[0]["allow_state_changing_probes"] is True


# 旧画面の残りの送信経路。通常の開始と同じ確認を通ることを 1 経路ずつ確かめる。
OTHER_PATHS = {
    "agent": ("document.getElementById('agentOllamaUrl').value = 'https://llm.example.invalid'",
              "submitAgentScan()", "agent_ollama_url"),
    "hybrid": ("document.getElementById('hybridOllamaUrl').value = 'https://llm.example.invalid'",
               "submitHybridScan()", "hybrid_ollama_url"),
    "rerun": ("state.lastScanConfig = {url: 'http://fixture.test/', llm: 'none', checks: ['xss'], "
              "allow_state_changing_probes: true, confirm: ['allow_state_changing_probes']}",
              "rerunLastScan()", "allow_state_changing_probes"),
}


@pytest.mark.parametrize("path", OTHER_PATHS)
def test_other_old_screen_send_paths_are_confirmed(tmp_path, monkeypatch, path):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    prepare, send, key = OTHER_PATHS[path]
    seen, answers, frames = [], [False, True], []

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page, _button = await _open(browser, client, "monitor", answers, seen)
            # 送信の手前だけを見る（Agent / Hybrid は実行に LLM が要る）。
            await page.expose_function("recordFrame", lambda data: frames.append(data))
            await page.evaluate("""() => { state.ws.send = (data) => {
                if (data.includes('start_scan')) window.recordFrame(data); }; }""")
            await page.evaluate(f"() => {{ {prepare} }}")
            await page.evaluate(f"() => {{ {send} }}")
            await _until(lambda: seen)
            await asyncio.sleep(1)
            assert not frames
            await page.evaluate(f"() => {{ {send} }}")
            await _until(lambda: frames)
            await asyncio.sleep(1)
            await browser.close()

    asyncio.run(scenario())
    assert len(seen) == 2 and key in seen[0]
    assert len(frames) == 1 and f'"confirm":["{key}"]' in frames[0]


@pytest.mark.parametrize("screen", ["app", "portal"])
def test_webhook_is_saved_only_after_confirmation(tmp_path, monkeypatch, screen):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    seen, answers, posts = [], [False, True], []
    url = "https://hook.example.invalid/dummy-token"

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()

            async def answer(dialog):
                seen.append(dialog.message)
                await (dialog.accept() if answers.pop(0) else dialog.dismiss())

            page.on("dialog", answer)
            page.on("request", lambda r: posts.append(r.post_data_json)
                    if r.method == "POST" and r.url.endswith("/api/v1/settings") else None)
            if screen == "app":
                await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
                field, save = page.locator("#webhookUrlInput"), page.locator("#saveSettingsBtn")
                delete = page.locator("#deleteWebhookBtn")
            else:
                await page.goto(f"{client.base_url}/", wait_until="domcontentloaded")
                await page.evaluate("() => openSettings()")
                field, save = page.locator("#setWebhook"), page.locator("button[onclick='saveSettings()']")
                delete = page.locator("#setDeleteWebhook")

            def saves():
                return [p for p in posts if not p.get("check")]

            async def state():
                return (await client.get("/api/v1/settings")).json()["notifications"]["webhook_set"]

            await field.fill(url)
            await save.click()
            await _until(lambda: seen)
            await asyncio.sleep(1)
            assert not saves() and not await state()
            await field.fill(url)
            await save.click()
            await _until(lambda: saves())
            await asyncio.sleep(1)
            assert len(saves()) == 1 and await state()
            if screen == "portal":
                await page.evaluate("() => openSettings()")
            await delete.click()
            if screen == "app":
                await page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
            await _until(lambda: len(saves()) == 2)
            await asyncio.sleep(1)
            assert not await state()
            assert "dummy-token" not in await page.content()
            assert "dummy-token" not in await page.evaluate("() => JSON.stringify(localStorage)")
            await browser.close()

    asyncio.run(scenario())
    assert len(seen) == 2 and "dummy-token" not in seen[0]


def test_mail_settings_card_keeps_the_password_out_of_the_screen(tmp_path, monkeypatch):
    require_browser()
    _isolate(monkeypatch, tmp_path)

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page()
            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")

            async def status(text):
                await page.wait_for_function(
                    "(t) => document.querySelector('#mailStatus').textContent.includes(t)", arg=text)

            await page.locator("#mailAddress").fill("box@mail.example")
            await page.locator("#mailHost").fill("127.0.0.1")
            await page.locator("#mailPort").fill("1")
            await page.locator("#mailPassword").fill("dummy-saved-pass")
            await page.locator("#saveMailBtn").click()
            await status("保存しました")
            assert await page.locator("#mailPassword").input_value() == ""
            # 空欄の保存では消えない。送り先を変えるなら入力し直し。
            await page.locator("#saveMailBtn").click()
            await status("保存しました")
            await page.locator("#mailHost").fill("127.0.0.2")
            await page.locator("#saveMailBtn").click()
            await status("入力し直して")
            saved = (await client.get("/api/v1/settings/mfa-email")).json()
            assert saved["host"] == "127.0.0.1" and saved["password_set"] is True
            assert "dummy-saved-pass" not in await page.content()
            assert "dummy-saved-pass" not in await page.evaluate("() => JSON.stringify(localStorage)")
            await page.locator("#deleteMailBtn").click()
            await page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
            await status("削除しました")
            assert (await client.get("/api/v1/settings/mfa-email")).json()["saved"] is False
            await browser.close()

    asyncio.run(scenario())
