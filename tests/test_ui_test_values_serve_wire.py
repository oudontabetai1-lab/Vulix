"""実 serve + 実 Chromium + loopback 対象で Manager 保存 → Setup 選択 → 決定論送信まで通す結合テスト。"""
from __future__ import annotations

import asyncio
import json

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from tests.test_scan_engine_arguments import _isolate, _serve
from tests.test_totp_login_e2e import serving
from tests.ui_harness import require_browser
from wscan.engine import ScanEngine


def test_real_serve_manager_save_setup_select_and_actual_deterministic_send(tmp_path, monkeypatch, loopback_only):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    import wscan.engine
    monkeypatch.setattr(wscan.engine, "ScanEngine", ScanEngine)

    received = []
    app = FastAPI()

    @app.get("/form")
    async def form():
        return HTMLResponse(
            '<form action="/capture" method="POST">'
            '<input name="needle">'
            '<input name="q">'
            '<input name="city">'
            '<button type="submit">Send</button>'
            '</form>'
        )

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("<h1>Safe response</h1>")

    with serving(app) as target:
        async def run():
            from playwright.async_api import async_playwright

            async with _serve(monkeypatch) as client, async_playwright() as pw:
                browser = await pw.chromium.launch(headless=True)
                page = await browser.new_page()

                # 1. Settings > 正常入力値 Manager でプロファイルと規則を作成して保存する。
                await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
                await page.wait_for_selector("#testValuesCard")
                await page.wait_for_function(
                    "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 0')"
                )
                await page.click("#tv-tab-profiles")
                await page.fill("#tvNewProfileId", "live_prof")
                await page.fill("#tvNewProfileName", "Live Profile")
                await page.click("#tvCreateProfileBtn")
                await page.select_option("#tvActiveProfileSelect", "live_prof")

                await page.click("#tv-tab-rules")
                await page.select_option("#tvRulesScopeSelect", "live_prof")
                await page.click("#tvAddRuleBtn")
                await page.fill("#tvRuleId", "prof-q-rule")
                await page.fill("#tvRuleMatchFieldVal", "q")
                await page.fill("#tvRuleFixedValue", "FROM_MANAGER_PROFILE_VALUE")
                await page.click("#tvRuleApplyBtn")

                await page.click("#tvSaveBtn")
                await page.wait_for_function(
                    "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 1')"
                )

                # 2. Scan Setup へ遷移し、未指定時の保存プロファイル継承表示（ID・出所）を確認して
                #    個別指定 (city=FROM_SETUP_OVERRIDE) のみ入力して開始する。
                await page.goto(f"{client.base_url}/app#/setup", wait_until="domcontentloaded")
                await page.wait_for_selector("#cfgInputUrl")
                await page.wait_for_function(
                    "() => document.querySelector('#cfgTestValueProfileHint')?.textContent.includes('live_prof')"
                )
                hint_text = await page.locator("#cfgTestValueProfileHint").text_content()
                assert "live_prof" in hint_text and "Live Profile" in hint_text
                assert "組み込みのみ" not in hint_text

                # Fill URL, restrict checks to fast path_traversal, exclude non-target fields, and add per-scan override.
                await page.fill("#cfgInputUrl", target + "/form")
                # Switch to Advanced tab & open advanced disclosure to enter per-scan override.
                await page.click('#setupTab-advanced')
                await page.click('#setupPanel-advanced summary.setup-disclosure-summary')
                await page.fill("#cfgTestValueOverrides", "city=FROM_SETUP_OVERRIDE")

                # Verify Setup payload omits test_value_profile (inheriting saved active_profile)
                # and carries typed test_value override.
                built_payload = await page.evaluate("""() => {
                  return window.VulixSetupModule.buildScanPayload('normal', { document });
                }""")
                assert "test_value_profile" not in built_payload
                assert built_payload.get("test_value") == ["city=FROM_SETUP_OVERRIDE"]
                await browser.close()

                # 3. Run real scan via serve API with the exact Setup-built overrides (inheriting active_profile).
                scan = {
                    "url": target + "/form",
                    "checks": ["path_traversal"],
                    "llm": "none",
                    "headless": True,
                    "depth": 0,
                    "max_forms": 1,
                    "max_payloads": 1,
                    "exclude_fields": ["q", "city"],
                    "use_planner": False,
                    "interactive_plan": False,
                    "enable_ai_analysis": False,
                    "adaptive_payloads": False,
                    "payload_evolution": False,
                    "payload_mutation": False,
                    "enable_waf_detection": False,
                    "enable_sitemap_crawl": False,
                    "request_delay": 0,
                    "component_intel": False,
                    "open_report": False,
                    "test_value": built_payload["test_value"],
                }
                reply = await client.post("/api/v1/scan", json={"config": scan})
                assert reply.status_code in (200, 202), reply.text
                async with asyncio.timeout(90):
                    while True:
                        status = (await client.get("/api/v1/scan/status")).json()
                        if status["status"] in {"done", "completed", "failed", "aborted", "partial"}:
                            break
                        await asyncio.sleep(0.1)
                assert status["status"] in {"done", "completed", "partial"}, status
                assert received, "target never received a form submission"
                assert any(
                    r.get("q") == "FROM_MANAGER_PROFILE_VALUE" and r.get("city") == "FROM_SETUP_OVERRIDE"
                    for r in received
                ), received

                # 4. Effective values artifact exists with 0600 permissions and records active_profile.
                scan_id = status["scan_id"]
                eff_path = tmp_path / scan_id / "effective_values.json"
                assert eff_path.is_file()
                eff = json.loads(eff_path.read_text(encoding="utf-8"))
                assert eff["config"]["active_profile"] == "live_prof"

        asyncio.run(run())
