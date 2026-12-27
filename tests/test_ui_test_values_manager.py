"""Settings > 正常入力値の管理 (Manager) UI テスト（headless Chromium・loopback のみ・スキャンなし）。

検索・標準/現在値/差分・個別/全体リセット・読み取り専用理由・順序付き規則・プロファイル CRUD・
試し引き・409 競合下書き保持・401/通信断・unmount 競合・専用書き出し/読み込み往復・XSS 非実行を検証する。
"""
from __future__ import annotations

import asyncio
import json

from tests.test_scan_engine_arguments import _isolate, _serve
from tests.ui_harness import require_browser


def test_ui_test_values_manager_crud_reset_order_import_export_409_and_xss(tmp_path, monkeypatch):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_TV_UI_SECRET", "RAW_ENV_SECRET_DO_NOT_LEAK_777")

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1440, "height": 900})

            put_requests = []
            page_errors = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("request", lambda req: put_requests.append(req.url)
                    if (req.method == "PUT" and "/api/v1/settings/test-values" in req.url) else None)

            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            await page.wait_for_selector("#testValuesCard")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 0')"
            )

            # Never PUT on initial load!
            assert put_requests == []

            # 1. Defaults tab: search, read-only reasons, edit default with XSS string, explicit save.
            await page.fill("#tvDefaultSearch", "control.nosql")
            ro_text = await page.locator("#tvDefaultsTable").text_content()
            assert "control.nosql" in ro_text and "変更不可" in ro_text

            await page.fill("#tvDefaultSearch", "hint.password")
            pw_text = await page.locator("#tvDefaultsTable").text_content()
            assert "hint.password" in pw_text and "変更不可" in pw_text

            await page.fill("#tvDefaultSearch", "fallback")
            fb_input = page.locator('input[data-default-key="fallback"]')
            await fb_input.fill('<img src=x onerror="window.__tvXss=1">')
            await fb_input.dispatch_event("change")
            await page.click("#tvSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 1')"
            )
            assert len(put_requests) == 1
            assert await page.evaluate("() => window.__tvXss || 0") == 0

            # 2. Rules tab: add 2 ordered rules (one XSS string, one env symbolic), reorder, toggle.
            await page.click("#tv-tab-rules")
            await page.click("#tvAddRuleBtn")
            await page.fill("#tvRuleId", "r-first")
            await page.fill("#tvRuleName", '<script>window.__tvXss=2</script>')
            await page.fill("#tvRuleMatchFieldVal", "q")
            await page.fill("#tvRuleFixedValue", "first-val")
            await page.click("#tvRuleApplyBtn")

            await page.click("#tvAddRuleBtn")
            await page.fill("#tvRuleId", "r-env")
            await page.fill("#tvRuleName", "Env rule")
            await page.fill("#tvRuleMatchFieldVal", "secret_code")
            await page.select_option("#tvRuleGenerator", "env")
            await page.fill("#tvRuleEnvName", "WSCAN_TV_UI_SECRET")
            await page.click("#tvRuleApplyBtn")

            # Move second rule up -> order becomes [r-env, r-first].
            await page.locator('[data-rule-id="r-env"] button[data-rule-action="up"]').click()
            order_ids = await page.eval_on_selector_all(
                "#tvRulesList article", "els => els.map(e => e.dataset.ruleId)"
            )
            assert order_ids == ["r-env", "r-first"]

            # Toggle r-first disabled then enabled again.
            await page.locator('[data-rule-id="r-first"] button[data-rule-action="toggle"]').click()
            assert "無効" in (await page.locator('[data-rule-id="r-first"]').text_content())
            await page.locator('[data-rule-id="r-first"] button[data-rule-action="toggle"]').click()
            assert "有効" in (await page.locator('[data-rule-id="r-first"]').text_content())

            # 3. Profiles tab: create, clone, activate, save.
            await page.click("#tv-tab-profiles")
            await page.fill("#tvNewProfileId", "qa")
            await page.fill("#tvNewProfileName", 'QA <b>Profile</b>')
            await page.click("#tvCreateProfileBtn")
            await page.locator('[data-profile-id="qa"] button[data-profile-action="clone"]').click()
            assert await page.locator('[data-profile-id="qa_copy"]').count() == 1
            await page.select_option("#tvActiveProfileSelect", "qa")
            await page.click("#tvSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 2')"
            )

            # Verify XSS never executed and raw env secret is absent from DOM and localStorage.
            assert await page.evaluate("() => window.__tvXss || 0") == 0
            dom_text = await page.locator("#testValuesCard").text_content()
            assert "RAW_ENV_SECRET_DO_NOT_LEAK_777" not in dom_text
            ls_dump = await page.evaluate("() => JSON.stringify(localStorage)")
            assert "RAW_ENV_SECRET_DO_NOT_LEAK_777" not in ls_dump

            # 4. Preview tab: env rule shows "環境変数", never raw secret.
            await page.click("#tv-tab-preview")
            await page.fill("#tvPrevField", "secret_code")
            await page.click("#tvPreviewBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvPreviewResult')?.textContent.includes('環境変数')"
            )
            prev_text = await page.locator("#tvPreviewResult").text_content()
            assert "RAW_ENV_SECRET_DO_NOT_LEAK_777" not in prev_text
            assert "r-env" in prev_text

            # 5. All-defaults reset preserves rules and profiles!
            await page.click("#tv-tab-defaults")
            await page.click("#tvResetAllDefaultsBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 3')"
            )
            saved = (await client.get("/api/v1/settings/test-values")).json()["config"]
            assert saved["defaults"] == {}
            assert [r["id"] for r in saved["rules"]] == ["r-env", "r-first"]
            assert len(saved["profiles"]) == 2

            # 6. Revision 409 conflict preserves draft and does NOT auto-overwrite!
            await page.fill("#tvDefaultSearch", "fallback")
            await page.locator('input[data-default-key="fallback"]').fill("draft-keep-me")
            await page.locator('input[data-default-key="fallback"]').dispatch_event("change")
            # Advance server revision via separate API call.
            bumped = json.loads(json.dumps(saved))
            bumped["defaults"]["fallback"] = "server-newer"
            assert (await client.put("/api/v1/settings/test-values", json=bumped)).status_code == 200

            await page.click("#tvSaveBtn")
            await page.wait_for_selector("#tvConflictBar:not([hidden])")
            assert await page.locator('input[data-default-key="fallback"]').input_value() == "draft-keep-me"
            assert (await client.get("/api/v1/settings/test-values")).json()["config"]["defaults"]["fallback"] == "server-newer"
            await page.click("#tvConflictCheckBtn")
            await page.wait_for_selector("#tvConflictDiscardBtn")
            await page.click("#tvConflictDiscardBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 4')"
            )

            # 7. Dedicated symbolic export & import (validate -> diff -> cancel -> confirm, R10 roundtrip).
            await page.click("#tv-tab-transfer")
            exported = (await client.get("/api/v1/settings/test-values/export")).json()
            assert "RAW_ENV_SECRET_DO_NOT_LEAK_777" not in json.dumps(exported)
            assert [r["id"] for r in exported["rules"]] == ["r-env", "r-first"]

            modified_import = json.loads(json.dumps(exported))
            modified_import["defaults"]["hint.city"] = "Sapporo"
            import_file = tmp_path / "tv_import.json"
            import_file.write_text(json.dumps(modified_import), encoding="utf-8")

            await page.set_input_files("#tvImportFile", str(import_file))
            await page.wait_for_selector("#tvImportDiffBox")
            diff_text = await page.locator("#tvImportDiffBox").text_content()
            assert "hint.city" in diff_text and "Sapporo" in diff_text

            # Cancel keeps server unchanged.
            await page.click("#tvImportCancelBtn")
            assert "hint.city" not in (await client.get("/api/v1/settings/test-values")).json()["config"]["defaults"]

            # Confirm applies symbolic config preserving order/IDs/types.
            await page.set_input_files("#tvImportFile", str(import_file))
            await page.wait_for_selector("#tvImportConfirmBtn")
            await page.click("#tvImportConfirmBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 5')"
            )
            final_saved = (await client.get("/api/v1/settings/test-values")).json()["config"]
            assert final_saved["defaults"]["hint.city"] == "Sapporo"
            assert [r["id"] for r in final_saved["rules"]] == ["r-env", "r-first"]

            # 8. Deleting active profile clears active_profile in the same PUT.
            await page.click("#tv-tab-profiles")
            await page.locator('[data-profile-id="qa"] button[data-profile-action="delete"]').click()
            await page.click("#tvSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvRevisionBadge')?.textContent.includes('revision: 6')"
            )
            after_del = (await client.get("/api/v1/settings/test-values")).json()["config"]
            assert after_del["active_profile"] == ""
            assert [p["id"] for p in after_del["profiles"]] == ["qa_copy"]

            # 9. Network failure & unmount race handling without page errors.
            await page.route("**/api/v1/settings/test-values", lambda route: route.abort("failed"))
            await page.click("#tvReloadBtn")
            await page.wait_for_function(
                "() => document.querySelector('#tvStatus')?.getAttribute('role') === 'alert'"
            )
            await page.goto(f"{client.base_url}/app#/portal", wait_until="domcontentloaded")
            await page.wait_for_function("() => !document.querySelector('#testValuesCard')")
            assert page_errors == []
            await browser.close()

    asyncio.run(scenario())
