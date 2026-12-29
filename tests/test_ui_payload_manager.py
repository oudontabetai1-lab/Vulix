"""Settings > 検査値カタログの管理 (Payload Manager) UI テスト（headless Chromium・loopback のみ・スキャンなし）。

正常値との別領域・未適用明示・HTML 文字列の文字描画・組み込み出どころ参照複製・集合と順序・
履歴復元・409 下書き保持と選択・import 下見/確定・キーボード操作・ラベル・1440/1280/768 幅・秘密非漏洩を検証する。
"""
from __future__ import annotations

import asyncio
import json

from tests.test_scan_engine_arguments import _isolate, _serve
from tests.ui_harness import require_browser


def test_ui_payload_catalog_manager_flows_409_html_text_keyboard_and_widths(tmp_path, monkeypatch):
    require_browser()
    _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_TV_PC_UI_SECRET", "RAW_CATALOG_SECRET_VALUE_888")

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1440, "height": 900})

            put_urls = []
            page_errors = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("request", lambda req: put_urls.append(req.url)
                    if (req.method == "PUT" and "/api/v1/settings/payload-catalog" in req.url) else None)

            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            await page.wait_for_selector("#testValuesCard")
            await page.wait_for_selector("#payloadCatalogCard")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 0')"
            )

            # 初期表示では PUT しない。未適用の明示と正常値との分離を確認。
            assert put_urls == []
            notice_text = await page.locator("#pcNotAppliedNotice").text_content()
            assert "まだ使われません" in notice_text
            assert await page.locator("#testValuesCard").count() == 1
            assert await page.locator("#payloadCatalogCard").count() == 1

            # 1. 項目追加: HTML タグ文字列を含む無害な値が文字として描画され、HTML 解釈されない。
            html_like_val = '<b data-pc-injected="yes">plain-symbol-tag</b>'
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "sym-html")
            await page.fill("#pcEntryName", "<i>Tag Name</i>")
            await page.fill("#pcEntryLiteral", html_like_val)
            await page.fill("#pcEntryTags", "tag-one")
            await page.fill("#pcEntryPurpose", "text rendering check")
            await page.click("#pcEntryApplyBtn")

            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "sym-two")
            await page.fill("#pcEntryName", "Second Symbol")
            await page.fill("#pcEntryLiteral", "plain-symbol-2")
            await page.click("#pcEntryApplyBtn")

            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "sym-secret")
            await page.fill("#pcEntryName", "Secret Ref Entry")
            await page.select_option("#pcEntryValueKind", "secret_ref")
            await page.select_option("#pcEntrySecretSelect", "WSCAN_TV_PC_UI_SECRET")
            await page.click("#pcEntryApplyBtn")

            await page.click("#pcSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 1')"
            )
            assert len(put_urls) == 1
            assert await page.locator('#pcEntriesList b[data-pc-injected]').count() == 0
            assert await page.locator('#pcEntriesList i').count() == 0
            entries_text = await page.locator("#pcEntriesList").text_content()
            assert html_like_val in entries_text
            assert "RAW_CATALOG_SECRET_VALUE_888" not in (await page.locator("#payloadCatalogCard").text_content())
            assert "RAW_CATALOG_SECRET_VALUE_888" not in (await page.evaluate("() => JSON.stringify(localStorage)"))

            # 新版編集と無効化（旧版は残る）。
            await page.locator('[data-entry-id="sym-two"][data-entry-version="1"] button[data-entry-action="disable"]').click()
            assert await page.locator('[data-entry-id="sym-two"][data-entry-version="2"]').count() == 1

            # 2. 組み込み出どころタブ: 件数と未対応理由、参照複製（本文コピーなし）。
            await page.click("#pc-tab-sources")
            sources_text = await page.locator("#pcSourcesTable").text_content()
            assert "集合に入れられません" in sources_text
            await page.locator('button[data-copy-source="default:xss"]').click()
            await page.click("#pcSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 2')"
            )
            saved_after_copy = (await client.get("/api/v1/settings/payload-catalog")).json()["current"]
            copied = [e for e in saved_after_copy["entries"] if "source_ref" in e]
            assert len(copied) == 1 and "literal" not in copied[0]

            # 3. 集合と順番タブ: 集合作成・2 件追加・並び替え・選択集合保存。
            await page.click("#pc-tab-sets")
            await page.fill("#pcNewSetId", "xss-ordered")
            await page.select_option("#pcNewSetCheck", "xss")
            await page.select_option("#pcNewSetMode", "append")
            await page.click("#pcCreateSetBtn")
            await page.select_option("#pcSetAddRef-xss-ordered", "sym-html@1")
            await page.locator('[data-set-id="xss-ordered"] button[data-set-action="add-ref"]').click()
            await page.select_option("#pcSetAddRef-xss-ordered", "sym-two@1")
            await page.locator('[data-set-id="xss-ordered"] button[data-set-action="add-ref"]').click()
            await page.locator('[data-set-id="xss-ordered"] li[data-ref-key="sym-two@1"] button[data-ref-action="up"]').click()
            await page.select_option("#pcActiveSet-xss", "xss-ordered")
            await page.click("#pcSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 3')"
            )
            saved_sets = (await client.get("/api/v1/settings/payload-catalog")).json()["current"]
            assert [r["entry_id"] for r in saved_sets["sets"][0]["refs"]] == ["sym-two", "sym-html"]

            # 4. 履歴と復元タブ: revision 1 を新しい revision 4 として復元。
            await page.click("#pc-tab-history")
            await page.wait_for_selector('button[data-restore-revision="1"]')
            await page.click('button[data-restore-revision="1"]')
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 4')"
            )

            # 5. 409 競合: 下書きを消さずに選択できる。
            await page.click("#pc-tab-entries")
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "sym-draft-keep")
            await page.fill("#pcEntryName", "Draft Keep")
            await page.fill("#pcEntryLiteral", "draft-keep-value")
            await page.click("#pcEntryApplyBtn")

            # 別経路で revision を 4 -> 5 へ進める。
            latest_before = (await client.get("/api/v1/settings/payload-catalog")).json()
            assert (await client.put("/api/v1/settings/payload-catalog", json={
                "revision": latest_before["revision"], "current": latest_before["current"],
            })).status_code == 200

            await page.click("#pcSaveBtn")
            await page.wait_for_selector("#pcConflictBar:not([hidden])")
            # 利用者の入力が消えていないこと。
            assert await page.locator('[data-entry-id="sym-draft-keep"]').count() == 1
            await page.click("#pcConflictCheckBtn")
            await page.wait_for_selector("#pcConflictAdoptBtn")
            assert await page.locator("#pcConflictDiscardBtn").count() == 1
            await page.click("#pcConflictAdoptBtn")
            await page.click("#pcSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 6')"
            )

            # 6. 取り込みタブ: 下見 -> キャンセル -> 確定。
            await page.click("#pc-tab-transfer")
            await page.select_option("#pcImportFormat", "text")
            await page.select_option("#pcImportMode", "append")
            await page.fill("#pcImportText", "imported-symbol-a\n")
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")
            await page.click("#pcImportCancelBtn")
            assert (await client.get("/api/v1/settings/payload-catalog")).json()["revision"] == 6
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")
            await page.click("#pcImportConfirmBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 7')"
            )

            # 7. キーボード操作 (roving tabindex) とラベル検証。
            await page.locator("#pc-tab-entries").focus()
            await page.keyboard.press("ArrowRight")
            assert await page.evaluate("() => document.activeElement?.id") == "pc-tab-sources"
            await page.keyboard.press("End")
            assert await page.evaluate("() => document.activeElement?.id") == "pc-tab-transfer"
            await page.keyboard.press("Home")
            assert await page.evaluate("() => document.activeElement?.id") == "pc-tab-entries"

            unlabeled = await page.evaluate("""() => {
                const card = document.getElementById('payloadCatalogCard');
                const bad = [];
                for (const el of card.querySelectorAll('input, select, textarea')) {
                    if (el.type === 'hidden') continue;
                    const hasLabel = Boolean(el.closest('label') || el.getAttribute('aria-label')
                        || (el.id && card.querySelector(`label[for="${el.id}"]`)));
                    if (!hasLabel) bad.push(el.id || el.tagName);
                }
                return bad;
            }""")
            assert unlabeled == []

            # 8. 1440 / 1280 / 768 幅で横スクロールなし。
            for width, height in ((1440, 900), (1280, 800), (768, 1024)):
                await page.set_viewport_size({"width": width, "height": height})
                await page.wait_for_function("(w) => window.innerWidth === w", arg=width)
                overflow = await page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 1")
                assert not overflow, f"Horizontal overflow at {width}px"

            # 画面遷移でクリーンに破棄されエラーなし。
            await page.goto(f"{client.base_url}/app#/portal", wait_until="domcontentloaded")
            await page.wait_for_function("() => !document.querySelector('#payloadCatalogCard')")
            assert page_errors == []
            await browser.close()

    asyncio.run(scenario())


def test_ui_c4_unsaved_draft_confirm_guards_and_corrupt_409_handling(tmp_path, monkeypatch):
    """C4: 未保存下書きの確認（再読み込み/復元/取り込み確定/Settings 全体再読み込み）と破損時 409・stale 案内。"""
    require_browser()
    _isolate(monkeypatch, tmp_path)

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            # 履歴を持つ rev 1 を先に作っておく。
            cur0 = {
                "schema_version": 1,
                "entries": [{
                    "id": "base-sym", "version": 1, "enabled": True, "name": "Base",
                    "check": "xss", "category": "custom", "tags": [], "purpose": "",
                    "conditions": {}, "literal": "base-val",
                }],
                "sets": [], "active_selection": {},
            }
            assert (await client.put("/api/v1/settings/payload-catalog", json={"revision": 0, "current": cur0})).status_code == 200

            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1280, "height": 900})
            page_errors = []
            catalog_requests = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on("request", lambda req: catalog_requests.append((req.method, req.url))
                    if "/api/v1/settings/payload-catalog" in req.url else None)

            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            await page.wait_for_selector("#payloadCatalogCard")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 1')"
            )

            # 未保存の下書きを追加して dirty にする。
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "unsaved-draft-1")
            await page.fill("#pcEntryName", "Unsaved Draft")
            await page.fill("#pcEntryLiteral", "unsaved-val")
            await page.click("#pcEntryApplyBtn")
            assert await page.locator('[data-entry-id="unsaved-draft-1"]').count() == 1

            # 1. 再読み込み -> 確認ダイアログでキャンセルすると GET せず下書きが残る。
            before_cnt = len(catalog_requests)
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            assert len(catalog_requests) == before_cnt
            assert await page.locator('[data-entry-id="unsaved-draft-1"]').count() == 1

            # 2. 履歴復元 -> 確認ダイアログでキャンセルすると POST /restore せず下書きが残る。
            await page.click("#pc-tab-history")
            await page.wait_for_selector('button[data-restore-revision="0"]')
            before_restore = len([r for r in catalog_requests if r[0] == "POST" and "/restore" in r[1]])
            await page.click('button[data-restore-revision="0"]')
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            assert len([r for r in catalog_requests if r[0] == "POST" and "/restore" in r[1]]) == before_restore
            await page.click("#pc-tab-entries")
            assert await page.locator('[data-entry-id="unsaved-draft-1"]').count() == 1

            # 3. 取り込み確定 -> 確認ダイアログでキャンセルすると確定 POST せず下書きが残る。
            await page.click("#pc-tab-transfer")
            await page.select_option("#pcImportFormat", "text")
            await page.select_option("#pcImportMode", "append")
            await page.fill("#pcImportText", "cancel-me-line\n")
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")
            before_imp = len([r for r in catalog_requests if r[0] == "POST" and "/import" in r[1]])
            await page.click("#pcImportConfirmBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="cancel"]')
            assert len([r for r in catalog_requests if r[0] == "POST" and "/import" in r[1]]) == before_imp
            assert (await client.get("/api/v1/settings/payload-catalog")).json()["revision"] == 1
            await page.click("#pc-tab-entries")
            assert await page.locator('[data-entry-id="unsaved-draft-1"]').count() == 1

            # 4. Settings 全体 reload({skipIfDirty: true}) は未保存下書きがあるときカタログを再取得しない。
            skipped = await page.evaluate("""async () => {
                const calls = [];
                const mockApi = {
                    createScope: () => ({
                        get: async (p) => { calls.push(p); return { ok: true, status: 200, data: {
                            revision: 1, current: { schema_version: 1, entries: [], sets: [], active_selection: {} },
                            entries_page: { items: [], total: 0, offset: 0, limit: 100, has_more: false },
                            entry_compatibility: {}, sources: [], available_secret_refs: [],
                        }}; },
                        post: async () => ({ ok: true, status: 200, data: {} }),
                        request: async () => ({ ok: true, status: 200, data: {} }),
                        cancelAll: () => {},
                        getActiveCount: () => 0,
                    }),
                };
                const host = document.createElement('div');
                document.body.appendChild(host);
                const view = window.VulixSettingsModule.renderSettingsView(host, { api: mockApi });
                await new Promise(r => setTimeout(r, 20));
                host.querySelector('#pcAddEntryBtn').click();
                host.querySelector('#pcEntryId').value = 'dirty-keep';
                host.querySelector('#pcEntryLiteral').value = 'dirty-val';
                host.querySelector('#pcEntryApplyBtn').click();
                const before = calls.filter(p => p.startsWith('/api/v1/settings/payload-catalog')).length;
                view.reload();
                await new Promise(r => setTimeout(r, 20));
                const after = calls.filter(p => p.startsWith('/api/v1/settings/payload-catalog')).length;
                const kept = Boolean(host.querySelector('[data-entry-id="dirty-keep"]'));
                view.destroy();
                host.remove();
                return { before, after, kept };
            }""")
            assert skipped["kept"] is True and skipped["after"] == skipped["before"]

            # 5. 破損状態 (draft === null) で取り込み確定が 409 (preview_stale / revision_conflict) になっても例外なし＆再下見を案内。
            settings_file = tmp_path / "wscan_settings.json"
            settings_file.write_text(json.dumps({"payload_catalog": {"schema_version": 999}}), encoding="utf-8")
            # 確認ダイアログで破棄を承認して破損状態を読み込む。
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.wait_for_selector("#pcCorruptBar:not([hidden])")

            await page.click("#pcCorruptRecoverBtn")
            await page.select_option("#pcImportFormat", "text")
            await page.select_option("#pcImportMode", "replace")
            await page.fill("#pcImportText", "recover-sym\n")
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")

            # preview_stale 409 を模擬: 例外なし、#pcConflictBar は非表示、再下見を案内。
            async def fulfill_stale(route):
                body = route.request.post_data_json or {}
                if body.get("confirm") is True:
                    await route.fulfill(
                        status=409,
                        content_type="application/json",
                        body=json.dumps({"code": "preview_stale", "error": "stale"}),
                    )
                else:
                    await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog/import", fulfill_stale)
            await page.click("#pcImportConfirmBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcStatus')?.textContent.includes('再度「下見を実行」')"
            )
            assert await page.locator("#pcConflictBar").is_hidden()

            # 破損状態のまま revision_conflict 409 でも draft.entries で例外を出さない。
            await page.unroute("**/api/v1/settings/payload-catalog/import")
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")

            async def fulfill_rev_conflict(route):
                body = route.request.post_data_json or {}
                if body.get("confirm") is True:
                    await route.fulfill(
                        status=409,
                        content_type="application/json",
                        body=json.dumps({"code": "revision_conflict", "error": "conflict"}),
                    )
                else:
                    await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog/import", fulfill_rev_conflict)
            await page.click("#pcImportConfirmBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcStatus')?.getAttribute('role') === 'alert'"
            )
            assert await page.locator("#pcConflictBar").is_hidden()
            assert page_errors == []
            await browser.close()

    asyncio.run(scenario())


def test_ui_f2_f5_inflight_get_route_restore_editor_retention_and_contract_ref(tmp_path, monkeypatch):
    """F2/F5/軽微修正: GET 飛行中編集保持・ルート遷移復元と 409・beforeunload・エディタ入力維持・contract_ref 継承。"""
    require_browser()
    _isolate(monkeypatch, tmp_path)

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            # contract_ref を持つ初期項目を 1 件登録しておく。
            contract_ref = {"contract_id": "sym-contract", "version": 1, "digest": "a" * 64}
            seed = {
                "schema_version": 1,
                "entries": [{
                    "id": "seed-entry", "version": 1, "enabled": True, "name": "Seed Entry",
                    "check": "xss", "category": "custom", "tags": ["t1"], "purpose": "seed",
                    "conditions": {}, "contract_ref": contract_ref, "literal": "seed-val",
                }],
                "sets": [], "active_selection": {},
            }
            assert (await client.put("/api/v1/settings/payload-catalog", json={"revision": 0, "current": seed})).status_code == 200

            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1280, "height": 900})
            page_errors = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))

            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            await page.wait_for_selector("#payloadCatalogCard")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 1')"
            )

            # 1. 軽微修正: 既存項目を新版編集しても contract_ref が引き継がれる。
            await page.locator('[data-entry-id="seed-entry"][data-entry-version="1"] button[data-entry-action="edit"]').click()
            await page.fill("#pcEntryName", "Seed Entry v2")
            await page.click("#pcEntryApplyBtn")
            await page.click("#pcSaveBtn")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 2')"
            )
            saved_v2 = (await client.get("/api/v1/settings/payload-catalog")).json()["current"]["entries"]
            v2_item = next(e for e in saved_v2 if e["id"] == "seed-entry" and e["version"] == 2)
            assert v2_item.get("contract_ref") == contract_ref

            # 2. F2: 検索 GET が飛行中に編集しても、遅延到着した応答が下書きを上書きしない。
            gate = asyncio.Event()
            seen_delayed = asyncio.Event()

            async def delay_search(route):
                if "q=seed" in route.request.url:
                    seen_delayed.set()
                    await gate.wait()
                await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog*", delay_search)
            await page.fill("#pcFilterQuery", "seed")
            await page.click("#pcSearchBtn")
            await asyncio.wait_for(seen_delayed.wait(), timeout=5)

            # 飛行中に項目を追加して dirty にする（G3: 読み込み中表示から切り替わる）。
            assert "読み込み中" in (await page.locator("#pcStatus").text_content())
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "inflight-edit-1")
            await page.fill("#pcEntryName", "Inflight Seed Edit")
            await page.fill("#pcEntryLiteral", "seed-inflight-val")
            await page.click("#pcEntryApplyBtn")
            assert await page.locator('[data-entry-id="inflight-edit-1"]').count() == 1

            # 遅延 GET を解放しても下書きは消えず dirty のまま。G3: 「読み込み中…」が残らない。
            gate.set()
            await page.wait_for_timeout(150)
            await page.unroute("**/api/v1/settings/payload-catalog*")
            assert await page.locator('[data-entry-id="inflight-edit-1"]').count() == 1
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())
            assert "読み込み中" not in (await page.locator("#pcStatus").text_content())

            # 3. F5: エディタ入力中に検索しても入力が消えない & beforeunload が有効。
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "half-typed-id")
            await page.fill("#pcEntryLiteral", "half-typed-val")
            await page.click("#pcSearchBtn")
            assert await page.locator("#pcEntryEditor").count() == 1
            assert await page.locator("#pcEntryLiteral").input_value() == "half-typed-val"

            bu_prevented = await page.evaluate("""() => {
                const ev = new Event('beforeunload', { cancelable: true });
                window.dispatchEvent(ev);
                return ev.defaultPrevented;
            }""")
            assert bu_prevented is True

            # 保存先（localStorage / sessionStorage）には書かない。
            storage_dump = await page.evaluate("() => JSON.stringify(localStorage) + JSON.stringify(sessionStorage)")
            assert "inflight-edit-1" not in storage_dump and "half-typed-val" not in storage_dump

            # 4. F5: 他画面 (#/portal) へ移動しても確認なしで遷移し、戻ると下書き・編集中入力・基準 revision が復元される。
            await page.click('[data-route="portal"]')
            await page.wait_for_function("() => !document.querySelector('#payloadCatalogCard')")

            # 離れている間に別操作で revision を 2 -> 3 へ進める。
            cur_srv = (await client.get("/api/v1/settings/payload-catalog")).json()
            assert (await client.put("/api/v1/settings/payload-catalog", json={
                "revision": cur_srv["revision"], "current": cur_srv["current"],
            })).status_code == 200

            await page.click('[data-route="settings"]')
            await page.wait_for_selector("#payloadCatalogCard")
            assert await page.locator('[data-entry-id="inflight-edit-1"]').count() == 1
            assert await page.locator("#pcEntryLiteral").input_value() == "half-typed-val"
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())

            # 古い revision 2 のまま保存すると既存の 409 フローに乗り、エディタ入力も消えない。
            await page.click("#pcSaveBtn")
            await page.wait_for_selector("#pcConflictBar:not([hidden])")
            assert await page.locator("#pcEntryLiteral").input_value() == "half-typed-val"

            # 再読み込み（下書き破棄を確認）してもエディタ入力は維持される。
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 3')"
            )
            assert await page.locator("#pcEntryLiteral").input_value() == "half-typed-val"

            # エディタを閉じて未保存が無くなれば beforeunload は発火しない。
            await page.click("#pcEntryCancelBtn")
            bu_clean = await page.evaluate("""() => {
                const ev = new Event('beforeunload', { cancelable: true });
                window.dispatchEvent(ev);
                return ev.defaultPrevented;
            }""")
            assert bu_clean is False
            assert page_errors == []
            await browser.close()

    asyncio.run(scenario())


def test_ui_g1_g2_g3_reload_fail_write_inert_and_loading_status(tmp_path, monkeypatch):
    """G1/G2/G3: 再読み込み失敗時の未保存保持・書込中の inert とフォーカス/aria-live 維持・廃棄 GET 後の読み込み中クリア。"""
    require_browser()
    _isolate(monkeypatch, tmp_path)

    async def scenario():
        from playwright.async_api import async_playwright

        async with _serve(monkeypatch) as client, async_playwright() as pw:
            seed = {
                "schema_version": 1,
                "entries": [{
                    "id": "g-seed", "version": 1, "enabled": True, "name": "Seed",
                    "check": "xss", "category": "custom", "tags": [], "purpose": "seed",
                    "conditions": {}, "literal": "seed-val",
                }],
                "sets": [], "active_selection": {},
            }
            assert (await client.put("/api/v1/settings/payload-catalog", json={"revision": 0, "current": seed})).status_code == 200

            browser = await pw.chromium.launch(headless=True)
            page = await browser.new_page(viewport={"width": 1280, "height": 900})
            page_errors = []
            page.on("pageerror", lambda exc: page_errors.append(str(exc)))

            await page.goto(f"{client.base_url}/app#/settings", wait_until="domcontentloaded")
            await page.wait_for_selector("#payloadCatalogCard")
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 1')"
            )

            # --- G1: 再読み込み確認後の GET 失敗 (500 / 通信断) でも dirty と下書きが失われない ---
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "g1-unsaved")
            await page.fill("#pcEntryName", "G1 Unsaved")
            await page.fill("#pcEntryLiteral", "g1-val")
            await page.click("#pcEntryApplyBtn")
            assert await page.locator('[data-entry-id="g1-unsaved"]').count() == 1

            async def fail_get_500(route):
                if route.request.method == "GET":
                    await route.fulfill(status=500, content_type="application/json", body=json.dumps({"error": "server boom"}))
                else:
                    await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog", fail_get_500)
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.wait_for_function("() => document.querySelector('#pcStatus')?.getAttribute('role') === 'alert'")
            await page.unroute("**/api/v1/settings/payload-catalog")

            # 下書きは画面に残り、未保存表示・beforeunload・画面遷移後の復元もすべて有効のまま。
            assert await page.locator('[data-entry-id="g1-unsaved"]').count() == 1
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())
            assert await page.evaluate("""() => {
                const ev = new Event('beforeunload', { cancelable: true });
                window.dispatchEvent(ev);
                return ev.defaultPrevented;
            }""") is True

            # 通信断 (network error) でも同様に dirty が落ちない。
            async def abort_get(route):
                if route.request.method == "GET":
                    await route.abort("failed")
                else:
                    await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog", abort_get)
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.wait_for_function("() => document.querySelector('#pcStatus')?.textContent.includes('接続できません')")
            await page.unroute("**/api/v1/settings/payload-catalog")
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())

            # 他画面へ移って戻っても下書きが保持されている。
            await page.click('[data-route="portal"]')
            await page.wait_for_function("() => !document.querySelector('#payloadCatalogCard')")
            await page.click('[data-route="settings"]')
            await page.wait_for_selector("#payloadCatalogCard")
            assert await page.locator('[data-entry-id="g1-unsaved"]').count() == 1
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())

            # G1+G3: 破棄同意後の GET 飛行中に新規編集したら、その編集が残り「読み込み中…」も残らない。
            reload_seen = asyncio.Event()
            reload_release = asyncio.Event()

            async def delay_reload_get(route):
                if route.request.method == "GET":
                    reload_seen.set()
                    await reload_release.wait()
                await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog", delay_reload_get)
            await page.click("#pcReloadBtn")
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await asyncio.wait_for(reload_seen.wait(), timeout=5)
            assert "読み込み中" in (await page.locator("#pcStatus").text_content())

            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "g1-edited-during-reload")
            await page.fill("#pcEntryLiteral", "g1-new-val")
            await page.click("#pcEntryApplyBtn")
            reload_release.set()
            await page.wait_for_timeout(150)
            await page.unroute("**/api/v1/settings/payload-catalog")
            assert await page.locator('[data-entry-id="g1-edited-during-reload"]').count() == 1
            assert "未保存" in (await page.locator("#pcDirtyBadge").text_content())
            assert "読み込み中" not in (await page.locator("#pcStatus").text_content())

            # --- G2: save / restoreRevision / import confirm の応答待ち中は操作部が inert、終了後に解除＆フォーカス維持、aria-live は読める ---
            put_seen = asyncio.Event()
            put_release = asyncio.Event()
            puts = []

            async def delay_put(route):
                if route.request.method == "PUT":
                    puts.append(route.request)
                    put_seen.set()
                    await put_release.wait()
                await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog", delay_put)
            await page.locator("#pcSaveBtn").focus()
            await page.keyboard.press("Enter")
            await asyncio.wait_for(put_seen.wait(), timeout=5)

            locked_state = await page.evaluate("""() => {
                const area = document.getElementById('pcInteractiveArea');
                const st = document.getElementById('pcStatus');
                const addBtn = document.getElementById('pcAddEntryBtn');
                if (addBtn) addBtn.focus();
                return {
                    areaInert: Boolean(area && area.inert),
                    areaBusy: area ? area.getAttribute('aria-busy') : null,
                    statusLive: st ? st.getAttribute('aria-live') : null,
                    statusInInert: Boolean(st && st.closest('[inert]')),
                    statusText: st ? st.textContent : '',
                    addTookFocus: Boolean(addBtn && document.activeElement === addBtn),
                };
            }""")
            assert locked_state["areaInert"] is True
            assert locked_state["areaBusy"] == "true"
            assert locked_state["statusLive"] == "polite"
            assert locked_state["statusInInert"] is False
            assert "保存中" in locked_state["statusText"]
            assert locked_state["addTookFocus"] is False
            # 押した保存ボタンは inert の直後も activeElement に残ることがあり、ブラウザが次の描画で外す。
            await page.wait_for_function(
                "() => !document.getElementById('pcInteractiveArea').contains(document.activeElement)",
                timeout=5000,
            )

            put_release.set()
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 2')"
            )
            await page.unroute("**/api/v1/settings/payload-catalog")
            assert len(puts) == 1
            after_save = await page.evaluate("""() => ({
                areaInert: Boolean(document.getElementById('pcInteractiveArea')?.inert),
                activeId: document.activeElement?.id || '',
                insideCard: Boolean(document.getElementById('payloadCatalogCard')?.contains(document.activeElement)),
            })""")
            assert after_save["areaInert"] is False
            assert after_save["insideCard"] is True
            assert after_save["activeId"] == "pcSaveBtn"

            # PUT 失敗 (500) でも inert が必ず解除されフォーカスが失われない。
            await page.click("#pcAddEntryBtn")
            await page.fill("#pcEntryId", "g2-err-check")
            await page.fill("#pcEntryLiteral", "err-val")
            await page.click("#pcEntryApplyBtn")

            async def fail_put_500(route):
                if route.request.method == "PUT":
                    await route.fulfill(status=500, content_type="application/json", body=json.dumps({"error": "put failed"}))
                else:
                    await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog", fail_put_500)
            await page.locator("#pcSaveBtn").focus()
            await page.keyboard.press("Enter")
            await page.wait_for_function("() => document.querySelector('#pcStatus')?.getAttribute('role') === 'alert'")
            await page.unroute("**/api/v1/settings/payload-catalog")
            after_err = await page.evaluate("""() => ({
                areaInert: Boolean(document.getElementById('pcInteractiveArea')?.inert),
                insideCard: Boolean(document.getElementById('payloadCatalogCard')?.contains(document.activeElement)),
            })""")
            assert after_err["areaInert"] is False and after_err["insideCard"] is True

            # restoreRevision の応答待ち中も inert、完了後に解除＆フォーカス維持。
            await page.click("#pc-tab-history")
            await page.wait_for_selector('button[data-restore-revision="1"]')
            restore_seen = asyncio.Event()
            restore_release = asyncio.Event()

            async def delay_restore(route):
                restore_seen.set()
                await restore_release.wait()
                await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog/restore", delay_restore)
            await page.click('button[data-restore-revision="1"]')
            await page.wait_for_selector('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await page.click('dialog.confirm-dialog button[data-confirm-action="confirm"]')
            await asyncio.wait_for(restore_seen.wait(), timeout=5)
            assert await page.evaluate("() => Boolean(document.getElementById('pcInteractiveArea')?.inert)") is True
            assert await page.evaluate("() => !document.getElementById('pcStatus')?.closest('[inert]')") is True

            restore_release.set()
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 3')"
            )
            await page.wait_for_timeout(150)
            await page.unroute("**/api/v1/settings/payload-catalog/restore")
            after_restore = await page.evaluate("""() => ({
                areaInert: Boolean(document.getElementById('pcInteractiveArea')?.inert),
                insideCard: Boolean(document.getElementById('payloadCatalogCard')?.contains(document.activeElement)),
            })""")
            assert after_restore["areaInert"] is False and after_restore["insideCard"] is True

            # import confirm の応答待ち中も inert、完了後に解除＆フォーカスが pcImportPreviewBtn へ戻る。
            await page.click("#pc-tab-transfer")
            await page.select_option("#pcImportFormat", "text")
            await page.select_option("#pcImportMode", "append")
            await page.fill("#pcImportText", "g2-imported-sym\n")
            await page.click("#pcImportPreviewBtn")
            await page.wait_for_selector("#pcImportConfirmBtn")

            imp_seen = asyncio.Event()
            imp_release = asyncio.Event()

            async def delay_import_confirm(route):
                body = route.request.post_data_json or {}
                if body.get("confirm") is True:
                    imp_seen.set()
                    await imp_release.wait()
                await route.continue_()

            await page.route("**/api/v1/settings/payload-catalog/import", delay_import_confirm)
            await page.locator("#pcImportConfirmBtn").focus()
            await page.keyboard.press("Enter")
            await asyncio.wait_for(imp_seen.wait(), timeout=5)
            imp_locked = await page.evaluate("""() => ({
                areaInert: Boolean(document.getElementById('pcInteractiveArea')?.inert),
                statusInInert: Boolean(document.getElementById('pcStatus')?.closest('[inert]')),
                statusText: document.getElementById('pcStatus')?.textContent || '',
            })""")
            assert imp_locked["areaInert"] is True
            assert imp_locked["statusInInert"] is False
            assert "確定" in imp_locked["statusText"]

            imp_release.set()
            await page.wait_for_function(
                "() => document.querySelector('#pcRevisionBadge')?.textContent.includes('revision: 4')"
            )
            await page.unroute("**/api/v1/settings/payload-catalog/import")
            after_imp = await page.evaluate("""() => ({
                areaInert: Boolean(document.getElementById('pcInteractiveArea')?.inert),
                activeId: document.activeElement?.id || '',
                insideCard: Boolean(document.getElementById('payloadCatalogCard')?.contains(document.activeElement)),
            })""")
            assert after_imp["areaInert"] is False
            assert after_imp["insideCard"] is True
            assert after_imp["activeId"] == "pcImportPreviewBtn"

            assert page_errors == []
            await browser.close()

    asyncio.run(scenario())
