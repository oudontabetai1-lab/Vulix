"""右ペインと探索開始面を実ブラウザと実 API で操作する。"""
import pytest
from pathlib import Path

from tests.ui_harness import UIHarness, STANDARD_VIEWPORTS, require_browser
from wscan.monitor import SESSION_COOKIE, _session_value


def test_notification_badge_marks_incomplete_unread_count():
    require_browser()
    with UIHarness() as harness:
        page = harness.new_page(**STANDARD_VIEWPORTS[1280])
        page.goto(harness.server_url + "/app")
        page.add_script_tag(path=str(Path("templates/ui/advisor-panel-module.js").resolve()))
        page.evaluate("""() => {
            const button = document.getElementById('wsNotificationsBtn');
            button.id = 'originalNotifications';
            const badge = document.createElement('button'); badge.id = 'wsNotificationsBtn';
            document.body.append(badge);
            VulixAdvisorPanel.createNotifications({document, getAssessmentId:()=> 'default', open:()=>{},
                api:{createScope:()=> ({get:async()=> ({ok:true, data:{unread_count:1000,
                    unread_count_is_lower_bound:true, preferences:{frequency:'immediate'}, delivery:{}}})})}});
        }""")
        page.wait_for_function("() => document.getElementById('wsNotificationsBtn').textContent.includes('1000')")
        assert page.locator("#wsNotificationsBtn").text_content() == "通知 1000+ 件"


@pytest.mark.parametrize("outcome", ["failure", "exception", "success", "missing_data"])
def test_advisor_review_does_not_report_success_before_memory_settles(outcome):
    require_browser()
    with UIHarness() as harness:
        page = harness.new_page(**STANDARD_VIEWPORTS[1280])
        page.goto(harness.server_url + "/app")
        page.add_script_tag(path=str(Path("templates/ui/advisor-panel-module.js").resolve()))
        page.evaluate("missing => { window.reviewMissingData = missing; }", outcome == "missing_data")
        page.evaluate("""async () => {
            const host = document.createElement('div'); host.id = 'save-test'; document.body.append(host);
            const api = {
                get: async path => path.includes('advisor-cards')
                    ? {ok:true, data:{review_available:true, cards:[{id:'card', version:1}]}}
                    : path.includes('notifications')
                    ? {ok:true, data:{preferences:{}, notifications:[]}} : {ok:false},
                post: async path => path.endsWith('/review') ? {ok:true, data:window.reviewMissingData ? undefined : {id:'card', version:2}}
                    : new Promise((resolve, reject) => { window.finishMemory = resolve; window.rejectMemory = reject; }),
            };
            await VulixAdvisorPanel.render({api, document, host, assessmentId:'default',
                scanId:'fixture', attachItem:()=>{}, isCurrent:()=>true});
            host.querySelectorAll('details').forEach(el => el.open = true);
        }""")
        host = page.locator("#save-test")
        host.get_by_role("button", name="保留", exact=True).click()
        page.wait_for_function("() => typeof window.finishMemory === 'function'")
        assert "保存しました" not in host.get_by_role("status").text_content()
        host.get_by_label("証跡またはノート").fill("parallel note")
        host.get_by_role("button", name="Assessment にノートを保存", exact=True).click()
        assert "保存しました" not in host.get_by_role("status").text_content()
        if outcome == "exception":
            page.evaluate("() => { window.rejectMemory(new Error()); }")
        else:
            page.evaluate("ok => { window.finishMemory({ok}); }", outcome in {"success", "missing_data"})
        if outcome in {"success", "missing_data"}:
            page.wait_for_function("() => document.querySelector('#save-test [role=status]').textContent.includes('保存しました')")
            return
        page.wait_for_function("() => document.querySelector('#save-test [role=status]').textContent.includes('保存に失敗')")
        assert "保存しました" not in host.get_by_role("status").text_content()


@pytest.mark.parametrize("width", [1440, 1280, 768])
def test_advisor_attach_question_evidence_note_and_return(width):
    require_browser()
    with UIHarness(auth_token="local-ui-fixture") as harness:
        harness.seed_representative_scans()
        page = harness.new_page(**STANDARD_VIEWPORTS[width])
        page.context.add_cookies([{"name": SESSION_COOKIE, "value": _session_value("local-ui-fixture"), "url": harness.server_url}])
        page.goto(harness.server_url + "/app#/findings?scan=20261026_100000")
        page.locator(".ctx-attach-btn").first.click()
        page.wait_for_selector(".ctx-chat-chip code")
        assert page.locator(".ctx-chat-chip code").first.text_content().startswith("ev:")
        page.get_by_label("Advisor パネル幅").focus()
        page.keyboard.press("ArrowRight")
        assert page.locator("#contextChatPanel").bounding_box()["width"] <= width
        page.locator("#ctxChatQuestionInput").fill("記録された根拠と不足している情報を教えてください")
        page.locator("#ctxChatSendBtn").click()
        page.wait_for_function("() => document.querySelector('#ctxChatStatusRegion').textContent.includes('回答状態:')")
        page.get_by_text("ノート・証跡を追加", exact=True).click()
        page.get_by_label("証跡またはノート", exact=True).fill("保存済み根拠を確認。次は手動検査設定を確認する。")
        page.get_by_role("button", name="Assessment にノートを保存", exact=True).click()
        page.wait_for_function("() => document.querySelector('#ctxAdvisorTools [role=status]').textContent === 'ノートを保存しました。'")
        assert (Path(harness._temp_dir.name) / "state" / "assessment_memory").is_dir()
        harness.save_doc_image(page, f"workspace-advisor-{width}")
        page.get_by_role("link", name="手動検査の設定へ戻る", exact=True).click()
        page.wait_for_url("**/app#/setup")
        page.keyboard.press("Escape")
        assert page.locator("#contextChatPanel").is_hidden()
        harness.assert_no_errors(page)


def test_exploration_preflight_manual_start_stop_and_unavailable_reasons():
    require_browser()
    with UIHarness() as harness:
        page = harness.new_page(**STANDARD_VIEWPORTS[1440])
        page.goto(harness.server_url + "/app#/setup")
        host = page.locator("#workspaceExploration")
        host.get_by_role("heading", name="探索専用プロファイル").wait_for()
        choices = host.locator("input[type=checkbox]")
        assert choices.count() == 5
        assert host.locator('input[type=checkbox][value="llm_browser_agent"]').is_disabled()
        assert "権限不足" in host.text_content() or "LLM 無効" in host.text_content()
        host.locator('input[type=checkbox][value="manual_observation"]').check()
        host.get_by_role("button", name="選択方式の範囲を確認").click()
        confirm = host.get_by_role("button", name="許可対象・操作範囲・セッション・予算を確認して開始")
        confirm.wait_for()
        assert '"zero_additional_tx": true' in host.text_content()
        assert all("403" in error for error in harness.get_errors(page))
        harness.clear_errors(page)
        confirm.click()
        stop = host.get_by_role("button", name="手動観測 を停止")
        page.wait_for_function("() => [...document.querySelectorAll('#workspaceExploration button')].some(b => b.textContent === '手動観測 を停止' && !b.disabled)")
        harness.save_doc_image(page, "workspace-exploration")
        stop.click()
        page.wait_for_function("() => [...document.querySelectorAll('#workspaceExploration button')].some(b => b.textContent === '手動観測 を停止' && b.disabled)")
        harness.assert_no_errors(page)


def _open_authenticated(harness, width, hash_path):
    page = harness.new_page(**STANDARD_VIEWPORTS[width])
    page.context.add_cookies([{"name": SESSION_COOKIE, "value": _session_value("local-ui-fixture"), "url": harness.server_url}])
    page.goto(harness.server_url + "/app" + hash_path)
    return page


def test_advisor_review_buttons_popover_and_browser_workbench_bridge():
    require_browser()
    with UIHarness(auth_token="local-ui-fixture") as harness:
        harness.seed_representative_scans()
        page = _open_authenticated(harness, 1280, "#/findings?scan=20261026_100000")

        page.locator(".ctx-attach-btn").first.click()
        page.wait_for_selector(".ctx-chat-chip code")

        # Popover は実クリックで開き、Escape で閉じる
        page.get_by_role("button", name="Advisor の機能と権限", exact=True).click()
        assert page.locator("#ctxAdvisorHelp").evaluate("el => el.matches(':popover-open')")
        assert "対象への送信や検査は実行しません" in page.locator("#ctxAdvisorHelp").text_content()
        page.keyboard.press("Escape")
        assert not page.locator("#ctxAdvisorHelp").evaluate("el => el.matches(':popover-open')")

        # 提案レビュー: 保留を実クリックし、履歴が保存されて状態表示が更新される
        page.locator("#contextChatPanel summary", has_text="手動分析・再分析・提案レビュー").click()
        first_card = page.locator("#ctxAdvisorTools details details").first
        first_card.locator("summary").click()
        first_card.get_by_label("分析・レビュー理由").fill("根拠を再確認するため保留")
        first_card.get_by_role("button", name="保留", exact=True).click()
        status = page.locator("#ctxAdvisorTools [role=status]").first
        page.wait_for_function(
            "() => document.querySelector('#ctxAdvisorTools [role=status]').textContent.includes('レビュー履歴を保存しました')")
        assert "hold" in first_card.locator("pre").text_content()
        assert status.text_content()

        # Browser Workbench の「Advisor へ添付」。保存済みでない画面は理由が出る
        page.goto(harness.server_url + "/app#/monitor?scan=20261026_100000")
        page.reload()
        page.wait_for_function("() => document.getElementById('monitorFrame').contentWindow.attachRemoteToAdvisor")
        frame = next(f for f in page.frames if f != page.main_frame and f.url.endswith("/monitor"))
        frame.evaluate("""() => {
          document.getElementById('remoteNavUrl').value = 'http://unsaved.invalid/page';
          attachRemoteToAdvisor();
        }""")
        page.wait_for_function(
            "() => document.querySelector('#ctxChatStatusRegion').textContent.includes('保存済み証跡がありません')")
        harness.assert_no_errors(page)


def test_manual_crawl_advisor_attachment_uses_saved_context_only():
    from contextlib import ExitStack
    import json
    import os
    from urllib.parse import urlsplit
    from tests.test_workspace_advisor_and_exploration import _start_counting_target_server

    require_browser()
    with ExitStack() as cleanup, UIHarness(auth_token="local-ui-fixture") as harness:
        harness.seed_representative_scans()
        target, target_url, target_hits = _start_counting_target_server()
        cleanup.callback(target.server_close)
        cleanup.callback(target.shutdown)
        for path in harness.output_dir.rglob("*.json"):
            text = path.read_text()
            path.write_text(text.replace("http://store.internal.local", target_url))
        page = harness.new_page(**STANDARD_VIEWPORTS[1280])
        page.context.add_cookies([{"name": SESSION_COOKIE, "value": _session_value("local-ui-fixture"), "url": harness.server_url}])
        remote = {"running": True, "streaming": True, "urls": [], "url_count": 0}
        page.route("**/api/v1/manual-crawl/status", lambda route: route.fulfill(
            content_type="application/json", body=json.dumps(remote)))
        page.goto(harness.server_url + "/app#/setup?scan=20261026_100000&focus=manual-crawl")
        panel = page.locator("#manualCrawlPanel")
        panel.wait_for()
        page.wait_for_function("() => !document.getElementById('manualCrawlRemoteWrap').hidden")
        evidence = os.environ.get("WSCAN_EVIDENCE_DIR")
        button = panel.get_by_role("button", name="Advisor へ添付（読取専用）", exact=True)
        if evidence and button.count() == 0:
            panel.screenshot(path=str(Path(evidence) / "manual-crawl-before.png"))
        assert button.count() == 1

        requests = []
        page.on("request", lambda req: requests.append(req))
        page.locator("#manualCrawlNavUrl").fill(target_url + "/search?q=test")
        button.focus()
        page.keyboard.press("Enter")
        page.wait_for_function("() => document.querySelector('#ctxChatStatusRegion').textContent.includes('を添付しました')")
        writes = [req.post_data_json for req in requests if req.method == "PUT" and req.url.endswith("/context")]
        assert len(writes) == 1
        assert writes[0]["item"]["kind"] == "page"
        assert writes[0]["scan_id"] == "20261026_100000"
        assert writes[0]["assessment_id"] == "default"
        assert set(writes[0]["item"]) == {"kind", "item_id", "scan_id", "assessment_id"}
        assert all(req.url.startswith(harness.server_url + "/") for req in requests)
        assert not any(req.url.endswith("/messages") for req in requests)
        assert target_hits == []
        if evidence:
            page.screenshot(path=str(Path(evidence) / "manual-crawl-after.png"))
            (Path(evidence) / "advisor-api-trace.json").write_text(json.dumps({
                "requests": [{"method": req.method, "path": urlsplit(req.url).path} for req in requests],
                "context_writes": writes, "target_request_count": len(target_hits),
                "remote_status": "mocked", "advisor_api": "real",
            }, ensure_ascii=False, indent=2))
        page.keyboard.press("Escape")

        # 秘密付き・未保存URLは本文や認証情報を送らず、既存の理由表示に進む。
        requests.clear()
        page.locator("#manualCrawlNavUrl").fill("http://user:dummy-password@store.internal.local/unsaved?token=dummy-token")
        button.focus()
        page.keyboard.press("Space")
        page.wait_for_function("() => document.querySelector('#ctxChatStatusRegion').textContent.includes('保存済み証跡がありません')")
        assert not any(req.method == "PUT" and req.url.endswith("/context") for req in requests)
        assert "dummy-password" not in " ".join(req.post_data or "" for req in requests)
        assert "dummy-token" not in " ".join(req.url + (req.post_data or "") for req in requests)
        assert target_hits == []
        page.keyboard.press("Escape")

        page.evaluate("() => { window.VulixContextChat = null; }")
        button.click()
        assert "Advisor を利用できません" in page.locator("#manualCrawlAdvisorHint").text_content()
        remote.update(running=False, streaming=False)
        page.locator("#manualCrawlRefreshBtn").click()
        page.wait_for_function("() => document.getElementById('manualCrawlRemoteWrap').hidden")
        assert "遠隔ブラウザが動いていません" in page.locator("#manualCrawlAdvisorHint").text_content()
        if evidence:
            panel.screenshot(path=str(Path(evidence) / "manual-crawl-unavailable.png"))
        page.evaluate("""() => {
            document.documentElement.lang = 'en';
            document.getElementById('manualCrawlPanel').remove();
            const host = document.createElement('div'); document.body.append(host);
            window.englishManualPanel = VulixManualCrawlPanel.mount(host, {
                api: {get:async()=>({ok:true,data:{running:false}}), post:async()=>({ok:true})},
            });
        }""")
        english = page.get_by_role("button", name="Attach to Advisor (read-only)", exact=True)
        english.focus()
        page.keyboard.press("Enter")
        assert english.get_attribute("aria-disabled") == "true"
        assert english.get_attribute("aria-describedby") == "manualCrawlAdvisorHint"
        assert "The remote browser is not running" in page.locator("#manualCrawlAdvisorHint").last.text_content()
        page.evaluate("() => englishManualPanel.destroy()")
        harness.assert_no_errors(page)


def test_notification_panel_reports_remaining_and_loads_more():
    require_browser()
    import json
    with UIHarness(auth_token="local-ui-fixture") as harness:
        harness.seed_representative_scans()
        (harness.output_dir / "20261026_100000" / "passive_alerts.json").write_text(json.dumps({"alerts": [
            {"alert_id": f"ui-{i}", "rule_id": f"ui-rule-{i}", "severity": "low",
             "url": f"http://store.internal.local/p/{i}", "evidence": {"reason": f"reason {i}"}}
            for i in range(120)]}), encoding="utf-8")
        page = _open_authenticated(harness, 1280, "#/findings?scan=20261026_100000")
        page.locator(".ctx-attach-btn").first.click()
        page.wait_for_selector(".ctx-chat-chip code")
        page.locator("#contextChatPanel summary", has_text="通知（受動アラート・分析結果）").click()
        panel = page.locator("#ctxAdvisorTools")
        panel.get_by_text("あと 70 件は未表示です。").wait_for()
        assert "全 120 件" in panel.text_content()
        panel.get_by_role("button", name="さらに読み込む").click()
        panel.get_by_text("あと 20 件は未表示です。").wait_for()
        panel.get_by_role("button", name="さらに読み込む").click()
        page.wait_for_function("() => !document.querySelector('#ctxAdvisorTools [data-more]')")
        titles = panel.locator("details details summary", has_text="受動アラート")
        assert titles.count() == 120
        harness.assert_no_errors(page)


@pytest.mark.parametrize('transition', ['scan', 'deactivate', 'destroy', 'none'])
@pytest.mark.parametrize('stage', ['status', 'catalog', 'create', 'conversation'])
def test_pending_manual_attachment_is_cancelled(transition, stage):
    import json
    require_browser()
    with UIHarness(auth_token='local-ui-fixture') as harness:
        harness.seed_representative_scans()
        root=harness.output_dir
        # Two saved scans for the same site: the page identity must stay scan-bound.
        source=json.loads((root/'20261026_100000'/'evidence.json').read_text())
        (root/'20261026_102000'/'evidence.json').write_text(json.dumps(source))
        page=harness.new_page(**STANDARD_VIEWPORTS[1280])
        page.set_default_timeout(5000)
        page.context.add_cookies([{'name':SESSION_COOKIE,'value':_session_value('local-ui-fixture'),'url':harness.server_url}])
        page.route('**/api/v1/manual-crawl/status', lambda route: route.fulfill(
            content_type='application/json',body=json.dumps({'running':True,'streaming':True,'urls':[]})))
        page.goto(harness.server_url+'/app#/setup?scan=20261026_100000&focus=manual-crawl')
        page.wait_for_function("() => !document.getElementById('manualCrawlRemoteWrap').hidden")
        if transition in {'destroy', 'deactivate'}:
            page.evaluate("""() => {
                document.getElementById('manualCrawlPanel').remove();
                const host=document.createElement('div');document.body.append(host);
                window.reviewPanel=VulixManualCrawlPanel.mount(host,{api:new VulixApiClient.ApiClient(),
                  getTargetUrl:()=>'', getAuthToken:()=>''});
            }""")
            # Use local status as in the normal panel; no remote browser runs here.
            page.wait_for_function("() => !document.getElementById('manualCrawlRemoteWrap').hidden")
        if stage == 'conversation':
            response = page.request.post(harness.server_url + '/api/v1/context-chat/conversations', data={
                'assessment_id': 'default', 'scan_id': '20261026_100000', 'attached_items': []})
            assert response.status == 201
        held=[]
        def hold(route):
            matches = route.request.method == ('POST' if stage == 'create' else 'GET')
            if matches and not held:
                held.append(route)
            else:
                route.continue_()
        endpoint = 'conversations/*' if stage == 'conversation' else ('conversations' if stage == 'create' else stage)
        page.route('**/api/v1/context-chat/' + endpoint + '*', hold)
        page.evaluate("""() => {
            const original=VulixContextChat.attachPageUrl;
            VulixContextChat.attachPageUrl=async(...args)=> {
                try {return await original(...args);}
                finally {window.reviewAttachFinished=true;}
            };
        }""")
        requests=[]
        page.on('request',lambda req: requests.append(req))
        page.locator('#manualCrawlNavUrl').fill('http://store.internal.local/search?q=test')
        page.locator('#manualCrawlAdvisorBtn').click()
        for _ in range(100):
            if held: break
            page.wait_for_timeout(20)
        assert held
        if transition=='scan':
            page.evaluate("() => {location.hash='#/findings?scan=20261026_102000';}")
            page.wait_for_function("() => VulixAppShell.getActiveScanId()==='20261026_102000'")
        elif transition in {'destroy', 'deactivate'}:
            page.evaluate('method => reviewPanel[method]()', transition)
        held[0].continue_()
        page.wait_for_function('() => window.reviewAttachFinished===true')
        writes=[r.post_data_json for r in requests if r.method=='PUT' and r.url.endswith('/context')]
        assert len(writes) == (1 if transition == 'none' else 0)
        if writes: assert writes[0]['scan_id'] == '20261026_100000'
        assert page.locator('#contextChatPanel').is_visible()
        page.wait_for_function("() => document.getElementById('ctxChatAdvisorBanner').dataset.state !== 'loading'")
        expected_scan = '20261026_102000' if transition == 'scan' else '20261026_100000'
        assert page.locator('#ctxChatScanSelect').input_value() == expected_scan
        if transition != 'none' and stage != 'create':
            assert not [r for r in requests if r.method == 'POST' and r.url.endswith('/context-chat/conversations')]
