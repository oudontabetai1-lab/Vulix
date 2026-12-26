"""/app の設定の書き出し・読み込み・自動設定・再開の画面。"""
from __future__ import annotations

import json

from wscan.checkpoint import CheckpointState, save_checkpoint
from tests.ui_harness import UIHarness, ui_harness  # noqa: F401

SECRET = "Dummy-Secret-Value-57"
TARGET = "http://127.0.0.1:9/app"
INSTANCE = "document.getElementById('setupSurface')._setupInstance"
PAYLOAD = "() => window.VulixSetupModule.buildScanPayload('normal', {document})"


def _open_setup(harness: UIHarness):
    page = harness.new_page()
    page.goto(f"{harness.server_url}/app#/setup", wait_until="domcontentloaded")
    page.wait_for_selector("#setupTransferStatus", state="attached")
    page.wait_for_selector("#setupChecks input[data-check]", state="attached")
    return page


def _import(page, content, name="config.json"):
    body = content if isinstance(content, str) else json.dumps(content)
    page.set_input_files("#setupImportFile", files=[
        {"name": name, "mimeType": "application/json", "buffer": body.encode()}])


def _config(**values):
    return {"_meta": {"kind": "wscan-scan-config", "version": 1}, **values}


def _dialog_text(page):
    page.wait_for_selector("dialog.confirm-dialog", state="visible")
    return page.inner_text("dialog.confirm-dialog")


def _confirm(page):
    page.click('dialog.confirm-dialog [data-confirm-action="confirm"]')
    page.wait_for_function(
        "() => /件を反映しました|反映する変更はありません/.test(document.getElementById('setupTransferStatus').textContent)")


def _storage(page):
    return page.evaluate("() => JSON.stringify([Object.assign({}, localStorage), Object.assign({}, sessionStorage)])")


def test_export_then_import_gives_the_same_request_without_secrets(ui_harness):
    page = _open_setup(ui_harness)
    page.evaluate("""([secret, target]) => {
      const set = (id, value) => {
        const node = document.getElementById(id);
        node.value = value;
        node.dispatchEvent(new Event('change', {bubbles: true}));
      };
      set('cfgInputUrl', `http://user:${secret}@127.0.0.1:9/app?page=1&token=${secret}`);
      set('cfgDepth', '4');
      set('cfgTargetUrls', `${target}/a\\n${target}/b`);
      set('cfgExcludeFields', 'csrf, nonce');
      set('cfgProxy', `http://user:${secret}@127.0.0.1:8`);
      set('cfgHeaders', `X-Api: ${secret}`);
      set('cfgAuthUser', secret);
      set('cfgAuthPass', secret);
      set('cfgCookies', `sid=${secret}`);
      set('cfgPlannerModel', 'planner-model');
      document.getElementById('accountsList').addAccountRow({username: secret, password: secret});
      document.getElementById('cfgFlowsList').addFlowItem({name: 'login', steps: [
        {action: 'navigate', url: `${target}/login?session=${secret}`},
        {action: 'fill', selector: '#password', value: secret},
        {action: 'fill', selector: '#name', value: 'alice'},
        {action: 'fill', selector: 'input[name=pw]', value: secret},
        {action: 'click', selector: '#password', value: secret},
      ]});
      set('cfgAccessUrls', `${target}/c, http://user:${secret}@127.0.0.1:9/d`);
      set('cfgAllowedLlmEndpoints', `http://127.0.0.1:1,http://user:${secret}@127.0.0.1:2`);
      document.querySelector('input[data-toggle="ctf_mode"]').checked = true;
      document.querySelectorAll('#setupChecks input[data-check]').forEach((c, i) => { c.checked = i < 2; });
    }""", [SECRET, TARGET])
    before = page.evaluate(PAYLOAD)
    with page.expect_download() as download:
        page.click("#setupExportButton")
    text = open(download.value.path(), encoding="utf-8").read()
    assert SECRET not in text
    assert "秘密は含まれません" in page.inner_text("#setupTransferStatus")
    exported = json.loads(text)
    assert exported["_meta"]["kind"] == "wscan-scan-config" and exported["_meta"]["version"] == 1
    assert exported["url"] == "http://127.0.0.1:9/app?page=1" and exported["depth"] == "4"
    assert exported["toggles"]["ctf_mode"] is True

    page.reload()
    page.wait_for_selector("#setupChecks input[data-check]", state="attached")
    _import(page, text)
    listed = _dialog_text(page)
    assert "→" in listed and "訪問・攻撃の対象が増えます" in listed
    _confirm(page)
    after = page.evaluate(PAYLOAD)

    secret_keys = {"auth_user", "auth_pass", "cookies", "headers", "accounts"}
    expected = {k: v for k, v in before.items() if k not in secret_keys}
    expected["url"] = "http://127.0.0.1:9/app?page=1"
    expected["proxy"] = "http://127.0.0.1:8"
    steps = expected["flows"][0]["steps"]
    steps[0]["url"] = steps[0]["target"] = f"{TARGET}/login"
    del steps[1]["value"]
    del steps[3]["value"]
    del steps[4]["value"]
    expected["access_urls"] = [f"{TARGET}/c, http://127.0.0.1:9/d"]
    expected["allowed_llm_endpoints"] = ["http://127.0.0.1:1", "http://127.0.0.1:2"]
    assert {k: v for k, v in after.items() if k not in secret_keys} == expected
    assert SECRET not in _storage(page)
    ui_harness.assert_no_errors(page)


def test_import_lists_what_it_cannot_apply_and_cancel_changes_nothing(ui_harness):
    page = _open_setup(ui_harness)
    before = page.evaluate(PAYLOAD)
    # 旧画面の形式（値は文字列、切り替えは toggles の下）。
    legacy = ('{"_meta":{"tool":"WScan","kind":"wscan-scan-config","version":1},'
              '"url":"http://127.0.0.1:9/legacy","depth":"5","timeout":"abc","concurrency":-1,'
              '"report_lang":"fr","proxy":"http://__redacted__@127.0.0.1:8","exclude_urls":"***REDACTED***",'
              '"manual_crawl_output":"x","__proto__":{"polluted":1},"constructor":1,'
              '"checks":["xss","no_such_check"],"toggles":{"ctf_mode":"yes","headless":true,"__proto__":true}}')
    _import(page, legacy)
    listed = _dialog_text(page)
    for word in ("manual_crawl_output", "__proto__", "constructor", "timeout", "concurrency",
                 "report_lang", "入力し直してください", "no_such_check", "toggles.ctf_mode"):
        assert word in listed, word
    page.click('dialog.confirm-dialog [data-confirm-action="cancel"]')
    page.wait_for_function(
        "() => document.getElementById('setupTransferStatus').textContent.includes('取り消しました')")
    assert page.evaluate(PAYLOAD) == before

    _import(page, legacy)
    _dialog_text(page)
    _confirm(page)
    after = page.evaluate(PAYLOAD)
    assert after["depth"] == 5 and after["checks"] == ["xss"] and after["headless"] is True
    assert after["timeout"] == before["timeout"] and after["proxy"] == before["proxy"]
    assert page.evaluate("() => ({}).polluted") is None
    ui_harness.assert_no_errors(page)


def test_import_reads_old_screen_toggles_that_are_plain_settings_here(ui_harness):
    page = _open_setup(ui_harness)
    before = page.evaluate(PAYLOAD)
    keys = ("header_scope_enforce", "popup_header_intercept")
    _import(page, _config(toggles={key: not before[key] for key in keys}))
    assert "知らない項目" not in _dialog_text(page)
    page.check("dialog.confirm-dialog input[type=checkbox]")  # 片方は危険な側への変更。
    _confirm(page)
    after = page.evaluate(PAYLOAD)
    assert {key: after[key] for key in keys} == {key: not before[key] for key in keys}
    ui_harness.assert_no_errors(page)


def test_focus_returns_after_the_confirmation_closes(ui_harness):
    _seed_source(ui_harness.output_dir, "20260101_000000", config={"url": TARGET, "depth": 4})
    page = _open_setup(ui_harness)
    focused = "id => document.activeElement && document.activeElement.id === id"

    page.route("**/api/auto-config", lambda route: _answer(route, {"depth": 1}))
    page.click("#setupAutoConfig summary")
    page.fill("#setupAutoDescription", "浅く検査")
    page.click("#setupAutoButton")
    _dialog_text(page)
    page.click('dialog.confirm-dialog [data-confirm-action="cancel"]')
    page.wait_for_function(focused, arg="setupAutoButton", timeout=5000)

    _import(page, _config(depth=5))
    _dialog_text(page)
    _confirm(page)
    page.wait_for_function(focused, arg="setupImportFile", timeout=5000)

    _leave_to_history(page)
    page.click('[data-scan-resume="20260101_000000"]')
    _dialog_text(page)
    _confirm(page)
    page.wait_for_function(focused, arg="setupResumeBanner", timeout=5000)
    ui_harness.assert_no_errors(page)


def test_import_rejects_files_that_are_not_scan_settings(ui_harness):
    page = _open_setup(ui_harness)
    before = page.evaluate(PAYLOAD)
    for content, word in (
        (" " * (1024 * 1024 + 1), "1 MB"),
        ("{broken", "JSON"),
        ("[]", "オブジェクト"),
        ({"url": "http://127.0.0.1:9/x"}, "種類"),
        ({"_meta": {"kind": "wscan-scan-config", "version": 2}}, "版"),
    ):
        _import(page, content)
        page.wait_for_function(
            "word => document.getElementById('setupTransferError').textContent.includes(word)", arg=word)
        assert page.locator("dialog.confirm-dialog").count() == 0
    assert page.evaluate(PAYLOAD) == before


def test_dangerous_changes_need_their_own_confirmation(ui_harness):
    page = _open_setup(ui_harness)
    config = _config(depth=3, toggles={"allow_state_changing_probes": True})
    _import(page, config)
    assert "危険な側への変更" in _dialog_text(page)
    checkbox = page.locator("dialog.confirm-dialog input[type=checkbox]")
    assert not checkbox.is_checked()
    _confirm(page)
    payload = page.evaluate(PAYLOAD)
    assert payload["depth"] == 3 and payload["allow_state_changing_probes"] is False

    _import(page, config)
    _dialog_text(page)
    checkbox.check()
    _confirm(page)
    assert page.evaluate(PAYLOAD)["allow_state_changing_probes"] is True
    ui_harness.assert_no_errors(page)


def test_auto_config_applies_only_its_own_keys_and_reports_failures(ui_harness):
    page = _open_setup(ui_harness)
    sent: list[dict] = []
    answer: dict = {}

    def handle(route):
        sent.append(route.request.post_data_json)
        if answer.get("abort"):
            route.abort()
        else:
            route.fulfill(status=answer["status"], content_type="application/json",
                          body=json.dumps(answer["body"]))

    page.route("**/api/auto-config", handle)
    before = page.evaluate(PAYLOAD)
    page.click("#setupAutoConfig summary")
    page.fill("#setupAutoDescription", "ログインの無い小さなサイトを浅く検査")

    for status, body, word, settings_link in (
        (400, {"error": "LLMが設定されていません。"}, "LLMが設定されていません", True),
        (403, {"error": "送信ポリシーで止まりました"}, "送信ポリシー", False),
        (409, {"error": "settings_corrupt"}, "settings_corrupt", True),
        (500, {"error": "LLMが応答しませんでした。"}, "応答しませんでした", False),
        (None, None, "通信エラー", False),
    ):
        answer.clear()
        answer.update({"abort": True} if status is None else {"status": status, "body": body})
        page.click("#setupAutoButton")
        page.wait_for_function(
            "word => document.getElementById('setupTransferError').textContent.includes(word)", arg=word)
        page.wait_for_selector("#setupAutoButton:enabled")
        assert page.locator(".setup-transfer-link").is_visible() is settings_link
    assert page.evaluate(PAYLOAD) == before
    # 画面で選んでいない LLM の設定は送らない。
    assert all("llm_config" not in request for request in sent)

    answer.clear()
    answer.update({"status": 200, "body": {
        "checks": ["xss"], "depth": 1, "headless": True, "skip_registration": False,
        "exclude_urls": ["/logout"], "exclude_fields": ["csrf"], "max_forms": 5, "timeout": 12,
        "notes": "浅い検査にしました", "warnings": ["注意の文"], "privacy_notice": "外部へ送りました",
        "url": "http://outside.invalid/", "target_urls": ["http://outside.invalid/"],
        "allow_state_changing_probes": True, "tls_verify": False,
    }})
    page.click("#setupAutoButton")
    listed = _dialog_text(page)
    for word in ("浅い検査にしました", "注意の文", "外部へ送りました", "反映しません"):
        assert word in listed, word
    assert "outside.invalid" not in listed
    assert page.locator("dialog.confirm-dialog input[type=checkbox]").count() == 0
    _confirm(page)
    after = page.evaluate(PAYLOAD)
    assert after["depth"] == 1 and after["checks"] == ["xss"] and after["max_forms"] == 5
    assert after["exclude_urls"] == ["/logout"] and after["headless"] is True
    assert after["skip_registration"] == before["skip_registration"]
    for key in ("url", "target_urls", "allow_state_changing_probes", "tls_verify"):
        assert after[key] == before[key], key

    # 画面で選んだ項目だけを送る。
    page.click("#setupTab-" + page.evaluate(
        "() => document.getElementById('cfgOllamaModel').closest('.setup-panel').id.replace('setupPanel-', '')"))
    page.evaluate("() => document.getElementById('cfgOllamaModel').closest('details')?.setAttribute('open', '')")
    page.fill("#cfgOllamaModel", "typed-model")
    page.click("#setupAutoButton")
    _dialog_text(page)
    assert sent[-1]["llm_config"] == {"ollama_model": "typed-model"}


def _seed_source(output_dir, name, *, config, status=None):
    source = output_dir / name
    source.mkdir()
    save_checkpoint(source, CheckpointState(
        target_url=config["url"], checks=["xss"], completed_units={"a\x1fq\x1f0\x1fform\x1fxss"}))
    (source / "scan_config.json").write_text(json.dumps({"config": config}), encoding="utf-8")
    (source / "evidence.json").write_text(json.dumps({
        "status": status or "aborted", "target": config["url"], "findings": [],
        "started_at": "2026-01-01T00:00:00"}), encoding="utf-8")


def test_resume_from_history_restores_settings_and_marks_the_request(ui_harness):
    output = ui_harness.output_dir
    _seed_source(output, "20260101_000000", config={
        "url": TARGET, "checks": ["xss"], "depth": 4, "auth_pass": SECRET, "hybrid_mode": True,
        "flows": [{"name": "login", "steps": [{"action": "fill", "selector": "#pin", "value": SECRET}]}]})
    _seed_source(output, "20260101_000001", config={"url": TARGET}, status="done")
    page = ui_harness.new_page()
    page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
    done = page.locator('[data-scan-resume="20260101_000001"]')
    done.wait_for()
    assert done.is_disabled() and "完了" in done.get_attribute("title")

    page.click('[data-scan-resume="20260101_000000"]')
    listed = _dialog_text(page)
    assert SECRET not in page.content() and "実行モード: normal → hybrid" in listed
    _confirm(page)
    page.wait_for_selector("#setupResumeBanner", state="visible")
    banner = page.inner_text("#setupResumeBanner")
    assert "この検査の続きから: 20260101_000000" in banner and "auth_pass" in banner
    assert "フローの入力値は戻していません" in banner
    assert SECRET not in page.evaluate("() => JSON.stringify(window.VulixSetupModule.buildScanPayload('normal', {document}))")
    assert page.url.endswith("#/setup")
    assert page.input_value("#cfgDepth") == "4" and page.input_value("#cfgAuthPass") == ""

    # Hybrid は偵察をやり直すかを選ぶまで開始できない。
    assert page.evaluate(f"() => {INSTANCE}.transfer.blockReason()")
    page.check('#setupResumeBanner input[value="normal"]')
    assert page.evaluate(f"() => {INSTANCE}.transfer.blockReason()") == ""
    assert page.evaluate(f"() => {INSTANCE}.getMode()") == "normal"
    decorated = page.evaluate(f"() => {INSTANCE}.transfer.decorate({{url: 'x'}})")
    assert decorated == {"url": "x", "resume_scan_id": "20260101_000000"}
    assert SECRET not in _storage(page)

    page.click("#setupResumeRelease")
    assert page.evaluate(f"() => {INSTANCE}.transfer.decorate({{}})") == {}
    assert not page.locator("#setupResumeBanner").is_visible()
    ui_harness.assert_no_errors(page)


def test_resume_button_works_for_folder_names_beyond_ascii(ui_harness):
    _seed_source(ui_harness.output_dir, "検査 1", config={"url": TARGET})
    page = ui_harness.new_page()
    page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
    page.click('[data-scan-resume="検査 1"]')
    assert "中断した検査の再開" in _dialog_text(page)
    ui_harness.assert_no_errors(page)


def test_transfer_controls_fit_a_narrow_screen(ui_harness):
    page = _open_setup(ui_harness)
    page.set_viewport_size({"width": 768, "height": 900})
    page.click("#setupAutoConfig summary")
    ui_harness.assert_no_horizontal_overflow(page)
    _import(page, _config(url="http://127.0.0.1:9/" + "a" * 500))
    _dialog_text(page)
    assert page.evaluate(
        "() => { const d = document.querySelector('dialog.confirm-dialog'); return d.scrollWidth <= d.clientWidth; }")


# 2 回目に開いた Setup は最初の通信範囲を使い回すため、離脱を専用に打ち切る必要がある。
def _reopen_setup(page):
    page.evaluate("() => { location.hash = '#/history'; }")
    page.wait_for_selector("#setupSurface", state="hidden")
    page.evaluate("() => { location.hash = '#/setup'; }")
    page.wait_for_selector("#setupSurface", state="visible")


def _leave_to_history(page):
    page.evaluate("() => { location.hash = '#/history'; }")
    page.wait_for_selector("#setupSurface", state="hidden")


def _assert_nothing_happens_after_leaving(page, before):
    page.wait_for_timeout(500)  # 届くはずの応答が何もしないことを見るので、待つ条件がない。
    assert page.locator("dialog.confirm-dialog").count() == 0
    assert page.evaluate("() => document.getElementById('setupTransferError').textContent") == ""
    assert page.evaluate(PAYLOAD) == before
    assert page.evaluate("() => !document.getElementById('setupAutoButton').disabled")


def _hold(page, pattern):
    held = []
    page.route(pattern, lambda route: held.append(route))
    return held


def _answer(route, body):
    try:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
    except Exception:  # 画面が打ち切った要求には応答できない。
        pass


def test_late_auto_config_answer_does_nothing_after_leaving(ui_harness):
    page = _open_setup(ui_harness)
    _reopen_setup(page)
    held = _hold(page, "**/api/auto-config")
    before = page.evaluate(PAYLOAD)
    page.click("#setupAutoConfig summary")
    page.fill("#setupAutoDescription", "浅く検査")
    with page.expect_request("**/api/auto-config"):
        page.click("#setupAutoButton")
    _leave_to_history(page)
    _answer(held[0], {"depth": 1, "max_forms": 3})
    _assert_nothing_happens_after_leaving(page, before)
    ui_harness.assert_no_errors(page)


def test_late_file_read_does_nothing_after_leaving(ui_harness):
    page = _open_setup(ui_harness)
    _reopen_setup(page)
    before = page.evaluate(PAYLOAD)
    # 読み取りは打ち切れないので、離れた後に終わらせる。
    page.evaluate("""() => {
      const read = Blob.prototype.text;
      Blob.prototype.text = function () {
        return new Promise((resolve) => { window.__finishRead = () => resolve(read.call(this)); });
      };
    }""")
    _import(page, _config(depth=1))
    page.wait_for_function("() => Boolean(window.__finishRead)")
    _leave_to_history(page)
    page.evaluate("() => window.__finishRead()")
    _assert_nothing_happens_after_leaving(page, before)
    ui_harness.assert_no_errors(page)


def test_late_resume_answer_does_nothing_after_leaving(ui_harness):
    _seed_source(ui_harness.output_dir, "20260101_000000", config={"url": TARGET, "depth": 4})
    page = _open_setup(ui_harness)
    before = page.evaluate(PAYLOAD)
    held = _hold(page, "**/api/v1/scans/*/resume")
    _leave_to_history(page)
    with page.expect_request("**/api/v1/scans/*/resume"):
        page.click('[data-scan-resume="20260101_000000"]')
    _leave_to_history(page)
    _answer(held[0], {"resumable": True, "target": TARGET, "checks": ["xss"], "mode": "hybrid",
                      "completed_units": 1, "config": {"depth": 4}, "needs_input": []})
    _assert_nothing_happens_after_leaving(page, before)
    assert page.evaluate(f"() => {INSTANCE}.getMode()") == "normal"
    ui_harness.assert_no_errors(page)


def test_leaving_closes_the_open_confirmation(ui_harness):
    page = _open_setup(ui_harness)
    before = page.evaluate(PAYLOAD)
    _import(page, _config(depth=1))
    _dialog_text(page)
    # History は自分で確認を閉じるので、閉じない画面へ移る。
    page.evaluate("() => { location.hash = '#/findings'; }")
    page.wait_for_selector("#setupSurface", state="hidden")
    _assert_nothing_happens_after_leaving(page, before)
    ui_harness.assert_no_errors(page)


def test_busy_transfer_sends_once_and_says_why_resume_did_not_start(ui_harness):
    page = _open_setup(ui_harness)
    held = _hold(page, "**/api/auto-config")
    resumed = _hold(page, "**/api/v1/scans/*/resume")
    page.click("#setupAutoConfig summary")
    page.fill("#setupAutoDescription", "浅く検査")
    try:
        page.evaluate("() => { const b = document.getElementById('setupAutoButton'); b.click(); b.click(); }")
        # 戻り値は待たない（guard が無いと保留中の要求を待ち続ける）。
        page.evaluate(f"() => {{ {INSTANCE}.transfer.startResume('20260101_000000'); }}")
        page.wait_for_function(
            "() => document.getElementById('setupTransferError').textContent.includes('別の処理中')",
            timeout=5000)
        page.wait_for_timeout(300)  # 2 回目の要求が出ないことを見る。
        assert len(held) == 1 and not resumed
    finally:
        for route in held + resumed:  # 保留したままだと後片付けが終わらない。
            _answer(route, {})
