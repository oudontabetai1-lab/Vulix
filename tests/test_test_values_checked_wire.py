"""選択状態の巡回記録、送信復元、再開互換を実 loopback で確認する。"""
import asyncio
from copy import deepcopy
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from tests.test_totp_login_e2e import serving
from wscan.browser import BrowserManager
from wscan.checkpoint import CheckpointState, load_checkpoint, save_checkpoint
from wscan.scanners.mail_header import MailHeaderInjectionScanner
from wscan.test_values_runtime import ValueRuntime
from wscan.test_values import ValueErrorConfig


def fixture():
    app = FastAPI()
    state = {"changed": False, "variant": "normal", "events": 0, "received": []}

    @app.get("/form")
    async def form():
        changed = state["changed"]
        members = [('a', 'ra'), ('b', 'rb')]
        if state["variant"] == "missing":
            members = members[1:]
        if state["variant"] == "reorder":
            members.reverse()
        if state["variant"] == "duplicate":
            members.append(('b', 'rb'))
        if state["variant"] == "duplicate_values":
            members = [('same', 'ra'), ('same', 'rb')]
        radios = ''.join(f'<input type="radio" name="choice" id="{ident}" value="{value}" '
                         + ('checked' if (ident == 'rb') == changed else '') + '>' for value, ident in members)
        check = lambda value: 'checked' if value else ''
        action = "/capture-alt" if state["variant"] == "action" else "/capture"
        return HTMLResponse(f'<form action="{action}" method="POST" novalidate>'
            '<input name="needle"><input name="other">'
            f'<input type="checkbox" name="off" value="yes" {check(changed)}>'
            f'<input type="checkbox" name="on" value="yes" {check(not changed)}>'
            '<input type="checkbox" name="safe" checked value="safe">'
            f'<input type="checkbox" name="csrf_token" value="live" {check(changed)}>'
            f'<input type="checkbox" name="account" value="auth" {check(changed)}>'
            f'<input type="hidden" name="hidden" value="{"new" if changed else "old"}">'
            '<input type="hidden" id="eventCounter" name="event_counter" value="0">'
            + radios + f'<input type="radio" name="empty" value="one" {check(changed)}>'
            '<button>Send</button></form>'
            '<form><input type="radio" name="choice" value="other" checked></form>'
            '<script>window.choiceEvents=0; ["input","change","blur"].forEach(t=>document.addEventListener(t,e=>{'
            'if(["checkbox","radio"].includes(e.target.type)){window.choiceEvents++;document.getElementById("eventCounter").value=window.choiceEvents;fetch("/event",{method:"POST"});}},true));</script>')

    @app.post("/capture")
    async def capture(request: Request):
        state["received"].append(dict(await request.form()))
        return HTMLResponse("received")

    @app.post("/event")
    async def event():
        state["events"] += 1
        return {"ok": True}

    return app, state


@pytest.mark.parametrize("mode", ["single", "multi", "mail"])
@pytest.mark.parametrize("ownership", ["fresh", "worker", "resume", "legacy"])
def test_choices_restore_without_events_or_snapshot_rewrite(mode, ownership, tmp_path):
    app, state = fixture()
    with serving(app) as url:
        async def run():
            notes = []
            cfg = {"rules": [{"id": "all", "match": {}, "overwrite": True,
                               "value": {"generator": "fixed", "value": "false"}}]}
            runtime = ValueRuntime(cfg, note=notes.append)
            b = BrowserManager(headless=True, timeout=5, sleep_factor=.01, auth_user="fixture-user")
            b._test_values = runtime
            worker = None
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                runtime.recording = True
                await b.navigate(url + "/form")
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                saved = runtime.snapshot()
                assert saved["choices"]
                assert "live" not in json.dumps(saved["choices"]) and "auth" not in json.dumps(saved["choices"])
                if ownership == "worker":
                    worker = await b.create_worker()
                    assert worker._test_values is runtime
                runner = worker or b
                if ownership == "legacy":
                    saved.pop("choices")
                state["changed"] = True
                repeats = 2 if ownership in {"resume", "legacy"} else 1
                for _ in range(repeats):
                    if ownership in {"resume", "legacy"}:
                        path = save_checkpoint(tmp_path, CheckpointState(test_values=saved))
                        runner._test_values = ValueRuntime(snapshot=load_checkpoint(path).test_values, note=notes.append)
                    frozen = deepcopy(runner._test_values.state["choices"])
                    await runner.navigate(url + "/form")
                    runner._test_values.recording = True
                    await runner.find_forms(raise_on_error=True)
                    runner._test_values.recording = False
                    # fresh/workerも攻撃後の再巡回で初回記録を更新しない。
                    assert runner._test_values.state["choices"] == frozen
                    if mode == "mail":
                        scanner = MailHeaderInjectionScanner(SimpleNamespace(browser=runner, monitor=None, payload_gen=None))
                        extracted = await scanner._extract_form(url + "/form", 0, target="needle")
                        assert await runner.page.locator('input[name="off"]').is_checked()
                        assert await runner.page.evaluate("window.choiceEvents") == 0
                        async with httpx.AsyncClient() as client:
                            await client.post(extracted["action"], data=extracted["fields"])
                    elif mode == "multi":
                        await runner.fill_and_submit_form_multi(0, {"needle": "probe"})
                        assert runner.last_probe_delivered
                    else:
                        await runner.fill_and_submit_form(0, "needle", "probe")
                        assert runner.last_probe_delivered
                    row = state["received"][-1]
                    assert ("off" in row) == (ownership == "legacy")
                    assert ("on" in row) == (ownership != "legacy")
                    assert row["choice"] == ("b" if ownership == "legacy" else "a")
                    assert ("empty" in row) == (ownership == "legacy")
                    assert row["safe"] == "safe" and row["csrf_token"] == "live"
                    assert row["account"] == "auth" and row["hidden"] == "new"
                    assert row["event_counter"] == "0"
                    assert not state["events"]
                    assert runner._test_values.state["choices"] == frozen
                    saved = runner._test_values.snapshot()
                if ownership == "legacy":
                    assert "test_value_choice_legacy_current_state" in notes
            finally:
                if worker:
                    await worker.close()
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("variant", ["missing", "duplicate", "reorder", "duplicate_values", "recover_once", "duplicate_initial", "action"])
@pytest.mark.parametrize("mode", ["single", "multi", "mail"])
def test_choice_group_identity_and_one_retry(variant, mode):
    app, state = fixture()
    with serving(app) as url:
        async def run():
            notes = []
            b = BrowserManager(headless=True, timeout=5, sleep_factor=.01)
            runtime = b._test_values = ValueRuntime(note=notes.append)
            await b.init()
            try:
                if variant in {"duplicate_values", "duplicate_initial"}:
                    state["variant"] = "duplicate" if variant == "duplicate_initial" else variant
                await b.navigate(url + "/form")
                runtime.recording = True
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                state.update(changed=True, variant="missing" if variant == "recover_once" else
                             "duplicate" if variant == "duplicate_initial" else variant)
                await b.navigate(url + "/form")
                if variant == "recover_once":
                    async def repair():
                        await b.page.evaluate("() => {const el=document.createElement('input'); el.type='radio'; el.name='choice'; el.id='ra'; el.value='a'; document.forms[0].append(el);}")
                    # 最初の読取だけ古いメタデータ。次の取直し前にDOMを修復する。
                    evaluate = b.page.evaluate_handle
                    reads = 0
                    async def handles(*args, **kwargs):
                        nonlocal reads
                        reads += 1
                        if reads == 2:
                            await repair()
                        return await evaluate(*args, **kwargs)
                    b.page.evaluate_handle = handles
                extracted = None
                if mode == "mail":
                    scanner = MailHeaderInjectionScanner(SimpleNamespace(browser=b, monitor=None, payload_gen=None))
                    extracted = await scanner._extract_form(url + "/form", 0, target="needle")
                elif mode == "single":
                    await b.fill_and_submit_form(0, "needle", "probe")
                else:
                    await b.fill_and_submit_form_multi(0, {"needle": "probe"})
                if variant in {"missing", "duplicate", "duplicate_initial", "action"}:
                    assert not state["received"]
                    if mode != "mail":
                        assert not b.last_probe_delivered
                    assert extracted is None
                    assert notes.count("test_value_choice_members_changed") == 2
                else:
                    if mode == "mail":
                        assert extracted["fields"]["choice"] == ("same" if variant == "duplicate_values" else "a")
                        assert not state["received"]
                    else:
                        assert b.last_probe_delivered
                        assert state["received"][-1]["choice"] == ("same" if variant == "duplicate_values" else "a")
                    if variant == "recover_once":
                        assert notes.count("test_value_choice_members_changed") == 1
                assert not state["events"]
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("mode", ["single", "multi"])
def test_browser_attack_choice_does_not_restore_target_group(mode):
    app, state = fixture()
    with serving(app) as url:
        async def run():
            b = BrowserManager(headless=True, timeout=5, sleep_factor=.01)
            notes = []
            runtime = b._test_values = ValueRuntime(note=notes.append)
            await b.init()
            try:
                runtime.recording = True
                await b.navigate(url + "/form")
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                state["changed"] = True
                await b.navigate(url + "/form")
                if mode == "single":
                    await b.fill_and_submit_form(0, "choice", "payload")
                else:
                    await b.fill_and_submit_form_multi(0, {"choice": "payload"})
                if state["received"]:
                    assert state["received"][-1]["choice"] == "b"
                else:
                    assert await b.page.locator('#rb').is_checked()
                # 既存の攻撃は先頭radioのvalueだけを変え、選択中のrbには触れない。
                assert "test_value_choice_members_changed" not in notes
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("bad", ["checked", "members", "ambiguous"])
def test_malformed_choice_snapshot_is_rejected(bad):
    snapshot = ValueRuntime().snapshot()
    record = {"members": {"11" * 32: True}, "ambiguous": False, "form": "44" * 32}
    if bad == "checked":
        record["members"]["11" * 32] = "false"
    elif bad == "members":
        record["members"] = []
    else:
        record["ambiguous"] = "false"
    snapshot["choices"] = {"22" * 32: {"33" * 32: record}}
    with pytest.raises(ValueErrorConfig):
        ValueRuntime(snapshot=snapshot)


def test_attack_target_choice_group_is_untouched():
    app, state = fixture()
    with serving(app) as url:
        async def run():
            b = BrowserManager(headless=True, timeout=5, sleep_factor=.01)
            runtime = b._test_values = ValueRuntime()
            await b.init()
            try:
                runtime.recording = True
                await b.navigate(url + "/form")
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                state["changed"] = True
                scanner = MailHeaderInjectionScanner(SimpleNamespace(browser=b, monitor=None, payload_gen=None))
                extracted = await scanner._extract_form(url + "/form", 0, target="choice")
                assert extracted["fields"]["choice"] == "b"
                assert "off" not in extracted["fields"]
                assert await b.page.locator('#rb').is_checked()
                assert await b.page.evaluate("window.choiceEvents") == 0
            finally:
                await b.close()
        asyncio.run(run())
