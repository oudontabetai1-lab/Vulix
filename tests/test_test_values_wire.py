"""実ブラウザによる元値保護、比較の安定、worker・再開の送信確認。"""
import asyncio
import html

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
import pytest

from tests.test_totp_login_e2e import serving
from tests.test_test_values import rule
from wscan.browser import BrowserManager
from wscan.test_values_runtime import ValueRuntime


@pytest.mark.parametrize("resume", [False, True])
def test_saved_attack_does_not_cross_to_sibling_and_safe_twin_is_kept(resume):
    app = FastAPI()
    stored = {"/changed": "original", "/safe": "original"}
    received = []

    @app.get("/{path}")
    async def form(path):
        value = stored["/" + path]
        return HTMLResponse(f'<form action="/{path}" method="POST"><input name="q" value="{html.escape(value)}">'
                            '<input name="needle"><input name="csrf_token" value="dynamic-token"><button>Send</button></form>')

    @app.post("/{path}")
    async def capture(path, request: Request):
        values = dict(await request.form())
        received.append(values)
        stored["/" + path] = values["q"]
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            runtime = ValueRuntime({"rules": [rule(value="replacement")]})
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = runtime
            await b.init()
            worker = None
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                runtime.recording = True
                for path in stored:
                    await b.navigate(url + path)
                    await b.find_forms()
                runtime.recording = False
                await b.navigate(url + "/changed")
                await b.fill_and_submit_form(0, "q", "stored_probe")
                assert b.last_probe_delivered
                worker = await b.create_worker()
                assert worker._test_values is runtime
                if resume:
                    worker._test_values = ValueRuntime({"defaults": {"fallback": "later"}}, snapshot=runtime.snapshot())
                for path in stored:
                    await worker.navigate(url + path)
                    await worker.fill_and_submit_form(0, "needle", "other_probe")
                    assert worker.last_probe_delivered
                assert received[-2]["q"] == "replacement"
                assert received[-1]["q"] == "original"
                assert all(row["csrf_token"] == "dynamic-token" for row in received)
            finally:
                if worker:
                    await worker.close()
                await b.close()
        asyncio.run(run())


def test_generated_sibling_same_for_control_attack_and_multi():
    app = FastAPI()
    received = []

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="q"><input name="needle"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            config = {"rules": [{**rule(), "value": {"generator": "uuid"}}]}
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = ValueRuntime(config)
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                for value in ("control", "attack"):
                    await b.navigate(url + "/form")
                    await b.fill_and_submit_form(0, "needle", value)
                await b.navigate(url + "/form")
                await b.fill_and_submit_form_multi(0, {"needle": "multi"})
                assert len(received) == 3 and len({r["q"] for r in received}) == 1
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("changes", [1, 2])
def test_form_changes_are_retried_once_before_any_submission(changes):
    app = FastAPI()
    received = []
    markup = '<form action="/capture" method="POST"><input name="q" type="number" min="3"><input name="needle"><button>Send</button></form>'

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="q"><input name="needle"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = ValueRuntime({"rules": [rule(value="invalid-number")]})
            await b.init()
            try:
                await b.navigate(url + "/form")
                original = b.page.evaluate
                remaining = changes
                async def racing(expression, arg=None):
                    nonlocal remaining
                    if "expectedFingerprint" in expression and remaining:
                        remaining -= 1
                        await original("markup => { document.body.innerHTML = markup; }", markup)
                    return await original(expression, arg)
                b.page.evaluate = racing
                await b.fill_and_submit_form(0, "needle", "wire_probe")
                if changes == 1:
                    assert received and received[0]["q"] == "3" and b.last_probe_delivered
                else:
                    assert not received and not b.last_probe_delivered
            finally:
                await b.close()
        asyncio.run(run())
