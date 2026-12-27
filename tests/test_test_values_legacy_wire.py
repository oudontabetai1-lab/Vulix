"""送信した値を実ブラウザで固定する。通常値の移行で判定用の値を変えない。"""
import asyncio
import json
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from tests.test_totp_login_e2e import serving
from wscan.browser import BrowserManager


KINDS = ["text", "search", "email", "url", "tel", "color", "date", "datetime-local",
         "time", "month", "week", "number", "range", "password"]
HINTS = ["email", "mail", "url", "link", "href", "website", "site", "phone", "cell",
         "mobile", "fax", "zip", "postal", "post_code", "postcode", "age", "year",
         "quantity", "amount", "price", "cost", "count", "total", "size", "limit", "page",
         "date", "address", "city", "country", "comment", "memo", "note", "pass",
         "first_name", "last_name", "name", "title", "unusual"]


def controls():
    result = [f'<input name="k{i}" type="{kind}">' for i, kind in enumerate(KINDS)]
    result += [f'<input name="{name}">' for name in HINTS]
    result += [f'<input name="p{i}" placeholder="{hint}">' for i, hint in enumerate(HINTS)]
    result += ['<input name="nmin" type="number" min="0">',
               '<input name="nnegative" type="number" min="-4" max="0">',
               '<input name="ndecimal" type="number" min="2.2">',
               '<input name="hidden" type="hidden" value="unchanged">',
               '<select name="choice"><option value="">Empty</option><option value="0">Zero</option></select>',
               '<textarea name="paragraph"></textarea>']
    return result


def capture_values(multi=False, auth="", count=None):
    app = FastAPI()
    received = []
    fields = controls() if count is None else [f'<input name="f{i}">' for i in range(count)]

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST" novalidate>'
                            + ''.join(fields) + '<input name="needle"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("<h1>Received</h1>")

    with serving(app) as url:
        async def run():
            browser = BrowserManager(headless=True, timeout=5, sleep_factor=0.01,
                                     auth_user=auth, auth_pass="fixture-password" if auth else "")
            await browser.init()
            try:
                await browser.page.context.route("**/*", lambda r: r.continue_()
                                                 if r.request.url.startswith(url + "/") else r.abort())
                await browser.navigate(url + "/form")
                if multi:
                    await browser.fill_and_submit_form_multi(0, {"needle": "wire_probe"})
                else:
                    await browser.fill_and_submit_form(0, "needle", "wire_probe")
                assert browser.last_probe_delivered
            finally:
                await browser.close()
        asyncio.run(run())
    assert len(received) == 1
    return received[0]


@pytest.mark.parametrize("multi", [False, True])
@pytest.mark.parametrize("auth", ["", "fixture-user", "fixture@example.test"])
def test_legacy_values_on_wire(multi, auth):
    expected = json.loads((Path(__file__).parent / "fixtures/test_values_legacy.json").read_text())
    assert capture_values(multi, auth) == expected[f"{int(multi)}:{auth}"]
