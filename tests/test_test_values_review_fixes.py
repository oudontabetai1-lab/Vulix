"""保護欄と合成仕様の値を loopback / Chromium でも固定する結合テスト。"""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse

from tests.test_totp_login_e2e import serving
from wscan.api_spec_importer import parse_openapi
from wscan.browser import BrowserManager
from wscan.injection_point import InjectionPoint
from wscan.scanners.base import BaseScanner
from wscan.scanners.mail_header import MailHeaderInjectionScanner
from wscan.test_values_runtime import ValueRuntime
from wscan.token_lifecycle import TOKEN_FIELD_NAMES

URL = "http://t.example/f"


def ctl(name, typ="text", value="", **kw):
    return {"index": 0, "name": name, "id": "", "tag": "INPUT", "type": typ, "value": value,
            "valid": True, "constraints": {}, **kw}


def plan(controls, **kw):
    runtime = kw.pop("runtime", None) or ValueRuntime(kw.pop("config", None))
    meta = {"index": 0, "action": URL, "method": "POST", "controls": controls}
    runtime.recording = True
    runtime.capture(URL, meta, kw.get("auth_user", ""))
    return runtime, runtime.form_values(URL, meta, **kw)


def test_mail_password_keeps_page_value_with_snapshot():
    _, plans = plan([ctl("pw", "password", "page-pw")], flavor="mail")
    assert plans[0]["value"] == "page-pw" and plans[0]["keep"]


def test_nonce_names_protected_and_not_snapshotted():
    for name in ("nonce", "_nonce", "_wpnonce"):
        runtime, plans = plan([ctl(name, "text", "abc123")])
        assert runtime.state["originals"] == {}
        assert plans[0]["value"] == "abc123" and plans[0]["keep"]


def test_auth_email_control_not_overridden_by_rules():
    cfg = {"rules": [{"id": "r", "match": {"field": {"mode": "exact", "value": "contact"}},
                      "value": {"generator": "fixed", "value": "rule@x.example"}, "overwrite": True}]}
    _, plans = plan([ctl("contact", "email", "")], config=cfg, auth_user="me@x.example")
    assert plans[0]["value"] == "me@x.example"


def test_allof_explicit_example_survives_with_runtime_resolver():
    spec = {"openapi": "3.0.0", "servers": [{"url": "http://t.example"}], "paths": {"/p": {"post": {
        "requestBody": {"content": {"application/json": {"schema": {"allOf": [
            {"type": "object", "properties": {"title": {"type": "string", "example": "from-spec"}}}]}}}},
        "responses": {"200": {"description": "ok"}}}}}}
    cfg = {"rules": [{"id": "r", "match": {"field": {"mode": "exact", "value": "title"}},
                      "value": {"generator": "fixed", "value": "ruled"}}]}
    data = parse_openapi(spec, "", ValueRuntime(cfg).spec_value)
    assert "from-spec" in str(data.__dict__) and "ruled" not in str(data.__dict__)


def test_all_token_names_use_the_shared_protection_contract():
    for name in TOKEN_FIELD_NAMES:
        runtime, plans = plan([ctl(name, value="live-token")])
        assert not runtime.state["originals"], name
        assert plans[0]["keep"] and plans[0]["value"] == "live-token", name
    runtime, plans = plan([ctl("nonce_description", value="ordinary")])
    assert runtime.state["originals"] and plans[0]["value"] == "ordinary"


@pytest.mark.parametrize("multi", [False, True])
def test_auth_email_on_wire_ignores_rule_and_never_enters_snapshot(multi):
    app = FastAPI()
    received = []

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="contact" type="email" '
                            'value="page@example.test"><input name="nickname" value="page-name">'
                            '<input name="needle"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            cfg = {"rules": [{"id": "r", "match": {"type": "email"},
                              "value": {"generator": "fixed", "value": "rule@example.test"}, "overwrite": True},
                             {"id": "n", "match": {"field": {"mode": "exact", "value": "nickname"}},
                              "value": {"generator": "fixed", "value": "rule-name"}, "overwrite": True}]}
            runtime = ValueRuntime(cfg)
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01, auth_user="auth@example.test")
            b._test_values = runtime
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                await b.navigate(url + "/form")
                runtime.recording = True
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                assert not runtime.snapshot()["originals"]
                if multi:
                    await b.fill_and_submit_form_multi(0, {"needle": "probe"})
                else:
                    await b.fill_and_submit_form(0, "needle", "probe")
                assert b.last_probe_delivered
                assert received[-1]["contact"] == "auth@example.test"
                assert received[-1]["nickname"] == "auth@example.test"
                # 認証がない同型欄には規則を適用する。
                b.auth_user = ""
                await b.navigate(url + "/form")
                await b.fill_and_submit_form(0, "needle", "negative")
                assert b.last_probe_delivered and received[-1]["contact"] == "rule@example.test"
                assert received[-1]["nickname"] == "rule-name"
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("manager", [False, True])
def test_json_env_actual_wire_expands_only_at_initial_and_retry_send(manager, tmp_path):
    from wscan import output_masks, url_scope
    from wscan.request_logger import RequestLogger

    app = FastAPI()
    received = []
    page_reads = []

    @app.get("/items")
    async def page():
        page_reads.append(True)
        return HTMLResponse(f'<meta name="csrf-token" content="rotation-{len(page_reads)}">')

    @app.post("/items")
    async def capture(request: Request):
        body = await request.json()
        received.append(body)
        if manager and len(received) == 1:
            return HTMLResponse("CSRF token mismatch", status_code=419)
        return {"ok": True}

    class Scanner(BaseScanner):
        CHECK_TYPE = "sqli"

        async def scan_field(self, *args, **kwargs):
            return []

    with serving(app) as url:
        async def run():
            dummy = "synthetic-reference-fixture"
            config = {"rules": [{"id": "env", "match": {"field": {"mode": "exact", "value": "q"}},
                                  "overwrite": True, "value": {"generator": "env", "name": "WSCAN_TV_FIXTURE"}}]}
            template = {"q": "original", "nested": [{"q": "nested-original"}], "needle": "original", "csrf_token": "old"}
            logger = RequestLogger(tmp_path)
            runtime = ValueRuntime(config, environ={"WSCAN_TV_FIXTURE": dummy})
            engine = SimpleNamespace(browser=None, monitor=None, payload_gen=None, timeout=3, wave_errors=[],
                                     request_logger=logger, token_lifecycle_manager=manager,
                                     test_value_runtime=runtime, auth_headers=lambda extra=None, **kwargs: extra or {},
                                     injection_templates={"fixture": {"url": url + "/items", "method": "POST", "json_body": template}})
            engine.httpx_client_kwargs = lambda **kwargs: {
                **kwargs, "event_hooks": {"request": [logger.log_httpx_submission], "response": [logger.log_httpx_response]}}
            ip = InjectionPoint.for_json_body("POST", url + "/items", "/needle", template_id="fixture")
            with output_masks.scope({}), url_scope.secret_scope():
                _, pair = await Scanner(engine)._apply_json_payload(ip, "probe")
                assert pair["response"]["status"] == 200
                assert len(received) == (2 if manager else 1)
                assert len(page_reads) == (2 if manager else 0)
                assert all(body["q"] == dummy and body["nested"][0]["q"] == dummy for body in received)
                assert all(body["needle"] == "probe" for body in received)
                if manager:
                    assert [body["csrf_token"] for body in received] == ["rotation-1", "rotation-2"]
                assert template == {"q": "original", "nested": [{"q": "nested-original"}], "needle": "original", "csrf_token": "old"}
                assert dummy not in json.dumps(runtime.snapshot()) + json.dumps(pair, default=str)
                logger.log_http(pair)
                files = list(tmp_path.glob("*.jsonl"))
                assert files and all(dummy not in path.read_text() for path in files)
        asyncio.run(run())


@pytest.mark.parametrize("resume", [False, True])
def test_nonce_on_wire_keeps_current_value_across_capture_and_resume(resume):
    app = FastAPI()
    current = {"value": "first-token"}
    received = []

    @app.get("/form")
    async def form():
        fields = ''.join(f'<input name="{name}" value="{current["value"]}">'
                         for name in ("nonce", "_nonce", "_wpnonce"))
        return HTMLResponse('<form action="/capture" method="POST">' + fields
                            + '<input name="nonce_description"><input name="needle"><button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            runtime = ValueRuntime({"rules": [{"id": "r", "match": {}, "overwrite": True,
                                               "value": {"generator": "fixed", "value": "normal"}}]})
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = runtime
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                runtime.recording = True
                await b.navigate(url + "/form")
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                snapshot = runtime.snapshot()
                assert not snapshot["originals"]
                if resume:
                    b._test_values = ValueRuntime(snapshot=snapshot)
                current["value"] = "rotated-token"
                await b.navigate(url + "/form")
                await b.fill_and_submit_form_multi(0, {"needle": "probe"})
                assert b.last_probe_delivered
                assert all(received[-1][name] == "rotated-token" for name in ("nonce", "_nonce", "_wpnonce"))
                assert received[-1]["nonce_description"] == "normal"
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("configured", [False, True])
def test_mail_password_and_recorded_subject_survive_actual_extraction(configured):
    app = FastAPI()
    current = {"subject": "page-subject"}
    received = []

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="pw" type="password" value="page-pw">'
                            f'<input name="subject" value="{current["subject"]}"><input name="empty">'
                            '<select name="choice"><option value="a">A</option><option value="b" selected>B</option></select>'
                            '<button>Send</button></form>')

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            cfg = {"defaults": {"mail.fallback": "configured"}} if configured else None
            runtime = ValueRuntime(cfg)
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = runtime
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                runtime.recording = True
                await b.navigate(url + "/form")
                await b.find_forms(raise_on_error=True)
                runtime.recording = False
                assert "page-pw" not in json.dumps(runtime.snapshot())
                scanner = MailHeaderInjectionScanner(SimpleNamespace(browser=b, monitor=None, payload_gen=None))
                extracted = await scanner._extract_form(url + "/form", 0)
                async with httpx.AsyncClient() as client:
                    await client.post(extracted["action"], data=extracted["fields"])
                assert received[-1] == {"pw": "page-pw", "subject": "page-subject", "empty": "configured" if configured else "test", "choice": "b"}
                # 変更された一般欄を保持せず、秘密欄は空でも現行値を維持する。
                current["subject"] = "stored-probe"
                extracted = await scanner._extract_form(url + "/form", 0)
                assert extracted["fields"]["subject"] == ("configured" if configured else "test")
                _, plans = plan([ctl("pw", "password", "")], flavor="mail", config=cfg)
                assert plans[0]["value"] == "" and plans[0]["keep"]
                _, plans = plan([ctl("subject", value="uncaptured")], flavor="mail", runtime=ValueRuntime(cfg, legacy_resume=True))
                assert plans[0]["value"] == "test" and not plans[0]["keep"]
            finally:
                await b.close()
        asyncio.run(run())


@pytest.mark.parametrize("explicit_kind", ["example", "default"])
@pytest.mark.parametrize("overwrite", [False, True])
def test_allof_component_values_and_provenance_on_wire(explicit_kind, overwrite):
    app = FastAPI()
    received = []

    @app.post("/capture")
    async def capture(request: Request):
        received.append(await request.json())
        return {"ok": True}

    with serving(app) as url:
        schema = {"allOf": [{"$ref": "#/components/schemas/Given"},
                             {"properties": {"fresh": {"type": "string"}, "direct": {"type": "string"},
                                             "collision": {"type": "string"}}}],
                  "properties": {"direct": {"type": "string", "example": "direct-value"}}}
        spec = {"openapi": "3.0.0", "servers": [{"url": url}],
                "components": {"schemas": {"Given": {explicit_kind: {"nested": {"title": "from-spec"}, "items": ["item-value"],
                                                                       "collision": "earlier"}}}},
                "paths": {"/capture": {"post": {"requestBody": {"content": {"application/json": {"schema": schema}}}}}}}
        cfg = {"defaults": {"api.string": "generated"}}
        if overwrite:
            cfg["rules"] = [{"id": "r", "match": {}, "purpose": "crawl", "overwrite": True,
                              "value": {"generator": "fixed", "value": "overwritten"}}]
        seed = parse_openapi(spec, value_resolver=ValueRuntime(cfg).spec_value)
        async def run():
            async with httpx.AsyncClient() as client:
                response = await client.post(seed.requests[0].url, json=seed.requests[0].json_body)
                assert response.status_code == 200
        asyncio.run(run())
        expected = {"nested": {"title": "from-spec"}, "items": ["item-value"], "fresh": "generated",
                    "direct": "direct-value", "collision": "generated"}
        if overwrite:
            expected = {"nested": {"title": "overwritten"}, "items": ["overwritten"], "fresh": "overwritten",
                        "direct": "overwritten", "collision": "overwritten"}
        assert received == [expected]


@pytest.mark.parametrize("source", ["rule", "default"])
def test_mail_configured_invalid_values_fall_back_before_http_send(source):
    app = FastAPI()
    received = []
    events = []

    @app.get("/form")
    async def form():
        return HTMLResponse('<form action="/capture" method="POST"><input name="q" type="email" required>'
                            '<input name="number" type="number" min="3" required>'
                            '<input name="unmet" pattern="x+"><button>Send</button></form>'
                            '<script>window.valueEventCount = 0;'
                            '["input","change","blur"].forEach(type => document.addEventListener(type, () => {'
                            'window.valueEventCount++; fetch("/event", {method:"POST"});}, true));</script>')

    @app.post("/event")
    async def event():
        events.append(True)
        return {"ok": True}

    @app.post("/capture")
    async def capture(request: Request):
        received.append(dict(await request.form()))
        return HTMLResponse("received")

    with serving(app) as url:
        async def run():
            notes = []
            cfg = {"defaults": {"mail.fallback": "3"}}
            if source == "rule":
                cfg["rules"] = [{"id": "email", "match": {"type": "email"}, "overwrite": True,
                                  "value": {"generator": "fixed", "value": "invalid-email"}}]
            else:
                cfg["defaults"]["mail.email"] = "invalid-email"
            cfg.setdefault("rules", []).append({"id": "number", "match": {"type": "number"}, "overwrite": True,
                                                "value": {"generator": "fixed", "value": "invalid-number"}})
            b = BrowserManager(headless=True, timeout=5, sleep_factor=0.01)
            b._test_values = ValueRuntime(cfg, note=notes.append)
            await b.init()
            try:
                await b.page.context.route("**/*", lambda r: r.continue_() if r.request.url.startswith(url + "/") else r.abort())
                scanner = MailHeaderInjectionScanner(SimpleNamespace(browser=b, monitor=None, payload_gen=None))
                extracted = await scanner._extract_form(url + "/form", 0)
                assert not received and not events
                assert await b.page.evaluate("window.valueEventCount") == 0
                assert await b.page.locator('input[name="q"]').input_value() == ""
                assert await b.page.locator('input[name="number"]').input_value() == ""
                async with httpx.AsyncClient() as client:
                    response = await client.post(extracted["action"], data=extracted["fields"])
                    assert response.status_code == 200
                # 内蔵 mail.fallback 自体も number/pattern に不適合なら、note を残して送信する。
                assert received == [{"q": "tester@example.com", "number": "", "unmet": "test"}]
                assert "test_value_invalid:" + ("email" if source == "rule" else "") in notes
                assert "test_value_invalid:number" in notes and "test_value_unsatisfied" in notes
                assert all("invalid-email" not in note and "invalid-number" not in note for note in notes)
            finally:
                await b.close()
        asyncio.run(run())


def test_invalid_settings_json_and_preview_context_are_400_on_real_serve(tmp_path, monkeypatch):
    from wscan import monitor as monitor_mod
    from wscan.monitor import MonitorServer

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0)
    server.server_configured = {}
    endpoint = "/api/v1/settings/test-values"
    malformed = [
        {"id": "r", "value": {"generator": value}} for value in ([], {}, 3, None)
    ] + [
        {"id": "r", "match": {"field": {"mode": value, "value": "q"}},
         "value": {"generator": "fixed", "value": "normal"}} for value in ([], {}, 3, None)
    ] + [
        {"id": "r", "purpose": [], "value": {"generator": "uuid"}},
        {"id": "r", "value": {"generator": "env", "name": []}},
    ]
    with serving(server.app) as url:
        async def run():
            async with httpx.AsyncClient(base_url=url) as client:
                for entry in malformed:
                    config = {"revision": 0, "rules": [entry]}
                    response = await client.put(endpoint, json=config)
                    assert response.status_code == 400
                    assert (await client.post(endpoint + "/import", json={"config": config})).status_code == 400
                    assert (await client.post(endpoint + "/preview", json={"config": config})).status_code == 400
                    assert (await client.get(endpoint)).json()["config"]["revision"] == 0
                for field, value in (("type", []), ("type", 3), ("method", {}), ("placeholder", []),
                                     ("constraints", []), ("stable_parts", {}), ("protected", []), ("index", "0")):
                    context = {"url": url, "field": "q", field: value}
                    assert (await client.post(endpoint + "/preview", json={"context": context})).status_code == 400
                assert (await client.post(endpoint + "/reset", json={"revision": 0, "kind": []})).status_code == 400
                assert (await client.get(endpoint)).json()["config"]["revision"] == 0
                assert not server._settings_path().exists()
                assert not (tmp_path / "management_audit.jsonl").exists()
                saved = await client.put(endpoint, json={"revision": 0, "defaults": {"fallback": "normal"}})
                assert saved.status_code == 200 and saved.json()["config"]["revision"] == 1
                preview = await client.post(endpoint + "/preview", json={"context": {"url": url, "field": "q"}})
                assert preview.status_code == 200 and preview.json()["value"] == "normal"
        asyncio.run(run())
