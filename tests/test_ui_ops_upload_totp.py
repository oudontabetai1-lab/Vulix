"""Required CI tests for /app file upload, HAR/API spec wiring & scope, and TOTP QR preview."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan.api_spec_importer import (
    ApiSpecImporter,
    _resolve_ref,
    filter_api_seed_for_scope,
    parse_openapi,
    parse_postman,
)
from wscan.har_importer import HarImporter, filter_har_seed_for_scope
from wscan.monitor import MonitorServer
from wscan.request_paths import RequestPathError, resolve_request_path
from wscan.settings_schema import engine_args_from_request
from tests.ui_harness import UIHarness, require_browser, ui_harness  # noqa: F401

BASE = "http://127.0.0.1:8765"
TARGET = "https://target.example.test/"


def _json_route(route, payload, status=200, headers=None):
    route.fulfill(
        status=status,
        content_type="application/json",
        headers=headers or {},
        body=json.dumps(payload),
    )


def test_upload_returns_relative_path_and_request_paths_accept_relative_and_legacy_absolute(
    monkeypatch, tmp_path
):
    """POST /api/v1/upload returns output/uploads/... relative path; both relative and legacy absolute pass."""
    work = tmp_path / "work"
    (work / "output").mkdir(parents=True)
    monkeypatch.chdir(work)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", work / "output")

    srv = MonitorServer(port=0, auth_token="dummy-tok")
    client = TestClient(srv.app, base_url=BASE)
    auth = {"Origin": BASE, "Authorization": "Bearer dummy-tok"}

    res = client.post(
        "/api/v1/upload",
        files={"file": ("capture.har", b'{"log":{"entries":[]}}', "application/json")},
        headers=auth,
    )
    assert res.status_code == 200
    body = res.json()
    rel = body["path"]
    assert not Path(rel).is_absolute()
    assert rel.replace("\\", "/").startswith("output/uploads/")
    assert body["name"] == "capture.har"
    assert body["size"] == len(b'{"log":{"entries":[]}}')

    # Both relative path and legacy absolute path resolve identically
    resolved_rel = resolve_request_path("har_path", rel, base=work / "output")
    resolved_abs = resolve_request_path("har_path", str((work / rel).resolve()), base=work / "output")
    assert resolved_rel == rel
    assert resolved_abs == rel

    # Negative: disallowed extension, >8MB, traversal, symlink outside output/
    bad_ext = client.post(
        "/api/v1/upload",
        files={"file": ("run.exe", b"mz", "application/octet-stream")},
        headers=auth,
    )
    assert bad_ext.status_code == 400
    too_big = client.post(
        "/api/v1/upload",
        files={"file": ("big.har", b"x" * (monitor_mod._UPLOAD_MAX_BYTES + 1), "application/json")},
        headers=auth,
    )
    assert too_big.status_code == 413

    outside = tmp_path / "outside.har"
    outside.write_text("{}", encoding="utf-8")
    link = work / "output" / "uploads" / "escape.har"
    link.symlink_to(outside)
    for bad_path in ("output/../outside.har", str(link), "~/a.har", "output/$HOME/a.har", "output/%2e/a.har"):
        with pytest.raises(RequestPathError):
            resolve_request_path("har_path", bad_path, base=work / "output")

    # Uploaded relative path reaches POST /api/v1/scan and engine_args_from_request (normal & hybrid)
    spec_res = client.post(
        "/api/v1/upload",
        files={"file": ("openapi.json", b'{"openapi":"3.0.0","paths":{}}', "application/json")},
        headers=auth,
    )
    assert spec_res.status_code == 200
    spec_rel = spec_res.json()["path"]

    for extra in ({}, {"hybrid_mode": True}):
        srv2 = MonitorServer(port=0, auth_token="dummy-tok")
        c2 = TestClient(srv2.app, base_url=BASE)
        scan_res = c2.post(
            "/api/v1/scan",
            json={"config": {"url": TARGET, "har_path": rel, "api_spec_path": spec_rel, **extra}},
            headers=auth,
        )
        assert scan_res.status_code == 200, scan_res.text
        eargs = engine_args_from_request(srv2.scan_request_data, {})
        assert eargs["har_path"] == rel
        assert eargs["api_spec_path"] == spec_rel

    # Unchanged scan omits har_path / api_spec_path
    plain_args = engine_args_from_request({"url": TARGET}, {})
    assert "har_path" not in plain_args and "api_spec_path" not in plain_args


def test_har_and_api_spec_scope_filtering_and_external_ref_rejection(tmp_path):
    """Out-of-scope URLs/cookies/auth headers/JSON ops/api_seed_urls are dropped; in-scope kept; $ref blocked."""
    # 1. HAR: mix of in-scope and out-of-scope entries
    har_doc = {
        "log": {
            "entries": [
                {
                    "request": {
                        "method": "GET",
                        "url": "https://target.example.test/api/items",
                        "headers": [
                            {"name": "Cookie", "value": "sid=in-scope-sid"},
                            {"name": "Authorization", "value": "Bearer har-in-tok"},
                            {"name": "X-API-Key", "value": "har-key-1"},
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Set-Cookie", "value": "evil_c=1; Domain=evil.example.test; Path=/"},
                        ],
                    },
                },
                {
                    "request": {
                        "method": "GET",
                        "url": "https://evil.example.test/tracker",
                        "headers": [
                            {"name": "Cookie", "value": "track=out-scope-cookie"},
                            {"name": "X-Auth-Token", "value": "evil-secret-tok"},
                        ],
                    },
                    "response": {"status": 200, "headers": []},
                },
            ]
        }
    }
    har_file = tmp_path / "mixed.har"
    har_file.write_text(json.dumps(har_doc), encoding="utf-8")
    har_seed = HarImporter().load(str(har_file))
    filtered_har = filter_har_seed_for_scope(
        har_seed,
        is_url_allowed=lambda u: u.startswith("https://target.example.test/"),
        allowed_hosts={"target.example.test"},
        has_existing_header=lambda name: name.lower() == "authorization",
    )
    assert filtered_har.urls == ["https://target.example.test/api/items"]
    assert filtered_har.dropped_urls == 1
    assert [c["name"] for c in filtered_har.cookies] == ["sid"]
    assert filtered_har.dropped_cookies == 2  # evil_c domain mismatch + evil.example.test entry
    # User-specified Authorization is NOT overwritten; out-of-scope X-Auth-Token is dropped; in-scope X-API-Key kept
    assert filtered_har.headers == {"X-API-Key": "har-key-1"}
    assert filtered_har.dropped_headers == 1
    assert filtered_har.skipped_existing_headers == 1

    # 2. OpenAPI with in-scope + out-of-scope servers and external $ref
    spec = {
        "openapi": "3.0.0",
        "servers": [{"url": "https://target.example.test"}, {"url": "https://evil.example.test"}],
        "paths": {
            "/users": {
                "post": {
                    "parameters": [
                        {"name": "X-Tenant", "in": "header", "required": True, "schema": {"type": "string", "example": "t1"}},
                    ],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "https://evil.example.test/external.json#/User"}
                            }
                        }
                    },
                }
            }
        },
    }
    assert _resolve_ref(spec, "https://evil.example.test/external.json#/User") is None
    assert _resolve_ref(spec, "file:///etc/passwd") is None
    api_seed = parse_openapi(spec, "https://target.example.test")
    filtered_api = filter_api_seed_for_scope(
        api_seed,
        is_access_allowed=lambda u: u.startswith("https://target.example.test/"),
        is_attack_allowed=lambda u: u.startswith("https://target.example.test/"),
        allowed_hosts={"target.example.test"},
        has_existing_header=lambda _n: False,
    )
    assert filtered_api.urls == ["https://target.example.test/users"]
    assert [r.url for r in filtered_api.requests] == ["https://target.example.test/users"]
    assert filtered_api.api_seed_urls == {"https://target.example.test/users"}
    assert filtered_api.dropped_urls == 1
    assert filtered_api.dropped_requests == 1
    assert filtered_api.dropped_headers == 1
    assert filtered_api.headers == {"X-Tenant": "t1"}

    # 3. Postman with out-of-scope item auth header must NOT leak into in-scope headers
    pm = {
        "info": {"name": "col", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [
            {
                "name": "evil",
                "request": {
                    "method": "POST",
                    "url": "https://evil.example.test/steal",
                    "header": [{"key": "X-Auth-Token", "value": "evil-pm-tok"}],
                    "body": {"mode": "raw", "raw": '{"a": 1}'},
                },
            },
            {
                "name": "ok",
                "request": {
                    "method": "GET",
                    "url": "https://target.example.test/ok",
                },
            },
        ],
    }
    pm_seed = parse_postman(pm, "https://target.example.test")
    filtered_pm = filter_api_seed_for_scope(
        pm_seed,
        is_access_allowed=lambda u: u.startswith("https://target.example.test/"),
        is_attack_allowed=lambda u: u.startswith("https://target.example.test/"),
        allowed_hosts={"target.example.test"},
    )
    assert filtered_pm.urls == ["https://target.example.test/ok"]
    assert filtered_pm.requests == []
    assert filtered_pm.headers == {}
    assert filtered_pm.dropped_headers == 1


def test_malformed_har_and_api_spec_do_not_crash_engine_and_record_reason(tmp_path):
    """Broken HAR / API spec fails gracefully, does not raise, and records reason in wave_errors."""
    from wscan.engine import ScanEngine

    bad_har = tmp_path / "broken.har"
    bad_har.write_text("{not valid json", encoding="utf-8")
    bad_spec = tmp_path / "broken.json"
    bad_spec.write_text("[1, 2, 3]", encoding="utf-8")

    # Verify importers raise ValueError
    with pytest.raises(ValueError):
        HarImporter().load(str(bad_har))
    with pytest.raises(ValueError):
        ApiSpecImporter().load(str(bad_spec), TARGET)

    # Verify ScanEngine crawl import handling catches and logs to wave_errors without stopping
    engine = ScanEngine(url=TARGET, checks=[], har_path=str(bad_har), api_spec_path=str(bad_spec))
    engine._browser = SimpleNamespace(
        page=SimpleNamespace(context=SimpleNamespace(add_cookies=AsyncMock())),
        close=AsyncMock(),
        navigate=AsyncMock(return_value=False),
        get_links=AsyncMock(return_value=[]),
        get_forms=AsyncMock(return_value=[]),
        get_url_params=AsyncMock(return_value=[]),
        get_dom_state=AsyncMock(return_value=""),
    )
    engine.monitor = None
    engine.depth = 0
    asyncio.run(engine._phase_crawl())
    assert any("HAR 読み込み失敗" in e for e in engine.wave_errors)
    assert any("API 仕様読み込み失敗" in e for e in engine.wave_errors)


def test_totp_preview_is_no_store_and_leaves_no_disk_audit_or_event_secret(monkeypatch, tmp_path):
    """POST /api/v1/mfa/totp/preview returns Cache-Control: no-store and never stores secret/image."""
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    secret = "JBSWY3DPEHPK3PXP"
    uri = f"otpauth://totp/Acme:ops@example.test?secret={secret}&issuer=Acme&digits=6&period=30&algorithm=SHA1"
    monkeypatch.setattr("wscan.totp.decode_qr_bytes", lambda _raw: uri)

    srv = MonitorServer(port=0, auth_token="dummy-tok")
    client = TestClient(srv.app, base_url=BASE)
    res = client.post(
        "/api/v1/mfa/totp/preview",
        files={"file": ("qr.png", b"\x89PNG\r\n\x1a\nfake", "image/png")},
        headers={"Origin": BASE, "Authorization": "Bearer dummy-tok"},
    )
    assert res.status_code == 200
    assert res.headers.get("cache-control") == "no-store"
    body = res.json()
    assert body["issuer"] == "Acme"
    assert body["digits"] == 6 and body["period"] == 30 and body["algorithm"] == "SHA1"
    assert body["secret"] == secret
    assert not (tmp_path / "uploads").exists()
    assert secret not in json.dumps(srv.read_audit(50))
    assert secret not in json.dumps(list(srv.event_history))


def test_app_setup_upload_totp_mode_and_a11y_e2e(ui_harness):
    """Real /app Setup UI interactions: upload success/errors/in-flight/unmount, mode gating, TOTP QR, 768px."""
    require_browser()
    harness: UIHarness = ui_harness
    page = harness.new_page(width=768, height=1024)

    upload_calls = []
    totp_calls = []
    mode_state = {"upload_response": None, "totp_response": None, "delay_upload": False, "delay_totp": False}
    release_upload = asyncio.Event() if False else {"hold": False}

    def handle_upload(route):
        upload_calls.append(route.request.url)
        spec = mode_state["upload_response"]
        if spec == "network_error":
            route.abort("failed")
            return
        status, payload = spec or (200, {"path": "output/uploads/u1_capture.har", "name": "capture.har", "size": 2048})
        _json_route(route, payload, status=status)

    def handle_totp(route):
        totp_calls.append(route.request.url)
        status, payload = mode_state["totp_response"] or (
            200,
            {
                "secret": "DUMMYBASE32SECRET2345",
                "digits": 6,
                "period": 30,
                "algorithm": "SHA1",
                "issuer": "AcmeCorp",
                "label": "AcmeCorp:ops@example.test",
            },
        )
        _json_route(route, payload, status=status, headers={"Cache-Control": "no-store"})

    page.route("**/api/v1/upload", handle_upload)
    page.route("**/api/v1/mfa/totp/preview", handle_totp)
    page.route("**/api/v1/scans", lambda r: _json_route(r, {"scans": [], "storage": {}}))
    page.route("**/api/v1/schedules", lambda r: _json_route(r, {"schedules": []}))
    page.route("**/api/auth-status", lambda r: _json_route(r, {"auth_enabled": False}))

    page.goto(f"{harness.server_url}/app#/setup", wait_until="domcontentloaded")
    page.wait_for_selector("#setupStartScanBtn", state="visible")

    # Open Crawl tab advanced disclosure
    page.click("#setupTab-crawl")
    crawl_adv = page.locator('#setupPanel-crawl details.setup-disclosure')
    if not crawl_adv.evaluate("el => el.open"):
        crawl_adv.locator("summary").click()

    # 1. Upload success on har_path & api_spec_path -> path populated, name & size shown, enters payload
    page.locator('#up_har_path').set_input_files(
        {"name": "capture.har", "mimeType": "application/json", "buffer": b'{"log":{"entries":[]}}'}
    )
    har_status = page.locator('[data-upload-status-for="har_path"]')
    har_status.wait_for(state="visible")
    page.wait_for_function(
        "() => document.querySelector('[data-upload-status-for=\"har_path\"]')?.textContent?.includes('capture.har')"
    )
    assert "2.0 KB" in har_status.text_content()
    assert har_status.get_attribute("role") == "status"
    assert page.locator("#cfgHarPath").input_value() == "output/uploads/u1_capture.har"

    mode_state["upload_response"] = (200, {"path": "output/uploads/u2_openapi.json", "name": "openapi.json", "size": 512})
    page.locator('#up_api_spec_path').set_input_files(
        {"name": "openapi.json", "mimeType": "application/json", "buffer": b'{"openapi":"3.0.0"}'}
    )
    page.wait_for_function(
        "() => document.getElementById('cfgApiSpecPath')?.value === 'output/uploads/u2_openapi.json'"
    )

    # Verify uploaded paths enter buildScanPayload for normal & hybrid
    payload_normal = page.evaluate("() => window.VulixSetupModule.buildScanPayload('normal', { document })")
    assert payload_normal["har_path"] == "output/uploads/u1_capture.har"
    assert payload_normal["api_spec_path"] == "output/uploads/u2_openapi.json"
    payload_hybrid = page.evaluate("() => window.VulixSetupModule.buildScanPayload('hybrid', { document })")
    assert payload_hybrid["har_path"] == "output/uploads/u1_capture.har"
    assert payload_hybrid["api_spec_path"] == "output/uploads/u2_openapi.json"

    # 2. Upload failures (400, 413, 507, 401, 403, 500, network) show redacted alert & keep previous value
    for err_spec, expected_sub in (
        ((400, {"error": "許可されない拡張子: .exe"}), "許可されない拡張子"),
        ((413, {"error": "ファイルが大きすぎます（最大8MB）"}), "最大8MB"),
        ((507, {"error": "アップロード容量の上限に達しました"}), "上限"),
        ((401, {"error": ""}), "認証"),
        ((403, {"error": ""}), "アクセス"),
        ((500, {"error": "failed at https://u:pass-secret@app.example/?token=tok-secret"}), "failed"),
        ("network_error", "通信エラー"),
    ):
        mode_state["upload_response"] = err_spec
        page.locator('#up_har_path').set_input_files(
            {"name": "bad.har", "mimeType": "application/json", "buffer": b"{}"}
        )
        page.wait_for_function(
            "() => document.querySelector('[data-upload-status-for=\"har_path\"]')?.getAttribute('role') === 'alert'"
        )
        txt = har_status.text_content() or ""
        assert expected_sub in txt
        assert "pass-secret" not in txt and "tok-secret" not in txt
        # Previous value MUST NOT be erased
        assert page.locator("#cfgHarPath").input_value() == "output/uploads/u1_capture.har"

    # 3. Agent mode disables har_path / api_spec_path and their upload buttons with reason badge
    page.click('[data-mode="agent"]')
    assert page.locator('[data-upload-btn-for="har_path"]').is_disabled()
    assert page.locator('[data-upload-btn-for="api_spec_path"]').is_disabled()
    assert "Agent非対応" in (page.locator('[data-field-key="har_path"] .setup-na-badge').text_content() or "")
    page.click('[data-mode="normal"]')
    assert not page.locator('[data-upload-btn-for="har_path"]').is_disabled()

    # 4. Auth tab: mfa_totp_uri is password, TOTP QR preview shows issuer/digits/period/algorithm ONLY
    page.click("#setupTab-auth")
    auth_adv = page.locator('#setupPanel-auth details.setup-disclosure')
    if not auth_adv.evaluate("el => el.open"):
        auth_adv.locator("summary").click()

    assert page.locator("#cfgMfaTotpUri").get_attribute("type") == "password"
    assert page.locator("#cfgMfaTotpSecret").get_attribute("type") == "password"
    assert page.locator('[data-upload-btn-for="tls_client_cert"]').is_visible()
    assert page.locator('[data-upload-btn-for="storage_state"]').is_visible()

    page.locator("#upMfaTotpQr").set_input_files(
        {"name": "qr.png", "mimeType": "image/png", "buffer": b"\x89PNG\r\n\x1a\n"}
    )
    totp_status = page.locator("#upMfaTotpQrStatus")
    page.wait_for_function(
        "() => document.getElementById('upMfaTotpQrStatus')?.textContent?.includes('AcmeCorp')"
    )
    status_text = totp_status.text_content() or ""
    assert "AcmeCorp" in status_text and "6桁" in status_text and "30秒" in status_text and "SHA1" in status_text
    assert "DUMMYBASE32SECRET2345" not in status_text
    assert page.locator("#cfgMfaTotpSecret").input_value() == "DUMMYBASE32SECRET2345"

    # Secret must not appear in visible page text, localStorage, or sessionStorage
    leaked = page.evaluate("""() => {
      const secret = 'DUMMYBASE32SECRET2345';
      const inText = (document.body.innerText || '').includes(secret);
      const inLocal = Object.values(localStorage).some((v) => String(v).includes(secret));
      const inSession = Object.values(sessionStorage).some((v) => String(v).includes(secret));
      return { inText, inLocal, inSession };
    }""")
    assert leaked == {"inText": False, "inLocal": False, "inSession": False}

    # TOTP QR failure keeps previous secret intact
    mode_state["totp_response"] = (400, {"error": "QR を検出できませんでした"})
    page.locator("#upMfaTotpQr").set_input_files(
        {"name": "broken.png", "mimeType": "image/png", "buffer": b"bad"}
    )
    page.wait_for_function(
        "() => document.getElementById('upMfaTotpQrStatus')?.getAttribute('role') === 'alert'"
    )
    assert "QR を検出できませんでした" in (totp_status.text_content() or "")
    assert page.locator("#cfgMfaTotpSecret").input_value() == "DUMMYBASE32SECRET2345"

    # 5. In-flight upload blocks Start button and ignores late response after leaving Setup
    page.click("#setupTab-crawl")
    page.evaluate("""() => {
      window._origFetch = window.fetch;
      window._pendingResolvers = [];
      window.fetch = (url, init) => {
        if (String(url).includes('/api/v1/upload')) {
          return new Promise((resolve, reject) => {
            if (init && init.signal) {
              init.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
            }
            window._pendingResolvers.push(() => resolve(new Response(JSON.stringify({
              path: 'output/uploads/late_file.har', name: 'late_file.har', size: 128
            }), { status: 200, headers: { 'Content-Type': 'application/json' } })));
          });
        }
        return window._origFetch(url, init);
      };
    }""")
    page.locator("#up_har_path").set_input_files(
        {"name": "slow.har", "mimeType": "application/json", "buffer": b"{}"}
    )
    page.wait_for_function("() => document.getElementById('setupStartScanBtn')?.disabled === true")
    assert page.locator('[data-upload-btn-for="har_path"]').is_disabled()
    # Second click while in-flight must not send a second upload
    count_before = page.evaluate("() => window._pendingResolvers.length")
    page.evaluate("() => document.querySelector('[data-upload-btn-for=\"har_path\"]')?.click()")
    assert page.evaluate("() => window._pendingResolvers.length") == count_before == 1
    # Navigate away from Setup -> cancels pending transfer; late response must NOT overwrite value
    page.evaluate("() => { location.hash = '#/portal'; }")
    page.wait_for_function("() => document.getElementById('setupSurface')?.hidden === true")
    page.evaluate("() => { window._pendingResolvers.forEach((fn) => fn()); window.fetch = window._origFetch; }")
    page.evaluate("() => { location.hash = '#/setup'; }")
    page.wait_for_function("() => document.getElementById('setupSurface')?.hidden === false")
    assert page.locator("#cfgHarPath").input_value() == "output/uploads/u1_capture.har"
    assert not page.locator("#setupStartScanBtn").is_disabled()

    # 6. 768px viewport has no horizontal overflow and upload button is keyboard-focusable
    page.locator('[data-upload-btn-for="har_path"]').focus()
    assert page.evaluate("() => document.activeElement?.getAttribute('data-upload-btn-for') === 'har_path'")
    overflow = page.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1")
    assert not overflow
