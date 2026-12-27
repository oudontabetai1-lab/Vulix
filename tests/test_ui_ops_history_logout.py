"""Required CI tests for /app history deletion, SARIF/JSON export, logout, and confirmations."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import wscan.monitor as monitor_mod
from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value
from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser, ui_harness  # noqa: F401

BASE = "http://127.0.0.1:8765"


def _mock_scans(retention=None, scans=None):
    return {
        "scans": scans if scans is not None else [
            {"id": "20261101_100000", "target": "https://user:dummy-pass@app.example.test/?token=dummy-tok",
             "started_at": "2026-11-01T10:00:00", "findings_count": 2, "status": "done",
             "report_available": True, "sarif_available": True, "json_available": True, "size_bytes": 4096},
            {"id": "20261101_110000", "target": "https://no-files.example.test/",
             "started_at": "2026-11-01T11:00:00", "findings_count": 0, "status": "done",
             "report_available": False, "sarif_available": False, "json_available": False, "size_bytes": 512},
            {"id": "20261101_120000", "target": "https://running.example.test/",
             "started_at": "2026-11-01T12:00:00", "findings_count": 1, "partial": True, "status": "scanning",
             "report_available": False, "sarif_available": False, "json_available": False, "size_bytes": 1024},
        ],
        "storage": retention or {"total_bytes": 5632, "scan_count": 3, "retention_days": 0,
                                 "retention_max_scans": 0, "retention_max_bytes": 1048576},
    }


def _json_route(route, payload, status=200):
    route.fulfill(status=status, content_type="application/json", body=json.dumps(payload))


def test_post_logout_csrf_cookie_and_no_auth_serve():
    """POST /logout rejects cross-site, clears session cookie on same-origin, keeps GET /logout."""
    token = "dummy-auth-token"
    srv = MonitorServer(port=0, auth_token=token)
    client = TestClient(srv.app, base_url=BASE)
    same = {"Origin": BASE}

    # Unauthenticated POST /logout -> 401; cross-origin -> 403 before auth
    assert client.post("/logout", headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.post("/logout", headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert client.post("/logout", headers=same).status_code == 401

    # Login then same-origin JSON POST /logout clears cookie
    login = client.post("/login", data={"token": token}, headers=same, follow_redirects=False)
    assert login.status_code == 303 and SESSION_COOKIE in login.cookies
    assert client.post("/logout", headers={"Origin": "http://evil.example"}).status_code == 403
    res = client.post("/logout", headers={**same, "Accept": "application/json"}, json={})
    assert res.status_code == 200
    assert res.json() == {"status": "ok", "redirect": "/login"}
    set_cookie = res.headers.get("set-cookie", "")
    assert f"{SESSION_COOKIE}=" in set_cookie
    assert "httponly" in set_cookie.lower() and "samesite=lax" in set_cookie.lower() and "path=/" in set_cookie.lower()
    assert client.get("/api/auth-status").status_code == 401

    # HTML POST /logout and legacy GET /logout both redirect to /login and clear cookie with matching attributes
    client.post("/login", data={"token": token}, headers=same, follow_redirects=False)
    html_post = client.post("/logout", headers={**same, "Accept": "text/html"}, follow_redirects=False)
    assert html_post.status_code == 303 and html_post.headers["location"] == "/login"
    html_cookie = html_post.headers.get("set-cookie", "").lower()
    assert "httponly" in html_cookie and "samesite=lax" in html_cookie and "path=/" in html_cookie
    client.post("/login", data={"token": token}, headers=same, follow_redirects=False)
    legacy_get = client.get("/logout", follow_redirects=False)
    assert legacy_get.status_code == 303 and legacy_get.headers["location"] == "/login"
    get_cookie = legacy_get.headers.get("set-cookie", "").lower()
    assert "httponly" in get_cookie and "samesite=lax" in get_cookie and "path=/" in get_cookie

    # No-auth loopback serve still enforces cross-origin 403 and accepts same-origin POST /logout
    open_client = TestClient(MonitorServer(port=0).app, base_url=BASE)
    assert open_client.get("/api/auth-status").json() == {"auth_enabled": False}
    assert open_client.post("/logout", headers={"Origin": "http://evil.example"}).status_code == 403
    assert open_client.post("/logout", headers={**same, "Accept": "application/json"}, json={}).status_code == 200


def test_delete_scan_rejects_running_and_reserved_and_serves_confirm_dialog(monkeypatch, tmp_path):
    """DELETE /api/v1/scans/{id} blocks running scans (409) and reserved names (404)."""
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    (tmp_path / "uploads").mkdir()
    (tmp_path / "uploads" / "keep.txt").write_text("keep", encoding="utf-8")
    (tmp_path / "wscan_settings.json").write_text("{}", encoding="utf-8")
    running_dir = tmp_path / "20261101_run"
    running_dir.mkdir()
    done_dir = tmp_path / "20261101_done"
    done_dir.mkdir()
    (done_dir / "report.html").write_text("<html></html>", encoding="utf-8")

    srv = MonitorServer(port=0, auth_token="dummy-tok")
    srv.scan_in_progress = True
    srv.current_scan_id = "20261101_run"
    client = TestClient(srv.app, base_url=BASE)
    headers = {"Origin": BASE, "Authorization": "Bearer dummy-tok"}

    # confirm-dialog.js requires auth when auth_token is set
    assert client.get("/ui/confirm-dialog.js").status_code == 401
    js_res = client.get("/ui/confirm-dialog.js", headers={"Authorization": "Bearer dummy-tok"})
    assert js_res.status_code == 200 and "javascript" in js_res.headers["content-type"]

    # Running scan -> 409 and directory remains
    assert client.delete("/api/v1/scans/20261101_run", headers=headers).status_code == 409
    assert running_dir.is_dir()

    # Reserved output names and traversal -> 404 and untouched
    for bad_id in ("uploads", "wscan_settings.json", "context_chat", ".."):
        assert client.delete(f"/api/v1/scans/{bad_id}", headers=headers).status_code == 404
    assert (tmp_path / "uploads" / "keep.txt").is_file()
    assert (tmp_path / "wscan_settings.json").is_file()

    # Normal completed scan -> 200 and removed
    ok = client.delete("/api/v1/scans/20261101_done", headers=headers)
    assert ok.status_code == 200 and ok.json()["status"] == "deleted"
    assert not done_dir.exists()


def test_app_history_delete_sarif_json_and_confirm_dialog(ui_harness: UIHarness):
    """Portal, History, and Findings: delete dialog, cancel/confirm/errors, and SARIF/JSON links."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[768])
    state = {"scans": _mock_scans(), "delete_mode": "ok", "delete_calls": 0}

    try:
        page.route("**/api/v1/scans", lambda r: _json_route(r, state["scans"]))
        page.route("**/api/v1/scan/status", lambda r: _json_route(r, {"status": "idle"}))
        page.route("**/api/v1/schedules", lambda r: _json_route(r, {"schedules": []}))

        def handle_delete(route):
            if route.request.method != "DELETE":
                route.continue_()
                return
            state["delete_calls"] += 1
            mode = state["delete_mode"]
            if mode == "abort":
                route.abort("failed")
                return
            if isinstance(mode, int):
                _json_route(route, {"error": f"削除拒否 ({mode})"}, status=mode)
                return
            sid = route.request.url.rsplit("/", 1)[-1]
            state["scans"]["scans"] = [s for s in state["scans"]["scans"] if s["id"] != sid]
            state["scans"]["storage"]["total_bytes"] = 1536
            _json_route(route, {"status": "deleted", "scan_id": sid})

        page.route("**/api/v1/scans/*", handle_delete)
        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.locator("[data-scan-delete='20261101_100000']").wait_for(state="visible")

        # SARIF / JSON only appear for scan with available files
        row_with = page.locator("#summarySurface tbody tr").nth(0)
        row_without = page.locator("#summarySurface tbody tr").nth(1)
        assert row_with.locator("a", has_text="SARIF").get_attribute("href") == "/reports/20261101_100000/report.sarif"
        assert row_with.locator("a", has_text="JSON").get_attribute("href") == "/reports/20261101_100000/evidence.json"
        assert row_without.locator("a", has_text="SARIF").count() == 0
        assert row_without.locator("a", has_text="JSON").count() == 0

        # Running scan delete button is disabled
        assert page.locator("[data-scan-delete='20261101_120000']").is_disabled()

        # Dialog: default focus is cancel, Tab traps inside, Escape closes and restores focus, 0 requests sent
        del_btn = page.locator("[data-scan-delete='20261101_100000']")
        del_btn.click()
        dialog = page.locator("dialog.confirm-dialog")
        dialog.wait_for(state="visible")
        dlg_text = dialog.inner_text()
        assert "20261101_100000" in dlg_text and "dummy-pass" not in dlg_text and "dummy-tok" not in dlg_text
        assert "レポート" in dlg_text and "証跡" in dlg_text and "再開用の記録" in dlg_text
        assert page.evaluate("() => document.activeElement?.dataset?.confirmAction") == "cancel"
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.activeElement?.dataset?.confirmAction") == "confirm"
        page.keyboard.press("Tab")
        assert page.evaluate("() => document.activeElement?.dataset?.confirmAction") == "cancel"
        page.keyboard.press("Escape")
        dialog.wait_for(state="detached")
        assert page.evaluate("() => document.activeElement?.dataset?.scanDelete") == "20261101_100000"
        assert state["delete_calls"] == 0

        # Error states (409, 404, 500, 401, network) show alert and keep row
        for err_mode, expected in ((409, "409"), (404, "404"), (500, "500"), (401, "401"), ("abort", "通信")):
            state["delete_mode"] = err_mode
            del_btn.click()
            page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
            status = page.locator("[data-testid='portal-history-status'][role='alert']")
            status.wait_for(state="visible")
            assert expected in status.inner_text()
            assert page.locator("[data-scan-delete='20261101_100000']").is_visible()

        # Success removes row and refreshes storage bytes (double-click sends only 1 request)
        state["delete_mode"] = "ok"
        before_ok = state["delete_calls"]
        del_btn.click()
        confirm_btn = page.locator("dialog.confirm-dialog [data-confirm-action='confirm']")
        confirm_btn.evaluate("el => { el.click(); el.click(); }")
        page.wait_for_function("() => !document.querySelector(\"[data-scan-delete='20261101_100000']\")")
        assert state["delete_calls"] == before_ok + 1
        assert "削除しました" in page.locator("[data-testid='portal-history-status']").inner_text()
        assert "1536 B" in page.locator("#summarySurface").inner_text()

        # 768px viewport has no horizontal overflow on Portal and History
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)
        page.locator("[data-route='history']").click()
        page.locator("[data-scan-delete='20261101_110000']").wait_for(state="visible")
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)

        # Findings toolbar shows SARIF/JSON only when available
        state["scans"] = _mock_scans()
        page.route("**/api/v1/scans/*/findings", lambda r: _json_route(r, {"findings": [], "status": "done"}))
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=20261101_100000", wait_until="domcontentloaded")
        page.locator("#findingsSarifLink").wait_for(state="visible")
        assert page.locator("#findingsSarifLink").get_attribute("href") == "/reports/20261101_100000/report.sarif"
        assert page.locator("#findingsJsonLink").get_attribute("href") == "/reports/20261101_100000/evidence.json"
        page.locator("#findingsScanSelect").select_option("20261101_110000")
        page.wait_for_function("() => document.getElementById('findingsExportLinks')?.hidden === true")
        assert page.locator("#findingsSarifLink").is_hidden()
        assert page.locator("#findingsJsonLink").is_hidden()
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)
    finally:
        page.close()


def test_app_logout_schedules_prune_and_settings_confirmations(ui_harness: UIHarness):
    """Logout button, schedule/prune HTTP results, OOB/Mail/Webhook delete confirm, retention env_locked."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[768])
    calls = {"logout": 0, "prune": 0, "sched_add": 0, "sched_toggle": 0, "sched_del": 0, "oob_del": 0, "mail_del": 0, "webhook_del": 0}
    mode = {"auth": False, "logout": 500, "prune": "ok", "sched_add": 400, "sched_toggle": 500, "sched_del": 404}
    schedules = [{"id": "s1", "url": "https://sched.example.test/", "interval_hours": 24, "enabled": True}]

    try:
        page.route("**/api/auth-status", lambda r: _json_route(r, {"auth_enabled": mode["auth"]}))
        page.route("**/api/v1/scans", lambda r: _json_route(r, _mock_scans()))
        page.route("**/api/v1/scan/status", lambda r: _json_route(r, {"status": "idle"}))

        def handle_logout(route):
            if route.request.method != "POST":
                return route.fulfill(status=200, content_type="text/html", body="<h1>Login</h1>")
            calls["logout"] += 1
            return _json_route(route, {"status": "ok", "redirect": "/login"} if mode["logout"] == 200 else {"error": "logout failed"}, status=mode["logout"])

        def handle_prune(route):
            calls["prune"] += 1
            return _json_route(route, {"error": "prune failed"}, status=500) if mode["prune"] == 500 else _json_route(route, {"status": "ok", "pruned_count": 2})

        def handle_schedules(route):
            if route.request.method == "GET":
                return _json_route(route, {"schedules": schedules})
            calls["sched_add"] += 1
            if mode["sched_add"] != 200:
                return _json_route(route, {"error": "invalid schedule url"}, status=mode["sched_add"])
            schedules.append({"id": "s2", "url": "https://new.example.test/", "interval_hours": 12, "enabled": True})
            return _json_route(route, {"status": "ok", "schedule": schedules[-1]})

        def handle_schedule_item(route):
            if route.request.url.endswith("/toggle"):
                calls["sched_toggle"] += 1
                if mode["sched_toggle"] != 200:
                    return _json_route(route, {"error": "toggle failed"}, status=mode["sched_toggle"])
                schedules[0]["enabled"] = not schedules[0]["enabled"]
                return _json_route(route, {"status": "ok", "schedule": schedules[0]})
            if route.request.method == "DELETE":
                calls["sched_del"] += 1
                if mode["sched_del"] != 200:
                    return _json_route(route, {"error": "schedule missing"}, status=mode["sched_del"])
                schedules[:] = [s for s in schedules if s["id"] != "s1"]
                return _json_route(route, {"status": "deleted", "id": "s1"})

        page.route("**/logout", handle_logout)
        page.route("**/login", lambda r: r.fulfill(status=200, content_type="text/html", body="<h1>Login Page</h1>"))
        page.route("**/api/v1/scans/prune", handle_prune)
        page.route("**/api/v1/schedules", handle_schedules)
        page.route("**/api/v1/schedules/**", handle_schedule_item)

        # 1. auth_enabled=false hides logout button; prune shown via retention_max_bytes alone
        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.locator("#summarySurface table").wait_for(state="visible")
        assert page.locator("#appLogoutBtn").is_hidden()

        prune_btn = page.locator("#summarySurface button", has_text="整理")
        prune_btn.wait_for(state="visible")
        prune_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='cancel']").click()
        assert calls["prune"] == 0
        mode["prune"] = 500
        prune_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.locator("[data-testid='portal-history-status'][role='alert']").wait_for(state="visible")
        assert "prune failed" in page.locator("[data-testid='portal-history-status']").inner_text()
        mode["prune"] = "ok"
        prune_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-history-status\"]')?.textContent.includes('2 件')")

        # 2. Schedule add/toggle/delete: errors persist (no silent wipe), cancel sends 0, success updates
        url_input = page.locator("input[aria-label='定期スキャン対象URL']")
        url_input.fill("https://new.example.test/")
        page.locator("#summarySurface button", has_text="追加").click()
        sched_st = page.locator("[data-testid='portal-schedule-status'][role='alert']")
        sched_st.wait_for(state="visible")
        assert "invalid schedule url" in sched_st.inner_text()
        assert url_input.input_value() == "https://new.example.test/"

        mode["sched_add"] = 200
        page.locator("#summarySurface button", has_text="追加").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-schedule-status\"]')?.textContent.includes('追加しました')")
        assert url_input.input_value() == ""

        page.locator("[data-schedule-toggle='s1']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-schedule-status\"]')?.textContent.includes('toggle failed')")
        mode["sched_toggle"] = 200
        page.locator("[data-schedule-toggle='s1']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-schedule-status\"]')?.textContent.includes('停止しました')")

        page.locator("[data-schedule-delete='s1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='cancel']").click()
        assert calls["sched_del"] == 0
        page.locator("[data-schedule-delete='s1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-schedule-status\"]')?.textContent.includes('schedule missing')")
        mode["sched_del"] = 200
        page.locator("[data-schedule-delete='s1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => !document.querySelector(\"[data-schedule-delete='s1']\")")

        # 3. Settings: OOB / Mail / Webhook delete confirmation + retention env_locked
        page.route("**/api/v1/settings", lambda r: (
            calls.__setitem__("webhook_del", calls["webhook_del"] + 1) or _json_route(r, {"status": "ok"})
            if r.request.method == "POST"
            else _json_route(r, {"notifications": {"enabled": True, "webhook_set": True, "webhook_hint": "https://h/***"}})
        ))
        page.route("**/api/v1/settings/oob", lambda r: (
            calls.__setitem__("oob_del", calls["oob_del"] + 1) or _json_route(r, {"status": "ok"})
            if r.request.method == "DELETE"
            else _json_route(r, {"protocol": "imap", "host": "mail.example.test", "port": 993, "use_ssl": True, "password_set": True, "source": "dashboard"})
        ))
        page.route("**/api/v1/settings/mfa-email", lambda r: (
            calls.__setitem__("mail_del", calls["mail_del"] + 1) or _json_route(r, {"status": "ok"})
            if r.request.method == "DELETE"
            else _json_route(r, {"address": "a@example.test", "host": "imap.example.test", "port": "993", "user": "a@example.test", "ssl": True, "password_set": True, "saved": True, "overridden": {}})
        ))
        page.route("**/api/v1/settings/retention", lambda r: _json_route(r, {
            "retention": {"retention_days": 7, "retention_max_scans": 10, "retention_max_bytes": 0, "ws_queue_limit": 256, "event_history_limit": 1000},
            "env_locked": ["WSCAN_RETENTION_DAYS"],
        }))
        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#clearOobBtn").wait_for(state="visible")

        # Retention env_locked notice & disabled controls
        assert page.locator("#retentionEnvNotice").is_visible()
        assert "WSCAN_RETENTION_DAYS" in page.locator("#retentionEnvNotice").inner_text()
        assert page.locator("#retentionDaysInput").is_disabled()
        assert page.locator("#saveRetentionBtn").is_disabled()

        # Cancel sends 0, confirm sends 1 for OOB, Mail, Webhook
        for sel, key in (("#clearOobBtn", "oob_del"), ("#deleteMailBtn", "mail_del"), ("#deleteWebhookBtn", "webhook_del")):
            page.locator(sel).click()
            page.locator("dialog.confirm-dialog [data-confirm-action='cancel']").click()
            assert calls[key] == 0
            page.locator(sel).click()
            page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
            page.wait_for_function("() => !document.querySelector('dialog.confirm-dialog')")
        page.wait_for_function("() => document.querySelector('#notifyStatus')?.textContent.includes('削除しました')")
        assert calls["oob_del"] == 1 and calls["mail_del"] == 1 and calls["webhook_del"] == 1
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)

        # 4. auth_enabled=true shows logout, cancel sends 0, error stays on page, success redirects to /login
        mode["auth"] = True
        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.reload(wait_until="domcontentloaded")
        logout_btn = page.locator("#appLogoutBtn")
        logout_btn.wait_for(state="visible")
        ui_harness.assert_no_horizontal_overflow(page, max_allowed=769)
        logout_btn.click()
        dlg = page.locator("dialog.confirm-dialog")
        dlg.wait_for(state="visible")
        assert "実行中の検査はサーバー側で継続" in dlg.inner_text()
        dlg.locator("[data-confirm-action='cancel']").click()
        assert calls["logout"] == 0

        logout_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.locator("#appLogoutStatus").wait_for(state="visible")
        assert "logout failed" in page.locator("#appLogoutStatus").inner_text()
        assert "/app" in page.url

        mode["logout"] = 200
        logout_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_url("**/login")
    finally:
        page.close()


def test_settings_secret_inputs_cleared_before_status_when_followup_get_slow_or_500(ui_harness: UIHarness):
    """Mail, OOB, and Webhook secret inputs clear on save before status even if follow-up GET is slow or 500."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    get_mode = {"mail": "ok", "oob": "ok", "notify": "ok"}
    post_ok = {"mail": True, "oob": True, "notify": True}
    slow_routes = []
    try:
        def make_handler(kind, initial):
            def _handle(route):
                if route.request.method == "POST":
                    if (route.request.post_data_json or {}).get("check") is True:
                        return _json_route(route, {"warnings": []})
                    return _json_route(route, {"status": "ok"}) if post_ok[kind] else _json_route(route, {"error": "save failed"}, status=500)
                if get_mode[kind] == "slow":
                    return slow_routes.append(route)
                if get_mode[kind] == 500:
                    return _json_route(route, {"error": "reload failed"}, status=500)
                return _json_route(route, initial)
            return _handle

        page.route("**/api/v1/settings/mfa-email", make_handler("mail", {
            "address": "a@example.test", "host": "imap.example.test", "port": "993", "user": "a@example.test",
            "ssl": True, "password_set": False, "saved": False, "overridden": {},
        }))
        page.route("**/api/v1/settings/oob", make_handler("oob", {
            "protocol": "imap", "host": "mail.example.test", "port": 993, "use_ssl": True,
            "username": "u", "password_set": False, "source": "dashboard",
        }))
        page.route("**/api/v1/settings", make_handler("notify", {
            "notifications": {"enabled": True, "min_severity": "high", "notify_complete": True, "webhook_set": False},
        }))
        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#saveMailBtn").wait_for(state="visible")

        cases = (
            ("mail", "#mailPassword", "#saveMailBtn", "#mailStatus", "dummy-mail-pw"),
            ("oob", "#oobPassword", "#saveOobBtn", "#oobStatus", "dummy-oob-pw"),
            ("notify", "#webhookUrlInput", "#saveSettingsBtn", "#notifyStatus", "https://hooks.example.test/dummy"),
        )
        for kind, inp, btn, st, secret in cases:
            # 1. Slow follow-up GET: input already empty when status shows saved
            get_mode[kind] = "slow"
            page.locator(inp).fill(secret)
            page.locator(btn).click()
            page.wait_for_function("(s) => document.querySelector(s)?.textContent.includes('保存しました')", arg=st)
            assert page.locator(inp).input_value() == ""
            while slow_routes:
                _json_route(slow_routes.pop(0), {"error": "late"}, status=500)
            # 2. 500 follow-up GET: input stays empty
            get_mode[kind] = 500
            page.locator(inp).fill(secret)
            page.locator(btn).click()
            page.wait_for_function("(s) => document.querySelector(s)?.textContent.includes('保存しました')", arg=st)
            assert page.locator(inp).input_value() == ""
            # 3. Failed POST keeps user input
            post_ok[kind] = False
            page.locator(inp).fill(secret)
            page.locator(btn).click()
            page.wait_for_function("(s) => document.querySelector(s)?.textContent.includes('save failed')", arg=st)
            assert page.locator(inp).input_value() == secret
            post_ok[kind] = True
            get_mode[kind] = "ok"
    finally:
        while slow_routes:
            try:
                slow_routes.pop(0).abort()
            except Exception:
                pass
        page.close()


def test_confirm_risk_reentry_and_stale_list_responses(ui_harness: UIHarness):
    """Confirm-risk reentry does not freeze buttons, stale list responses are dropped, and locks recover."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    held_routes = []
    try:
        # ── saveRetentionSettings must not freeze when another checkSave is in flight ──
        held_notify_checks = []
        held_ret_saves = []
        ret_save_posts = []

        def handle_notify(route):
            if route.request.method == "POST":
                body = route.request.post_data_json or {}
                if body.get("check") is True:
                    held_notify_checks.append(route)
                    return
                return _json_route(route, {"status": "ok"})
            return _json_route(route, {
                "notifications": {"enabled": True, "min_severity": "high", "notify_complete": True, "webhook_set": False},
            })

        def handle_retention(route):
            if route.request.method == "POST":
                body = route.request.post_data_json or {}
                if body.get("check") is True:
                    return _json_route(route, {"warnings": []})
                ret_save_posts.append(body)
                held_ret_saves.append(route)
                return
            return _json_route(route, {
                "retention": {"retention_days": 7, "retention_max_scans": 10, "retention_max_bytes": 0,
                              "ws_queue_limit": 256, "event_history_limit": 1000},
                "env_locked": [],
            })

        page.route("**/api/v1/settings", handle_notify)
        page.route("**/api/v1/settings/retention", handle_retention)
        page.route("**/api/v1/settings/oob", lambda r: _json_route(r, {"protocol": "imap", "host": "m.test", "port": 993, "use_ssl": True, "source": "dashboard"}))
        page.route("**/api/v1/settings/mfa-email", lambda r: _json_route(r, {"address": "a@example.test", "host": "imap.example.test", "port": "993", "ssl": True, "overridden": {}}))
        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#saveRetentionBtn").wait_for(state="visible")

        # Start notify checkSave (held), then click saveRetentionBtn
        page.locator("#saveSettingsBtn").click()
        page.wait_for_function("() => document.querySelector('#notifyStatus')?.textContent.includes('保存中')")
        page.locator("#saveRetentionBtn").click()
        page.wait_for_function("() => document.querySelector('#retentionStatus')?.textContent.includes('別の確認を処理中')")
        assert not page.locator("#saveRetentionBtn").is_disabled()
        assert len(ret_save_posts) == 0

        # Finish notify checkSave, then save retention and verify double-click still sends only 1 POST
        while held_notify_checks:
            _json_route(held_notify_checks.pop(0), {"warnings": []})
        page.wait_for_function("() => document.querySelector('#notifyStatus')?.textContent.includes('保存しました')")
        with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/api/v1/settings/retention") and not (req.post_data_json or {}).get("check")):
            page.locator("#saveRetentionBtn").click()
        assert page.locator("#saveRetentionBtn").is_disabled()
        page.locator("#saveRetentionBtn").evaluate("el => el.click()")
        assert len(ret_save_posts) == 1
        while held_ret_saves:
            _json_route(held_ret_saves.pop(0), {"status": "ok"})
        page.wait_for_function("() => document.querySelector('#retentionStatus')?.textContent.includes('保持設定を保存しました')")
        # ボタンは保存後の再取得が終わってから戻る
        page.wait_for_function("() => !document.querySelector('#saveRetentionBtn').disabled")

        # ── Stale GET /scans & GET /schedules discarded; prune lock held during refresh & recovers on 500 ──
        scans_list = [
            {"id": "scanA", "target": "https://a.example.test/", "started_at": "2026-11-01T10:00:00", "findings_count": 1, "status": "done"},
            {"id": "scanB", "target": "https://b.example.test/", "started_at": "2026-11-01T11:00:00", "findings_count": 1, "status": "done"},
            {"id": "scanC", "target": "https://c.example.test/", "started_at": "2026-11-01T12:00:00", "findings_count": 1, "status": "done"},
        ]
        sched_list = [
            {"id": "sc1", "url": "https://s1.example.test/", "interval_hours": 24, "enabled": True},
            {"id": "sc2", "url": "https://s2.example.test/", "interval_hours": 12, "enabled": True},
        ]
        scans_get_count = {"n": 0}
        sched_get_count = {"n": 0}
        held_scans = []
        held_scheds = []
        storage = {"total_bytes": 4096, "scan_count": 3, "retention_days": 7, "retention_max_scans": 0, "retention_max_bytes": 0}

        def handle_scans(route):
            if route.request.method != "GET":
                return route.continue_()
            scans_get_count["n"] += 1
            n = scans_get_count["n"]
            if n == 2:  # Delayed response from scanA delete
                held_scans.append((route, [dict(x) for x in scans_list]))
                held_routes.append(route)
                return
            if n == 4:  # Delayed + 500 response from prune
                held_scans.append((route, None))
                held_routes.append(route)
                return
            _json_route(route, {"scans": list(scans_list), "storage": dict(storage)})

        def handle_scan_del(route):
            if route.request.method != "DELETE":
                return route.continue_()
            sid = route.request.url.rsplit("/", 1)[-1]
            scans_list[:] = [s for s in scans_list if s["id"] != sid]
            _json_route(route, {"status": "deleted", "scan_id": sid})

        def handle_schedules(route):
            if route.request.method != "GET":
                return route.continue_()
            sched_get_count["n"] += 1
            if sched_get_count["n"] == 2:  # Delayed response from sc1 toggle
                held_scheds.append((route, [dict(x) for x in sched_list]))
                held_routes.append(route)
                return
            _json_route(route, {"schedules": list(sched_list)})

        def handle_sched_item(route):
            if route.request.url.endswith("/toggle"):
                sched_list[0]["enabled"] = not sched_list[0]["enabled"]
                return _json_route(route, {"status": "ok", "schedule": sched_list[0]})
            if route.request.method == "DELETE":
                sched_list[:] = [s for s in sched_list if s["id"] != "sc2"]
                return _json_route(route, {"status": "deleted", "id": "sc2"})

        page.route("**/api/v1/scan/status", lambda r: _json_route(r, {"status": "idle"}))
        page.route("**/api/v1/scans", handle_scans)
        page.route("**/api/v1/scans/*", handle_scan_del)
        page.route("**/api/v1/scans/prune", lambda r: _json_route(r, {"status": "ok", "pruned_count": 1}))
        page.route("**/api/v1/schedules", handle_schedules)
        page.route("**/api/v1/schedules/**", handle_sched_item)

        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.locator("[data-scan-delete='scanA']").wait_for(state="visible")
        page.locator("[data-schedule-delete='sc2']").wait_for(state="visible")

        # Delete scanA (GET #2 held with [scanB, scanC]), then delete scanB (GET #3 returns [scanC])
        page.locator("[data-scan-delete='scanA']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-history-status\"]')?.textContent.includes('scanA')")
        page.locator("[data-scan-delete='scanB']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => !document.querySelector(\"[data-scan-delete='scanB']\")")
        # Release late GET #2 containing scanB -> must be ignored
        late_route, late_scans = held_scans.pop(0)
        _json_route(late_route, {"scans": late_scans, "storage": dict(storage)})
        page.wait_for_function("() => !!document.querySelector(\"[data-scan-delete='scanC']\")")
        assert page.locator("[data-scan-delete='scanB']").count() == 0

        # Toggle sc1 (GET #2 held with [sc1, sc2]), then delete sc2 (GET #3 returns [sc1])
        page.locator("[data-schedule-toggle='sc1']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-schedule-status\"]')?.textContent.includes('停止しました')")
        page.locator("[data-schedule-delete='sc2']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => !document.querySelector(\"[data-schedule-delete='sc2']\")")
        late_s_route, late_scheds = held_scheds.pop(0)
        _json_route(late_s_route, {"schedules": late_scheds})
        assert page.locator("[data-schedule-delete='sc1']").count() == 1
        assert page.locator("[data-schedule-delete='sc2']").count() == 0

        # Prune lock stays held during delayed GET #4, and button recovers when GET #4 fails with 500
        prune_btn = page.locator("#summarySurface button", has_text="整理")
        prune_btn.click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-history-status\"]')?.textContent.includes('1 件')")
        assert prune_btn.is_disabled()
        prune_get_route, _ = held_scans.pop(0)
        _json_route(prune_get_route, {"error": "refresh failed"}, status=500)
        page.wait_for_function("() => document.querySelector('[data-testid=\"portal-history-status\"]')?.textContent.includes('一覧を更新できませんでした')")
        assert not prune_btn.is_disabled()
        assert page.locator("[data-scan-delete='scanC']").count() == 1

        # Assessment switch: stale scan list from default assessment must not overwrite proj2
        held_default_scans = []
        page.route("**/api/v1/workspace/descriptor**", lambda r: _json_route(r, {
            "assessment_id": "proj2" if "assessment_id=proj2" in r.request.url else "default",
            "assessments": ["default", "proj2"],
            "scans_in_assessment": [{"scan_id": "proj2_only"}] if "assessment_id=proj2" in r.request.url else [{"scan_id": "def_only"}],
            "scope_state": {"current_view": "observe", "current_assistance": "manual"},
        }))

        def handle_assessment_scans(route):
            if route.request.method != "GET":
                return route.continue_()
            if "assessment_id=proj2" in route.request.url:
                return _json_route(route, {"scans": [
                    {"id": "proj2_only", "target": "https://proj2.example.test/", "started_at": "2026-11-01T12:00:00", "findings_count": 0, "status": "done"}
                ], "storage": dict(storage)})
            held_default_scans.append(route)
            held_routes.append(route)

        page.route("**/api/v1/scans**", handle_assessment_scans)
        page.reload(wait_until="domcontentloaded")
        page.wait_for_function("() => document.querySelector('#wsAssessmentSelect option[value=\"proj2\"]') !== null")
        page.locator("#wsAssessmentSelect").select_option("proj2")
        page.locator("[data-scan-delete='proj2_only']").wait_for(state="visible")
        assert len(held_default_scans) >= 1
        while held_default_scans:
            _json_route(held_default_scans.pop(0), {"scans": [
                {"id": "def_stale", "target": "https://default.example.test/", "started_at": "2026-11-01T10:00:00", "findings_count": 0, "status": "done"}
            ], "storage": dict(storage)})
        assert page.locator("[data-scan-delete='proj2_only']").count() == 1
        assert page.locator("[data-scan-delete='def_stale']").count() == 0
    finally:
        for r in held_routes:
            try:
                r.abort()
            except Exception:
                pass
        page.close()


def test_refresh_errors_redaction_focus_settings_guards_and_logout_redirect(ui_harness: UIHarness):
    """Refresh 500 handling, error URL redaction, post-delete focus, settings concurrency/unmount, diff width, and logout redirect."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    held_routes = []
    try:
        # ── Portal/History: error redaction, focus management, refresh 500, diff dialog width ──
        secret_err = "Failed https://user:dummy-err-pw@app.example.test/p?token=dummy-err-tok&keep=1"
        state = {"scans_get_500": False, "del_500": False, "sched_add_500": True, "sched_get_500": False}
        scans = [
            {"id": "scan1", "target": "https://alpha.example.test/", "started_at": "2026-11-01T10:00:00", "findings_count": 1, "status": "done"},
            {"id": "scan2", "target": "https://beta.example.test/", "started_at": "2026-11-01T11:00:00", "findings_count": 1, "status": "done"},
        ]
        scheds = [{"id": "sc1", "url": "https://s.example.test/", "interval_hours": 24, "enabled": True}]
        storage = {"total_bytes": 2048, "scan_count": 2, "retention_days": 7, "retention_max_scans": 0, "retention_max_bytes": 0}

        page.route("**/api/auth-status", lambda r: _json_route(r, {"auth_enabled": True}))
        page.route("**/api/v1/scan/status", lambda r: _json_route(r, {"status": "idle"}))
        page.route(re.compile(r"/api/v1/scans(?:\?|$)"), lambda r: _json_route(r, {"error": "list down"}, status=500) if state["scans_get_500"] else _json_route(r, {"scans": list(scans), "storage": dict(storage)}))
        page.route("**/api/v1/scans/*/diff", lambda r: _json_route(r, {"scan_id": "scan1", "previous_id": "scan0", "new": [], "fixed": [], "persistent": []}))

        def handle_del(route):
            if route.request.method != "DELETE":
                return route.continue_()
            if state["del_500"]:
                return _json_route(route, {"error": secret_err}, status=500)
            sid = route.request.url.rsplit("/", 1)[-1]
            scans[:] = [s for s in scans if s["id"] != sid]
            _json_route(route, {"status": "deleted", "scan_id": sid})

        page.route("**/api/v1/scans/*", handle_del)
        page.route("**/api/v1/schedules", lambda r: (
            _json_route(r, {"error": secret_err}, status=500) if r.request.method == "POST" and state["sched_add_500"]
            else (_json_route(r, {"error": "sched list down"}, status=500) if state["sched_get_500"] else _json_route(r, {"schedules": list(scheds)}))
        ))
        page.route("**/api/v1/schedules/*", lambda r: (
            (scheds.clear() or _json_route(r, {"status": "deleted"})) if r.request.method == "DELETE" else route.continue_()
        ))

        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.locator("[data-scan-delete='scan1']").wait_for(state="visible")

        # diff-dialog keeps 600px width while confirm-dialog stays <= 500px
        page.locator("#summarySurface button", has_text="差分").first.click()
        diff_dlg = page.locator("dialog.diff-dialog")
        diff_dlg.wait_for(state="visible")
        diff_box = diff_dlg.bounding_box()
        assert diff_box is not None and diff_box["width"] >= 580
        page.keyboard.press("Escape")
        diff_dlg.wait_for(state="detached")

        # Portal scan delete error redacts userinfo & query token
        state["del_500"] = True
        page.locator("[data-scan-delete='scan1']").click()
        confirm_box = page.locator("dialog.confirm-dialog").bounding_box()
        assert confirm_box is not None and confirm_box["width"] <= 500
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        p_status = page.locator("[data-testid='portal-history-status'][role='alert']")
        p_status.wait_for(state="visible")
        err_txt = p_status.inner_text()
        assert "dummy-err-pw" not in err_txt and "dummy-err-tok" not in err_txt and "keep=1" in err_txt

        # Portal schedule add error redacts secrets
        page.locator("input[aria-label='定期スキャン対象URL']").fill("https://sched.example.test/")
        page.locator("#summarySurface button", has_text="追加").click()
        s_status = page.locator("[data-testid='portal-schedule-status'][role='alert']")
        s_status.wait_for(state="visible")
        s_txt = s_status.inner_text()
        assert "dummy-err-pw" not in s_txt and "dummy-err-tok" not in s_txt

        # Portal scan delete success moves focus to deterministic status element (not BODY)
        state["del_500"] = False
        page.locator("[data-scan-delete='scan1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => !document.querySelector(\"[data-scan-delete='scan1']\")")
        assert page.evaluate("() => document.activeElement?.dataset?.testid") == "portal-history-status"

        # Confirm dialog falls back to fallbackFocusEl when opener detaches before cancel
        page.locator("[data-scan-delete='scan2']").click()
        page.locator("dialog.confirm-dialog").wait_for(state="visible")
        page.evaluate("() => document.querySelector(\"[data-scan-delete='scan2']\")?.remove()")
        page.keyboard.press("Escape")
        page.locator("dialog.confirm-dialog").wait_for(state="detached")
        assert page.evaluate("() => document.activeElement?.tagName") != "BODY"

        # Schedule delete (200) + follow-up GET (500) separates success & refresh failure and moves focus
        state["sched_get_500"] = True
        page.locator("[data-schedule-delete='sc1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        s_err = page.locator("[data-testid='portal-schedule-status'][role='alert']")
        s_err.wait_for(state="visible")
        s_err_txt = s_err.inner_text()
        assert "削除しました" in s_err_txt and "一覧を更新できませんでした" in s_err_txt
        assert "登録された定期スキャンはありません" not in page.locator("#summarySurface").inner_text()
        assert page.evaluate("() => document.activeElement?.dataset?.testid") == "portal-schedule-status"
        state["sched_get_500"] = False

        # History delete (200) + follow-up GET (500) separates success & refresh failure, keeps stale rows, does not fake fresh timestamp
        scans[:] = [
            {"id": "h1", "target": "https://alpha.example.test/", "started_at": "2026-11-01T10:00:00", "findings_count": 1, "status": "done"},
            {"id": "h2", "target": "https://beta.example.test/", "started_at": "2026-11-01T11:00:00", "findings_count": 1, "status": "done"},
        ]
        state["scans_get_500"] = False
        page.goto(f"{ui_harness.server_url}/app#/history", wait_until="domcontentloaded")
        page.locator("[data-scan-delete='h1']").wait_for(state="visible")
        state["scans_get_500"] = True
        page.locator("[data-scan-delete='h1']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        h_status = page.locator("[data-testid='history-status'][role='alert']")
        h_status.wait_for(state="visible")
        h_txt = h_status.inner_text()
        assert "削除しました" in h_txt and "一覧を更新できませんでした" in h_txt
        assert page.locator("#summarySurface table[data-stale='true']").count() == 1
        assert "古い状態" in page.locator("#summarySurface").inner_text()
        assert "スキャン履歴はまだありません" not in page.locator("#summarySurface").inner_text()
        assert page.evaluate("() => document.activeElement?.dataset?.testid") == "history-status"

        # ── Settings: mail reload 500, error redaction, webhook focus, concurrency & unmount guards ──
        oob_posts = []
        held_oob_posts = []
        held_mail_posts = []
        held_checks = []
        post_after_unmount = {"retention": 0, "notify": 0}
        settings_mode = {"notify_err": False, "oob_err": False, "mail_err": False, "mail_get_500": False, "webhook_set": True, "hold_check": False}

        def handle_s_notify(route):
            if route.request.method == "POST":
                body = route.request.post_data_json or {}
                if body.get("check") is True:
                    if settings_mode["hold_check"]:
                        held_checks.append(route)
                        held_routes.append(route)
                        return
                    return _json_route(route, {"warnings": []})
                if settings_mode["hold_check"]:
                    post_after_unmount["notify"] += 1
                if settings_mode["notify_err"]:
                    return _json_route(route, {"error": secret_err}, status=500)
                if body.get("notifications", {}).get("webhook_url") == "":
                    settings_mode["webhook_set"] = False
                return _json_route(route, {"status": "ok"})
            return _json_route(route, {
                "notifications": {"enabled": True, "min_severity": "high", "notify_complete": True,
                                  "webhook_set": settings_mode["webhook_set"], "webhook_hint": "https://h/***"},
            })

        def handle_s_oob(route):
            if route.request.method == "POST":
                oob_posts.append(route.request.post_data_json)
                if settings_mode["oob_err"]:
                    return _json_route(route, {"error": secret_err}, status=500)
                held_oob_posts.append(route)
                held_routes.append(route)
                return
            return _json_route(route, {"protocol": "imap", "host": "mail.test", "port": 993, "use_ssl": True, "source": "dashboard"})

        def handle_s_mail(route):
            if route.request.method == "POST":
                if settings_mode["mail_err"]:
                    return _json_route(route, {"error": secret_err}, status=500)
                held_mail_posts.append(route)
                held_routes.append(route)
                return
            if route.request.method == "DELETE":
                return _json_route(route, {"status": "ok"})
            if settings_mode["mail_get_500"]:
                return _json_route(route, {"error": "mail reload failed"}, status=500)
            return _json_route(route, {"address": "old@example.test", "host": "old.imap.test", "port": "993", "ssl": True, "password_set": True, "overridden": {}})

        def handle_s_retention(route):
            if route.request.method == "POST":
                body = route.request.post_data_json or {}
                if body.get("check") is True:
                    if settings_mode["hold_check"]:
                        held_checks.append(route)
                        held_routes.append(route)
                        return
                    return _json_route(route, {"warnings": []})
                if settings_mode["hold_check"]:
                    post_after_unmount["retention"] += 1
                return _json_route(route, {"status": "ok"})
            return _json_route(route, {
                "retention": {"retention_days": 7, "retention_max_scans": 10, "retention_max_bytes": 0, "ws_queue_limit": 256, "event_history_limit": 1000},
                "env_locked": [],
            })

        page.route("**/api/v1/settings", handle_s_notify)
        page.route("**/api/v1/settings/oob", handle_s_oob)
        page.route("**/api/v1/settings/mfa-email", handle_s_mail)
        page.route("**/api/v1/settings/retention", handle_s_retention)
        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#deleteWebhookBtn").wait_for(state="visible")

        # Error redaction on Webhook / OOB / MFA mail
        settings_mode["notify_err"] = settings_mode["oob_err"] = settings_mode["mail_err"] = True
        page.locator("#saveSettingsBtn").click()
        page.wait_for_function("() => document.querySelector('#notifyStatus')?.getAttribute('role') === 'alert'")
        assert "dummy-err-pw" not in page.locator("#notifyStatus").inner_text() and "dummy-err-tok" not in page.locator("#notifyStatus").inner_text()

        page.locator("#saveOobBtn").click()
        page.wait_for_function("() => document.querySelector('#oobStatus')?.getAttribute('role') === 'alert'")
        assert "dummy-err-pw" not in page.locator("#oobStatus").inner_text() and "dummy-err-tok" not in page.locator("#oobStatus").inner_text()

        page.locator("#saveMailBtn").click()
        page.wait_for_function("() => document.querySelector('#mailStatus')?.getAttribute('role') === 'alert'")
        assert "dummy-err-pw" not in page.locator("#mailStatus").inner_text() and "dummy-err-tok" not in page.locator("#mailStatus").inner_text()
        settings_mode["notify_err"] = settings_mode["oob_err"] = settings_mode["mail_err"] = False

        # OOB double-click sends only 1 POST
        oob_posts.clear()
        page.locator("#saveOobBtn").evaluate("el => { el.click(); el.click(); }")
        assert page.locator("#saveOobBtn").is_disabled()
        assert len(oob_posts) == 1
        while held_oob_posts:
            _json_route(held_oob_posts.pop(0), {"status": "ok"})
        page.wait_for_function("() => !document.querySelector('#saveOobBtn')?.disabled")

        # MFA mail save disables deleteMailBtn & testMailBtn while in flight
        page.locator("#saveMailBtn").click()
        assert page.locator("#saveMailBtn").is_disabled()
        assert page.locator("#deleteMailBtn").is_disabled()
        assert page.locator("#testMailBtn").is_disabled()
        while held_mail_posts:
            _json_route(held_mail_posts.pop(0), {"status": "ok"})
        page.wait_for_function("() => !document.querySelector('#deleteMailBtn')?.disabled")

        # MFA mail delete (200) + follow-up GET (500) surfaces reload failure alert
        settings_mode["mail_get_500"] = True
        page.locator("#deleteMailBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('#mailStatus')?.getAttribute('role') === 'alert'")
        m_txt = page.locator("#mailStatus").inner_text()
        assert "削除しました" in m_txt and "設定の再取得に失敗しました" in m_txt
        settings_mode["mail_get_500"] = False

        # Webhook delete hides #deleteWebhookBtn and moves focus to #notifyStatus (not BODY)
        page.locator("#deleteWebhookBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.querySelector('#deleteWebhookBtn')?.hidden === true")
        assert page.evaluate("() => document.activeElement?.id") == "notifyStatus"

        # Unmount during checkSave sends 0 POSTs after leaving /app#/settings
        settings_mode["hold_check"] = True
        page.locator("#saveRetentionBtn").click()
        page.wait_for_function("() => document.querySelector('#retentionStatus')?.textContent.includes('保存中')")
        page.locator("[data-route='portal']").click()
        page.locator("#summarySurface").wait_for(state="visible")
        while held_checks:
            _json_route(held_checks.pop(0), {"warnings": []})
        page.evaluate("() => fetch('/api/v1/scan/status').then(() => true)")
        assert post_after_unmount["retention"] == 0

        # Same check for postNotifications unmount
        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#saveSettingsBtn").wait_for(state="visible")
        page.locator("#saveSettingsBtn").click()
        page.wait_for_function("() => document.querySelector('#notifyStatus')?.textContent.includes('保存中')")
        page.locator("[data-route='portal']").click()
        page.locator("#summarySurface").wait_for(state="visible")
        while held_checks:
            _json_route(held_checks.pop(0), {"warnings": []})
        page.evaluate("() => fetch('/api/v1/scan/status').then(() => true)")
        assert post_after_unmount["notify"] == 0

        # ── Logout: error redaction & fixed /login redirect ignoring protocol-relative redirect ──
        evil_requests = []
        logout_mode = {"ok": False}

        def handle_logout(route):
            if route.request.method != "POST":
                return route.continue_()
            if not logout_mode["ok"]:
                return _json_route(route, {"error": secret_err}, status=500)
            return _json_route(route, {"status": "ok", "redirect": "//evil.example/phish"})

        page.route("**/evil.example/**", lambda r: (evil_requests.append(r.request.url) or r.abort()))
        page.route("**/logout", handle_logout)
        page.route("**/login", lambda r: r.fulfill(status=200, content_type="text/html", body="<h1>Login</h1>"))

        page.locator("#appLogoutBtn").wait_for(state="visible")
        page.locator("#appLogoutBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.locator("#appLogoutStatus").wait_for(state="visible")
        lo_txt = page.locator("#appLogoutStatus").inner_text()
        assert "dummy-err-pw" not in lo_txt and "dummy-err-tok" not in lo_txt

        logout_mode["ok"] = True
        page.locator("#appLogoutBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_url(f"{ui_harness.server_url}/login")
        assert evil_requests == []
    finally:
        for r in held_routes:
            try:
                r.abort()
            except Exception:
                pass
        page.close()


def test_hidden_visibility_server_settings_locks_mail_reenable_and_logout_focus(ui_harness: UIHarness):
    """Real CSS visibility for [hidden] elements, server settings reload/lock, mail delete finally, logout 500 focus, and Bearer/Japanese redaction."""
    require_browser()
    page = ui_harness.new_page(**STANDARD_VIEWPORTS[1280])
    held_routes = []
    try:
        # ── 1. Real is_visible() checks for .history-btn[hidden] and other display classes ──
        partial_scans = {
            "scans": [
                {"id": "sarif_only", "target": "https://only-sarif.example.test/", "started_at": "2026-11-01T10:00:00",
                 "findings_count": 1, "status": "done", "report_available": True, "sarif_available": True, "json_available": False, "size_bytes": 1024},
            ],
            "storage": {"total_bytes": 1024, "scan_count": 1, "retention_days": 0, "retention_max_scans": 0, "retention_max_bytes": 0},
        }
        page.route("**/api/auth-status", lambda r: _json_route(r, {"auth_enabled": True}))
        page.route("**/api/v1/scan/status", lambda r: _json_route(r, {"status": "idle"}))
        page.route("**/api/v1/schedules", lambda r: _json_route(r, {"schedules": []}))
        page.route("**/api/v1/scans", lambda r: _json_route(r, partial_scans))
        page.route("**/api/v1/scans/*/findings", lambda r: _json_route(r, {"findings": [], "status": "done"}))
        page.route("**/api/v1/scans/*", lambda r: (
            _json_route(r, {"error": "接続失敗: https://u:dummy-pw@a.test/p?token=dummy-tok。再試行してください Authorization: Bearer dummy-bearer-99"}, status=500)
            if r.request.method == "DELETE" else r.continue_()
        ))

        # Portal: retention all 0 -> prune button is NOT actually visible (is_visible() == False)
        page.goto(f"{ui_harness.server_url}/app#/portal", wait_until="domcontentloaded")
        page.locator("[data-scan-delete='sarif_only']").wait_for(state="visible")
        prune_btn = page.locator("#summarySurface button", has_text="整理")
        assert prune_btn.count() == 1
        assert not prune_btn.is_visible()

        # Portal delete 500: Bearer token & URL secrets redacted, Japanese text after 。 preserved
        page.locator("[data-scan-delete='sarif_only']").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        st_alert = page.locator("[data-testid='portal-history-status'][role='alert']")
        st_alert.wait_for(state="visible")
        st_txt = st_alert.inner_text()
        assert "dummy-pw" not in st_txt and "dummy-tok" not in st_txt and "dummy-bearer-99" not in st_txt
        assert "。再試行してください" in st_txt

        # Sidebar .nav-group-items[hidden]: collapsing a group actually hides its items
        overview_toggle = page.locator("[data-nav-group='overview'] .nav-group-toggle")
        overview_items = page.locator("#nav-items-overview")
        assert overview_items.is_visible()
        overview_toggle.click()
        assert not overview_items.is_visible()
        overview_toggle.click()
        assert overview_items.is_visible()

        # Findings: sarif_available=true, json_available=false -> SARIF visible, JSON actually hidden
        page.goto(f"{ui_harness.server_url}/app#/findings?scan=sarif_only", wait_until="domcontentloaded")
        page.locator("#findingsSarifLink").wait_for(state="visible")
        assert page.locator("#findingsSarifLink").is_visible()
        assert not page.locator("#findingsJsonLink").is_visible()

        # Setup: .setup-llm-model-candidates[hidden] and .setup-field-error[hidden] actually hidden
        page.goto(f"{ui_harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.locator("#cfgInputUrl").wait_for(state="visible")
        assert not page.locator("#setupUrlError").is_visible()
        page.locator(".setup-tab", has_text="AI").click()
        assert not page.locator("#setupLlmModelCandidates").is_visible()

        # ── 2. Settings: hidden webhook/form, server settings reload 500 & locks, mail delete finally ──
        server_state = {"get_500": False, "hold_post": False, "hold_delete": False, "posts": 0, "deletes": 0, "saved_val": ["sub.example"]}
        held_server_posts = []
        held_server_deletes = []
        held_mail_saves = []
        oob_500 = {"on": True}
        webhook_set = {"on": False}

        def server_payload():
            return {
                "settings": [
                    {
                        "key": "allowed_target_hosts",
                        "label": "許可する対象ホスト",
                        "group": "接続制限",
                        "kind": "host_list",
                        "effect": "next_scan",
                        "mode": "editable",
                        "value": list(server_state["saved_val"]),
                        "saved": bool(server_state["saved_val"]),
                        "saved_value": list(server_state["saved_val"]),
                        "source": "saved" if server_state["saved_val"] else "default",
                        "help": "",
                    }
                ],
                "notices": [],
            }

        def handle_server(route):
            method = route.request.method
            if method == "GET":
                if server_state["get_500"]:
                    return _json_route(route, {"error": "server reload failed"}, status=500)
                return _json_route(route, server_payload())
            if method == "POST":
                body = route.request.post_data_json or {}
                if body.get("check") is True:
                    return _json_route(route, {"warnings": [], "notices": []})
                server_state["posts"] += 1
                if server_state["hold_post"]:
                    held_server_posts.append(route)
                    held_routes.append(route)
                    return
                return _json_route(route, {"status": "ok"})
            return route.continue_()

        def handle_server_item(route):
            if route.request.method != "DELETE":
                return route.continue_()
            if "check=true" in route.request.url:
                return _json_route(route, {"warnings": [], "notices": []})
            server_state["deletes"] += 1
            if server_state["hold_delete"]:
                held_server_deletes.append(route)
                held_routes.append(route)
                return
            server_state["saved_val"] = []
            return _json_route(route, {"status": "deleted"})

        page.route("**/api/v1/settings/server/*", handle_server_item)
        page.route("**/api/v1/settings/server", handle_server)
        page.route("**/api/v1/settings", lambda r: (
            _json_route(r, {"warnings": []}) if r.request.method == "POST" and (r.request.post_data_json or {}).get("check") is True
            else (_json_route(r, {"status": "ok"}) if r.request.method == "POST"
                  else _json_route(r, {"notifications": {"enabled": True, "min_severity": "high", "notify_complete": True, "webhook_set": webhook_set["on"]}}))
        ))
        page.route("**/api/v1/settings/oob", lambda r: (
            _json_route(r, {"error": "oob unavailable"}, status=500) if oob_500["on"]
            else _json_route(r, {"protocol": "imap", "host": "m.test", "port": 993, "use_ssl": True, "source": "dashboard"})
        ))
        page.route("**/api/v1/settings/retention", lambda r: _json_route(r, {
            "retention": {"retention_days": 7, "retention_max_scans": 10, "retention_max_bytes": 0, "ws_queue_limit": 256, "event_history_limit": 1000},
            "env_locked": [],
        }))
        page.route("**/api/v1/settings/mfa-email", lambda r: (
            (held_mail_saves.append(r) or held_routes.append(r)) if r.request.method == "POST"
            else _json_route(r, {"address": "a@example.test", "host": "imap.example.test", "port": "993", "ssl": True, "password_set": True, "overridden": {}})
        ))

        page.goto(f"{ui_harness.server_url}/app#/settings", wait_until="domcontentloaded")
        page.locator("#server-allowed_target_hosts").wait_for(state="visible")

        # webhook_set=false -> #deleteWebhookBtn is NOT actually visible; oob 500 -> #oobForm (.ui-form[hidden]) is NOT actually visible
        assert not page.locator("#deleteWebhookBtn").is_visible()
        assert page.locator("#oobError").is_visible()
        assert not page.locator("#oobForm").is_visible()

        # Server settings: POST 200 + follow-up GET 500 surfaces role="alert" (not green '保存しました')
        server_state["get_500"] = True
        page.locator("#server-allowed_target_hosts").fill("narrow.example")
        page.locator("#saveServerBtn").click()
        page.wait_for_function("() => document.querySelector('#serverStatus')?.getAttribute('role') === 'alert'")
        srv_err = page.locator("#serverStatus").inner_text()
        assert "保存しました" in srv_err and "設定の再取得に失敗しました" in srv_err
        assert not page.locator("#saveServerBtn").is_disabled()

        # Server settings: DELETE 200 + follow-up GET 500 surfaces role="alert"
        del_srv_btn = page.get_by_role("button", name="許可する対象ホストの保存値を削除")
        del_srv_btn.click()
        page.wait_for_function("() => document.querySelector('#serverStatus')?.textContent.includes('削除しました')")
        assert page.locator("#serverStatus").get_attribute("role") == "alert"
        assert "設定の再取得に失敗しました" in page.locator("#serverStatus").inner_text()

        # Restore GET 200 and verify double-click on save disables both save & delete buttons and sends only 1 POST
        server_state["get_500"] = False
        server_state["saved_val"] = ["sub.example"]
        server_state["posts"] = 0
        server_state["deletes"] = 0
        page.reload(wait_until="domcontentloaded")
        page.locator("#server-allowed_target_hosts").wait_for(state="visible")

        server_state["hold_post"] = True
        page.locator("#server-allowed_target_hosts").fill("strict.example")
        with page.expect_request(lambda req: req.method == "POST" and req.url.endswith("/api/v1/settings/server") and not (req.post_data_json or {}).get("check")):
            page.locator("#saveServerBtn").click()
        assert page.locator("#saveServerBtn").is_disabled()
        del_srv_btn = page.get_by_role("button", name="許可する対象ホストの保存値を削除")
        assert del_srv_btn.is_disabled()
        # Extra clicks on save & delete while in flight must send 0 additional requests
        page.locator("#saveServerBtn").evaluate("el => el.click()")
        del_srv_btn.evaluate("el => el.click()")
        assert server_state["posts"] == 1 and server_state["deletes"] == 0
        while held_server_posts:
            _json_route(held_server_posts.pop(0), {"status": "ok"})
        page.wait_for_function("() => !document.querySelector('#saveServerBtn')?.disabled")
        assert page.locator("#serverStatus").get_attribute("role") == "status"
        server_state["hold_post"] = False

        # Delete operation shares the same 'server-op' lock as save
        server_state["hold_delete"] = True
        server_state["posts"] = 0
        server_state["deletes"] = 0
        del_srv_btn = page.get_by_role("button", name="許可する対象ホストの保存値を削除")
        with page.expect_request(lambda req: req.method == "DELETE" and "/api/v1/settings/server/" in req.url and "check=true" not in req.url):
            del_srv_btn.click()
        assert page.locator("#saveServerBtn").is_disabled()
        assert del_srv_btn.is_disabled()
        del_srv_btn.evaluate("el => el.click()")
        page.locator("#saveServerBtn").evaluate("el => el.click()")
        assert server_state["deletes"] == 1 and server_state["posts"] == 0
        while held_server_deletes:
            server_state["saved_val"] = []
            _json_route(held_server_deletes.pop(0), {"status": "deleted"})
        page.wait_for_function("() => document.querySelector('#serverStatus')?.textContent.includes('削除しました')")
        assert not page.locator("#saveServerBtn").is_disabled()
        server_state["hold_delete"] = False

        # deleteMailSettings confirm while mail-op starts -> finally must NOT re-enable #deleteMailBtn
        page.locator("#deleteMailBtn").click()
        page.locator("dialog.confirm-dialog").wait_for(state="visible")
        page.evaluate("() => document.getElementById('saveMailBtn').click()")
        page.wait_for_function("() => document.getElementById('saveMailBtn').disabled === true")
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.getElementById('mailStatus').textContent.includes('別の処理を実行中')")
        assert page.locator("#saveMailBtn").is_disabled()
        assert page.locator("#deleteMailBtn").is_disabled()
        while held_mail_saves:
            _json_route(held_mail_saves.pop(0), {"status": "ok"})
        page.wait_for_function("() => !document.getElementById('deleteMailBtn').disabled")

        # ── 3. Logout 500 restores focus to #appLogoutBtn (not BODY), and respects user focus move ──
        held_logout = []
        hold_logout_flag = {"on": False}

        def handle_logout_focus(route):
            if route.request.method != "POST":
                return route.continue_()
            if hold_logout_flag["on"]:
                held_logout.append(route)
                held_routes.append(route)
                return
            return _json_route(route, {"error": "logout 500"}, status=500)

        page.route("**/logout", handle_logout_focus)
        page.locator("#appLogoutBtn").wait_for(state="visible")
        page.locator("#appLogoutBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.locator("#appLogoutStatus").wait_for(state="visible")
        assert page.evaluate("() => document.activeElement?.id") == "appLogoutBtn"

        # If user moves focus elsewhere during in-flight logout, error must NOT steal focus
        hold_logout_flag["on"] = True
        page.locator("#appLogoutBtn").click()
        page.locator("dialog.confirm-dialog [data-confirm-action='confirm']").click()
        page.wait_for_function("() => document.getElementById('appLogoutBtn').disabled === true")
        page.locator("#notifyMinSeverity").focus()
        assert page.evaluate("() => document.activeElement?.id") == "notifyMinSeverity"
        while held_logout:
            _json_route(held_logout.pop(0), {"error": "logout 500 late"}, status=500)
        page.wait_for_function("() => document.getElementById('appLogoutStatus').textContent.includes('logout 500 late')")
        assert page.evaluate("() => document.activeElement?.id") == "notifyMinSeverity"
    finally:
        for r in held_routes:
            try:
                r.abort()
            except Exception:
                pass
        page.close()
