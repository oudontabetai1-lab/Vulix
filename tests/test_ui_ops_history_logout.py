"""Required CI tests for /app history deletion, SARIF/JSON export, logout, and confirmations."""
from __future__ import annotations

import json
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
    assert f"{SESSION_COOKIE}=" in res.headers.get("set-cookie", "")
    assert client.get("/api/auth-status").status_code == 401

    # HTML POST /logout and legacy GET /logout both redirect to /login and clear cookie
    client.post("/login", data={"token": token}, headers=same, follow_redirects=False)
    html_post = client.post("/logout", headers={**same, "Accept": "text/html"}, follow_redirects=False)
    assert html_post.status_code == 303 and html_post.headers["location"] == "/login"
    client.post("/login", data={"token": token}, headers=same, follow_redirects=False)
    legacy_get = client.get("/logout", follow_redirects=False)
    assert legacy_get.status_code == 303 and legacy_get.headers["location"] == "/login"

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
