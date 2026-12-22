"""config の accounts / notifications セクションの読み込みと優先順位、秘匿のテスト。"""
import asyncio
import json
import sys

import pytest
import uvicorn
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from wscan import url_scope
from wscan.monitor import MonitorServer
from wscan.notification import NotificationManager

WEBHOOK = "http://127.0.0.1:9/dummy-webhook-xyz"
PASSWORD = "dummy-account-pass-xyz"
USERNAME = "dummy-account-user-xyz"

YAML = f"""
accounts:
  auto_register: true
  auto_register_count: 3
  list:
    - username: {USERNAME}
      password: {PASSWORD}
notifications:
  webhook_url: "  {WEBHOOK}  "
  min_severity: low
"""


def _load(tmp_path, text):
    path = tmp_path / "wscan.yaml"
    path.write_text(text, encoding="utf-8")
    return main._load_config(path)


def test_load_both_sections(tmp_path):
    cfg = _load(tmp_path, YAML)
    assert cfg["auto_register"] is True
    assert cfg["auto_register_count"] == 3
    assert cfg["accounts"] == [{"username": USERNAME, "password": PASSWORD, "role": "user"}]
    assert cfg["notify_webhook"] == WEBHOOK
    assert cfg["notify_severity"] == "low"


@pytest.mark.parametrize("text", [
    "scan: {}\n",
    "accounts:\nnotifications:\n",
    "accounts: text\nnotifications: [1]\n",
    "accounts: {auto_register: 'false', auto_register_count: 'many', list: 'a:b'}\n"
    "notifications: {webhook_url: 5, min_severity: urgent}\n",
    "accounts: {auto_register_count: -1, list: {a: b}}\nnotifications: {min_severity: [low]}\n",
])
def test_missing_or_wrong_types_fall_back_to_defaults(tmp_path, text):
    cfg = _load(tmp_path, text)
    assert (cfg["auto_register"], cfg["auto_register_count"], cfg["accounts"]) == (False, 2, [])
    assert (cfg["notify_webhook"], cfg["notify_severity"]) == ("", "high")


def test_invalid_entries_are_dropped_and_only_counted(tmp_path, capsys):
    cfg = _load(tmp_path, f"""
accounts:
  list:
    - {{username: ok, password: ok-pass, role: admin}}
    - {{username: {USERNAME}, password: 12345}}
    - {{password: {PASSWORD}}}
    - {USERNAME}:{PASSWORD}
""")
    assert cfg["accounts"] == [{"username": "ok", "password": "ok-pass", "role": "admin"}]
    err = capsys.readouterr().err
    assert "3 invalid" in err
    assert PASSWORD not in err and USERNAME not in err


def _run_scan_kwargs(tmp_path, monkeypatch, *argv):
    captured = {}

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            pass

    monkeypatch.setattr(main, "_CFG", _load(tmp_path, YAML))
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(sys, "argv", [
        "main.py", "scan", "http://fixture.test/", "--no-monitor", "--llm", "none", *argv,
    ])
    asyncio.run(main.run_scan(main.parse_args()))
    return captured


def test_scan_uses_config_when_cli_is_silent(tmp_path, monkeypatch):
    kwargs = _run_scan_kwargs(tmp_path, monkeypatch)
    assert [a["username"] for a in kwargs["accounts"]] == [USERNAME]
    assert kwargs["webhook_url"] == WEBHOOK
    assert kwargs["notify_min_severity"] == "low"
    assert kwargs["auto_register"] is True
    assert kwargs["auto_register_count"] == 3


def test_scan_cli_values_win(tmp_path, monkeypatch):
    kwargs = _run_scan_kwargs(
        tmp_path, monkeypatch, "--accounts", "cli:cli-pass",
        "--notify-webhook", "http://127.0.0.1:9/cli", "--notify-severity", "critical",
    )
    assert [a["username"] for a in kwargs["accounts"]] == ["cli"]
    assert kwargs["webhook_url"] == "http://127.0.0.1:9/cli"
    assert kwargs["notify_min_severity"] == "critical"


def test_scan_accounts_file_excludes_config_list(tmp_path, monkeypatch):
    path = tmp_path / "accounts.yaml"
    path.write_text("accounts: [{username: file-user, password: file-pass}]\n", encoding="utf-8")
    kwargs = _run_scan_kwargs(tmp_path, monkeypatch, "--accounts-file", str(path))
    assert [a["username"] for a in kwargs["accounts"]] == ["file-user"]


def test_request_values_win_over_config():
    defaults = {"accounts": [{"username": "y", "password": "p"}],
                "auto_register": True, "auto_register_count": 3}
    own = {"accounts": [{"username": "r", "password": "q"}],
           "auto_register": False, "auto_register_count": 5}
    resolved = main.apply_config_secret_fallback(own, defaults)
    assert {k: resolved[k] for k in own} == own


def test_serve_fallback_never_supplies_config_accounts():
    defaults = {"accounts": [{"username": USERNAME, "password": PASSWORD}]}
    for request in ({}, {"accounts": []}, {"login_url": "http://attacker.test/"}):
        assert not main.apply_config_secret_fallback(request, defaults).get("accounts")


def test_broken_yaml_warning_has_position_but_no_excerpt(tmp_path, capsys):
    cfg = _load(tmp_path, f"accounts:\n  list:\n    - {{password: {PASSWORD}, : ]\n")
    assert cfg == {}
    err = capsys.readouterr().err
    assert "line 3, column" in err and "Error" in err
    assert PASSWORD not in err


def test_broken_accounts_file_warning_has_no_excerpt(tmp_path, monkeypatch, capsys):
    path = tmp_path / "accounts.yaml"
    path.write_text(f"accounts:\n  - {{password: {PASSWORD}, : ]\n", encoding="utf-8")
    _run_scan_kwargs(tmp_path, monkeypatch, "--accounts-file", str(path))
    out = capsys.readouterr().out
    assert "Could not read accounts file" in out
    assert PASSWORD not in out


def test_serve_ignores_account_list_and_hides_secrets(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    captured, sent, monitors, servers = {}, [], [], []
    done = asyncio.Event()

    class FakeServer:
        should_exit = False

        def __init__(self, config):
            servers.append(self)

        async def serve(self):
            await done.wait()
            self.should_exit = True

    async def awaiting(monitor):
        if not monitors:
            monitors.append(monitor)
            monitor.scan_request_data = {"url": "http://fixture.test/", "llm": "none", "accounts": []}
            monitor.scan_request_event.set()

    class FakeScanEngine:
        def __init__(self, **kwargs):
            captured.update(kwargs)
            self.output_dir = tmp_path
            self.wave_errors = []

        async def run(self):
            pass

        def _terminal_status(self):
            return "done"

    async def fake_send(self, payload):
        sent.append(self.webhook_url)
        servers[0].should_exit = True
        done.set()

    cfg = _load(tmp_path, YAML)
    cfg["llm_provider"] = "none"
    monkeypatch.setattr(main, "_CFG", cfg)
    monkeypatch.setattr(uvicorn, "Server", FakeServer)
    monkeypatch.setattr(MonitorServer, "emit_awaiting_config", awaiting)
    monkeypatch.setattr(MonitorServer, "prune_old_scans", lambda _: [])
    monkeypatch.setattr(MonitorServer, "trigger_due_schedules", lambda _: None)
    monkeypatch.setattr(NotificationManager, "_send", fake_send)
    monkeypatch.setattr("wscan.engine.ScanEngine", FakeScanEngine)
    monkeypatch.setattr(main.webbrowser, "open", lambda _: None)
    monkeypatch.setattr(sys, "argv", ["main.py", "serve", "--host", "127.0.0.1", "--port", "19879"])

    asyncio.run(asyncio.wait_for(main.run_serve(main.parse_args()), timeout=10))

    # accounts.list は engine に渡らず、他の YAML の値は使われる
    assert captured["accounts"] == []
    assert PASSWORD not in repr(captured) and USERNAME not in repr(captured)
    assert captured["auto_register"] is True
    assert captured["auto_register_count"] == 3
    assert sent == [WEBHOOK]
    assert monitors[0].api_scan_status != "error"

    # どの出力にも平文で現れない
    monitor = monitors[0]
    client = TestClient(monitor.app)
    defaults = client.get("/api/config/defaults").json()
    assert defaults["toggles"]["auto_register"] is True
    assert defaults["auto_register_count"] == 3
    settings = client.get("/api/v1/settings").json()["notifications"]
    assert settings["webhook_set"] is True and settings["webhook_from_config"] is True
    assert settings["min_severity"] == "low"
    assert "-xyz" not in settings["webhook_hint"] and "http" not in settings["webhook_hint"]
    history = json.dumps(list(monitor.event_history), default=str)
    assert "scan_started" in history
    files = "".join(p.read_text(errors="ignore") for p in tmp_path.rglob("*")
                    if p.is_file() and p.name != "wscan.yaml")
    assert "wscan-scan-config-snapshot" in files
    output = capsys.readouterr()
    assert "Scan failed" not in output.out
    for text in (json.dumps(defaults), json.dumps(settings), history, files, output.out, output.err):
        for secret in ("dummy-webhook-xyz", PASSWORD, USERNAME):
            assert secret not in text


def test_saving_settings_never_copies_config_values_and_saved_values_win(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, auth_token="")
    server.notify_defaults = {"webhook_url": WEBHOOK, "min_severity": "low"}
    client = TestClient(server.app)

    client.post("/api/v1/settings", json={"notifications": {"enabled": False}})
    assert "dummy-webhook-xyz" not in (tmp_path / "wscan_settings.json").read_text()
    assert server._notify_settings()["webhook_url"] == WEBHOOK
    assert server._notify_settings()["min_severity"] == "low"

    client.post("/api/v1/settings", json={"notifications": {
        "webhook_url": "http://127.0.0.1:9/saved", "min_severity": "critical"}})
    saved = server._notify_settings()
    assert saved["webhook_url"] == "http://127.0.0.1:9/saved"
    assert saved["min_severity"] == "critical"
    assert saved["webhook_from_config"] is False


def test_send_error_log_omits_url(monkeypatch, capsys):
    import httpx

    async def boom(self, url, **kwargs):
        raise httpx.ConnectError(f"cannot reach {url}")

    monkeypatch.setattr(httpx.AsyncClient, "post", boom)
    asyncio.run(NotificationManager(webhook_url=WEBHOOK)._send({}))
    out = capsys.readouterr().out
    assert "ConnectError" in out and "dummy-webhook-xyz" not in out


@pytest.mark.parametrize("fail", [False, True])
def test_scan_completion_notification_is_sent_once(tmp_path, monkeypatch, capsys, fail):
    import httpx
    from wscan.engine import ScanEngine

    posted = []

    async def fake_post(self, url, **kwargs):
        posted.append(url)
        if fail:
            raise httpx.ConnectError(f"cannot reach {url}")
        return httpx.Response(204)

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    engine = ScanEngine(
        url="http://fixture.test/", output_dir=str(tmp_path), webhook_url=WEBHOOK,
        llm_provider="none", enable_ai_analysis=False, enable_payload_learning=False,
        open_report=False,
    )
    asyncio.run(engine._phase_report_async())

    assert posted == [WEBHOOK]
    out = capsys.readouterr().out
    assert "dummy-webhook-xyz" not in out
    assert ("ConnectError" in out) is fail


def test_monitor_form_applies_configured_auto_register_count():
    html = (main.Path(main.__file__).parent / "templates" / "dashboard.html").read_text(encoding="utf-8")
    loader = html.split("async function loadDefaultConfigFromServer()", 1)[1]
    loader = loader.split("Visual Attack Scenario Builder", 1)[0]
    assert "cfg.auto_register_count" in loader


def test_notification_bodies_redact_url_credentials(monkeypatch):
    import httpx
    from types import SimpleNamespace

    bodies = []

    async def fake_post(self, url, **kwargs):
        bodies.append(json.dumps(kwargs["json"], ensure_ascii=False))
        return httpx.Response(204)

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)
    # 長い path で、短縮位置が資格情報にかかる場合も含める。
    target = ("http://dummy-user-xyz:dummy-pw-xyz@fixture.test/app/" + "a" * 40
              + "?token=dummy-token-xyz&page=2#access_token=dummy-frag-xyz")
    finding = SimpleNamespace(
        severity="high", check_type="xss", url=target, field_name="q", verified=True,
        evidence=f"reflected at {target} end", payload=target, cvss_score=7.0,
    )
    manager = NotificationManager(webhook_url=WEBHOOK)

    async def send():
        await manager.notify_finding(finding, target)
        await manager.notify_scan_complete(
            {"total": 1, "high": 1}, target_url=target, report_path=target,
            sarif_path=target, status="incomplete", status_reason=f"failed: {target} (retry)",
        )

    asyncio.run(send())

    assert len(bodies) == 2
    for body in bodies:
        for secret in ("dummy-user-xyz", "dummy-pw-xyz", "dummy-token-xyz", "dummy-frag-xyz"):
            assert secret not in body
        assert "fixture.test/app/" in body and "page=2" in body


def _bodies(text):
    """指摘ごと（証拠・ペイロード）と完了通知（理由）の本文を JSON 文字列で返す。"""
    from types import SimpleNamespace

    finding = SimpleNamespace(
        severity="high", check_type="xss", url="http://fixture.test/", field_name="q",
        evidence=text, payload=text, cvss_score=0.0,
    )
    return [
        json.dumps(NotificationManager._build_finding_payload(finding, "http://fixture.test/"),
                   ensure_ascii=False),
        json.dumps(NotificationManager._build_complete_payload(
            {}, "http://fixture.test/", "", "", status="incomplete", status_reason=text,
        ), ensure_ascii=False),
    ]


@pytest.mark.parametrize("sep", ['"', "'", "<", ">", "\n", "\r\n", "日本語", " ", "。"])
@pytest.mark.parametrize("template", [
    "x http://user:zzA{sep}zzB@h.test/p end",
    "x http://zzA{sep}zzB@h.test end",
    "x http://h.test/?token=zzA{sep}zzB end",
    "x http://h.test/?q=1{sep}&token=zzA{sep}zzB",
    "x http://h.test/?q=a{sep}b#access_token=zzA{sep}zzB",
    "x http://h.test/a{sep}b?password=zzA{sep}zzB",
    "http://a.test/ と{sep}http://u:zzA@b.test/ と http://c.test/?api_key=zzB{sep}",
    "http://a.test/?token=zzA{sep}http://u:zzB@b.test/",
    "http://a.test/?token={sep}http://zzA.test/zzB",
])
def test_free_text_never_leaks_url_secrets(sep, template):
    for body in _bodies(template.format(sep=sep)):
        assert "zzA" not in body and "zzB" not in body, body


@pytest.mark.parametrize("password", ["zzA/zzB", "zzA?zzB", "zzA#zzB", "zzA/ zzB", "zzA?\nzzB"])
def test_free_text_redacts_unencoded_password_delimiters(password):
    for body in _bodies(f"x http://user:{password}@h.test/ end"):
        assert "zzA" not in body and "zzB" not in body, body


def test_free_text_redacts_registered_secrets():
    url_scope.register_secret_values([("auth_password", PASSWORD)])
    try:
        for body in _bodies(f"login failed for {PASSWORD}"):
            assert PASSWORD not in body
    finally:
        url_scope.clear_secret_values()


@pytest.mark.parametrize("text", [
    "<script>alert(1)</script>",
    "\"><img src=x onerror=alert('xss')>",
    "反射を確認: <svg onload=alert(1)> at http://h.test:8080/p?q=<s>&page=2\n次の行 'quoted'",
    "http://h.test:8080/a?email=user@example.test を確認",
])
def test_free_text_without_secrets_stays_readable(text):
    from wscan.notification import _safe_text

    assert _safe_text(text) == text
