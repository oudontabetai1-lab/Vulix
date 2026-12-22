"""秘密のヒントと /api/config/defaults の URL 伏字（ブラウザ・ネットワーク不要）。"""
import pytest
from fastapi.testclient import TestClient

import main
from wscan.monitor import MonitorServer
from wscan.url_scope import redact_config_url, restore_config_urls

_URL_CFG = {
    "proxy": "http://puser:Pr0xyPw9@proxy.test:8080",
    "login_url": "http://app.test/login?token=LoginTok99",
    "openai_base_url": "http://luser:LlmPw777@llm.test/v1",
    "target_urls": ["http://tuser:TgtPw555@app.test/", "http://app.test/b#access_token=FragTok1"],
    "access_urls": ["http://app.test/sso?client_secret=AccSec22"],
    "exclude_urls": ["http://xuser:ExcPw333@app.test/logout"],
    "allowed_llm_endpoints": ["http://euser:EndPw444@llm.test/v1"],
}
_URL_SECRETS = ("Pr0xyPw9", "LoginTok99", "LlmPw777", "TgtPw555", "FragTok1", "AccSec22",
                "ExcPw333", "EndPw444", "puser", "tuser")


def _monitor_with_defaults() -> MonitorServer:
    monitor = MonitorServer()
    monitor.default_scan_cfg = main._redact_secrets(main._build_default_scan_cfg(_URL_CFG), placeholder="")
    return monitor


def _no_substring(secret: str, body: str) -> None:
    leaked = [secret[i:i + 3] for i in range(len(secret) - 2) if secret[i:i + 3] in body]
    assert not leaked, leaked


@pytest.mark.parametrize("password", ["Qz7!kW9#x", "Qz7!kW9#xJ4&vB2^", "Qz7!kW9#xJ4&vB2^Gq5*Yt8$Lm3@Hd6%Rf1+Nc0="])
def test_oob_password_hint_reveals_nothing(tmp_path, monkeypatch, password):
    assert len(password) in (9, 16, 40)
    monkeypatch.setenv("WSCAN_OOB_HOST", "mail.test")
    monkeypatch.setenv("WSCAN_OOB_PASSWORD", password)
    monitor = MonitorServer()
    monkeypatch.setattr(monitor, "_settings_path", lambda: tmp_path / "s.json")
    resp = TestClient(monitor.app).get("/api/v1/settings/oob")
    assert resp.json()["password_set"] is True
    _no_substring(password, resp.text)


def test_webhook_hint_shows_only_scheme_and_host(tmp_path, monkeypatch):
    token = "Xk9QzJ7vWm4Tb2"
    monitor = MonitorServer()
    monkeypatch.setattr(monitor, "_settings_path", lambda: tmp_path / "s.json")
    client = TestClient(monitor.app)
    client.post("/api/v1/settings", json={"notifications": {
        "webhook_url": f"https://u:{token}@hooks.example.com/services/{token}?sig={token}"}})
    resp = client.get("/api/v1/settings")
    assert resp.json()["notifications"]["webhook_hint"] == "https://hooks.example.com/…"
    _no_substring(token, resp.text)


def test_config_defaults_hide_url_credentials_and_keep_host_and_path():
    monitor = _monitor_with_defaults()
    resp = TestClient(monitor.app).get("/api/config/defaults")
    for secret in _URL_SECRETS:
        assert secret not in resp.text
    body = resp.json()
    assert body["proxy"] == "http://proxy.test:8080"
    assert body["login_url"].startswith("http://app.test/login?token=")
    assert body["exclude_urls"] == "http://app.test/logout"
    # サーバー内の値は実値のまま。伏せた形を送り返すと実値に戻り、書き換えた値はそのまま。
    restored = restore_config_urls(body, monitor.default_scan_cfg)
    for key, value in _URL_CFG.items():
        expected = value if key in ("proxy", "login_url", "openai_base_url", "allowed_llm_endpoints") else "\n".join(value)
        assert restored[key] == expected, key
    edited = {"proxy": "http://other.test:8080", "login_url": "", "target_urls": ["http://app.test/", "http://new.test/"]}
    assert restore_config_urls(edited, monitor.default_scan_cfg) == {
        "proxy": "http://other.test:8080", "login_url": "",
        "target_urls": [_URL_CFG["target_urls"][0], "http://new.test/"],
    }


@pytest.mark.parametrize("name", [
    "key", "sig", "signature", "X-Amz-Signature", "api-key", "code", "auth", "jwt", "session", "sid", "pass", "pw",
])
def test_config_defaults_hide_secret_query_names(name):
    monitor = MonitorServer()
    url = f"http://app.test/login?{name}=Zz9Secret&page=2#{name}=Yy8Secret"
    monitor.default_scan_cfg = {"login_url": url}
    body = TestClient(monitor.app).get("/api/config/defaults").json()
    assert "Zz9Secret" not in body["login_url"] and "Yy8Secret" not in body["login_url"]
    assert body["login_url"].startswith("http://app.test/login?") and "page=2" in body["login_url"]
    assert restore_config_urls(body, monitor.default_scan_cfg)["login_url"] == url


_PREVIEW_CFG = {
    "proxy": "socks5://puser:Pr0xyPw9@proxy.test:1080",
    "login_url": "http://app.test/login?token=LoginTok99&key=KeyVal777#access_token=FragTok1",
    "openai_base_url": "http://llm.test/v1?api_key=ApiKey123",
    "target_urls": "http://app.test/?sig=SigVal222\nftp://tuser:TgtPw555@app.test/",
    "url": "http://muser:MainPw66@app.test/",
}
_PREVIEW_SECRETS = ("Pr0xyPw9", "LoginTok99", "KeyVal777", "FragTok1", "ApiKey123", "SigVal222", "TgtPw555", "MainPw66")


@pytest.mark.parametrize("source_id", ["current_config", "scan:s1"])
def test_migration_preview_hides_url_credentials(monkeypatch, source_id):
    monitor = MonitorServer()
    monitor.default_scan_cfg = dict(_PREVIEW_CFG)
    monkeypatch.setattr(monitor, "_list_context_chat_scopes", lambda: [{"scan_id": "s1"}])
    monkeypatch.setattr("wscan.workspace_api._read_scan_stored_config", lambda _s, _i: dict(_PREVIEW_CFG))
    client = TestClient(monitor.app)
    resp = client.post("/api/v1/workspace/migration-preview", json={"source_id": source_id},
                       headers={"origin": "http://testserver"})
    assert resp.status_code == 200, resp.text
    for secret in _PREVIEW_SECRETS:
        assert secret not in resp.text
    assert "socks5://proxy.test:1080" in resp.text
    assert monitor.default_scan_cfg == _PREVIEW_CFG


def test_config_url_redaction_does_not_depend_on_scan_secret_registry():
    cfg = {"auth_user": "admin", "login_url": "http://admin.app.test/admin/login?token=LoginTok99"}
    monitor = MonitorServer()
    monitor.default_scan_cfg = dict(cfg)
    client = TestClient(monitor.app)
    main._register_scan_secret_values(cfg)
    try:
        during = client.get("/api/config/defaults").json()
    finally:
        main._clear_scan_secret_values()
    assert during["login_url"] == client.get("/api/config/defaults").json()["login_url"]
    assert during["login_url"].startswith("http://admin.app.test/admin/login?")
    assert restore_config_urls(during, cfg)["login_url"] == cfg["login_url"]


@pytest.mark.parametrize("path,body", [
    ("/api/v1/scan", lambda url: {"url": "http://app.test/", "login_url": url}),
    ("/api/v1/preflight", lambda url: {"url": "http://app.test/", "login_url": url}),
    ("/api/v1/settings/llm/test", lambda url: {"provider": "openai_compatible", "openai_base_url": url}),
    ("/api/v1/settings/llm/models", lambda url: {"provider": "openai_compatible", "openai_base_url": url}),
    ("/api/v1/manual-crawl/start", lambda url: {"url": "http://app.test/", "proxy": url}),
])
def test_edited_redacted_url_is_rejected(path, body):
    monitor = _monitor_with_defaults()
    client = TestClient(monitor.app)
    edited = client.get("/api/config/defaults").json()["login_url"] + "&page=2"
    resp = client.post(path, json=body(edited), headers={"origin": "http://testserver"})
    assert resp.status_code == 400, resp.text
    assert "<redacted>" in resp.json()["error"]
    assert not monitor.scan_request_event.is_set()


@pytest.mark.parametrize("url", [
    "  http://user:Pa55word@host.test/p",
    "//user:Pa55word@host.test/p",
    "http://user:Pa55/word@host.test/p",
    "http://user:Pa55?word@host.test/p",
    "http://user:Pa55#word@host.test/p",
    "http://user:Pa@55/word@host.test/p",
    "user:Pa55/word@host.test:8080",
    "http:/user:Pa55word@host.test/",
])
def test_malformed_userinfo_never_survives(tmp_path, monkeypatch, url):
    cfg = {"proxy": url}
    monitor = MonitorServer()
    monitor.default_scan_cfg = dict(cfg)
    monkeypatch.setattr(monitor, "_settings_path", lambda: tmp_path / "s.json")
    client = TestClient(monitor.app)
    shown = client.get("/api/config/defaults").json()["proxy"]
    client.post("/api/v1/settings", json={"notifications": {"webhook_url": url}})
    hint = client.get("/api/v1/settings").json()["notifications"]["webhook_hint"]
    for text in (shown, hint):
        assert "Pa55" not in text and "word" not in text and "Pa@55" not in text, text
    assert restore_config_urls({"proxy": shown}, cfg)["proxy"] == url.strip()


@pytest.mark.parametrize("url", [
    "http://app.test/p?a=1;token=Zz9Secret",
    "http://app.test/p?key=ab;Zz9Secret",
    'http://app.test/p?q={"password":"Zz9Secret"}',
    "http://app.test/p?key=ab;Zz9Secret==",
    "http://app.test/p?pass=ab;cd=Zz9Secret",
    "http://app.test/p?key=ab;;Zz9Secret",
])
def test_config_url_redaction_covers_semicolon_and_json_values(url):
    shown = redact_config_url(url)
    assert "Zz9Secret" not in shown
    assert restore_config_urls({"login_url": shown}, {"login_url": url})["login_url"] == url


@pytest.mark.parametrize("real", [
    "puser:DummyPw@login.test/login",
    "http://puser:Dummy/Pw@login.test/login",
    "http://puser:12,Dummy@login.test/login",
    "aa,Dummy,puser@login.test/login",
])
def test_scope_error_never_echoes_restored_url(real):
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["app.test"]
    monitor.default_scan_cfg = {"login_url": real}
    client = TestClient(monitor.app)
    resp = client.post("/api/v1/scan", headers={"origin": "http://testserver"},
                       json={"url": "http://app.test/", "login_url": redact_config_url(real)})
    assert resp.status_code == 403, resp.text
    assert "Dummy" not in resp.text and "puser" not in resp.text
