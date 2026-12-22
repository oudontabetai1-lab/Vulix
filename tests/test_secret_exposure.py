"""秘密のヒントと /api/config/defaults の URL 伏字（ブラウザ・ネットワーク不要）。"""
import pytest
from fastapi.testclient import TestClient

import main
from wscan.monitor import MonitorServer
from wscan.url_scope import restore_config_urls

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
