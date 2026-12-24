"""保存した秘密・設定ファイルの秘密は、同じ送り先へだけ使う。"""
import pytest
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from wscan.mfa import imap_destination

YAML = {
    "login_url": "https://app.example/login", "auth_user": "dummy-user", "auth_pass": "dummy-login-pass",
    "mfa_email_address": "box@mail.example", "mfa_email_imap_host": "imap.example",
    "mfa_email_imap_port": "", "mfa_email_imap_user": "", "mfa_email_imap_ssl": None,
    "mfa_email_imap_password": "dummy-mail-pass",
}


@pytest.mark.parametrize("request_,filled", [
    ({}, True),
    ({"login_url": "", "auth_user": "", "auth_pass": ""}, True),
    ({"login_url": None}, True),
    ({"login_url": "https://app.example/other"}, True),  # 同じ送り先の別の画面
    ({"login_url": "https://APP.example:443/login"}, True),
    ({"login_url": "https://other.example/login"}, False),
    ({"login_url": "http://app.example/login"}, False),  # TLS を外すのは送り先の変更
    ({"login_url": "https://app.example:8443/login"}, False),
    ({"auth_user": "dummy-user"}, True),
    ({"auth_user": "another-user"}, False),
])
def test_login_password_stays_with_its_destination(request_, filled):
    resolved = main.apply_config_secret_fallback(request_, YAML)
    assert (resolved.get("auth_pass") == "dummy-login-pass") == filled


@pytest.mark.parametrize("request_,filled", [
    ({"url": "https://app.example/search"}, True),
    ({"url": "https://other.example/"}, False),  # 対象のフォームにもパスワードが入力される
    ({"url": "http://app.example/"}, False),
    ({"url": "https://app.example/", "target_urls": ["https://app.example/a"]}, True),
    ({"url": "https://app.example/", "target_urls": ["https://other.example/a"]}, False),
    ({"url": "https://app.example/", "target_urls": "https://app.example/a\nhttps://other.example/"}, False),
    ({"url": "https://app.example/", "target_urls": 1}, False),
    # ブラウザと Python でホストの解釈が割れる書き方は一致させない。
    ({"url": "https://other.example\\@app.example/"}, False),
    ({"login_url": "https://other.example\\@app.example/login"}, False),
    ({"url": "https://app.example\t.other.example/"}, False),
    ({"url": "https:/app.example/"}, False),
    ({"url": "https://app.example:bad/"}, False),
])
def test_login_password_is_not_filled_for_another_target(request_, filled):
    resolved = main.apply_config_secret_fallback(request_, YAML)
    assert (resolved.get("auth_pass") == "dummy-login-pass") == filled
    assert (resolved.get("auth_user") == "dummy-user") == filled


def test_configured_target_urls_are_also_destinations():
    defaults = {**YAML, "target_urls": ["https://api.example/"]}
    assert main.apply_config_secret_fallback({"url": "https://api.example/x"}, defaults)["auth_pass"]


@pytest.mark.parametrize("request_", [
    {"url": "https://other.example/"},
    {"url": "https://app.example/"},
    {"login_url": "https://app.example/login"},
])
def test_without_a_configured_destination_nothing_matches(request_):
    defaults = {"auth_user": "dummy-user", "auth_pass": "dummy-login-pass"}
    resolved = main.apply_config_secret_fallback(request_, defaults)
    assert not resolved.get("auth_pass") and not resolved.get("auth_user")


ROUTED = {**YAML, "proxy": "http://proxy.example:8080", "tls_verify": True, "tls_ca_cert": "ca.pem"}


@pytest.mark.parametrize("request_,filled", [
    ({"tls_verify": True}, True),
    ({"tls_verify": True, "proxy": "http://proxy.example:8080", "tls_ca_cert": "ca.pem"}, True),
    ({"tls_verify": True, "proxy": "http://dummy-mask@proxy.example:8080"}, True),  # 伏せた表示の往復
    ({"tls_verify": True, "proxy": ""}, True),
    ({"tls_verify": True, "proxy": "http://other.example:8080"}, False),
    ({"tls_verify": True, "proxy": "other.example:8080"}, False),
    ({"tls_verify": True, "tls_ca_cert": "other.pem"}, False),
    ({"tls_verify": False}, False),
    ({}, False),  # 省略は検証しない指定になる
])
def test_login_password_is_not_filled_over_a_changed_route(request_, filled):
    resolved = main.apply_config_secret_fallback({"url": "https://app.example/", **request_}, ROUTED)
    assert (resolved.get("auth_pass") == "dummy-login-pass") == filled


@pytest.mark.parametrize("request_,filled", [
    ({}, True),
    ({"mfa_email_imap_host": "", "mfa_email_imap_port": "", "mfa_email_imap_ssl": ""}, True),
    ({"mfa_email_imap_host": "IMAP.example", "mfa_email_imap_port": "993", "mfa_email_imap_ssl": "true"}, True),
    ({"mfa_email_imap_port": 993, "mfa_email_imap_ssl": True, "mfa_email_imap_user": "box@mail.example"}, True),
    ({"mfa_email_imap_host": "other.example"}, False),
    ({"mfa_email_imap_port": "143"}, False),
    ({"mfa_email_imap_ssl": False}, False),
    ({"mfa_email_imap_ssl": "false"}, False),
    ({"mfa_email_imap_user": "another"}, False),
    ({"mfa_email_address": "another@mail.example"}, False),
])
def test_mail_password_stays_with_its_destination(request_, filled):
    resolved = main.apply_config_secret_fallback(request_, YAML)
    assert (resolved.get("mfa_email_imap_password") == "dummy-mail-pass") == filled


def test_imap_destination_defaults():
    assert imap_destination({"host": "H", "address": "a@b"}) == ("h", "993", True, "a@b")
    assert imap_destination({"host": "h", "ssl": "false", "user": "u", "address": "a@b"}) == ("h", "143", False, "u")


SAVED = {"protocol": "imap", "host": "imap.example", "port": 0, "username": "dummy-user",
         "use_ssl": True, "password": "dummy-oob-pass"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for name in list(__import__("os").environ):
        if name.startswith("WSCAN_OOB_"):
            monkeypatch.delenv(name)
    monitor = monitor_mod.MonitorServer(port=0)
    with TestClient(monitor.app, base_url="http://127.0.0.1") as test_client:
        assert test_client.post("/api/v1/settings/oob", json=SAVED).status_code == 200
        yield test_client, monitor


@pytest.mark.parametrize("change,kept", [
    ({}, True), ({"host": "IMAP.EXAMPLE"}, True), ({"port": 993}, True), ({"mailbox": "Other"}, True),
    ({"host": "other.example"}, False), ({"port": 143}, False), ({"use_ssl": False}, False),
    ({"username": "another"}, False), ({"protocol": "pop3"}, False),
])
def test_blank_oob_password_is_kept_only_for_the_same_destination(client, change, kept):
    test_client, monitor = client
    blank = {**SAVED, **change, "password": ""}
    response = test_client.post("/api/v1/settings/oob", json=blank)
    assert response.status_code == (200 if kept else 400)
    saved = monitor._saved_oob_dict()
    assert saved["password"] == "dummy-oob-pass"
    if not kept:
        assert saved["host"] == "imap.example" and saved["username"] == "dummy-user"
        assert "dummy-oob-pass" not in response.text
        entered = test_client.post("/api/v1/settings/oob", json={**blank, "password": "dummy-new-pass"})
        assert entered.status_code == 200
        assert monitor._saved_oob_dict()["password"] == "dummy-new-pass"
