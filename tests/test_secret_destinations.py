"""保存した秘密・設定ファイルの秘密は、同じ送り先へだけ使う。"""
import asyncio
import json
import ssl

import pytest
from fastapi.testclient import TestClient

import main
import wscan.monitor as monitor_mod
from wscan import llm_endpoint, llm_privacy
from wscan.llm_agent_browser import _build_llm
from wscan.payload_gen import PayloadGenerator
from tests.test_scan_engine_arguments import TARGET, _isolate, _serve
from wscan.mfa import imap_destination, mail_test_target, merge_saved_mail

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


# ── 画面で保存した MFA メール（一番弱い層） ──

MAIL = {"address": "box@mail.example", "host": "imap.saved", "port": "", "user": "", "ssl": True,
        "password": "dummy-saved-pass"}


@pytest.mark.parametrize("request_,yaml_,env,host,password", [
    ({}, {}, {}, "imap.saved", "dummy-saved-pass"),
    ({"mfa_email_imap_host": "", "mfa_email_imap_password": None}, {}, {}, "imap.saved", "dummy-saved-pass"),
    ({"mfa_email_imap_host": "IMAP.saved"}, {}, {}, "IMAP.saved", "dummy-saved-pass"),
    ({"mfa_email_imap_host": "other.example"}, {}, {}, "other.example", None),
    ({"mfa_email_imap_ssl": "false"}, {}, {}, None, None),
    ({"mfa_email_imap_port": "143"}, {}, {}, None, None),
    ({}, {"mfa_email_imap_host": "other.example"}, {}, None, None),
    ({}, {}, {"WSCAN_MFA_EMAIL_IMAP_HOST": "other.example"}, None, None),
    ({}, {}, {"WSCAN_MFA_EMAIL_USER": "another"}, None, None),
    ({"mfa_email_imap_password": "dummy-typed"}, {}, {}, "imap.saved", "dummy-typed"),
    ({}, {}, {"WSCAN_MFA_EMAIL_PASSWORD": "dummy-env"}, None, None),  # 送り先の無い env とは組み合わせない
    ({}, {}, {"WSCAN_MFA_EMAIL_PASSWORD": "dummy-env", "WSCAN_MFA_EMAIL_IMAP_HOST": "imap.saved",
              "WSCAN_MFA_EMAIL_ADDRESS": "box@mail.example"}, None, None),
    ({"mfa_email_account": "registered"}, {}, {}, None, None),
    ({}, {"mfa_email_account": "registered"}, {}, None, None),
    ({}, {}, {"WSCAN_MFA_EMAIL_ACCOUNT": "registered"}, None, None),
])
def test_saved_mail_fills_only_unspecified_values_for_its_destination(request_, yaml_, env, host, password):
    result = merge_saved_mail(request_, yaml_, env, MAIL)
    assert result.get("mfa_email_imap_host") == host
    assert result.get("mfa_email_imap_password") == password


@pytest.mark.parametrize("yaml_,env,saved,password", [
    ({}, {}, MAIL, "dummy-saved-pass"),
    ({}, {"WSCAN_MFA_EMAIL_PASSWORD": "dummy-env"}, MAIL, "dummy-saved-pass"),  # 送り先の無い env は使わない
    ({}, {"WSCAN_MFA_EMAIL_PASSWORD": "dummy-env"}, {**MAIL, "password": ""}, ""),
    ({"mfa_email_imap_host": "other.example"}, {}, MAIL, ""),
    ({"mfa_email_imap_host": "imap.yaml", "mfa_email_imap_user": "u", "mfa_email_imap_password": "dummy-yaml"},
     {}, MAIL, "dummy-yaml"),
    ({"mfa_email_imap_password": "dummy-yaml"}, {}, {}, ""),
    ({}, {"WSCAN_MFA_EMAIL_IMAP_HOST": "imap.env", "WSCAN_MFA_EMAIL_IMAP_PASSWORD": "dummy-env"}, {}, "dummy-env"),
])
def test_connection_test_password_is_bound_to_its_layer(yaml_, env, saved, password):
    assert mail_test_target(yaml_, env, saved)["password"] == password


@pytest.fixture
def mail_client(tmp_path, monkeypatch):
    import os

    import wscan.oob_email as oob

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    for name in list(os.environ):
        if name.startswith("WSCAN_MFA_"):
            monkeypatch.delenv(name)
    tried = []
    monkeypatch.setattr(oob, "test_oob_connection",
                        lambda config, timeout=10.0, ssl_context=None:
                        tried.append((config, ssl_context)) or {"ok": True, "message": "ok"})
    monitor = monitor_mod.MonitorServer(port=0)
    with TestClient(monitor.app, base_url="http://127.0.0.1") as test_client:
        yield test_client, monitor, tried


def test_mail_settings_save_test_delete_without_exposing_the_password(mail_client, tmp_path):
    client, monitor, tried = mail_client
    url = "/api/v1/settings/mfa-email"
    assert client.get(url).json()["saved"] is False
    assert client.post(url + "/test").json()["ok"] is False and not tried

    body = {"address": "box@mail.example", "host": "imap.saved", "password": "dummy-saved-pass"}
    assert client.post(url, json=body).status_code == 200
    shown = client.get(url)
    assert shown.json()["password_set"] is True and "dummy-saved-pass" not in shown.text

    assert client.post(url, json={**body, "password": ""}).status_code == 200
    assert monitor.saved_mail()["password"] == "dummy-saved-pass"
    for change in ({"host": "other.example"}, {"ssl": False}, {"port": "143"}, {"user": "another"}):
        response = client.post(url, json={**body, **change, "password": ""})
        assert response.status_code == 400 and "dummy-saved-pass" not in response.text
    assert monitor.saved_mail()["host"] == "imap.saved"
    for bad in ({"port": "x"}, {"port": "70000"}, {"host": ""}, {"host": "a\r\nb"}):
        assert client.post(url, json={**body, **bad}).status_code == 400

    # 本文の宛先は使わない。
    result = client.post(url + "/test", json={"host": "other.example"})
    assert result.json()["ok"] and "dummy-saved-pass" not in result.text
    config, context = tried[0]
    assert (config.host, config.username, config.password) == (
        "imap.saved", "box@mail.example", "dummy-saved-pass")
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
    audit = (tmp_path / "management_audit.jsonl").read_text()
    assert "mfa_email_settings_test" in audit and "dummy-saved-pass" not in audit

    assert client.delete(url).status_code == 200
    assert monitor.saved_mail() == {}


@pytest.mark.parametrize("request_,expected", [
    ({}, ("imap.saved", "dummy-saved-pass")),
    ({"mfa_email_imap_host": "other.example"}, ("other.example", "")),
    # 画面で保存したメールは、設定ファイルに対象が無くても使う。
    ({"mfa_type": "email"}, ("imap.saved", "dummy-saved-pass")),
])
def test_saved_mail_reaches_the_engine_through_serve(tmp_path, monkeypatch, request_, expected):
    captured = _isolate(monkeypatch, tmp_path)
    (tmp_path / "wscan_settings.json").write_text(json.dumps({"mfa_email": MAIL}), encoding="utf-8")

    async def scenario():
        async with _serve(monkeypatch) as client:
            while not captured:
                await client.post("/api/v1/scan", json={"config": {"url": TARGET, **request_}})
                await asyncio.sleep(0.2)

    asyncio.run(asyncio.wait_for(scenario(), 30))
    imap = captured[0]["mfa_email_imap"]
    assert (imap["host"], imap["password"]) == expected
    if request_.get("mfa_type"):
        assert captured[0]["mfa_type"] == "email"
    assert "dummy-saved-pass" not in (tmp_path / "scan_config.json").read_text()


# ── サーバーの秘密すべてと、使わないときの知らせ ──

ALL_SECRETS = {
    "login_url": "https://app.example/login", "auth_user": "dummy-user", "auth_pass": "dummy-login-pass",
    "cookies": "sid=dummy-cookie", "low_priv_cookies": "sid=dummy-low", "bearer_token": "dummy-bearer",
    "headers_text": "X-Api-Key: dummy-header", "mfa_totp_secret": "DUMMYSECRET",
}
FILLED_KEYS = ("auth_user", "auth_pass", "cookies", "low_priv_cookies", "bearer", "headers", "mfa_totp_secret")


@pytest.mark.parametrize("request_,filled", [
    ({"url": "https://app.example/"}, True),
    ({"url": "https://other.example/"}, False),
    ({"url": "https://app.example/", "access_urls": ["https://sso.example/"]}, False),
    ({"url": "https://app.example/", "flows": [{"steps": [{"action": "navigate", "url": "https://other.example/"}]}]},
     False),
])
def test_every_server_secret_follows_the_destination_rule(request_, filled):
    resolved, withheld = main.bind_server_secrets(request_, ALL_SECRETS, {})
    assert [bool(resolved.get(key)) for key in FILLED_KEYS] == [filled] * len(FILLED_KEYS)
    assert [n["key"] for n in withheld] == ([] if filled else [
        "auth_user", "auth_pass", "cookies", "low_priv_cookies", "bearer", "headers", "mfa_totp"])
    assert "dummy" not in json.dumps(withheld).lower()
    assert all("scan.target_urls か auth.login_url" in n["reason"] for n in withheld)


def test_configured_access_urls_are_also_destinations():
    defaults = {**ALL_SECRETS, "access_urls": ["https://sso.example/"]}
    resolved = main.apply_config_secret_fallback(
        {"url": "https://app.example/", "access_urls": ["https://sso.example/x"]}, defaults)
    assert resolved["bearer"] == "dummy-bearer"


def test_secrets_written_by_the_request_are_not_judged():
    request_ = {"url": "https://other.example/", "auth_user": "u", "auth_pass": "p", "cookies": "a=b",
                "low_priv_cookies": "a=c", "bearer": "t", "headers": {"A": "b"}, "mfa_totp_secret": "S"}
    resolved, withheld = main.bind_server_secrets(request_, ALL_SECRETS, {})
    assert withheld == [] and {k: resolved[k] for k in request_} == request_


@pytest.mark.parametrize("request_,env,mfa_type,keys", [
    ({"url": "https://other.example/"}, {"WSCAN_TOTP_SECRET": "DUMMY"}, "", ["mfa_totp"]),
    ({"url": "https://other.example/", "mfa_type": "totp"}, {"WSCAN_MFA_TOTP_URI": "otpauth://dummy"}, "",
     ["mfa_totp"]),
    ({"url": "https://app.example/"}, {"WSCAN_TOTP_SECRET": "DUMMY"}, None, []),
    ({"url": "https://other.example/", "mfa_type": ""}, {"WSCAN_TOTP_SECRET": "DUMMY"}, "", []),
    # メール MFA（登録アカウント）も設定した対象にだけ使う。環境変数の TOTP は関係しない。
    ({"url": "https://other.example/"}, {"WSCAN_TOTP_SECRET": "DUMMY", "WSCAN_MFA_TYPE": "email"}, "",
     ["mfa_email"]),
    ({"url": "https://other.example/", "mfa_totp_secret": "TYPED"}, {"WSCAN_TOTP_SECRET": "DUMMY"}, None, []),
])
def test_environment_totp_is_not_used_for_another_target(request_, env, mfa_type, keys):
    resolved, withheld = main.bind_server_secrets(request_, {"login_url": "https://app.example/"}, env)
    assert resolved.get("mfa_type") == mfa_type
    assert [n["key"] for n in withheld] == keys


MAIL_ENV = {"WSCAN_MFA_TYPE": "email", "WSCAN_MFA_EMAIL_PASSWORD": "dummy-env",
            "WSCAN_MFA_EMAIL_IMAP_HOST": "imap.env", "WSCAN_MFA_EMAIL_ADDRESS": "box@mail.example"}


@pytest.mark.parametrize("request_,env,used", [
    ({}, MAIL_ENV, True),
    ({"mfa_email_imap_host": "IMAP.ENV"}, MAIL_ENV, True),
    ({"mfa_email_imap_host": "other.example"}, MAIL_ENV, False),
    ({"mfa_email_imap_ssl": "false"}, MAIL_ENV, False),
    # 送り先をサーバー側が指定していない env のパスワードは、要求の指定先へ出さない。
    ({"mfa_email_imap_host": "other.example"},
     {"WSCAN_MFA_TYPE": "email", "WSCAN_MFA_EMAIL_PASSWORD": "dummy-env"}, False),
    ({"mfa_email_imap_host": "other.example", "mfa_email_imap_password": "dummy-typed"}, MAIL_ENV, True),
])
def test_environment_mail_password_is_not_used_for_another_server(request_, env, used):
    target = "https://app.example/"  # 検査の対象は設定どおり。見るのは IMAP の接続先だけ。
    resolved, withheld = main.bind_server_secrets({"url": target, **request_}, {"login_url": target}, env)
    assert (resolved.get("mfa_type") is None) == used
    assert [n["key"] for n in withheld] == ([] if used else ["mfa_email_imap_password"])


def test_shipped_tls_default_does_not_block_an_omitted_request_value():
    shipped = main._load_config(main._CONFIG_PATH)
    assert shipped["tls_verify"] is False
    defaults = {**shipped, "login_url": "https://app.example/", "bearer_token": "dummy-bearer"}
    resolved, withheld = main.bind_server_secrets({"url": "https://app.example/"}, defaults, {})
    assert resolved["bearer"] == "dummy-bearer" and withheld == []


def test_serve_withholds_secrets_and_says_so(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    main._CFG.update(login_url="https://app.example/", bearer_token="dummy-bearer-value")
    request_ = {"config": {"url": TARGET}}

    async def run():
        async with _serve(monkeypatch) as client:
            checked = (await client.post("/api/v1/scan/check", json=request_)).json()
            async with asyncio.timeout(20):
                started = await client.post("/api/v1/scan", json=request_)
                while not captured:
                    await asyncio.sleep(0.05)
            status = (await client.get("/api/v1/scan/status")).json()
            return checked, started.json(), status

    checked, started, status = asyncio.run(run())
    for notices in (checked["notices"], started["warnings"], status["withheld_secrets"]):
        assert [n["key"] for n in notices] == ["bearer"]
        assert "dummy-bearer-value" not in json.dumps(notices)
    assert "Authorization" not in (captured[0].get("headers") or {})
    assert checked["warnings"] == []


@pytest.mark.parametrize("request_,env,kept", [
    ({"header_scope_enforce": False}, {}, False),
    ({"header_scope_enforce": "false"}, {}, False),
    ({"header_scope_enforce": True}, {}, True),
    ({"header_scope_enforce": None}, {}, True),
    ({"header_scope_enforce": False}, {"WSCAN_HEADER_SCOPE_ENFORCE": "1"}, True),  # 要求より env が優先
])
def test_header_credentials_are_not_filled_when_the_request_widens_their_scope(monkeypatch, request_, env, kept):
    monkeypatch.delenv("WSCAN_HEADER_SCOPE_ENFORCE", raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    resolved = main.apply_config_secret_fallback({"url": "https://app.example/", **request_}, ALL_SECRETS)
    assert (bool(resolved.get("bearer")), bool(resolved.get("headers"))) == (kept, kept)
    assert resolved["auth_pass"]


@pytest.mark.parametrize("type_", [{}, {"mfa_type": "totp"}])
def test_external_totp_provider_is_not_used_for_another_target(type_):
    env = {"WSCAN_MFA_TOTP_ARGS": "dummy-server.js", **({} if type_ else {"WSCAN_MFA_TYPE": "totp"})}
    for url, used in (("https://app.example/", True), ("https://other.example/", False)):
        resolved, withheld = main.bind_server_secrets({"url": url, **type_}, {"login_url": "https://app.example/"}, env)
        assert (resolved.get("mfa_type") != "") == used
        assert [n["key"] for n in withheld] == ([] if used else ["mfa_totp"])


@pytest.mark.parametrize("given", [{"totp_uri": "not-a-uri"}, {"totp_secret": "TYPED"}, {"totp_qr": "missing.png"}])
def test_a_given_totp_input_is_never_mixed_with_server_sources(given):
    from wscan.mfa import MFAConfig

    env = {"WSCAN_MFA_TOTP_SECRET": "ENVSECRET", "WSCAN_MFA_TOTP_URI": "otpauth://env",
           "WSCAN_MFA_TOTP_QR": "env.png", "WSCAN_MFA_TOTP_ARGS": "dummy-server.js"}
    config = MFAConfig.from_env(env, {"type": "totp", **given})
    assert {"totp_uri": config.totp_uri, "totp_secret": config.totp_secret, "totp_qr": config.totp_qr} == {
        "totp_uri": "", "totp_secret": "", "totp_qr": "", **given}
    assert config.totp_args == []


@pytest.mark.parametrize("key", ["mfa_totp_uri", "mfa_totp_secret", "mfa_totp_qr"])
def test_a_blank_looking_totp_input_counts_as_unspecified(key):
    resolved, withheld = main.bind_server_secrets(
        {"url": "https://other.example/", key: " \t "}, {"login_url": "https://app.example/"},
        {"WSCAN_TOTP_SECRET": "DUMMY"})
    assert resolved[key] == "" and resolved["mfa_type"] == ""
    assert [n["key"] for n in withheld] == ["mfa_totp"]


# ── MFA メールのコードの入力先（パスワードを出した層で決める） ──

ENV_PASSWORD = {"WSCAN_MFA_EMAIL_PASSWORD": "dummy-env"}
ENV_MAILBOX = {**ENV_PASSWORD, "WSCAN_MFA_EMAIL_IMAP_HOST": "imap.env",
               "WSCAN_MFA_EMAIL_ADDRESS": "box@mail.example"}
YAML_MAILBOX = {"mfa_email_imap_host": "imap.yaml", "mfa_email_address": "box@mail.example",
                "mfa_email_imap_password": "dummy-yaml"}


@pytest.mark.parametrize("request_,yaml_,env,saved,users_mail", [
    # 利用者のメール（画面の保存値・要求の指定）は、指定した対象でそのまま使う。
    ({}, {}, {}, MAIL, True),
    ({"mfa_email_address": "me@mail.example", "mfa_email_imap_host": "imap.own",
      "mfa_email_imap_password": "dummy-typed"}, {}, {}, {}, True),
    # engine に渡るのは要求と保存値だけ。3 つが揃わなければ、登録アカウントや env の値が読まれうる。
    ({"mfa_email_imap_host": "imap.own", "mfa_email_imap_password": "dummy-typed"}, {}, {}, {}, False),
    ({"mfa_email_address": "me@mail.example", "mfa_email_imap_password": "dummy-typed"},
     {"mfa_email_imap_host": "imap.yaml"}, {}, {}, False),
    ({"mfa_email_account": "registered", "mfa_email_imap_password": "dummy-typed"},
     {"mfa_email_imap_host": "imap.yaml"}, {}, {}, False),
    # 登録アカウント名と生の env 上書きは、入力した値より優先されうる。
    *(({"mfa_email_address": "me@mail.example", "mfa_email_imap_host": "imap.own",
        "mfa_email_imap_password": "dummy-typed", **request_}, yaml_, env, {}, False)
      for request_, yaml_, env in (
          ({"mfa_email_account": "registered"}, {}, {}),
          ({}, {"mfa_email_account": "registered"}, {}),
          ({}, {}, {"WSCAN_MFA_EMAIL_ACCOUNT": "registered"}),
          ({}, {}, {"WSCAN_MFA_EMAIL_SERVER_ENV": '{"MCP_EMAIL_SERVER_IMAP_HOST": "imap.env"}'}))),
    # サーバーのメール（env・設定ファイル・登録アカウント）は、設定した対象にだけ使う。
    ({}, {}, ENV_MAILBOX, {}, False),
    ({}, YAML_MAILBOX, {}, {}, False),
    ({"mfa_email_account": "registered"}, {}, {}, MAIL, False),
    # 接続先が無ければ要求のパスワードは使われず、登録アカウントが読まれる。
    ({"mfa_email_account": "registered", "mfa_email_imap_password": "dummy-typed"}, {}, {}, {}, False),
    # env / 設定ファイルのパスワードに保存値の接続先を組み合わせても、サーバー側の扱い。
    ({}, {}, ENV_PASSWORD, MAIL, False),
    ({}, {"mfa_email_imap_password": "dummy-yaml"}, {}, MAIL, False),
])
def test_server_mail_codes_are_typed_only_into_configured_targets(request_, yaml_, env, saved, users_mail):
    defaults = {"login_url": "https://app.example/", **yaml_}
    for url, kept in (("https://other.example/", users_mail), ("https://app.example/", True)):
        resolved, withheld = main.bind_server_secrets(
            {"url": url, "mfa_type": "email", **request_}, defaults, env, saved)
        assert resolved["mfa_type"] == ("email" if kept else "")
        assert ("mfa_email" in [n["key"] for n in withheld]) is (not kept)
        assert "dummy" not in json.dumps(withheld)


# ── 環境変数の LLM API キーの送信先 ──

CONFIGURED = "http://127.0.0.1:9/v1"
ELSEWHERE = "http://127.0.0.1:10/v1"


@pytest.fixture
def env_key(monkeypatch):
    for name in ("WSCAN_LLM_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_KEY", "WSCAN_LLM_SEND_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "dummy-key")
    monkeypatch.setattr(llm_endpoint, "serve_base_url", CONFIGURED)


@pytest.mark.parametrize("provider,base,configured,env,allowed", [
    ("openai_compatible", CONFIGURED, CONFIGURED, {}, True),
    ("openai_compatible", CONFIGURED + "/chat/completions", CONFIGURED, {}, True),
    ("openai_compatible", ELSEWHERE, CONFIGURED, {}, False),
    ("openai_compatible", ELSEWHERE, CONFIGURED, {"WSCAN_LLM_BASE_URL": ELSEWHERE}, True),
    ("openai_compatible", ELSEWHERE, "", {"OPENAI_BASE_URL": ELSEWHERE}, True),
    ("openai_compatible", ELSEWHERE, "", {}, False),
    ("openai_compatible", llm_endpoint.DEFAULT_OPENAI_BASE, "", {}, True),
    ("openai_compatible", llm_endpoint.DEFAULT_OPENAI_BASE, CONFIGURED, {}, False),
    ("openai", llm_endpoint.DEFAULT_OPENAI_BASE, CONFIGURED, {}, True),
    ("openai", ELSEWHERE, "", {}, False),
])
def test_key_destination(provider, base, configured, env, allowed):
    assert llm_endpoint.key_destination_allowed(provider, base, configured, env) is allowed


@pytest.mark.parametrize("base,key", [(CONFIGURED, "dummy-key"), (ELSEWHERE, llm_endpoint.NO_API_KEY)])
def test_serve_attaches_the_env_key_only_to_configured_base_urls(env_key, base, key):
    # 通常・Hybrid の Phase 2・定期実行・triage はすべて PayloadGenerator を通る。
    assert PayloadGenerator(provider="openai_compatible", openai_base_url=base).openai_api_key == key
    # Agent と Hybrid の Phase 1。
    llm = _build_llm("openai_compatible", "dummy-model", base_url=base)
    assert llm.api_key == key


def test_config_file_connections_and_the_cli_keep_the_env_key(env_key, monkeypatch):
    connection = {"id": "other", "provider": "openai_compatible", "base_url": ELSEWHERE}
    pg = PayloadGenerator(provider="openai_compatible", openai_base_url=CONFIGURED,
                          llm_connections=[connection], role_connections={"planner": "other"})
    with pg.use_role("planner"):
        assert (pg.openai_base_url, pg.openai_api_key) == (ELSEWHERE, "dummy-key")
    monkeypatch.setattr(llm_endpoint, "serve_base_url", None)
    assert PayloadGenerator(provider="openai_compatible", openai_base_url=ELSEWHERE).openai_api_key == "dummy-key"


def test_official_providers_have_fixed_destinations(env_key, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-key")
    assert PayloadGenerator(provider="openai").openai_api_key == "dummy-key"
    assert PayloadGenerator(provider="openai", openai_base_url=ELSEWHERE).openai_api_key == llm_endpoint.NO_API_KEY
    for provider in ("claude", "gemini"):
        assert ELSEWHERE not in llm_privacy.resolve_provider_endpoint(provider, openai_base_url=ELSEWHERE)


def test_requests_cannot_define_llm_connections_and_are_told_about_the_key(tmp_path, monkeypatch):
    captured = _isolate(monkeypatch, tmp_path)
    monkeypatch.setenv("WSCAN_LLM_API_KEY", "dummy-key")
    main._CFG["openai_base_url"] = CONFIGURED
    connection = {"id": "default", "provider": "openai_compatible", "base_url": ELSEWHERE,
                  "api_key_env": "DUMMY_KEY_ENV"}
    request_ = {"url": TARGET, "llm": "openai_compatible", "openai_base_url": ELSEWHERE,
                "connections": [connection], "llm_connections": [connection],
                "role_connections": {"planner": "default"}, "llm_fallback": {"fallback_connections": ["default"]}}
    seen = []

    async def scenario():
        async with _serve(monkeypatch) as client:
            seen.append(llm_endpoint.serve_base_url)
            started = (await client.post("/api/v1/scan", json={"config": request_})).json()
            while not captured:
                await asyncio.sleep(0.05)
            return started

    started = asyncio.run(asyncio.wait_for(scenario(), 30))
    assert [n["key"] for n in started["warnings"] if n["key"] == "llm_api_key"] == ["llm_api_key"]
    assert "dummy-key" not in json.dumps(started)
    for key in ("llm_connections", "role_connections", "llm_fallback"):
        assert captured[0].get(key) == main._CFG.get(key)
    assert seen == [CONFIGURED] and llm_endpoint.serve_base_url is None
