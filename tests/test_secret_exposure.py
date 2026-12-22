"""秘密のヒントと /api/config/defaults の URL 伏字（ブラウザ・ネットワーク不要）。"""
import asyncio
import random

import pytest
from fastapi.testclient import TestClient

import main
from wscan.monitor import MonitorServer
from wscan.url_scope import redact_config_url, redact_config_urls, restore_config_urls, restored_url_masks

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
    assert body["proxy"] == "http://__redacted__@proxy.test:8080"
    assert body["login_url"] == "http://app.test/login?__redacted__"
    assert body["exclude_urls"] == "http://__redacted__@app.test/logout"
    # サーバー内の値は実値のまま。伏せた形を送り返すと実値に戻り、書き換えた値はそのまま。
    restored = restore_config_urls(body, monitor.default_scan_cfg)
    for key, value in _URL_CFG.items():
        expected = value if key in ("proxy", "login_url", "openai_base_url", "allowed_llm_endpoints") else "\n".join(value)
        assert restored[key] == expected, key
    edited = {"proxy": "http://other.test:8080", "login_url": "", "target_urls": [body["target_urls"].split("\n")[0], "http://new.test/"]}
    assert restore_config_urls(edited, monitor.default_scan_cfg) == {
        "proxy": "http://other.test:8080", "login_url": "",
        "target_urls": [_URL_CFG["target_urls"][0], "http://new.test/"],
    }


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
    assert "socks5://__redacted__@proxy.test:1080" in resp.text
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
    assert "__redacted__" in resp.json()["error"]
    assert not monitor.scan_request_event.is_set()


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


# ── 性質テスト: どんな記号が混じっても、userinfo・query・fragment の中身はどこにも出ない ──

_PLAIN = "QZXJKVW789秘密鍵値"
_SPECIAL = ";,&=%/?#@\"'{}[]: 。"


def _secrets(count: int) -> list:
    """記号と英数字・日本語を交互に並べる。4 文字の断片は必ず英数字・日本語を 2 つ含む。"""
    rng = random.Random(119)
    special = list(_SPECIAL)
    out = []
    for n in range(count):
        chars = [rng.choice(_PLAIN)]
        for i in range(5):
            # 先頭側は順番に割り当て、全記号を必ず使う。
            chars += [special[(n + i) % len(special)] if i < 3 else rng.choice(special), rng.choice(_PLAIN)]
        out.append("".join(chars))
    return out


_URL_SHAPES = (
    "http://{a}:{b}@app.test/p",
    "http://user:{a}@app.test:8080/p?x=1",
    "http://{a}@app.test/p",
    "socks5://u:{a}@app.test:1080",
    "u:{a}@app.test:8080",
    "//u:{a}@app.test/p",
    "  http://u:{a}@app.test/p",
    "https://app.test/p?{a}",
    "https://app.test/p?q={a}&r={b}",
    "https://app.test/p?{a}={b}",
    "https://app.test/p#{a}",
    "https://u:{a}@app.test/p?q={b}#{a}",
)


def _strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)
    elif isinstance(value, str):
        yield value


def _assert_clean(secrets, *values):
    text = "\n".join(line for value in values for line in _strings(value))
    for secret in secrets:
        leaked = [secret[i:i + 4] for i in range(len(secret) - 3) if secret[i:i + 4] in text]
        assert not leaked, (secret, leaked)


def _cases():
    secrets = _secrets(len(_URL_SHAPES) * 8)
    for i in range(0, len(secrets), 2):
        a, b = secrets[i], secrets[i + 1]
        yield [a, b], _URL_SHAPES[(i // 2) % len(_URL_SHAPES)].format(a=a, b=b)


def test_url_secrets_never_reach_responses_errors_events_or_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("wscan.monitor.OUTPUT_BASE", tmp_path)
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["allowed.test"]
    client = TestClient(monitor.app)
    headers = {"origin": "http://testserver"}
    for secrets, url in _cases():
        cfg = {"proxy": url, "login_url": url, "target_urls": url}
        monitor.default_scan_cfg = dict(cfg)
        shown = client.get("/api/config/defaults").json()
        preview = client.post("/api/v1/workspace/migration-preview", headers=headers,
                              json={"source_id": "current_config"}).json()
        restored = restore_config_urls(shown, cfg)
        assert {k: restored[k] for k in cfg} == {k: v.strip() for k, v in cfg.items()}, url

        # 未編集の値を送り返す → 実値に戻り、スコープ違反のエラーになる
        error = client.post("/api/v1/scan", headers=headers, json={"url": "http://allowed.test/", **shown})
        assert error.status_code == 403, (url, error.text)

        # 実値を使うスキャンが出すイベント・結果・監査
        monitor.url_masks = restored_url_masks(shown, restored)
        real = url.strip()
        asyncio.run(monitor.emit("status", {"message": f"goto failed: {real}", "urls": [real], real: 1}))
        monitor.api_findings = [{"url": real, "evidence": f"at {real}."}]
        monitor._audit("scan_error", detail=f"failed {real}")
        _assert_clean(secrets, shown, preview, error.json(), list(monitor.event_history),
                      monitor.api_findings, monitor.read_audit(1))
        monitor.url_masks = ()


def test_preflight_masks_restored_urls(monkeypatch):
    real = "http://u:Pa55-word@app.test/login?t=Qz7Secret"
    monitor = MonitorServer()
    monitor.default_scan_cfg = {"login_url": real}
    client = TestClient(monitor.app)
    shown = client.get("/api/config/defaults").json()["login_url"]
    body = {"url": "http://app.test/", "login_url": shown}

    async def report(*_args, **kwargs):
        return {"checks": [{"detail": f"redirected from {kwargs['login_url']} with t=Qz7Secret"}]}

    async def fail(*_args, **kwargs):
        raise RuntimeError(f"cannot reach {kwargs['login_url']}")

    for fake in (report, fail):
        monkeypatch.setattr("wscan.preflight.run_preflight", fake)
        resp = client.post("/api/v1/preflight", json=body, headers={"origin": "http://testserver"})
        assert "Pa55-word" not in resp.text and "Qz7Secret" not in resp.text, resp.text


@pytest.mark.parametrize("key", ["target_urls", "access_urls"])
def test_scope_error_is_built_from_redacted_line_not_split_pieces(key):
    monitor = MonitorServer()
    monitor.allowed_target_hosts = ["allowed.test"]
    err = monitor._config_scope_error({key: "http://puser:12,Dummy99@blocked.test/"})
    assert err and "puser" not in err and "Dummy99" not in err


def test_identical_looking_lines_restore_their_own_url_or_are_rejected():
    cfg = {"target_urls": ["http://staging.test:8000/?u=a@b", "http://prod.test:8000/?u=a@b"],
           "exclude_urls": "http://app.test/x?a=1\nhttp://app.test/x?a=2"}
    shown = redact_config_urls(cfg)
    assert shown["target_urls"] == ["__redacted1__", "__redacted2__"]
    # 1 行消しても、残した行は自分の URL に戻る
    kept = {"target_urls": shown["target_urls"][1:], "exclude_urls": shown["exclude_urls"].split("\n")[1]}
    restored = restore_config_urls(kept, cfg)
    assert restored == {"target_urls": cfg["target_urls"][1:], "exclude_urls": "http://app.test/x?a=2"}
    # 番号の無い曖昧な伏字は戻さず、理由つきで拒否する
    monitor = MonitorServer()
    monitor.default_scan_cfg = cfg
    for bad in ({"target_urls": ["__redacted__"]}, {"exclude_urls": "http://app.test/x?__redacted__"}):
        resolved, error = monitor._resolve_config_urls(bad)
        assert resolved == bad and "一意に対応しません" in error
