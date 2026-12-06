"""/ws の接続元(Origin)の確認。合成データのみ。"""
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import main
from wscan.monitor import SESSION_COOKIE, MonitorServer, _session_value
from wscan.url_scope import invalid_origins, ws_origin_allowed

PROXY = "https://ui.example.test"


@pytest.mark.parametrize("origin,host,scheme,trusted,allowed", [
    # 同一オリジン
    ("http://127.0.0.1:8765", "127.0.0.1:8765", "ws", (), True),
    ("http://localhost:8765", "localhost:8765", "ws", (), True),
    ("HTTP://Scan.Example.TEST:8765", "scan.example.test:8765", "ws", (), True),
    ("http://scan.example.test:8765/", "scan.example.test:8765", "ws", (), True),
    ("http://scan.example.test", "scan.example.test:80", "ws", (), True),
    ("http://scan.example.test:80", "scan.example.test", "ws", (), True),
    ("https://scan.example.test", "scan.example.test:443", "wss", (), True),
    ("https://scan.example.test", "scan.example.test", "wss", (), True),
    ("http://[::1]:8765", "[::1]:8765", "ws", (), True),
    # TLS を手前で終端するプロキシ（待受は平文）
    ("https://scan.example.test", "scan.example.test", "ws", (), True),
    ("https://scan.example.test:8443", "scan.example.test:8443", "ws", (), True),
    # TLS の待受に平文ページからは不可
    ("http://scan.example.test:8765", "scan.example.test:8765", "wss", (), False),
    # 非ブラウザ
    (None, "127.0.0.1:8765", "ws", (), True),
    # 別オリジン
    ("http://evil.example.test:8765", "127.0.0.1:8765", "ws", (), False),
    ("http://localhost:8765", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:8765", "localhost:8765", "ws", (), False),
    ("http://127.0.0.1:3000", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1", "127.0.0.1:8765", "ws", (), False),
    ("https://scan.example.test:80", "scan.example.test", "ws", (), False),
    ("http://sub.scan.example.test", "scan.example.test", "ws", (), False),
    ("http://scan.example.test.evil.test", "scan.example.test", "ws", (), False),
    ("http://[::2]:8765", "[::1]:8765", "ws", (), False),
    # 形が Origin でないもの
    ("null", "127.0.0.1:8765", "ws", (), False),
    ("null", "null", "ws", ("null",), False),
    ("", "127.0.0.1:8765", "ws", (), False),
    ("*", "127.0.0.1:8765", "ws", ("*",), False),
    ("http://*.example.test", "*.example.test", "ws", (), False),
    ("http://user@127.0.0.1:8765", "127.0.0.1:8765", "ws", (), False),
    ("http://evil.test@127.0.0.1:8765", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:8765/path", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:8765?x=1", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:8765\\@evil.test", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:99999", "127.0.0.1:99999", "ws", (), False),
    ("http://scan.example.test:0", "scan.example.test", "ws", (), False),
    ("ws://127.0.0.1:8765", "127.0.0.1:8765", "ws", (), False),
    ("file://", "127.0.0.1:8765", "ws", (), False),
    ("http://a.test, http://127.0.0.1:8765", "127.0.0.1:8765", "ws", (), False),
    ("http://127.0.0.1:8765", None, "ws", (), False),
    # 追加で信頼した Origin
    (PROXY, "127.0.0.1:8765", "ws", (PROXY,), True),
    (PROXY, "127.0.0.1:8765", "ws", ("HTTPS://UI.example.test:443/",), True),
    ("http://ui.example.test", "127.0.0.1:8765", "ws", (PROXY,), False),
    ("https://ui.example.test:8443", "127.0.0.1:8765", "ws", (PROXY,), False),
    (PROXY, "127.0.0.1:8765", "ws", ("https://*.example.test",), False),
    (PROXY, "127.0.0.1:8765", "ws", ("ui.example.test",), False),
])
def test_ws_origin_allowed(origin, host, scheme, trusted, allowed):
    assert ws_origin_allowed(origin, host, scheme, trusted) is allowed


def test_invalid_origins_reports_unusable_entries():
    bad = ["*", "null", "ui.example.test", "https://*.example.test", "https://a.test/app"]
    assert invalid_origins([PROXY, PROXY + "/", *bad]) == bad


TOKEN = "dummy-token"


def _client(token=TOKEN, cookie=True, base_url="http://testserver"):
    srv = MonitorServer(port=9999, auth_token=token)
    client = TestClient(srv.app, base_url=base_url)
    headers = {"cookie": f"{SESSION_COOKIE}={_session_value(TOKEN)}"} if cookie else {}
    return srv, client, headers


def _close_code(client, headers, path="/ws"):
    """データを 1 件も受け取らずに閉じられることを確かめ、close code を返す。"""
    with pytest.raises(WebSocketDisconnect) as exc:
        # close が accept の前でも後でも、最初の受信までに切断になる。
        with client.websocket_connect(path, headers=headers) as ws:
            ws.receive_json()
    return exc.value.code


def _assert_connects(client, headers, path="/ws"):
    with client.websocket_connect(path, headers=headers) as ws:
        assert ws.receive_json()["type"]


@pytest.mark.parametrize("origin", ["http://testserver", None])
def test_same_origin_or_no_origin_with_cookie_connects(origin):
    _, client, headers = _client()
    if origin:
        headers["origin"] = origin
    _assert_connects(client, headers)


@pytest.mark.parametrize("origin", ["http://evil.example.test", "null"])
def test_foreign_origin_with_valid_cookie_is_closed_without_data(origin, caplog):
    srv, client, headers = _client()
    headers["origin"] = origin
    assert _close_code(client, headers) == 4403
    assert not srv.clients and not srv._ws_sync_buffers
    assert origin in caplog.text
    assert TOKEN not in caplog.text and _session_value(TOKEN) not in caplog.text


def test_foreign_origin_with_query_token_is_rejected_and_token_not_logged(caplog):
    _, client, _ = _client(cookie=False)
    headers = {"origin": "http://evil.example.test"}
    assert _close_code(client, headers, f"/ws?token={TOKEN}") == 4403
    assert TOKEN not in caplog.text


@pytest.mark.parametrize("origin", ["http://testserver", None])
def test_missing_auth_is_still_4401(origin):
    _, client, _ = _client(cookie=False)
    assert _close_code(client, {"origin": origin} if origin else {}) == 4401


@pytest.mark.parametrize("headers", [
    {},
    {"cookie": f"{SESSION_COOKIE}=stale-dummy"},
    {"cookie": f"{SESSION_COOKIE}={_session_value(TOKEN)}"},
])
@pytest.mark.parametrize("origin", ["http://evil.example.test", "null"])
def test_foreign_origin_is_rejected_before_authentication(origin, headers):
    _, client, _ = _client()
    assert _close_code(client, {**headers, "origin": origin}) == 4403


def test_trusted_origin_does_not_replace_auth():
    srv, client, headers = _client()
    srv.allowed_ws_origins = [PROXY]
    _assert_connects(client, {**headers, "origin": PROXY})
    client.cookies.clear()
    assert _close_code(client, {"origin": PROXY}) == 4401


def test_origin_is_checked_when_auth_is_disabled():
    _, client, _ = _client(token="", cookie=False)
    _assert_connects(client, {"origin": "http://testserver"})
    assert _close_code(client, {"origin": "http://evil.example.test"}) == 4403


def test_forwarded_host_is_not_trusted():
    srv, client, headers = _client()
    srv.trust_proxy = True
    headers.update({"origin": PROXY, "x-forwarded-host": "ui.example.test"})
    assert _close_code(client, headers) == 4403


def test_tls_listener_rejects_plain_origin():
    _, client, headers = _client(base_url="https://testserver")
    url = "wss://testserver/ws"
    _assert_connects(client, {**headers, "origin": "https://testserver"}, url)
    assert _close_code(client, {**headers, "origin": "http://testserver"}, url) == 4403


@pytest.mark.parametrize("env,cfg,expected", [
    ("", {}, []),
    ("", {"allowed_ws_origins": [PROXY]}, [PROXY]),
    ("", {"allowed_ws_origins": PROXY}, [PROXY]),
    (f"{PROXY}, http://b.test", {"allowed_ws_origins": ["http://c.test"]}, [PROXY, "http://b.test"]),
])
def test_apply_ws_origins_env_overrides_config(monkeypatch, env, cfg, expected):
    monkeypatch.setenv("WSCAN_ALLOWED_WS_ORIGINS", env)
    monkeypatch.setattr(main, "_CFG", cfg)
    srv = MonitorServer(port=9999)
    main._apply_ws_origins(srv)
    assert srv.allowed_ws_origins == expected


def test_apply_ws_origins_warns_on_wildcard(monkeypatch, capsys):
    monkeypatch.delenv("WSCAN_ALLOWED_WS_ORIGINS", raising=False)
    monkeypatch.setattr(main, "_CFG", {"allowed_ws_origins": [PROXY, "*"]})
    main._apply_ws_origins(MonitorServer(port=9999))
    err = capsys.readouterr().err
    assert "'*'" in err and PROXY not in err


def test_load_config_defaults_to_same_origin_only(tmp_path):
    path = tmp_path / "wscan.yaml"
    path.write_text("monitor:\n  port: 8765\n", encoding="utf-8")
    assert main._load_config(path)["allowed_ws_origins"] == []
