"""認証トークンが無い serve が、想定外の接続先名（``Host``）を全経路で拒否することの回帰。"""
from __future__ import annotations

import re

import pytest
from fastapi.routing import APIRoute, APIWebSocketRoute
from fastapi.testclient import TestClient
from starlette.routing import Mount, Route
from starlette.websockets import WebSocketDisconnect

from wscan import monitor as monitor_mod
from wscan import url_scope
from wscan.monitor import MonitorServer

BAD = "unlisted.example:8765"
GOOD = "127.0.0.1:8765"


@pytest.fixture(autouse=True)
def _product_defaults(monkeypatch, tmp_path):
    """conftest がテスト用に足した名前を外し、製品の既定に戻す。"""
    monkeypatch.setattr(url_scope, "LOCAL_HOST_NAMES", frozenset({"localhost"}))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path / "output")


def _client(server):
    return TestClient(server.app, raise_server_exceptions=False)


def _iter_routes(routes):
    """``app.routes`` を展開し、末端のルートを順に返す。

    新しい FastAPI では include したルーターが ``_IncludedRouter`` のような
    ラッパーとして ``app.routes`` に入るため、中身を再帰的にたどる。
    未知の型は検査方法を足すまで失敗させる。
    """
    for route in routes:
        if isinstance(route, (APIRoute, APIWebSocketRoute, Route, Mount)):
            yield route
            continue
        inner = getattr(route, "original_router", None)
        if inner is None and hasattr(route, "routes"):
            inner = route
        if inner is not None and hasattr(inner, "routes"):
            yield from _iter_routes(inner.routes)
            continue
        raise AssertionError(f"unexpected route type: {type(route)}")


def _requests_for(route):
    path = re.sub(r"\{[^}]+\}", "x", route.path)
    if isinstance(route, Mount):
        return [("GET", path + "/favicon.png"), ("GET", path + "/missing")]
    return [(method, path) for method in sorted(route.methods)]


def test_iter_routes_unwraps_nested_routers():
    async def endpoint():
        return None

    async def ws_endpoint(websocket):
        return None

    leaf_http = APIRoute("/api/x", endpoint)
    leaf_ws = APIWebSocketRoute("/ws-x", ws_endpoint)
    leaf_mount = Mount("/static", routes=[Route("/file", endpoint)])

    class Wrapped:
        def __init__(self, inner):
            self.original_router = inner

    class Router:
        def __init__(self, routes):
            self.routes = routes

    nested = Wrapped(Router([leaf_http, leaf_ws]))
    direct = Router([leaf_mount])
    assert list(_iter_routes([nested, direct])) == [leaf_http, leaf_ws, leaf_mount]


def test_iter_routes_rejects_unknown_route_types():
    class Unknown:
        pass

    with pytest.raises(AssertionError, match="unexpected route type"):
        list(_iter_routes([Unknown()]))


def _websocket_status(client, path, host):
    """接続できれば 101、拒否されたら close コードを返す。"""
    try:
        with client.websocket_connect(path, headers={"host": host}):
            return 101
    except WebSocketDisconnect as exc:
        return exc.code


def test_every_registered_route_rejects_an_unlisted_host():
    server = MonitorServer(port=0)
    client = _client(server)
    websockets = 0
    for route in _iter_routes(server.app.routes):
        if isinstance(route, APIWebSocketRoute):
            websockets += 1
            assert _websocket_status(client, route.path, BAD) == 4403, route.path
            continue
        # 想定外の経路の型が増えたら、ここで検査方法を足す。
        assert isinstance(route, (APIRoute, Route, Mount)), type(route)
        for method, path in _requests_for(route):
            res = client.request(method, path, headers={"host": BAD})
            assert res.status_code == 403, (method, path, res.status_code)
    assert websockets
    for method, path in [("GET", "/no-such-route"), ("OPTIONS", "/api/v1/scan"), ("PROPFIND", "/")]:
        assert client.request(method, path, headers={"host": BAD}).status_code == 403


def test_rejection_explains_the_fix_and_neutralizes_the_host(caplog):
    server = MonitorServer(port=0)
    res = _client(server).get("/", headers={"host": "<script>" + "a" * 500})
    assert res.status_code == 403
    assert res.headers["content-type"].startswith("application/json")
    assert res.headers["x-content-type-options"] == "nosniff"
    assert "WSCAN_AUTH_TOKEN" in res.json()["error"] and "許可ホスト" in res.json()["error"]
    assert res.json()["host"].startswith("?script?") and len(res.json()["host"]) == 100
    assert "WSCAN_AUTH_TOKEN" in caplog.text and "<script>" not in caplog.text


@pytest.mark.parametrize("host", [
    "127.0.0.1", "127.0.0.1:8765", "192.168.1.20:80", "0.0.0.0:8765", "[::1]", "[::1]:8765",
    "[fd00::5]:8765", "localhost", "localhost:8765", "LOCALHOST:8765", "localhost.:8765",
])
def test_ip_and_localhost_are_accepted(host):
    client = _client(MonitorServer(port=0))
    assert client.get("/health", headers={"host": host}).status_code == 200
    assert _websocket_status(client, "/ws", host) == 101


@pytest.mark.parametrize("hosts", [
    [], [""], ["127.0.0.1", "127.0.0.1"], ["localhost", "unlisted.example"],
    ["unlisted.example"], ["localhost.."], ["x.localhost"], ["localhost.unlisted.example"],
    ["user@127.0.0.1"], ["127.0.0.1@unlisted.example"], ["127.0.0.1/"], ["127.0.0.1 "],
    ["127.0.0.1,unlisted.example"], ["127.0.0.1:"], ["127.0.0.1:99999"], ["127.0.0.1:80:80"],
    ["127.1"], ["2130706433"], ["0x7f.0.0.1"], ["0177.0.0.1"], ["127.000.000.001"], ["999.0.0.1"],
    ["::1"], ["[127.0.0.1]"], ["[::1"], ["[fe80::1%25eth0]"], ["ｌocalhost"],
])
def test_uninterpretable_or_unlisted_hosts_are_rejected(hosts):
    assert not url_scope.host_header_allowed(hosts)


def test_allowed_origins_and_bind_name_permit_a_hostname():
    server = MonitorServer(port=0)
    server.allowed_ws_origins = ["https://wscan.intra.example", "not an origin"]
    server.bind_host = "MyHost"
    client = _client(server)
    for host in ("wscan.intra.example", "WSCAN.intra.example.:8765", "myhost:8765"):
        assert client.get("/health", headers={"host": host}).status_code == 200, host
        assert _websocket_status(client, "/ws", host) == 101, host
    assert client.get("/health", headers={"host": "intra.example"}).status_code == 403


def test_forwarded_host_is_not_trusted():
    server = MonitorServer(port=0)
    server.trust_proxy = True
    res = _client(server).get("/health", headers={"host": BAD, "x-forwarded-host": GOOD})
    assert res.status_code == 403


def test_hostname_access_is_unchanged_with_a_token():
    server = MonitorServer(port=0, auth_token="t0ken")
    client = _client(server)
    headers = {"host": BAD, "authorization": "Bearer t0ken"}
    assert client.get("/api/v1/scan/status", headers=headers).status_code == 200
    assert client.get("/login", headers={"host": BAD}).status_code == 200
    assert client.get("/api/v1/scan/status", headers={"host": BAD}).status_code == 401
    with client.websocket_connect("/ws", headers=headers):
        pass


def test_login_page_keeps_same_origin_referrer():
    client = _client(MonitorServer(port=0, auth_token="t0ken"))
    assert '<meta name="referrer" content="same-origin">' in client.get("/login").text
