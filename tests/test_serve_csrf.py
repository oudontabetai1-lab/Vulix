"""serve の状態を変える HTTP API が、別オリジンと単純リクエストを拒否することの回帰。"""
from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from wscan.monitor import MonitorServer

BASE = "http://127.0.0.1:8765"
TARGET = "https://app.example.test/"


@pytest.fixture
def monitor(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    server = MonitorServer(port=0)
    return server


def _client(monitor):
    return TestClient(monitor.app, base_url=BASE)


@pytest.mark.parametrize("content_type", ["text/plain", "application/x-www-form-urlencoded", None])
def test_json_api_rejects_non_json_content_type(monitor, content_type):
    headers = {"Content-Type": content_type} if content_type else {}
    res = _client(monitor).post("/api/v1/scan", content=json.dumps({"url": TARGET}), headers=headers)
    assert res.status_code == 415
    assert not monitor.scan_request_event.is_set()


@pytest.mark.parametrize("headers, status", [
    ({"Origin": "http://attacker.example"}, 403),
    ({"Origin": "null"}, 403),
    ({"Sec-Fetch-Site": "cross-site"}, 403),
    ({"Origin": BASE}, 200),
    ({"Origin": "https://proxy.example.test", "Sec-Fetch-Site": "cross-site"}, 200),
    ({"Sec-Fetch-Site": "same-origin"}, 200),
    ({}, 200),  # curl / CLI
])
def test_origin_check_on_state_changing_requests(monitor, headers, status):
    monitor.allowed_ws_origins = ["https://proxy.example.test"]
    res = _client(monitor).post("/api/v1/scan", json={"url": TARGET}, headers=headers)
    assert res.status_code == status


@pytest.mark.parametrize("method, path", [
    ("POST", "/api/v1/scan/abort"),
    ("PUT", "/api/v1/context-chat/conversations/x/context"),
    ("PATCH", "/api/v1/projects/p/assessments/a/memory/i"),
    ("DELETE", "/api/v1/scans/x"),
    ("POST", "/api/v1/upload"),
    ("POST", "/login"),
    ("POST", "/logout"),
])
def test_cross_origin_rejected_for_every_unsafe_method(monitor, method, path):
    res = _client(monitor).request(method, path, headers={"Origin": "http://attacker.example"})
    assert res.status_code == 403


def test_bodyless_multipart_login_and_token_auth(monitor):
    client = _client(monitor)
    same = {"Origin": BASE}
    form = {"Content-Type": "application/x-www-form-urlencoded"}  # urllib の空 POST
    assert client.post("/api/v1/scan/abort", content=b"", headers=form).status_code not in (403, 415)
    assert client.post("/api/v1/scan/abort", headers=same).status_code not in (403, 415)
    upload = client.post("/api/v1/upload", files={"file": ("a.txt", b"x")}, headers=same)
    assert upload.status_code not in (403, 415)

    secured = TestClient(MonitorServer(port=0, auth_token="t0ken").app, base_url=BASE)
    login = secured.post("/login", data={"token": "t0ken"}, headers=same, follow_redirects=False)
    assert login.status_code == 303
    cross = secured.post(
        "/api/v1/scan", json={"url": TARGET},
        headers={"Origin": "http://attacker.example", "Authorization": "Bearer t0ken"},
    )
    assert cross.status_code == 403
