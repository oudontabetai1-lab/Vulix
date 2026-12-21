"""共通ワークスペースの 4 作業ビュー全 12 方向遷移マトリクスと安全境界の CI 必須テスト。

既存の tests/test_common_workspace.py と重複させず、以下を網羅・決定論的に検証する:
1. 4 ビュー全 12 方向（observe/explore/inspect/review）の遷移（通信なし・通信中・探索実行中・待機中・不明）
2. 往復（A->B->A）と再読込後の選択・絞り込み・スクロール位置・下書きの復元
3. 停止フックの失敗・タイムアウト時の切替保留と元状態保持
4. 権限変更拒否（トークンなし・再利用・別 Assessment・別 Principal・範囲外・発行後スコープ失効のサーバー再検証）
5. 別 Assessment・別認証主体の隔離（遷移と往復後に選択・機密・許可を持ち越さない）
6. LLM 無効時の基本操作・全 12 遷移とコパイロットの読取専用維持
7. 旧 Normal / Agent / Hybrid 設定・履歴の非破壊互換と未対応値の非実行
8. 観測・レビュー滞在中の対象への追加通信ゼロ（全体合計と経路ごとのカウント検証）
9. 代表的な実ブラウザ経路（UIHarness・ループバック限定・headless・自動オープン禁止）
"""
from __future__ import annotations

import asyncio
from collections import Counter
import copy
import http.client
import ipaddress
import sys
import json
from pathlib import Path
import shutil
import subprocess
import threading
import time
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser
from wscan.monitor import MonitorServer, SESSION_COOKIE, _session_value
from wscan.permission_boundary import DenialReason, ExecutionProfile
from wscan.request_logger import RequestLogger
from wscan.workspace_api import _store_for
from wscan.workspace_model import (
    AssessmentWorkspaceStore,
    COPILOT_CONTRACT,
    PASSIVE_WORK_VIEWS,
    WORK_VIEW_IDS,
    principal_digest,
)

ROOT = Path(__file__).resolve().parents[1]

ALL_12_TRANSITIONS: tuple[tuple[str, str], ...] = tuple(
    (src, dst)
    for src in WORK_VIEW_IDS
    for dst in WORK_VIEW_IDS
    if src != dst
)
PASSIVE_TARGET_TRANSITIONS: tuple[tuple[str, str], ...] = tuple(
    (src, dst) for src, dst in ALL_12_TRANSITIONS if dst in PASSIVE_WORK_VIEWS
)
ACTIVE_TARGET_TRANSITIONS: tuple[tuple[str, str], ...] = tuple(
    (src, dst) for src, dst in ALL_12_TRANSITIONS if dst not in PASSIVE_WORK_VIEWS
)


class _CountingTargetTransport:
    """ループバック相当の隔離テスト対象を模擬し、全体合計と経路ごとの受信回数を厳密記録する。"""

    def __init__(self, *, gate: threading.Event | None = None) -> None:
        self._lock = threading.Lock()
        self.total_hits: int = 0
        self.socket_attempts = 0
        self.route_counts: Counter[str] = Counter()
        self.first_hit = threading.Event()
        self._gate = gate

    def handler(self, request: httpx.Request) -> httpx.Response:
        route_key = f"{request.method.upper()} {request.url.path or '/'}"
        with self._lock:
            self.total_hits += 1
            self.route_counts[route_key] += 1
        self.first_hit.set()
        if self._gate is not None:
            self._gate.wait(timeout=5.0)
        body = (
            "<!doctype html><html><body>"
            "<h1>Isolated Target</h1>"
            "<a href='/detail'>Detail</a>"
            "</body></html>"
        )
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"}, request=request)

    def snapshot(self) -> tuple[int, dict[str, int]]:
        with self._lock:
            return self.total_hits, dict(self.route_counts)

    def delta_since(self, before: tuple[int, dict[str, int]]) -> tuple[int, dict[str, int]]:
        after_total, after_routes = self.snapshot()
        before_total, before_routes = before
        route_delta: dict[str, int] = {}
        for route, count in after_routes.items():
            diff = count - before_routes.get(route, 0)
            if diff != 0:
                route_delta[route] = diff
        return after_total - before_total, route_delta


_active_socket_counter = None


def _socket_audit_guard(event, args):
    counter = _active_socket_counter
    if event != "socket.connect" or counter is None:
        return
    _sock, address = args
    if not isinstance(address, tuple):
        return
    try:
        loopback = ipaddress.ip_address(address[0]).is_loopback
    except ValueError:
        loopback = address[0] == "localhost"
    if not loopback:
        with counter._lock:
            counter.socket_attempts += 1
        raise ConnectionRefusedError("blocked external socket connection")


sys.addaudithook(_socket_audit_guard)


class _AsyncGatedCountingTransport(httpx.AsyncBaseTransport):
    """イベントループを塞がずに探索リクエストを保留・計測する非同期カウント Transport。"""

    def __init__(self, counter: _CountingTargetTransport, gate: threading.Event) -> None:
        self._counter = counter
        self._gate = gate

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        route_key = f"{request.method.upper()} {request.url.path or '/'}"
        with self._counter._lock:
            self._counter.total_hits += 1
            self._counter.route_counts[route_key] += 1
        self._counter.first_hit.set()
        deadline = time.monotonic() + 5.0
        while not self._gate.is_set() and time.monotonic() < deadline:
            await asyncio.sleep(0.005)
        body = (
            "<!doctype html><html><body>"
            "<h1>Isolated Target</h1>"
            "<a href='/detail'>Detail</a>"
            "</body></html>"
        )
        return httpx.Response(200, text=body, headers={"Content-Type": "text/html"}, request=request)


def _install_outbound_http_counter(
    monkeypatch: pytest.MonkeyPatch,
    counter: _CountingTargetTransport,
) -> None:
    """製品コードからの外部/対象 HTTP 送信（httpx 同期・非同期 / http.client / urllib）をすべて捕捉・計数する。

    TestClient は Starlette の _TestClientTransport（httpx.BaseTransport 直接派生）を使うため、
    httpx.HTTPTransport / AsyncHTTPTransport のフックに干渉せず対象送信のみを厳密計測できる。
    """

    monkeypatch.setattr(sys.modules[__name__], "_active_socket_counter", counter)

    def _sync_handle(self, request: httpx.Request) -> httpx.Response:
        return counter.handler(request)

    async def _async_handle(self, request: httpx.Request) -> httpx.Response:
        return counter.handler(request)

    def _httpclient_request(self, method: str, url: str, *args: Any, **kwargs: Any) -> None:
        path = str(url or "/").split("?", 1)[0]
        route_key = f"{str(method or 'GET').upper()} {path}"
        with counter._lock:
            counter.total_hits += 1
            counter.route_counts[route_key] += 1
        counter.first_hit.set()
        raise ConnectionRefusedError(f"blocked outbound test request: {route_key}")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _sync_handle)
    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", _async_handle)
    monkeypatch.setattr(http.client.HTTPConnection, "request", _httpclient_request)
    monkeypatch.setattr(http.client.HTTPSConnection, "request", _httpclient_request)


def _wait_until(predicate, *, timeout: float = 3.0, interval: float = 0.005, message: str = "condition timed out") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError(message)


def _seed_scan_record(
    output_dir: Path,
    scan_id: str,
    *,
    target: str,
    mode: str = "normal",
    assessment_id: str = "default",
    extra_config: dict[str, Any] | None = None,
    findings: list[dict[str, Any]] | None = None,
) -> tuple[Path, Path]:
    scan_dir = output_dir / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "report.html").write_text("<!doctype html><html><body>Report</body></html>", encoding="utf-8")
    cfg_payload = {
        "config": {
            "url": target,
            "mode": mode,
            "llm": "none",
            "assessment_id": assessment_id,
            **(extra_config or {}),
        }
    }
    ev_payload = {
        "target": target,
        "scan_date": "2026-12-21T09:00:00Z",
        "status": "done",
        "mode": mode,
        "assessment_id": assessment_id,
        "visited_urls": [target, f"{target}/search?q=test", f"{target}/detail"],
        "findings": findings or [],
    }
    cfg_path = scan_dir / "scan_config.json"
    ev_path = scan_dir / "evidence.json"
    cfg_path.write_text(json.dumps(cfg_payload, ensure_ascii=False), encoding="utf-8")
    ev_path.write_text(json.dumps(ev_payload, ensure_ascii=False), encoding="utf-8")
    return cfg_path, ev_path


def _node_json(script: str) -> Any:
    node = shutil.which("node")
    assert node, "Node.js is required for workspace-module contract tests"
    completed = subprocess.run(
        [node, "-"],
        input=script,
        text=True,
        capture_output=True,
        cwd=ROOT,
        check=True,
    )
    return json.loads(completed.stdout)


def _set_view(server: MonitorServer, view_id: str, *, assessment_id: str = "default", assistance: str = "manual") -> None:
    principal = principal_digest(getattr(server, "auth_token", ""))
    _store_for(server).set_active_mode(
        principal,
        assessment_id,
        work_view=view_id,
        assistance_mode=assistance,
    )


def _prepare_server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, auth_token: str = "", llm_provider: str = "none") -> tuple[MonitorServer, TestClient]:
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    server = MonitorServer(port=0, output_dir=str(tmp_path), auth_token=auth_token or None)
    server.llm_cfg = {"provider": llm_provider}
    server.default_scan_cfg = {
        "url": "http://127.0.0.1:18080",
        "mode": "normal",
        "llm": llm_provider,
        "toggles": {"exploration_only_profile": True},
    }
    _seed_scan_record(
        tmp_path,
        "20261221_090000",
        target="http://127.0.0.1:18080",
        mode="normal",
        assessment_id="default",
    )
    client = TestClient(server.app)
    if auth_token:
        client.cookies.set(SESSION_COOKIE, _session_value(auth_token))
    return server, client


# ── AC 1 & AC 8: 全 12 方向遷移マトリクス（通信なし）と追加通信ゼロ ────────────


def test_all_12_transitions_idle_no_side_effects_and_zero_tx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """通信なし状態で全 12 方向の遷移を検証: 開始・再開・再送・権限変更なし、対象送信ゼロ（実 HTTP 層捕捉）。"""
    assert len(ALL_12_TRANSITIONS) == 12
    assert len(PASSIVE_TARGET_TRANSITIONS) == 6
    assert len(ACTIVE_TARGET_TRANSITIONS) == 6

    server, client = _prepare_server(tmp_path, monkeypatch)
    counter = _CountingTargetTransport()
    _install_outbound_http_counter(monkeypatch, counter)

    for src, dst in ALL_12_TRANSITIONS:
        _set_view(server, src)
        before_scope = client.get("/api/v1/workspace/descriptor?assessment_id=default").json()["scope_state"]
        before_profile = before_scope["current_profile"]
        before_grants = list(before_scope["permission_grants"])
        before_tx = counter.snapshot()

        resp = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": src,
            "to_view": dst,
        })
        assert resp.status_code == 200, f"{src}->{dst} failed: {resp.text}"
        data = resp.json()
        assert data["status"] == "allowed"
        assert data["transitioned"] is True
        assert data["effective_view"] == dst
        assert data["side_effects"] == []
        assert data["auto_resume"] is False
        assert data["scope_state"]["current_view"] == dst
        assert data["scope_state"]["current_profile"] == before_profile
        assert data["scope_state"]["permission_grants"] == before_grants

        # ビュー移動だけでスキャン開始・待機キュー投入・探索開始が起きない
        assert server.scan_in_progress is False
        assert server.scan_request_event.is_set() is False
        exp_mgr = getattr(server, "_workspace_exploration_manager", None)
        if exp_mgr is not None:
            assert exp_mgr.has_active_network_exploration()[0] is False

        # 観測・レビュー滞在中の参照 API でも全体合計・経路ごとに対象通信ゼロ
        if dst in PASSIVE_WORK_VIEWS:
            for endpoint in (
                "/api/v1/workspace/descriptor?assessment_id=default",
                "/api/v1/workspace/notifications?assessment_id=default",
                "/api/v1/scans",
                "/api/v1/scan/traffic",
                "/api/v1/scan/findings",
                "/api/v1/context-chat/status",
            ):
                assert client.get(endpoint).status_code in (200, 404)

        total_delta, route_delta = counter.delta_since(before_tx)
        assert counter.socket_attempts == 0
        assert total_delta == 0, f"{src}->{dst} sent unexpected target traffic: {route_delta}"
        assert route_delta == {}


# ── AC 1 & AC 8: 全 12 方向遷移マトリクス（通信中: スキャン・探索・待機処理・不明） ──


def test_all_12_transitions_active_scan_pending_and_unknown_hold_stop_and_no_auto_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """スキャン実行中・待機処理あり・状態不明で全 12 方向を検証し、停止確認後の切替と自動再開禁止・ゼロ通信を確認。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    counter = _CountingTargetTransport()
    _install_outbound_http_counter(monkeypatch, counter)
    transport = httpx.MockTransport(counter.handler)
    req_logger = RequestLogger(output_dir=tmp_path)

    def _start_live_scan_worker() -> tuple[threading.Thread, threading.Event]:
        server._begin_scan_snapshot()
        server.scan_abort_event.clear()
        server.scan_request_event.clear()
        server.scan_in_progress = True
        server.api_scan_status = "scanning"
        server.current_scan_id = "20261221_090000"
        server.api_target = "http://127.0.0.1:18080"
        started = threading.Event()
        stopped = threading.Event()

        def _worker() -> None:
            tick = threading.Event()
            try:
                with httpx.Client(transport=transport) as hc:
                    while not server.scan_abort_event.is_set():
                        resp = hc.get("http://127.0.0.1:18080/scan-probe")
                        req_logger.log_http({
                            "url": str(resp.request.url),
                            "method": "GET",
                            "status": resp.status_code,
                        })
                        started.set()
                        tick.wait(0.01)
            finally:
                server.scan_in_progress = False
                server.api_scan_status = "aborted"
                stopped.set()

        t = threading.Thread(target=_worker, daemon=True)
        t.start()
        assert started.wait(timeout=3.0), "live scan worker did not send initial probe"
        return t, stopped

    # 1. 全 6 方向の受動ビュー向け遷移: スキャン実行中は保留 -> 停止確認後に切替 -> 戻っても自動再開しない
    for src, dst in PASSIVE_TARGET_TRANSITIONS:
        _set_view(server, src)
        worker_thread, worker_stopped = _start_live_scan_worker()
        try:
            # 停止要求なし: 409 で保留され、理由が出て現在ビューが変わらない
            r_hold = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
                "request_stop": False,
            })
            assert r_hold.status_code == 409, f"{src}->{dst} must hold while scan active"
            hold_body = r_hold.json()
            assert hold_body["status"] == "held"
            assert hold_body["transitioned"] is False
            assert hold_body["requires_stop"] is True
            assert hold_body["reason"]
            assert hold_body["effective_view"] == src
            assert hold_body["scope_state"]["current_view"] == src

            # 停止要求を出してワーカー終了を待機
            r_stop = client.post("/api/v1/workspace/stop")
            assert r_stop.status_code in (200, 202)
            assert server.scan_abort_event.is_set() is True
            assert worker_stopped.wait(timeout=3.0), f"worker did not stop for {src}->{dst}"
            _wait_until(lambda: not server.scan_in_progress and server.api_scan_status != "aborting")

            # 待機処理（scan_request_event）が残っていればまだ保留される
            server.scan_request_event.set()
            r_pending_hold = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
                "request_stop": False,
            })
            assert r_pending_hold.status_code == 409
            assert r_pending_hold.json()["communication"]["pending_jobs"] >= 1
            assert r_pending_hold.json()["scope_state"]["current_view"] == src
            server.scan_request_event.clear()

            # 停止＋待機ゼロ確認後: 切替成功
            r_ok = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
                "request_stop": True,
            })
            assert r_ok.status_code == 200, f"{src}->{dst} failed after stop: {r_ok.text}"
            ok_body = r_ok.json()
            assert ok_body["transitioned"] is True
            assert ok_body["effective_view"] == dst
            assert ok_body["communication_stopped"] is True
            assert ok_body["auto_resume"] is False

            # 停止確定直後のカウントを基準に、受動滞在と元ビュー復帰での追加通信ゼロ・自動再開なしを検証
            snap_after_stop = counter.snapshot()
            log_after_stop = req_logger.http_count

            for ep in (
                "/api/v1/workspace/descriptor?assessment_id=default",
                "/api/v1/scan/findings",
                "/api/v1/scan/traffic",
                "/api/v1/context-chat/status",
            ):
                assert client.get(ep).status_code in (200, 404)

            # 元のビューへ戻っても自動再開しない
            r_back = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": dst,
                "to_view": src,
            })
            assert r_back.status_code == 200
            back_body = r_back.json()
            assert back_body["transitioned"] is True
            assert back_body["auto_resume"] is False
            assert back_body["side_effects"] == []
            assert server.scan_in_progress is False
            assert server.scan_request_event.is_set() is False

            total_delta, route_delta = counter.delta_since(snap_after_stop)
            assert counter.socket_attempts == 0
            assert total_delta == 0, f"{src}->{dst}->{src} emitted traffic after stop: {route_delta}"
            assert route_delta == {}
            assert req_logger.http_count == log_after_stop
        finally:
            server.scan_abort_event.set()
            worker_thread.join(timeout=2.0)

    # 2. 全 6 方向の非受動ビュー向け遷移: 通信中でもビュー移動だけで開始・再開・再送・権限変更しない
    worker_thread, worker_stopped = _start_live_scan_worker()
    try:
        for src, dst in ACTIVE_TARGET_TRANSITIONS:
            _set_view(server, src)
            before_profile = client.get("/api/v1/workspace/descriptor?assessment_id=default").json()["scope_state"]["current_profile"]
            r_move = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
            })
            assert r_move.status_code == 200, f"{src}->{dst} unexpected failure: {r_move.text}"
            body = r_move.json()
            assert body["transitioned"] is True
            assert body["effective_view"] == dst
            assert body["side_effects"] == []
            assert body["auto_resume"] is False
            assert body["scope_state"]["current_profile"] == before_profile
            assert server.scan_request_event.is_set() is False
    finally:
        server.scan_abort_event.set()
        assert worker_stopped.wait(timeout=3.0)
        worker_thread.join(timeout=2.0)

    # 3. 通信状態が不明のとき: 全 6 方向の受動ビュー切替が理由付きで保留される
    server._workspace_comm_probe = lambda: {
        "state": "unknown",
        "active_communication": "unknown",
        "pending_jobs": None,
        "running_job": None,
        "reason": "probe unavailable",
    }
    try:
        for src, dst in PASSIVE_TARGET_TRANSITIONS:
            _set_view(server, src)
            r_unk = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
                "request_stop": False,
            })
            assert r_unk.status_code == 409
            unk = r_unk.json()
            assert unk["status"] == "held"
            assert unk["reason_code"] == "stop_status_unknown"
            assert unk["reason"]
            assert unk["transitioned"] is False
            assert unk["scope_state"]["current_view"] == src
    finally:
        delattr(server, "_workspace_comm_probe")


def test_active_exploration_blocks_passive_transitions_until_stopped_and_never_auto_resumes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """探索（http_crawler）実行中の受動遷移保留→停止確認→切替→復帰時の自動再開なしを検証。"""
    server, _unused_client = _prepare_server(tmp_path, monkeypatch)
    gate = threading.Event()
    counter = _CountingTargetTransport(gate=gate)
    _install_outbound_http_counter(monkeypatch, counter)
    real_async_client = httpx.AsyncClient

    def _patched_async_client(*args, **kwargs):
        kwargs["transport"] = _AsyncGatedCountingTransport(counter, gate)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr("wscan.workspace_exploration.httpx.AsyncClient", _patched_async_client)

    with TestClient(server.app) as client:
        try:
            for src, dst in (("explore", "observe"), ("explore", "review"), ("inspect", "observe"), ("inspect", "review")):
                gate.clear()
                counter.first_hit.clear()

                # 確認トークンを取得して http_crawler 探索を開始
                r_ch = client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": "20261221_090000",
                    "methods": ["http_crawler"],
                    "budget": {"max_steps": 5, "max_requests": 10, "max_duration_seconds": 30, "max_concurrency": 1},
                })
                assert r_ch.status_code == 403
                token = r_ch.json()["confirmation_token"]

                r_start = client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": "20261221_090000",
                    "methods": ["http_crawler"],
                    "budget": {"max_steps": 5, "max_requests": 10, "max_duration_seconds": 30, "max_concurrency": 1},
                    "confirmation_token": token,
                })
                assert r_start.status_code == 200
                assert r_start.json()["started"] is True
                assert counter.first_hit.wait(timeout=3.0), "http_crawler did not reach gated target"

                _set_view(server, src)

                # 探索実行中は停止要求なしの受動遷移が 409 保留
                r_hold = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": src,
                    "to_view": dst,
                    "request_stop": False,
                })
                assert r_hold.status_code == 409
                assert r_hold.json()["status"] == "held"
                assert r_hold.json()["requires_stop"] is True
                assert r_hold.json()["scope_state"]["current_view"] == src

                # 停止付き遷移で探索を停止（ゲート解放してキャンセル完了を確実化）
                gate.set()
                r_stop_switch = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": src,
                    "to_view": dst,
                    "request_stop": True,
                })
                assert r_stop_switch.status_code == 200
                sw = r_stop_switch.json()
                assert sw["transitioned"] is True
                assert sw["effective_view"] == dst
                assert sw["communication_stopped"] is True
                assert sw["auto_resume"] is False

                snap_after = counter.snapshot()

                # 元ビューへ戻っても探索は自動再開しない
                r_back = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": dst,
                    "to_view": src,
                })
                assert r_back.status_code == 200
                assert r_back.json()["auto_resume"] is False

                st = client.get("/api/v1/workspace/exploration/status?assessment_id=default").json()
                http_method = next(m for m in st["methods"] if m["id"] == "http_crawler")
                assert http_method["state"] != "running"

                total_delta, route_delta = counter.delta_since(snap_after)
                assert counter.socket_attempts == 0
                assert total_delta == 0, f"exploration leaked requests after stop: {route_delta}"
                assert route_delta == {}
        finally:
            gate.set()


# ── AC 2: 往復（A->B->A）と再読込で選択・絞り込み・スクロール・下書きが復元される ──


def test_roundtrip_and_reload_restore_selection_filters_scroll_and_draft(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """全 4 ビューの往復（A->B->A）と再読込（新規クライアント）で選択・絞り込み・スクロール・下書きが復元される。"""
    server, client = _prepare_server(tmp_path, monkeypatch)

    saved_states = {
        "observe": {
            "route_hash": "#/traffic?scan=20261221_090000&entry=req_12",
            "selection": {"scan": "20261221_090000", "entry": "req_12"},
            "filters": {"method": "GET", "trafficSearch": "/api/items"},
            "scroll_top": 310,
            "draft": "観測下書きメモ",
        },
        "explore": {
            "route_hash": "#/crawl?mode=graph&scan=20261221_090000&node=n_07",
            "selection": {"scan": "20261221_090000", "node": "n_07", "mode": "graph"},
            "filters": {"crawlSearch": "/detail"},
            "scroll_top": 185,
            "draft": "探索下書きメモ",
        },
        "inspect": {
            "route_hash": "#/setup?scan=20261221_090000",
            "selection": {"scan": "20261221_090000"},
            "filters": {"checkType": "sqli"},
            "scroll_top": 420,
            "draft": "検査下書きメモ",
        },
        "review": {
            "route_hash": "#/findings?scan=20261221_090000&finding=f_02&search=sqli",
            "selection": {"scan": "20261221_090000", "finding": "f_02"},
            "filters": {"search": "sqli", "severity": "high", "findingsSearch": "sqli"},
            "scroll_top": 275,
            "draft": "レビュー下書きメモ",
        },
    }

    # 各ビューで A -> B -> A 往復を検証
    roundtrip_pairs = (
        ("observe", "explore"),
        ("explore", "inspect"),
        ("inspect", "review"),
        ("review", "observe"),
    )
    for view_a, view_b in roundtrip_pairs:
        _set_view(server, view_a)
        state_a = saved_states[view_a]
        # A -> B（A の状態を保存）
        r_ab = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": view_a,
            "to_view": view_b,
            "save_view_state": state_a,
        })
        assert r_ab.status_code == 200
        assert r_ab.json()["effective_view"] == view_b

        # B -> A（A の状態が restored_view_state に復元される）
        r_ba = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": view_b,
            "to_view": view_a,
            "save_view_state": saved_states[view_b],
        })
        assert r_ba.status_code == 200
        restored = r_ba.json()["restored_view_state"]
        assert restored == state_a

    # 再読込シミュレーション（新しいクライアントインスタンスが descriptor を再取得し、全保存状態を復元できる）
    fresh_client = TestClient(server.app)
    desc = fresh_client.get("/api/v1/workspace/descriptor?assessment_id=default").json()
    assert desc["scope_state"]["current_view"] == "review"
    assert desc["scope_state"]["shared_notes"] == saved_states["observe"]["draft"]
    for view_id, expected in saved_states.items():
        actual = desc["scope_state"]["views"][view_id]
        assert actual["selection"] == expected["selection"]
        assert actual["filters"] == expected["filters"]
        assert actual["scroll_top"] == expected["scroll_top"]
        assert actual["draft"] == expected["draft"]

    # Node 側の createScopedViewMemory でも A->B->A 往復復元を確認
    node_res = _node_json("""
const ws = require('./templates/ui/workspace-module.js');
const mem = ws.createScopedViewMemory();
mem.saveViewState('p1', 'default', 'review', {
  routeHash: '#/findings?scan=s1&finding=f2',
  selection: { scan: 's1', finding: 'f2' },
  filters: { findingsSearch: 'sqli', severity: 'high' },
  scrollTop: 260,
  draft: 'review draft roundtrip',
});
mem.setActiveMode('p1', 'default', 'explore', 'manual');
mem.saveViewState('p1', 'default', 'explore', {
  routeHash: '#/crawl?mode=graph&scan=s1',
  selection: { scan: 's1', node: 'n1' },
  filters: { crawlSearch: '/api' },
  scrollTop: 95,
  draft: 'review draft roundtrip',
});
mem.setActiveMode('p1', 'default', 'review', 'manual');
console.log(JSON.stringify({
  review: mem.getViewState('p1', 'default', 'review'),
  explore: mem.getViewState('p1', 'default', 'explore'),
  shared: mem.getSharedNotes('p1', 'default'),
}));
""")
    assert node_res["review"]["selection"] == {"scan": "s1", "finding": "f2"}
    assert node_res["review"]["filters"] == {"findingsSearch": "sqli", "severity": "high"}
    assert node_res["review"]["scrollTop"] == 260
    assert node_res["review"]["draft"] == "review draft roundtrip"
    assert node_res["explore"]["scrollTop"] == 95
    assert node_res["shared"] == "review draft roundtrip"


# ── AC 3: 停止の失敗・タイムアウトで切替が保留され状態が変わらない ──────────────


@pytest.mark.parametrize("passive_target", ["observe", "review"])
@pytest.mark.parametrize(
    "failure_mode",
    [
        "raise_error",
        "return_false",
        "sync_timeout",
        "async_timeout",
        "bare_sync_timeout",
        "bare_async_timeout",
        "hung_async_timeout",
    ],
)
def test_stop_hook_failure_and_timeout_hold_transition_and_preserve_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    passive_target: str,
    failure_mode: str,
):
    """停止フックの失敗・空メッセージ TimeoutError・ハングタイムアウト時に 409 保留となり、ビュー・支援方式・権限が変わらない。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    _set_view(server, "inspect", assistance="rule_based")
    server.scan_in_progress = True
    server.api_scan_status = "scanning"

    if failure_mode == "raise_error":
        def _hook():
            raise RuntimeError("worker stop hook failed Bearer STOP_SECRET_999")
    elif failure_mode == "return_false":
        def _hook():
            return {"ok": False, "error": "drain confirmation failed"}
    elif failure_mode == "sync_timeout":
        def _hook():
            raise TimeoutError("stop hook timed out")
    elif failure_mode == "async_timeout":
        async def _hook():
            raise TimeoutError("async stop hook timed out")
    elif failure_mode == "bare_sync_timeout":
        def _hook():
            raise TimeoutError()
    elif failure_mode == "bare_async_timeout":
        async def _hook():
            raise asyncio.TimeoutError()
    else:
        server._workspace_stop_timeout = 0.05

        async def _hook():
            await asyncio.sleep(5.0)

    server._workspace_stop_hook = _hook
    before = client.get("/api/v1/workspace/descriptor?assessment_id=default").json()["scope_state"]

    r_tr = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": passive_target,
        "from_assistance": "rule_based",
        "to_assistance": "manual",
        "request_stop": True,
    })
    assert r_tr.status_code == 409
    body = r_tr.json()
    assert body["status"] == "held"
    assert body["transitioned"] is False
    assert body["reason_code"] == "stop_failed"
    assert body["requires_stop"] is True
    assert body["reason"]
    assert "STOP_SECRET_999" not in body["reason"]
    assert body["effective_view"] == "inspect"
    assert body["effective_assistance"] == "rule_based"

    after = client.get("/api/v1/workspace/descriptor?assessment_id=default").json()["scope_state"]
    assert after["current_view"] == before["current_view"] == "inspect"
    assert after["current_assistance"] == before["current_assistance"] == "rule_based"
    assert after["current_profile"] == before["current_profile"]

    r_stop = client.post("/api/v1/workspace/stop")
    assert r_stop.status_code == 500
    stop_body = r_stop.json()
    assert stop_body["ok"] is False
    assert stop_body["stopped"] is False
    assert stop_body["status"] == "failed"
    assert stop_body["reason"]
    assert "STOP_SECRET_999" not in stop_body["reason"]


def test_bare_timeout_error_holds_even_when_comm_idle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """通信が直前に終了した状態でも停止フックが素の TimeoutError() を送出したら切替を保留する。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    _set_view(server, "inspect", assistance="manual")
    server.scan_in_progress = False
    server.api_scan_status = "idle"

    def _bare_timeout():
        raise TimeoutError()

    server._workspace_stop_hook = _bare_timeout

    for passive_target in ("observe", "review"):
        r_tr = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": passive_target,
            "request_stop": True,
        })
        assert r_tr.status_code == 409
        body = r_tr.json()
        assert body["status"] == "held"
        assert body["transitioned"] is False
        assert body["reason_code"] == "stop_failed"
        assert "タイムアウト" in body["reason"]
        assert body["scope_state"]["current_view"] == "inspect"

    r_stop = client.post("/api/v1/workspace/stop")
    assert r_stop.status_code == 500
    stop_body = r_stop.json()
    assert stop_body["ok"] is False
    assert stop_body["stopped"] is False
    assert "タイムアウト" in stop_body["reason"]


def test_stop_failure_redacts_secrets_api_keys_and_local_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """停止フック失敗メッセージから token=/api_key=/sk-ant- やローカル絶対パスが個別に除去される。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    _set_view(server, "inspect", assistance="manual")
    server.scan_in_progress = True
    server.api_scan_status = "scanning"

    unix_abs_path = "/".join(["", "Users", "example", "project", "worker.py"])
    win_abs_path = "\\".join(["C:", "Users", "example", "app.py"])
    cases = [
        ("stop failed token=tok_secret_12345", "tok_secret_12345"),
        ("stop failed api_key=key_secret_67890", "key_secret_67890"),
        ("stop failed sk-ant-api03-RAWKEY987654321", "sk-ant-api03-RAWKEY987654321"),
        ("stop failed Bearer BEARER_RAW_777", "BEARER_RAW_777"),
        ("stop failed https://alice:pw999@target.local/x", "alice:pw999"),
        (f"stop failed at {unix_abs_path}", unix_abs_path),
        (f"stop failed at {win_abs_path}", win_abs_path),
    ]

    for msg, secret_fragment in cases:
        def _leaky_hook(m: str = msg):
            raise RuntimeError(m)

        server._workspace_stop_hook = _leaky_hook

        r_tr = client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": "inspect",
            "to_view": "observe",
            "request_stop": True,
        })
        assert r_tr.status_code == 409
        tr_reason = r_tr.json()["reason"]
        assert tr_reason
        assert secret_fragment not in tr_reason, f"Leaked {secret_fragment!r} in transition reason: {tr_reason!r}"

        r_stop = client.post("/api/v1/workspace/stop")
        assert r_stop.status_code == 500
        stop_reason = r_stop.json()["reason"]
        assert stop_reason
        assert secret_fragment not in stop_reason, f"Leaked {secret_fragment!r} in stop reason: {stop_reason!r}"


def test_manual_crawl_stop_timeout_holds_transition_and_preserves_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """実 manual_crawl_session.stop() がタイムアウトしたときも切替保留＋元状態維持。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    _set_view(server, "explore")

    class _HangingManualSession:
        def status(self):
            return {"running": True}

        async def stop(self):
            raise TimeoutError("manual crawl stop timed out")

    server.manual_crawl_session = _HangingManualSession()
    r = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "explore",
        "to_view": "observe",
        "request_stop": True,
    })
    assert r.status_code == 409
    body = r.json()
    assert body["status"] == "held"
    assert body["reason_code"] == "stop_failed"
    assert body["transitioned"] is False
    assert body["scope_state"]["current_view"] == "explore"


# ── AC 4: 権限変更の拒否（トークンなし・再利用・別 Assessment・範囲外）とサーバー再検証 ──


def test_permission_denial_matrix_and_server_side_revalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """トークンなし・再利用・別 Assessment・別パラメータ・範囲外・発行後スコープ剥奪のすべてを拒否し元状態を保つ。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    _seed_scan_record(
        tmp_path,
        "20261221_090100",
        target="http://127.0.0.1:18081",
        mode="normal",
        assessment_id="assess_beta",
    )
    _set_view(server, "observe", assessment_id="default")
    _set_view(server, "observe", assessment_id="assess_beta")

    # 1. トークンなし（クライアント自己申告 boolean/URL 偽装を含む） -> 403 + 確認トークン発行、元状態維持
    r_no_tok = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "user_confirmed_permission": True,
        "scope_target_url": "http://127.0.0.1:18080",
    })
    assert r_no_tok.status_code == 403
    no_tok = r_no_tok.json()
    assert no_tok["transitioned"] is False
    assert no_tok["requires_confirmation"] is True
    assert no_tok["scope_state"]["current_view"] == "observe"
    assert no_tok["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value
    token_default = no_tok["confirmation_token"]
    assert isinstance(token_default, str) and len(token_default) >= 16

    # 2. 別 Assessment（default のトークンを assess_beta へ流用） -> 403、元状態維持
    r_cross_aid = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_beta",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": token_default,
    })
    assert r_cross_aid.status_code == 403
    assert r_cross_aid.json()["transitioned"] is False
    assert r_cross_aid.json()["scope_state"]["current_view"] == "observe"
    assert r_cross_aid.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value

    # 3. パラメータ改ざん（to_view を explore に変えて流用） -> 403、元状態維持
    r_tamper = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "explore",
        "requested_profile_change": "normal",
        "confirmation_token": token_default,
    })
    assert r_tamper.status_code == 403
    assert r_tamper.json()["scope_state"]["current_view"] == "observe"
    assert r_tamper.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value

    # 4. 正当トークンで 1 回目は成功 -> 降格後に同一トークンを再利用すると 403 拒否
    r_ok = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": token_default,
    })
    assert r_ok.status_code == 200
    assert r_ok.json()["scope_state"]["current_profile"] == ExecutionProfile.NORMAL.value

    # advisor へ降格して戻す
    r_down = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "inspect",
        "to_view": "observe",
        "requested_profile_change": "advisor",
    })
    assert r_down.status_code == 200
    assert r_down.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value

    # 消費済みトークンの再利用 -> 403、元状態維持
    r_reuse = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": token_default,
    })
    assert r_reuse.status_code == 403
    assert r_reuse.json()["transitioned"] is False
    assert r_reuse.json()["scope_state"]["current_view"] == "observe"
    assert r_reuse.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value

    # 5. 範囲外（サーバー側にスコープ未設定の Assessment） -> 403 unconfigured_scope、確認トークンすら発行せず元状態維持
    r_oos = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_unscoped",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "scope_target_url": "http://127.0.0.1:19999",
    })
    assert r_oos.status_code == 403
    oos = r_oos.json()
    assert oos["reason_code"] == DenialReason.UNCONFIGURED_SCOPE.value
    assert "confirmation_token" not in oos
    assert oos["scope_state"]["current_view"] == "observe"
    assert oos["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value

    # 6. サーバー側再検証: トークン発行後にサーバーのホスト拒否ルールが厳格化された場合、確定時に再検証で拒否
    r_ch2 = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_beta",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
    })
    assert r_ch2.status_code == 403
    token_beta = r_ch2.json()["confirmation_token"]

    # 発行後にサーバー側で 127.0.0.1 を拒否ホストへ追加（スコープ剥奪）
    server.denied_target_hosts = ["127.0.0.1"]
    r_revoked = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_beta",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": token_beta,
    })
    assert r_revoked.status_code == 403
    rev = r_revoked.json()
    assert rev["transitioned"] is False
    assert rev["reason_code"] == DenialReason.UNCONFIGURED_SCOPE.value
    assert rev["scope_state"]["current_view"] == "observe"
    assert rev["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value


# ── AC 5: 別 Assessment と別認証主体の隔離（遷移・往復後に選択・機密・許可を持ち越さない） ──


def test_cross_assessment_and_cross_principal_isolation_across_roundtrips(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """別 Assessment・別 Principal で遷移と往復を行っても選択・機密・下書き・許可・トークンが持ち越されない。"""
    server, client = _prepare_server(tmp_path, monkeypatch, auth_token="op-token-alpha-001")
    _seed_scan_record(
        tmp_path,
        "20261221_090200",
        target="http://127.0.0.1:18082",
        mode="normal",
        assessment_id="assess_alpha",
    )
    _seed_scan_record(
        tmp_path,
        "20261221_090300",
        target="http://127.0.0.1:18083",
        mode="normal",
        assessment_id="assess_beta",
    )

    # Principal A / assess_alpha: 権限昇格 + 選択/フィルタ/スクロール/下書き（機密含む）保存 + 往復
    r_ch = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
    })
    assert r_ch.status_code == 403
    tok_a = r_ch.json()["confirmation_token"]

    r_grant = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "normal",
        "confirmation_token": tok_a,
        "save_view_state": {
            "route_hash": "#/findings?scan=20261221_090200&finding=f_alpha",
            "selection": {"scan": "20261221_090200", "finding": "f_alpha", "password": "ALPHA_RAW_PASSWORD"},
            "filters": {"severity": "critical"},
            "scroll_top": 333,
            "draft": "alpha note Bearer ALPHA_SECRET_BEARER_999",
        },
    })
    assert r_grant.status_code == 200
    assert r_grant.json()["scope_state"]["current_profile"] == "normal"

    # assess_alpha 内で往復（inspect -> review -> inspect）
    assert client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "inspect",
        "to_view": "review",
    }).status_code == 200
    assert client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "review",
        "to_view": "inspect",
    }).status_code == 200

    # 別 Assessment（assess_beta）へ移って往復: alpha の選択・機密・下書き・権限は一切持ち越されない
    desc_beta = client.get("/api/v1/workspace/descriptor?assessment_id=assess_beta").json()
    beta_json = json.dumps(desc_beta, ensure_ascii=False)
    assert desc_beta["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value
    assert desc_beta["scope_state"]["permission_grants"] == []
    assert desc_beta["scope_state"]["views"] == {}
    assert desc_beta["scope_state"]["shared_notes"] == ""
    assert "f_alpha" not in beta_json
    assert "ALPHA_RAW_PASSWORD" not in beta_json
    assert "ALPHA_SECRET_BEARER_999" not in beta_json

    assert client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_beta",
        "from_view": "observe",
        "to_view": "review",
    }).status_code == 200
    r_beta_back = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_beta",
        "from_view": "review",
        "to_view": "observe",
    })
    assert r_beta_back.status_code == 200
    assert r_beta_back.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value
    assert r_beta_back.json()["scope_state"]["shared_notes"] == ""

    # Principal A 用に未消費トークンを発行してから Principal B へ切替
    r_ch_p1 = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "inspect",
        "to_view": "inspect",
        "requested_profile_change": "agent",
    })
    assert r_ch_p1.status_code == 403
    tok_p1 = r_ch_p1.json()["confirmation_token"]

    # Principal B へ切替（別認証主体）
    server.auth_token = "op-token-beta-002"
    server._session_value = _session_value("op-token-beta-002")
    client_b = TestClient(server.app)
    # 旧 Principal A の Cookie は拒否される
    client_b.cookies.set(SESSION_COOKIE, _session_value("op-token-alpha-001"))
    assert client_b.get("/api/v1/workspace/descriptor?assessment_id=assess_alpha").status_code == 401

    # Principal B のセッションで assess_alpha を開く: Principal A の選択・機密・許可・トークンは隔離される
    client_b.cookies.set(SESSION_COOKIE, _session_value("op-token-beta-002"))
    desc_p2 = client_b.get("/api/v1/workspace/descriptor?assessment_id=assess_alpha").json()
    p2_json = json.dumps(desc_p2, ensure_ascii=False)
    assert desc_p2["principal_id"] == principal_digest("op-token-beta-002")
    assert desc_p2["principal_id"] != principal_digest("op-token-alpha-001")
    assert desc_p2["scope_state"]["current_view"] == "observe"
    assert desc_p2["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value
    assert desc_p2["scope_state"]["permission_grants"] == []
    assert desc_p2["scope_state"]["views"] == {}
    assert desc_p2["scope_state"]["shared_notes"] == ""
    assert "f_alpha" not in p2_json
    assert "ALPHA_RAW_PASSWORD" not in p2_json
    assert "ALPHA_SECRET_BEARER_999" not in p2_json

    # Principal A が発行したトークンを Principal B が使っても拒否
    r_cross_principal = client_b.post("/api/v1/workspace/transition", json={
        "assessment_id": "assess_alpha",
        "from_view": "observe",
        "to_view": "inspect",
        "requested_profile_change": "agent",
        "confirmation_token": tok_p1,
    })
    assert r_cross_principal.status_code == 403
    assert r_cross_principal.json()["scope_state"]["current_profile"] == ExecutionProfile.ADVISOR.value


# ── AC 6: LLM 無効でも基本操作と全遷移が可能、コパイロットは読取専用のまま ──


def test_llm_disabled_all_12_transitions_basic_ops_and_readonly_copilot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """LLM 無効（provider=none）でも全 12 遷移と基本操作ができ、コパイロットは読取専用かつゼロ通信を維持。"""
    server, client = _prepare_server(tmp_path, monkeypatch, llm_provider="none")
    counter = _CountingTargetTransport()
    _install_outbound_http_counter(monkeypatch, counter)

    desc = client.get("/api/v1/workspace/descriptor?assessment_id=default").json()
    assert desc["llm_governance"]["llm_enabled"] is False
    assert desc["copilot"] == COPILOT_CONTRACT
    assert desc["copilot"]["read_only"] is True
    assert desc["copilot"]["zero_target_tx"] is True
    assert desc["copilot"]["tool_execution"] is False
    assert desc["copilot"]["basic_ops_without_llm"] is True

    # manual / rule_based の両方で全 12 遷移が成功する
    for assist in ("manual", "rule_based"):
        for src, dst in ALL_12_TRANSITIONS:
            _set_view(server, src, assistance=assist)
            r = client.post("/api/v1/workspace/transition", json={
                "assessment_id": "default",
                "from_view": src,
                "to_view": dst,
                "from_assistance": assist,
                "to_assistance": assist,
            })
            assert r.status_code == 200, f"LLM-off {assist} {src}->{dst} failed: {r.text}"
            assert r.json()["effective_view"] == dst
            assert r.json()["effective_assistance"] == assist

    # ai_assisted は理由付きで拒否され状態が変わらない
    _set_view(server, "review", assistance="manual")
    r_ai = client.post("/api/v1/workspace/transition", json={
        "assessment_id": "default",
        "from_view": "review",
        "to_view": "review",
        "from_assistance": "manual",
        "to_assistance": "ai_assisted",
    })
    assert r_ai.status_code == 403
    assert r_ai.json()["reason_code"] == "llm_disabled"
    assert r_ai.json()["scope_state"]["current_assistance"] == "manual"

    # 基本操作（view-state, migration-preview, stop, notifications, context-chat）が LLM 無効でも動作
    assert client.post("/api/v1/workspace/view-state", json={
        "assessment_id": "default",
        "view_id": "review",
        "state": {"scroll_top": 50, "draft": "llm-off draft"},
    }).status_code == 200
    assert client.post("/api/v1/workspace/migration-preview", json={
        "assessment_id": "default",
        "source_id": "scan:20261221_090000",
    }).status_code == 200
    assert client.post("/api/v1/workspace/stop").status_code == 200
    notif = client.get("/api/v1/workspace/notifications?assessment_id=default").json()
    assert notif["read_only"] is True
    assert notif["triggers_network"] is False

    chat_st = client.get("/api/v1/context-chat/status").json()
    assert chat_st["advisor"]["profile"] == ExecutionProfile.ADVISOR.value
    assert chat_st["advisor"]["read_only"] is True
    assert chat_st["advisor"]["target_network_allowed"] is False
    assert chat_st["advisor"]["tool_execution_allowed"] is False

    conv_resp = client.post("/api/v1/context-chat/conversations", json={
        "assessment_id": "default",
        "scan_id": "20261221_090000",
        "title": "LLM 無効時読取確認",
    })
    assert conv_resp.status_code in (200, 201)
    conv_body = conv_resp.json()
    conv_id = (conv_body.get("conversation") or conv_body).get("id")
    assert conv_id
    msg_resp = client.post(f"/api/v1/context-chat/conversations/{conv_id}/messages", json={
        "assessment_id": "default",
        "scan_id": "20261221_090000",
        "question": "観測済みの根拠を要約してください",
    })
    assert msg_resp.status_code == 200
    msg_body = msg_resp.json()
    if "advisor" in msg_body:
        assert msg_body["advisor"]["read_only"] is True
        assert msg_body["advisor"]["target_network_allowed"] is False
    assert counter.socket_attempts == 0
    assert counter.snapshot() == (0, {})


# ── AC 7: 旧 Normal/Agent/Hybrid 設定・履歴の非破壊互換と未対応値の非実行 ────────


def test_legacy_normal_agent_hybrid_non_destructive_and_unsupported_not_executed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """旧 Normal/Agent/Hybrid 設定と履歴が全 12 遷移と移行適用・ロールバックで上書きされず、未対応値は実行されない。"""
    server, client = _prepare_server(tmp_path, monkeypatch)
    legacy_files: list[tuple[Path, str]] = []

    for idx, legacy_mode in enumerate(("normal", "agent", "hybrid")):
        sid = f"20261221_080{idx}00"
        cfg_p, ev_p = _seed_scan_record(
            tmp_path,
            sid,
            target=f"http://127.0.0.1:1810{idx}",
            mode=legacy_mode,
            assessment_id="default",
            extra_config={
                "auth_pass": f"LEGACY_SECRET_{legacy_mode.upper()}",
                "toggles": {"use_planner": True},
            },
        )
        legacy_files.append((cfg_p, cfg_p.read_text(encoding="utf-8")))
        legacy_files.append((ev_p, ev_p.read_text(encoding="utf-8")))

    # 未対応モードを持つ保存データ
    bad_cfg_p, bad_ev_p = _seed_scan_record(
        tmp_path,
        "20261221_089900",
        target="http://127.0.0.1:18199",
        mode="legacy_5mode_unsupported",
        assessment_id="default",
    )
    legacy_files.append((bad_cfg_p, bad_cfg_p.read_text(encoding="utf-8")))
    legacy_files.append((bad_ev_p, bad_ev_p.read_text(encoding="utf-8")))

    default_cfg_before = copy.deepcopy(server.default_scan_cfg)

    # 1. 全 12 遷移を実行しても旧設定・履歴は一切書き換わらない
    for src, dst in ALL_12_TRANSITIONS:
        _set_view(server, src)
        assert client.post("/api/v1/workspace/transition", json={
            "assessment_id": "default",
            "from_view": src,
            "to_view": dst,
        }).status_code == 200

    # 2. Normal / Agent / Hybrid それぞれで migration-preview -> apply -> rollback を実行
    for idx, legacy_mode in enumerate(("normal", "agent", "hybrid")):
        sid = f"scan:20261221_080{idx}00"
        r_prev = client.post("/api/v1/workspace/migration-preview", json={
            "assessment_id": "default",
            "source_id": sid,
        })
        assert r_prev.status_code == 200
        prev = r_prev.json()
        assert prev["executable"] is True
        assert prev["overwrites_legacy"] is False
        assert prev["legacy_mode"] == legacy_mode
        assert prev["provenance_preserved"] is True
        assert f"LEGACY_SECRET_{legacy_mode.upper()}" not in json.dumps(prev)

        r_apply = client.post("/api/v1/workspace/migration-apply", json={
            "assessment_id": "default",
            "source_id": sid,
        })
        assert r_apply.status_code == 200
        assert r_apply.json()["overwrites_legacy"] is False

        r_rb = client.post("/api/v1/workspace/migration-rollback", json={"assessment_id": "default"})
        assert r_rb.status_code == 200
        assert r_rb.json()["rolled_back"] is True

    # 3. 未対応の値は実行されず、元の状態が保たれる
    _set_view(server, "observe", assistance="manual")
    r_bad_apply = client.post("/api/v1/workspace/migration-apply", json={
        "assessment_id": "default",
        "source_id": "scan:20261221_089900",
    })
    assert r_bad_apply.status_code == 422
    assert r_bad_apply.json()["executable"] is False
    assert r_bad_apply.json()["requires_reselection"] is True

    for bad_payload in (
        {"assessment_id": "default", "from_view": "observe", "to_view": "legacy_5mode"},
        {"assessment_id": "default", "from_view": "observe", "to_view": "explore", "to_assistance": "hybrid"},
        {"assessment_id": "default", "from_view": "observe", "to_view": "inspect", "requested_profile_change": "root_unrestricted"},
    ):
        r_bad = client.post("/api/v1/workspace/transition", json=bad_payload)
        assert r_bad.status_code == 403
        assert r_bad.json()["transitioned"] is False
        assert r_bad.json()["scope_state"]["current_view"] == "observe"
        assert r_bad.json()["scope_state"]["current_assistance"] == "manual"

    # 4. 元のファイル・サーバー既定設定が 1 バイトも上書きされていない
    assert server.default_scan_cfg == default_cfg_before
    for file_path, original_text in legacy_files:
        assert file_path.read_text(encoding="utf-8") == original_text


# ── 代表的な実ブラウザ経路（CI 必須・高速・headless・ループバック限定） ────────


def test_representative_browser_transition_roundtrip_permission_llm_off_and_isolation():
    """代表的な実ブラウザ経路: 4 ビュー遷移・往復復元・権限拒否・LLM 無効コパイロット・Assessment 隔離。"""
    require_browser()
    with UIHarness() as harness:
        harness.seed_representative_scans()
        # スクロール・絞り込み・選択復元用の合成スキャンを 2 Assessment 分配置
        findings_a = [
            {
                "id": f"f_mat_{i:02d}",
                "url": f"http://alpha.internal.local/item/{i}",
                "field_name": f"param_{i}",
                "check_type": "xss" if i % 2 == 0 else "sqli",
                "severity": "high",
                "evidence": f"ALPHA_MATRIX_EVIDENCE_{i:02d}",
                "verified": True,
                "verification_state": "reproduced",
                "provenance": "scanner",
            }
            for i in range(24)
        ]
        _seed_scan_record(
            harness.output_dir,
            "20261221_091000",
            target="http://alpha.internal.local",
            mode="normal",
            assessment_id="default",
            findings=findings_a,
        )
        _seed_scan_record(
            harness.output_dir,
            "20261221_092000",
            target="http://beta.internal.local",
            mode="hybrid",
            assessment_id="assessment_isolated_b",
            findings=[],
        )

        base = harness.server_url
        page = harness.new_page(**STANDARD_VIEWPORTS[1440])
        non_loopback_blocked: list[str] = []

        def _loopback_only(route):
            url = route.request.url
            if url.startswith(base + "/") or url == base:
                route.continue_()
            else:
                non_loopback_blocked.append(f"{route.request.method} {url}")
                route.abort()

        page.context.route("**/*", _loopback_only)
        try:
            page.goto(f"{base}/app#/findings?scan=20261221_091000", wait_until="domcontentloaded")
            page.wait_for_selector("#workspaceHeaderBar", state="visible")
            page.wait_for_selector("#findingsSearchInput", state="visible")

            # 4 ビューすべてを ID で遷移（observe -> review -> explore -> inspect -> review）
            for tab_id in ("#wsTabReview", "#wsTabExplore", "#wsTabInspect", "#wsTabReview"):
                page.locator(tab_id).click()
                page.wait_for_function(
                    "(sel) => document.querySelector(sel)?.getAttribute('aria-selected') === 'true'",
                    arg=tab_id,
                )

            # 往復（review -> explore -> review）で選択・絞り込み・スクロール位置・下書きを復元
            page.wait_for_selector("#findingsSearchInput", state="visible")
            page.locator("#findingsSearchInput").fill("item/1")
            page.wait_for_function(
                "() => { const n = document.querySelectorAll('#findingsSurface .findings-list-card').length; return n > 0 && n < 24; }"
            )
            page.locator("#findingsSurface .findings-list-card").first.click()
            page.wait_for_function("() => location.hash.includes('finding=f_mat_')")
            selected_hash = page.evaluate("() => location.hash")
            page.evaluate("() => { const p = document.querySelector('#findingsSurface .findings-list-pane'); if (p) p.scrollTop = 100; }")
            page.locator("#wsDraftToggleBtn").click()
            page.locator("#wsDraftInput").fill("代表経路レビュー下書き")
            page.locator("#wsDraftInput").blur()

            page.locator("#wsTabExplore").click()
            page.wait_for_function("() => document.querySelector('#wsTabExplore')?.getAttribute('aria-selected') === 'true'")
            page.wait_for_selector("#crawlSurface", state="visible")

            page.locator("#wsTabReview").click()
            page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
            page.wait_for_selector("#findingsSearchInput", state="visible")
            page.wait_for_function(
                "() => document.querySelector('#findingsSearchInput')?.value === 'item/1'"
            )
            page.wait_for_function(
                "() => (document.querySelector('#findingsSurface .findings-list-pane')?.scrollTop || 0) === 100"
            )
            assert page.evaluate("() => location.hash") == selected_hash
            assert page.locator("#wsDraftInput").input_value() == "代表経路レビュー下書き"
            desc_rt = page.request.get(f"{base}/api/v1/workspace/descriptor?assessment_id=default").json()
            assert desc_rt["scope_state"]["views"]["review"]["scroll_top"] == 100
            assert desc_rt["scope_state"]["views"]["review"]["filters"]["findingsSearch"] == "item/1"
            assert desc_rt["scope_state"]["views"]["review"]["selection"]["finding"].startswith("f_mat_")
            assert desc_rt["scope_state"]["views"]["review"]["draft"] == "代表経路レビュー下書き"

            # 再読込（リロード後）でも現在の作業ビュー・選択・絞り込み・DOM スクロール位置・下書きが復元される
            page.reload(wait_until="domcontentloaded")
            page.wait_for_selector("#workspaceHeaderBar", state="visible")
            page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
            page.wait_for_selector("#findingsSearchInput", state="visible")
            page.wait_for_function("() => document.querySelector('#findingsSearchInput')?.value === 'item/1'")
            page.wait_for_function("() => document.querySelector('#wsDraftInput')?.value === '代表経路レビュー下書き'")
            page.wait_for_function(
                "() => (document.querySelector('#findingsSurface .findings-list-pane')?.scrollTop || 0) === 100"
            )
            assert page.evaluate("() => location.hash") == selected_hash

            # 権限昇格の拒否で元のレビュー状態を保つ
            page.evaluate(
                "() => window.VulixWorkspace.requestTransition({ toView: 'inspect', toAssistance: 'manual', requestedProfileChange: 'normal' })"
            )
            page.locator("#wsDialog").wait_for(state="visible")
            page.locator("#wsRejectPermissionBtn").click()
            page.locator("#wsDialog").wait_for(state="hidden")
            assert page.locator("#wsTabReview").get_attribute("aria-selected") == "true"

            # コパイロット読取専用パネルの開閉（Escape で閉じる）
            page.locator("#contextChatToggleBtn").click()
            page.locator("#contextChatPanel").wait_for(state="visible")
            assert "読取専用" in (page.locator("#contextChatPanel").text_content() or "")
            page.keyboard.press("Escape")
            page.locator("#contextChatPanel").wait_for(state="hidden")

            # Assessment 切替で前 Assessment の選択・下書き・証跡が残らない
            page.wait_for_function("() => document.querySelectorAll('#wsAssessmentSelect option').length >= 2")
            page.locator("#wsAssessmentSelect").select_option("assessment_isolated_b")
            page.wait_for_function("() => location.hash.includes('20261221_092000')")
            body_text = page.locator("body").inner_text()
            assert "ALPHA_MATRIX_EVIDENCE_" not in body_text
            assert "代表経路レビュー下書き" not in body_text
            assert page.locator("#wsDraftInput").input_value() == ""

            assert non_loopback_blocked == [], f"Unexpected external requests: {non_loopback_blocked}"
            unexpected = [err for err in harness.get_errors(page) if "status of 403" not in err]
            assert not unexpected, f"Unexpected page errors: {unexpected}"
        finally:
            page.close()


@pytest.mark.parametrize("secret", ["AKIA" + "A1B2" * 4, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"] + ["/" + root + "/private-file" for root in ("Volumes", "mnt", "srv", "workspace", "run")])
def test_stop_reason_hardening(secret):
    from wscan.workspace_api import _redact_stop_reason
    assert secret not in _redact_stop_reason("stop failed: " + secret)
    assert _redact_stop_reason("Worker could not stop normally") == "Worker could not stop normally"


@pytest.mark.parametrize("path", [
    "/usr/lib/x", "/Library/cache/file", "/System/lib/file", "/Applications/app/file",
    "/proc/1/environ", "/dev/disk/device", "/app/config/file", "/data/cache/file",
    "~/private-file", r"\\host\share\private-file",
])
def test_stop_reason_arbitrary_paths(path):
    from wscan.workspace_api import _redact_stop_reason
    assert _redact_stop_reason("stop failed: " + path) == "stop failed: <redacted-path>"


@pytest.mark.parametrize("secret", [
    "ASIA" + "A1B2" * 4,
    "-----BEGIN RSA PRIVATE KEY-----\nfixture-private-material\n-----END RSA PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----\nfixture-private-material",
])
def test_stop_reason_additional_credentials(secret):
    from wscan.workspace_api import _redact_stop_reason
    result = _redact_stop_reason("stop failed: " + secret)
    assert "fixture-private-material" not in result
    assert secret not in result


@pytest.mark.parametrize("text", [
    "the scan stopped at /step 3", "see https://example.test/usr/lib/docs", "and/or",
    "see ws://example.test/usr/lib/docs",
    "see wss://example.test/usr/lib/docs",
])
def test_stop_reason_path_safe_twins(text):
    from wscan.workspace_api import _redact_stop_reason
    assert _redact_stop_reason(text) == text


@pytest.mark.parametrize("raises", [False, True])
@pytest.mark.parametrize("sensitive", [False, True])
def test_stop_hook_reason_privacy_and_length(tmp_path, monkeypatch, raises, sensitive):
    server, client = _prepare_server(tmp_path, monkeypatch)
    _set_view(server, "inspect", assistance="manual")
    server.scan_in_progress = True
    secret = "AKIA" + "A1B2" * 4
    message = secret + " " + "failure " * 100 if sensitive else "Worker could not stop normally"
    def hook():
        if raises:
            raise RuntimeError(message)
        return {"ok": False, "error": message}
    server._workspace_stop_hook = hook
    responses = [client.post("/api/v1/workspace/transition", json={"assessment_id": "default", "from_view": "inspect", "to_view": "observe", "request_stop": True}), client.post("/api/v1/workspace/stop")]
    for response, status in zip(responses, (409, 500)):
        assert response.status_code == status
        reason = response.json()["reason"]
        assert reason and len(reason) <= 300
        assert secret not in reason
        if not sensitive:
            assert reason.endswith(message)


def test_socket_counter_blocks_external_and_preserves_loopback(monkeypatch):
    counter = _CountingTargetTransport()
    with monkeypatch.context() as scope:
        _install_outbound_http_counter(scope, counter)
        sys.audit("socket.connect", None, ("127.0.0.1", 80))
        sys.audit("socket.connect", None, "local-socket")
        assert counter.socket_attempts == 0
        with pytest.raises(ConnectionRefusedError):
            sys.audit("socket.connect", None, ("192.0.2.1", 80))
        assert counter.socket_attempts == 1
    sys.audit("socket.connect", None, ("192.0.2.1", 80))
    assert counter.socket_attempts == 1


@pytest.mark.parametrize("url", ["file:///Users/alice/proj/x", "file://host/share/x", "custom://host/share/x"])
def test_stop_reason_non_network_url_paths_are_redacted(url):
    from wscan.workspace_api import _redact_stop_reason
    result = _redact_stop_reason(url)
    assert "<redacted-path>" in result
    assert "/proj/x" not in result and "/share/x" not in result
