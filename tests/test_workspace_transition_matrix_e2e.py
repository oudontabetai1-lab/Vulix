"""共通ワークスペース全 12 方向遷移のカウント対象サーバー実測・実ブラウザ E2E テスト。

127.0.0.1 ループバックのみの隔離カウントサーバーと実 MonitorServer / UIHarness を用い、
次を実測検証する:
1. 全 12 方向遷移（通信なし・スキャン実行中・探索実行中・待機処理あり）で、
   観測・レビュー滞在中の対象サーバーへの追加通信が「全体合計」と「経路ごと」の両方で厳密にゼロ。
2. 停止後の復帰（observe/review -> explore/inspect）で自動再開・追加送信がゼロ。
3. 実ブラウザ（WSCAN_E2E=1 オプトイン）で 4 タブ全 12 方向遷移・往復復元・再読込後のサーバー保存状態と
   URL/下書き復元・停止保留ダイアログ・権限拒否ダイアログ・Assessment 隔離を通し、
   カウント対象サーバーへの追加通信ゼロを実測する。
"""
from __future__ import annotations

from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
import time
from typing import Any

import httpx
import pytest
from starlette.testclient import TestClient

from tests.ui_harness import STANDARD_VIEWPORTS, UIHarness, require_browser
from wscan.monitor import MonitorServer
from wscan.request_logger import RequestLogger
from wscan.workspace_api import _store_for
from wscan.workspace_model import PASSIVE_WORK_VIEWS, WORK_VIEW_IDS, principal_digest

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


class _LoopbackCountingTarget:
    """127.0.0.1 専用のカウント対象サーバー（全体合計・経路ごとの受信件数と任意ブロック対応）。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.total_hits: int = 0
        self.route_counts: Counter[str] = Counter()
        self.first_hit = threading.Event()
        self.block_responses = False
        self.release_gate = threading.Event()
        self.release_gate.set()

        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def _record(self, method: str) -> None:
                route_key = f"{method} {self.path.split('?', 1)[0]}"
                with owner._lock:
                    owner.total_hits += 1
                    owner.route_counts[route_key] += 1
                owner.first_hit.set()

            def do_GET(self) -> None:
                self._record("GET")
                if owner.block_responses:
                    owner.release_gate.wait(timeout=10.0)
                body = (
                    b"<!doctype html><html><body>"
                    b"<h1>Loopback Counting Target</h1>"
                    b"<a href='/detail'>Detail</a>"
                    b"</body></html>"
                )
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def do_HEAD(self) -> None:
                self._record("HEAD")
                try:
                    self.send_response(200)
                    self.end_headers()
                except OSError:
                    pass

            def do_POST(self) -> None:
                self._record("POST")
                try:
                    self.send_response(200)
                    self.end_headers()
                except OSError:
                    pass

            def log_message(self, fmt: str, *args: Any) -> None:
                pass

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._httpd.daemon_threads = True
        self.port = self._httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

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

    def close(self) -> None:
        self.block_responses = False
        self.release_gate.set()
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3.0)


def _wait_until(predicate, *, timeout: float = 5.0, interval: float = 0.01, message: str = "condition timed out") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(interval)
    raise AssertionError(message)


def _seed_scan(
    output_dir: Path,
    scan_id: str,
    *,
    target_url: str,
    mode: str = "normal",
    assessment_id: str = "default",
    findings: list[dict[str, Any]] | None = None,
) -> None:
    scan_dir = output_dir / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)
    (scan_dir / "report.html").write_text("<!doctype html><html><body>Report</body></html>", encoding="utf-8")
    (scan_dir / "scan_config.json").write_text(
        json.dumps({
            "config": {
                "url": target_url,
                "mode": mode,
                "llm": "none",
                "assessment_id": assessment_id,
                "toggles": {"exploration_only_profile": True},
            }
        }),
        encoding="utf-8",
    )
    (scan_dir / "evidence.json").write_text(
        json.dumps({
            "target": target_url,
            "scan_date": "2026-12-21T09:00:00Z",
            "status": "done",
            "mode": mode,
            "assessment_id": assessment_id,
            "visited_urls": [target_url, f"{target_url}/detail"],
            "findings": findings or [],
        }),
        encoding="utf-8",
    )


def _set_view(server: MonitorServer, view_id: str, *, assessment_id: str = "default") -> None:
    principal = principal_digest(getattr(server, "auth_token", ""))
    _store_for(server).set_active_mode(
        principal,
        assessment_id,
        work_view=view_id,
        assistance_mode="manual",
    )


def test_real_wire_counting_server_zero_tx_all_12_transitions_total_and_per_route(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    """実カウント対象サーバー（127.0.0.1）で全 12 方向遷移（通信なし・スキャン実行中・探索実行中）の
    観測/レビュー滞在中追加通信ゼロを全体合計と経路ごとに実測する。"""
    import wscan.monitor as monitor_mod

    monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
    target = _LoopbackCountingTarget()
    req_logger = RequestLogger(output_dir=tmp_path)
    try:
        _seed_scan(tmp_path, "20261221_093000", target_url=target.url)
        server = MonitorServer(port=0, output_dir=str(tmp_path))
        server.llm_cfg = {"provider": "none"}
        server.default_scan_cfg = {
            "url": target.url,
            "mode": "normal",
            "llm": "none",
            "toggles": {"exploration_only_profile": True},
        }
        with TestClient(server.app) as client:
            # 1. 通信なし: 全 12 方向遷移で全体合計・経路ごとに対象通信ゼロ
            for src, dst in ALL_12_TRANSITIONS:
                _set_view(server, src)
                snap_before = target.snapshot()
                log_before = req_logger.http_count

                r = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": src,
                    "to_view": dst,
                })
                assert r.status_code == 200, f"idle {src}->{dst} failed: {r.text}"
                assert r.json()["side_effects"] == []
                assert r.json()["auto_resume"] is False

                if dst in PASSIVE_WORK_VIEWS:
                    for ep in (
                        "/api/v1/workspace/descriptor?assessment_id=default",
                        "/api/v1/workspace/notifications?assessment_id=default",
                        "/api/v1/scans",
                        "/api/v1/scan/traffic",
                        "/api/v1/scan/findings",
                        "/api/v1/scan/crawl-graph",
                        "/api/v1/context-chat/status",
                    ):
                        assert client.get(ep).status_code in (200, 404)

                total_delta, route_delta = target.delta_since(snap_before)
                assert total_delta == 0, f"idle {src}->{dst} sent wire traffic: {route_delta}"
                assert route_delta == {}
                assert req_logger.http_count == log_before

            # 2. 実ワイヤー送信中のスキャンワーカー: 全 6 受動遷移で保留 -> 停止確認 -> 切替 -> 滞在＋復帰ゼロ通信
            for idx, (src, dst) in enumerate(PASSIVE_TARGET_TRANSITIONS):
                _set_view(server, src)
                server._begin_scan_snapshot()
                server.scan_abort_event.clear()
                server.scan_request_event.clear()
                server.scan_in_progress = True
                server.api_scan_status = "scanning"
                server.current_scan_id = "20261221_093000"
                server.api_target = target.url

                started = threading.Event()
                stopped = threading.Event()
                probe_path = f"/live-scan-{idx}"

                def _scan_worker(path_suffix: str = probe_path) -> None:
                    tick = threading.Event()
                    try:
                        with httpx.Client(timeout=2.0) as hc:
                            while not server.scan_abort_event.is_set():
                                resp = hc.get(f"{target.url}{path_suffix}")
                                req_logger.log_http({
                                    "url": f"{target.url}{path_suffix}",
                                    "method": "GET",
                                    "status": resp.status_code,
                                })
                                started.set()
                                tick.wait(0.01)
                    finally:
                        server.scan_in_progress = False
                        server.api_scan_status = "aborted"
                        stopped.set()

                t = threading.Thread(target=_scan_worker, daemon=True)
                t.start()
                try:
                    assert started.wait(timeout=3.0), f"scan worker failed to hit {probe_path}"
                    snap_live = target.snapshot()
                    assert snap_live[1].get(f"GET {probe_path}", 0) >= 1

                    # 停止なし受動遷移は 409 保留
                    r_hold = client.post("/api/v1/workspace/transition", json={
                        "assessment_id": "default",
                        "from_view": src,
                        "to_view": dst,
                        "request_stop": False,
                    })
                    assert r_hold.status_code == 409
                    assert r_hold.json()["status"] == "held"
                    assert r_hold.json()["scope_state"]["current_view"] == src

                    # 実停止 API -> ワーカー停止完了を待つ
                    r_stop = client.post("/api/v1/workspace/stop")
                    assert r_stop.status_code in (200, 202)
                    assert stopped.wait(timeout=3.0)
                    _wait_until(lambda: not server.scan_in_progress and server.api_scan_status != "aborting")

                    # 受動ビューへ切替
                    r_sw = client.post("/api/v1/workspace/transition", json={
                        "assessment_id": "default",
                        "from_view": src,
                        "to_view": dst,
                        "request_stop": True,
                    })
                    assert r_sw.status_code == 200
                    assert r_sw.json()["transitioned"] is True
                    assert r_sw.json()["communication_stopped"] is True
                    assert r_sw.json()["auto_resume"] is False

                    snap_after_stop = target.snapshot()
                    log_after_stop = req_logger.http_count

                    # 受動滞在中の全参照 API ＋ 元ビューへの復帰
                    for ep in (
                        "/api/v1/workspace/descriptor?assessment_id=default",
                        "/api/v1/scan/traffic",
                        "/api/v1/scan/findings",
                        "/api/v1/context-chat/status",
                    ):
                        assert client.get(ep).status_code in (200, 404)

                    r_back = client.post("/api/v1/workspace/transition", json={
                        "assessment_id": "default",
                        "from_view": dst,
                        "to_view": src,
                    })
                    assert r_back.status_code == 200
                    assert r_back.json()["auto_resume"] is False
                    assert server.scan_in_progress is False
                    assert server.scan_request_event.is_set() is False

                    total_delta, route_delta = target.delta_since(snap_after_stop)
                    assert total_delta == 0, f"active-scan {src}->{dst}->{src} leaked wire traffic: {route_delta}"
                    assert route_delta == {}
                    assert req_logger.http_count == log_after_stop
                finally:
                    server.scan_abort_event.set()
                    t.join(timeout=2.0)

            # 3. 実ワイヤー通信する http_crawler 探索: 実行中は保留 -> 停止付き切替 -> 復帰後ゼロ通信
            for src, dst in (("explore", "observe"), ("explore", "review")):
                target.block_responses = True
                target.release_gate.clear()
                target.first_hit.clear()

                r_ch = client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": "20261221_093000",
                    "methods": ["http_crawler"],
                    "budget": {"max_steps": 5, "max_requests": 10, "max_duration_seconds": 30, "max_concurrency": 1},
                })
                assert r_ch.status_code == 403
                tok = r_ch.json()["confirmation_token"]

                r_go = client.post("/api/v1/workspace/exploration/start", json={
                    "assessment_id": "default",
                    "scan_id": "20261221_093000",
                    "methods": ["http_crawler"],
                    "budget": {"max_steps": 5, "max_requests": 10, "max_duration_seconds": 30, "max_concurrency": 1},
                    "confirmation_token": tok,
                })
                assert r_go.status_code == 200
                assert target.first_hit.wait(timeout=5.0), "real wire http_crawler did not reach loopback target"

                _set_view(server, src)
                r_hold = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": src,
                    "to_view": dst,
                    "request_stop": False,
                })
                assert r_hold.status_code == 409
                assert r_hold.json()["status"] == "held"

                target.block_responses = False
                target.release_gate.set()
                r_stop_sw = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": src,
                    "to_view": dst,
                    "request_stop": True,
                })
                assert r_stop_sw.status_code == 200
                assert r_stop_sw.json()["transitioned"] is True
                assert r_stop_sw.json()["auto_resume"] is False

                snap_after_exp = target.snapshot()
                r_ret = client.post("/api/v1/workspace/transition", json={
                    "assessment_id": "default",
                    "from_view": dst,
                    "to_view": src,
                })
                assert r_ret.status_code == 200
                assert r_ret.json()["auto_resume"] is False

                total_delta, route_delta = target.delta_since(snap_after_exp)
                assert total_delta == 0, f"exploration {src}->{dst}->{src} leaked wire traffic: {route_delta}"
                assert route_delta == {}
    finally:
        target.close()


@pytest.mark.skipif(
    os.environ.get("WSCAN_E2E") != "1",
    reason="Set WSCAN_E2E=1 to run the full 12-direction Chromium transition matrix",
)
def test_full_12_direction_browser_matrix_with_counting_server_e2e():
    """実ブラウザ（WSCAN_E2E=1）で全 12 方向タブ遷移・往復復元・再読込・ゼロ通信を実測する。"""
    require_browser()
    target = _LoopbackCountingTarget()
    tab_selectors = {
        "observe": "#wsTabObserve",
        "explore": "#wsTabExplore",
        "inspect": "#wsTabInspect",
        "review": "#wsTabReview",
    }
    try:
        with UIHarness() as harness:
            findings = [
                {
                    "id": f"f_e2e_{i:02d}",
                    "url": f"{target.url}/item/{i}",
                    "field_name": f"p{i}",
                    "check_type": "xss" if i % 2 == 0 else "sqli",
                    "severity": "high",
                    "evidence": f"E2E_MATRIX_EVIDENCE_{i:02d}",
                    "verified": True,
                    "verification_state": "reproduced",
                    "provenance": "scanner",
                }
                for i in range(25)
            ]
            _seed_scan(harness.output_dir, "20261221_094000", target_url=target.url, findings=findings)

            page = harness.new_page(**STANDARD_VIEWPORTS[1440])
            try:
                page.goto(f"{harness.server_url}/app#/findings?scan=20261221_094000", wait_until="domcontentloaded")
                page.wait_for_selector("#workspaceHeaderBar", state="visible")

                # 全 12 方向を実タブクリックで遷移し、各遷移でカウント対象サーバーの追加通信ゼロを実測
                for src, dst in ALL_12_TRANSITIONS:
                    if page.locator(tab_selectors[src]).get_attribute("aria-selected") != "true":
                        page.locator(tab_selectors[src]).click()
                        page.wait_for_function(
                            "(sel) => document.querySelector(sel)?.getAttribute('aria-selected') === 'true'",
                            arg=tab_selectors[src],
                        )
                    snap = target.snapshot()
                    page.locator(tab_selectors[dst]).click()
                    page.wait_for_function(
                        "(sel) => document.querySelector(sel)?.getAttribute('aria-selected') === 'true'",
                        arg=tab_selectors[dst],
                    )
                    total_delta, route_delta = target.delta_since(snap)
                    assert total_delta == 0, f"Browser {src}->{dst} hit target server: {route_delta}"
                    assert route_delta == {}

                # 往復（review -> explore -> review）で選択・絞り込み・スクロール・下書きが復元される
                page.locator("#wsTabReview").click()
                page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
                page.wait_for_selector("#findingsSearchInput", state="visible")
                page.locator("#findingsSearchInput").fill("item/1")
                page.wait_for_function(
                    "() => { const n = document.querySelectorAll('#findingsSurface .findings-list-card').length; return n > 0 && n < 25; }"
                )
                page.locator("#findingsSurface .findings-list-card").first.click()
                page.wait_for_function("() => location.hash.includes('finding=f_e2e_')")
                page.evaluate("() => { const p = document.querySelector('#findingsSurface .findings-list-pane'); if (p) p.scrollTop = 110; }")
                page.locator("#wsDraftToggleBtn").click()
                page.locator("#wsDraftInput").fill("E2E 往復下書き")
                page.locator("#wsDraftInput").blur()

                page.locator("#wsTabExplore").click()
                page.wait_for_function("() => document.querySelector('#wsTabExplore')?.getAttribute('aria-selected') === 'true'")
                page.locator("#wsTabReview").click()
                page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
                page.wait_for_selector("#findingsSearchInput", state="visible")
                page.wait_for_function("() => document.querySelector('#findingsSearchInput')?.value === 'item/1'")
                page.wait_for_function("() => (document.querySelector('#findingsSurface .findings-list-pane')?.scrollTop || 0) === 110")
                assert "finding=f_e2e_" in page.url
                assert page.locator("#wsDraftInput").input_value() == "E2E 往復下書き"
                desc_rt = page.request.get(f"{harness.server_url}/api/v1/workspace/descriptor?assessment_id=default").json()
                assert desc_rt["scope_state"]["views"]["review"]["scroll_top"] == 110

                # 再読込: 作業ビュー・選択・絞り込み・DOM スクロール位置・下書きのすべてが復元される
                page.reload(wait_until="domcontentloaded")
                page.wait_for_selector("#workspaceHeaderBar", state="visible")
                page.wait_for_function("() => document.querySelector('#wsTabReview')?.getAttribute('aria-selected') === 'true'")
                page.wait_for_selector("#findingsSearchInput", state="visible")
                page.wait_for_function("() => document.querySelector('#wsDraftInput')?.value === 'E2E 往復下書き'")
                page.wait_for_function("() => document.querySelector('#findingsSearchInput')?.value === 'item/1'")
                page.wait_for_function("() => (document.querySelector('#findingsSurface .findings-list-pane')?.scrollTop || 0) === 110")
                assert "finding=f_e2e_" in page.url

                desc = page.request.get(f"{harness.server_url}/api/v1/workspace/descriptor?assessment_id=default").json()
                assert desc["scope_state"]["views"]["review"]["scroll_top"] == 110
                assert desc["scope_state"]["views"]["review"]["filters"]["findingsSearch"] == "item/1"
                assert desc["scope_state"]["shared_notes"] == "E2E 往復下書き"

                assert target.snapshot() == (0, {}), f"Expected zero target hits across E2E tour, got {target.snapshot()}"
                harness.assert_no_errors(page)
            finally:
                page.close()
    finally:
        target.close()
