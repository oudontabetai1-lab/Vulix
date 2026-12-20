"""探索開始 UI を実 Chromium・実 MonitorServer・カウント対象サーバーで操作する。

4 方式それぞれの開始・停止・使えない理由を画面から確かめる。
LLM Browser Agent だけは外部モデルが要るため、エージェント本体を差し替えて
起動経路（権限確認・スコープ・探索専用プロファイル）と停止だけを実測する。
"""
from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.test_workspace_advisor_and_exploration import _seed_assessment_scans
from tests.ui_harness import STANDARD_VIEWPORTS, require_browser
from wscan.monitor import MonitorServer

SCAN_ID = "20261221_010000"


def _gated_target():
    """block が立っている間は GET を保留する、カウント用の対象サーバー。"""
    hits: list[str] = []
    release = threading.Event()
    state = {"block": False}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(f"GET {self.path}")
            if state["block"]:
                release.wait(20)
            body = b"<html><body><h1>Target</h1><a href='/about'>About</a></body></html>"
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                pass

        def do_POST(self):
            hits.append(f"POST {self.path}")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", hits, state, release


class _LiveDashboard:
    """MonitorServer をループバックで起動し、テストから設定を差し替えられるようにする。"""

    def __init__(self, tmp_path, monkeypatch, target_url, *, llm_cfg, storage_state=""):
        import uvicorn
        import wscan.monitor as monitor_mod
        monkeypatch.setattr(monitor_mod, "OUTPUT_BASE", tmp_path)
        _seed_assessment_scans(tmp_path, target_url)
        self.server = MonitorServer(port=0, output_dir=str(tmp_path))
        self.server.llm_cfg = llm_cfg
        cfg = {"url": target_url, "toggles": {"exploration_only_profile": True},
               "auth_pass": "SECRET_EXPLORATION_PASSWORD"}
        if storage_state:
            cfg["storage_state"] = storage_state
        self.server.default_scan_cfg = cfg
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen(64)
        self.sock = sock
        self.url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        self.uv = uvicorn.Server(uvicorn.Config(self.server.app, log_level="error", access_log=False))
        self.thread = threading.Thread(target=self.uv.run, kwargs={"sockets": [sock]}, daemon=True)

    def __enter__(self):
        self.thread.start()
        deadline = time.time() + 10
        while not self.uv.started and time.time() < deadline:
            time.sleep(0.02)
        assert self.uv.started, "dashboard did not start"
        return self

    def __exit__(self, *exc):
        self.uv.should_exit = True
        self.thread.join(timeout=10)
        self.sock.close()


def _browser_page(width=1440):
    from playwright.sync_api import sync_playwright
    pw = sync_playwright().start()
    browser = pw.chromium.launch(headless=True)
    page = browser.new_context(viewport=STANDARD_VIEWPORTS[width]).new_page()
    errors: list[str] = []
    page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
    return pw, browser, page, errors


def _refresh(page):
    """「実行状態を更新」を押し、再描画が終わるまで待つ。"""
    host = page.locator("#workspaceExploration")
    host.get_by_role("button", name="実行状態を更新").click()
    host.get_by_role("button", name="実行状態を更新").wait_for()


def _state_visible(page, label, state, timeout=30):
    host = page.locator("#workspaceExploration")
    deadline = time.time() + timeout
    while time.time() < deadline:
        _refresh(page)
        if f"{label} / {state} /" in (host.text_content() or ""):
            return
        time.sleep(0.5)
    pytest.fail(f"{label} が {state} になりません: {host.text_content()}")


def _start(page, method_ids):
    host = page.locator("#workspaceExploration")
    for mid in method_ids:
        host.locator(f"input[value={mid}]").check()
    host.get_by_role("button", name="選択方式の範囲を確認").click()
    host.get_by_role("button", name="許可対象・操作範囲・セッション・予算を確認して開始").click()


def _uncheck_all(page):
    for box in page.locator("#workspaceExploration input[type=checkbox]").all():
        if box.is_checked():
            box.uncheck()


def test_exploration_ui_http_and_browser_start_stop_concurrent_and_graph(tmp_path, monkeypatch):
    require_browser()
    target, url, hits, state, release = _gated_target()
    try:
        with _LiveDashboard(tmp_path, monkeypatch, url, llm_cfg={"provider": "none"}) as live:
            pw, browser, page, errors = _browser_page()
            try:
                page.goto(live.url + f"/app#/crawl?scan={SCAN_ID}")
                host = page.locator("#workspaceExploration")
                host.get_by_role("heading", name="探索専用プロファイル").wait_for()
                body = host.text_content()
                assert "SECRET_EXPLORATION_PASSWORD" not in body
                assert "LLM 無効" in body and "手動観測だけなら追加通信なし" in body
                assert host.locator("input[value=llm_browser_agent]").is_disabled()
                assert host.locator("input[value=http_crawler]").is_enabled()
                assert hits == []

                # 対象の応答を保留し、HTTP Crawler の実行中停止を確かめる
                state["block"] = True
                _start(page, ["http_crawler"])
                _state_visible(page, "HTTP Crawler", "running")
                host.get_by_role("button", name="HTTP Crawler を停止").click()
                _state_visible(page, "HTTP Crawler", "stopped")

                # 決定論的 Browser Crawler も同様に実行中から停止できる
                _uncheck_all(page)
                _start(page, ["browser_crawler"])
                _state_visible(page, "決定論的 Browser Crawler", "running")
                host.get_by_role("button", name="決定論的 Browser Crawler を停止").click()
                _state_visible(page, "決定論的 Browser Crawler", "stopped")

                # 応答を戻し、2 方式を併用して完了まで流す。送信は GET のみ
                state["block"] = False
                release.set()
                _uncheck_all(page)
                _start(page, ["http_crawler", "browser_crawler"])
                _state_visible(page, "HTTP Crawler", "completed", timeout=90)
                _state_visible(page, "決定論的 Browser Crawler", "completed", timeout=90)
                assert hits and all(h.startswith("GET ") for h in hits)

                # 結果は探索グラフへつながる（Scan の Findings や Advisor とは別の面）
                host.get_by_role("link", name="探索グラフで結果を見る").click()
                page.wait_for_url("**/app#/crawl?mode=graph*")
                graph = page.request.get(live.url + f"/api/v1/scans/{SCAN_ID}/dual-graph").json()
                methods = set()
                for e in graph["knowledge_view"]["entities"]:
                    meta = e.get("metadata") or {}
                    methods.update(meta.get("exploration_methods", []))
                    methods.add(meta.get("exploration_method"))
                assert {"http_crawler", "browser_crawler"} <= methods
                assert live.server.scan_in_progress is False
                assert not errors
            finally:
                browser.close()
                pw.stop()
    finally:
        release.set()
        target.shutdown()
        target.server_close()


def test_exploration_ui_manual_observation_keyboard_and_llm_agent_launch(tmp_path, monkeypatch):
    require_browser()
    target, url, hits, _state, release = _gated_target()
    storage_state = tmp_path / "selected-state.json"
    storage_state.write_text(json.dumps({"cookies": [{"name": "selected_session", "value": "fixture-session-value",
                                                        "domain": "127.0.0.1", "path": "/"}], "origins": []}))
    launched: dict = {}

    class FakeAgentScanner:
        """モデル接続の代わりに、起動引数の記録と取消を受ける。"""

        def __init__(self, **kwargs):
            launched.update(kwargs)

        async def run(self):
            import asyncio
            await asyncio.sleep(60)

    import wscan.llm_agent_browser as agent_module
    monkeypatch.setattr(agent_module, "AgentBrowserScanner", FakeAgentScanner)
    try:
        with _LiveDashboard(tmp_path, monkeypatch, url, llm_cfg={"provider": "ollama"},
                            storage_state=str(storage_state)) as live:
            pw, browser, page, errors = _browser_page(768)
            try:
                page.goto(live.url + f"/app#/crawl?scan={SCAN_ID}")
                host = page.locator("#workspaceExploration")
                host.get_by_role("heading", name="探索専用プロファイル").wait_for()
                agent_box = host.locator("input[value=llm_browser_agent]")
                assert agent_box.is_enabled()

                # キーボードだけで選択し、確認ダイアログ相当の範囲表示から開始する
                agent_box.focus()
                page.keyboard.press("Space")
                assert agent_box.is_checked()
                host.get_by_role("button", name="選択方式の範囲を確認").focus()
                page.keyboard.press("Enter")
                confirm = host.get_by_role("button", name="許可対象・操作範囲・セッション・予算を確認して開始")
                confirm.wait_for()
                preview = host.text_content()
                assert url in preview and '"values_exposed": false' in preview
                assert "SECRET_EXPLORATION_PASSWORD" not in preview
                confirm.focus()
                page.keyboard.press("Enter")
                _state_visible(page, "LLM Browser Agent", "running")
                assert launched["execution_profile"] == "exploration_only"
                assert launched["checks"] == [] and launched["target_urls"] == [url]
                assert hits == []
                host.get_by_role("button", name="LLM Browser Agent を停止").click()
                _state_visible(page, "LLM Browser Agent", "stopped")

                # 手動観測だけの開始は追加通信を起こさない
                _uncheck_all(page)
                _start(page, ["manual_observation"])
                _state_visible(page, "手動観測", "running")
                host.get_by_role("button", name="手動観測 を停止").click()
                _state_visible(page, "手動観測", "stopped")
                assert hits == []
                assert not errors
            finally:
                browser.close()
                pw.stop()
    finally:
        release.set()
        target.shutdown()
        target.server_close()
