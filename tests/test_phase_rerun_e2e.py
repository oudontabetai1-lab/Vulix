"""フェーズからのやり直しを、実 serve・実 engine・実画面で通す（loopback だけ。WSCAN_E2E=1）。

対象側で受けた要求数を数える。
"""
import copy
import hashlib
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from tests.test_phase_controls_screen_e2e import (  # noqa: F401  fixture
    approve_reads, browser, execution, expect, new_page, scans, serve, setup, shot, start, target,
    wait_until,
)
from tests.test_phase_start_wiring_e2e import normalize_execution, serve_once, start_body
from wscan import checkpoint as cp

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="WSCAN_E2E=1 で実ブラウザ")


def _digests(directory: Path) -> dict[str, str]:
    return {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.rglob("*")) if p.is_file()}


def _finished(page, serve, scan_id):
    def view():
        return execution(page, serve, scan_id).get("operator") or {}

    wait_until(lambda: view().get("status") in ("completed", "partial", "incomplete", "failed"))
    return view()


def _quiet(directory: Path) -> dict[str, str]:
    """終了後の書き出しが止まってから、内容の指紋を取る。"""
    previous = None
    while (current := _digests(directory)) != previous:
        previous = current
        time.sleep(3)
    return current


@pytest.mark.parametrize("depth", ["quick", "full"])
def test_rerun_from_discover_on_screen(serve, browser, target, depth):
    def approve():
        if depth == "quick":  # 全網羅に読み取り先の承認は無い
            approve_reads(page)

    page = new_page(browser)
    sent = []
    page.on("request", lambda r: r.method == "POST" and r.url.endswith("/api/v1/scan")
            and sent.append(r.post_data_json))
    setup(page, serve, target, depth, limits=(200, 90, 200, 1))
    approve()
    source = start(page)
    _finished(page, serve, source)
    source_dir = serve.output / source
    before = _quiet(source_dir)
    hits = len(target.hits)

    page.reload()
    expect(page.locator("#phaseRerun-discover")).to_be_visible()
    expect(page.locator("#phaseRerun-explore")).to_have_count(0)
    expect(page.locator("#phaseRerun-validate")).to_have_count(0)
    shot(page, "monitor-rerun", "#phaseControlsPanel")
    page.locator("#phaseRerun-discover").click()
    reflect = page.get_by_role("button", name="反映する")  # 再開と同じ、戻す設定の確認
    expect(reflect.or_(page.locator("#cfgExecStart:disabled")).first).to_be_visible()
    if reflect.is_visible():
        reflect.click()
    expect(page.locator("#cfgExecStart")).to_be_disabled()
    expect(page.locator("#cfgExecStart")).to_have_value("discover")
    expect(page.locator("#cfgExecSummary")).to_contain_text("前の検査の記録・レポート・検出は変えません")
    expect(page.locator("#cfgExecMax-target_requests")).to_be_disabled()
    start_button = page.locator("#setupStartScanBtn")
    if depth == "quick":
        expect(start_button).to_be_disabled()
    approve()
    expect(start_button).to_be_enabled()
    shot(page, "setup-rerun", "#setupExecution")
    assert len(target.hits) == hits and len(scans(serve)) == 1  # 見ただけでは何も始まらない

    rerun = start(page)
    assert rerun != source
    assert _finished(page, serve, rerun)["reason_code"] == "planned_boundary_stop"  # 巡回で終える
    assert len(target.hits) > hits, target.hits
    assert _digests(source_dir) == before
    assert cp.load_checkpoint(serve.output / rerun).execution["source"]["scan_id"] == source

    hits = len(target.hits)
    body = copy.deepcopy(sent[-1])
    body["command_id"] = body["start_intent"]["command_id"] = "later-phase"
    for execution_spec in (body["config"]["execution"], body["start_intent"]["config"]["execution"],
                           body["start_intent"]["execution"]):
        execution_spec.update(start_phase="explore", end_phase="explore")
    body["start_intent"]["rerun_phase"] = "explore"
    refused = page.request.post(f"{serve.base}/api/v1/scan", data=body)
    assert refused.status == 409 and "continuation_artifact_unavailable" in refused.text()
    time.sleep(2)
    assert len(target.hits) == hits and len(scans(serve)) == 2


@pytest.fixture
def login_target():
    hits: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status, body, headers=()):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            hits.append(f"GET {self.path}")
            if self.path.startswith("/login"):
                self._reply(200, b'<!doctype html><title>login</title><form method="post" action="/login">'
                                 b'<input name="username"><input type="password" name="password">'
                                 b'<button type="submit">Sign in</button></form>')
            else:
                self._reply(200, b'<!doctype html><title>home</title><a href="/a">a</a><a href="/logout">Logout</a>')

        def do_POST(self):
            hits.append(f"POST {self.path}")
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self._reply(303, b"<!doctype html>", [("Location", "/"), ("Set-Cookie", "session=fixture; Path=/")])

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield type("T", (), {"url": f"http://127.0.0.1:{server.server_port}/", "hits": hits})
    server.shutdown()
    server.server_close()


def test_discover_as_the_last_phase_still_logs_in_and_crawls(monkeypatch, tmp_path, login_target):
    body = start_body(login_target, target_requests=40)
    config = body["config"]
    config.update(login_url=login_target.url + "login", auth_user="user", auth_pass="fixture-pass", depth=2)
    config["execution"]["end_phase"] = "discover"
    normalize_execution(config)

    state = serve_once(monkeypatch, tmp_path, lambda op: op.start(body))
    assert "POST /login" in login_target.hits, (state.execution["status"], login_target.hits)
    assert "GET /a" in login_target.hits, login_target.hits
