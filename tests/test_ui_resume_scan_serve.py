"""途中で止めた検査を /app から再開し、完了した単位を送り直さないことの通し確認（loopback の実スキャン）。"""
from __future__ import annotations

import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.ui_harness import UIHarness, ui_harness  # noqa: F401

ROOT_PAGE = """<!doctype html><title>root</title>
<form action="/first" method="get"><input name="alpha" type="text"><button>go</button></form>
<a href="/two">two</a>"""
TWO_PAGE = """<!doctype html><title>two</title>
<form action="/second" method="get"><input name="beta" type="text"><button>go</button></form>"""


class Target:
    """alpha の検査後に /two への遷移を止め、途中で中止できる対象。"""

    def __init__(self):
        self.seen: list[tuple[str, str]] = []
        self.hold_nav = True
        self.reached, self.release = threading.Event(), threading.Event()
        self._two_hits = 0
        self._lock = threading.Lock()
        target = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                path = urlsplit(self.path).path
                if path == "/two":
                    with target._lock:
                        target._two_hits += 1
                        second = target._two_hits == 2
                    if target.hold_nav and second:
                        target.reached.set()
                        target.release.wait(30)
                for name, values in parse_qs(urlsplit(self.path).query, keep_blank_values=True).items():
                    target.seen.append((path, name, values[0]))
                page = TWO_PAGE if path == "/two" else ROOT_PAGE
                body = page.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def attacks(self, name):
        path = "/first" if name == "alpha" else "/second"
        return [value for got, key, value in self.seen if got == path and key == name and "<" in value]


@pytest.fixture()
def target():
    server = Target()
    yield server
    server.release.set()
    server.server.shutdown()
    server.server.server_close()


def _api(harness, path, data=None):
    request = urllib.request.Request(
        harness.server_url + path, data=None if data is None else json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "Origin": harness.server_url})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def _wait_row(harness, predicate, seconds=120):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        rows = [row for row in _api(harness, "/api/v1/scans")["scans"] if predicate(row)]
        if rows:
            return rows[0]
        time.sleep(0.5)
    raise AssertionError(f"scan did not reach the expected state: {_api(harness, '/api/v1/scans')['scans']}")


def test_interrupted_scan_resumes_from_history_without_resending_done_units(target):
    with UIHarness(seed_fixtures=False) as harness:
        page = harness.new_page()
        page.on("dialog", lambda dialog: dialog.accept())
        page.goto(f"{harness.server_url}/app#/setup", wait_until="domcontentloaded")
        page.wait_for_selector("#setupChecks input[data-check]", state="attached")
        page.evaluate("""(url) => {
          const set = (id, value) => {
            const node = document.getElementById(id);
            node.value = value;
            node.dispatchEvent(new Event('change', {bubbles: true}));
          };
          set('cfgInputUrl', url);
          set('cfgLlm', 'none');
          set('cfgDepth', '2');
          set('cfgDelay', '0');
          set('cfgMaxPayloads', '2');
          document.querySelectorAll('#setupChecks input[data-check]').forEach((c) => {
            c.checked = c.dataset.check === 'xss';
          });
          const toggles = {headless: true, open_report: false, fast_mode: true,
            use_planner: false, enable_waf_detection: false,
            spa_crawl: false, auto_spa_crawl: false,
            adaptive_payloads: false, enable_ai_analysis: false,
            enable_sitemap_crawl: false, enable_payload_learning: false};
          Object.entries(toggles).forEach(([name, on]) => {
            document.querySelector(`input[data-toggle="${name}"]`).checked = on;
          });
        }""", target.url)
        page.click("#setupStartScanBtn")
        # 開始 API の受付 ACK 後に Setup から Monitor へ遷移する。
        # この確定状態を待ってからスレッド側の fixture を待ち、Playwright を停止させない。
        page.wait_for_function("location.hash.startsWith('#/monitor')")
        assert target.reached.wait(90), target.seen
        assert target.attacks("alpha")
        first = _api(harness, "/api/v1/scans")["scans"][0]["id"]
        _api(harness, "/api/v1/scan/abort", {})
        target.release.set()
        _wait_row(harness, lambda row: row["id"] == first and row["status"] == "aborted")

        target.hold_nav = False
        target.seen.clear()
        page.goto(f"{harness.server_url}/app#/history", wait_until="domcontentloaded")
        page.reload()
        page.click(f'[data-scan-resume="{first}"]')
        page.wait_for_selector("dialog.confirm-dialog", state="visible")
        page.click('dialog.confirm-dialog [data-confirm-action="confirm"]')
        page.wait_for_selector("#setupResumeBanner", state="visible")
        page.click("#setupStartScanBtn")
        page.wait_for_function("location.hash.startsWith('#/monitor')")
        resumed = _wait_row(harness, lambda row: row.get("resumed_from") == first and row["status"] == "done", seconds=90)

        assert resumed["id"] != first
        assert target.attacks("beta"), target.seen
        assert not target.attacks("alpha"), target.attacks("alpha")[:3]
