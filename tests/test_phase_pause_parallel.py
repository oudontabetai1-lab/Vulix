"""受動ヘッダ検査だけで並列 engine の一時停止境界を検証する。"""
import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import threading

import pytest

from tests.test_phase_pause_e2e import start, drive, outcome, pause_and_resume
from wscan import phase_contract as pc

pytestmark = pytest.mark.skipif(os.environ.get("WSCAN_E2E") != "1", reason="loopback Chromium opt-in")


def test_parallel_passive_pause_preserves_results_or_leaves_units_incomplete(tmp_path, monkeypatch, loopback_only):
    from playwright.async_api import BrowserType
    launch = BrowserType.launch

    async def local_launch(self, **kwargs):
        kwargs["args"] = [*kwargs.get("args", []),
                          "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
                          "--proxy-server=http://127.0.0.1:9",
                          "--proxy-bypass-list=127.0.0.1;localhost;[::1]",
                          "--disable-background-networking"]
        return await launch(self, **kwargs)

    monkeypatch.setattr(BrowserType, "launch", local_launch)
    site = {"hits": []}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            site["hits"].append(self.path)
            body = b'<title>local</title><a href="/missing">missing</a><a href="/safe">safe</a>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            if self.path == "/safe":
                for key, value in {
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'none'",
                    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "geolocation=()", "Cross-Origin-Opener-Policy": "same-origin",
                }.items():
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/"
    log, threads = [], []
    try:
        base_owner, base_engine = start(tmp_path / "base", url, checks=["security_headers"], concurrency=2)
        base_engine.depth = 2
        drive(base_owner, base_engine)
        findings, units, _ = outcome(base_owner, base_engine, url)
        assert any(f[1] == "/missing" for f in findings)
        assert not any(f[1] == "/safe" for f in findings)
        assert units and base_engine._concurrent_attack_ran

        owner, engine = start(tmp_path / "paused", url, checks=["security_headers"], concurrency=2)
        engine.depth = 2
        scanner = engine.scanners["security_headers"]
        original = scanner.scan_page
        calls = []

        async def paused_page(page_url):
            calls.append(page_url)
            if len(calls) == 1:
                worker = threading.Thread(target=pause_and_resume, args=(site, owner, log),
                                          kwargs={"phase": "parallel"})
                threads.append(worker)
                worker.start()
                while not owner.pause_pending():
                    await asyncio.sleep(.01)
            return await original(page_url)

        scanner.scan_page = paused_page
        drive(owner, engine)
        for worker in threads:
            worker.join(10)
        actual_findings, actual_units, _ = outcome(owner, engine, url)
        assert engine._concurrent_attack_ran and log
        assert all(entry[1:3] == (pc.Status.PAUSED, 0) for entry in log)
        assert not any(f[1] == "/safe" for f in actual_findings)
        assert set(actual_units) <= set(units)
        if actual_findings != findings or actual_units != units:
            assert set(units) - set(actual_units)
            assert any("phase_pause_unit_incomplete" in error for error in engine.wave_errors)
    finally:
        for worker in threads:
            worker.join(10)
        server.shutdown()
        server.server_close()
        thread.join()
