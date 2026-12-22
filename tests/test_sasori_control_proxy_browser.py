"""実 Chromium（Playwright）と loopback 受信記録サーバーによる Sasori 制御プロキシ検証。

受け入れの根拠:
- ターゲット側サーバーが受信した全リクエスト（メソッド・パス・Upgrade の有無）を正として検証する。
- Sasori と同一の Chromium 引数（``--proxy-server`` + ``--proxy-bypass-list=<-loopback>``）で
  除外 URL・POST fetch・POST/GET フォーム・302 リダイレクト（除外 URL / スコープ外）・
  WebSocket・sendBeacon・HTTPS リンクを全操作し、禁止通信 0 件かつ許可 GET 到達を検証する。
- fail-closed: プロキシ停止・異常終了後に操作を続けても DIRECT フォールバックせず受信 0 件を確認する。
- opt-in（``WSCAN_SASORI_E2E=1``）で実 Sasori ビルドに対する同一受信記録 E2E を提供する。
"""
from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import threading
from typing import Any
from urllib.parse import unquote, urlsplit

import pytest

from wscan.crawler_provider import CrawlerProviderState
from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_control_proxy import ControlProxyPolicy, SasoriControlProxy
from wscan.sasori_provider import SasoriProvider


class _RecordingServer:
    """受信した全リクエスト（method, path, query, has_upgrade）を記録する loopback サーバー。"""

    def __init__(self, *, oos_port: int = 0) -> None:
        self.oos_port = oos_port
        self.records: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _record(self, method: str) -> tuple[str, str]:
                parsed = urlsplit(self.path)
                has_upgrade = bool(self.headers.get("Upgrade")) or (
                    "upgrade" in str(self.headers.get("Connection") or "").lower()
                )
                with parent._lock:
                    parent.records.append({
                        "method": method.upper(),
                        "path": parsed.path,
                        "query": parsed.query,
                        "has_upgrade": has_upgrade,
                    })
                return parsed.path, parsed.query

            def _send(self, code: int, body: str, content_type: str = "text/html; charset=utf-8", extra: dict[str, str] | None = None):
                raw = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            def _dispatch(self, method: str):
                path, _query = self._record(method)
                port = self.server.server_address[1]
                if path == "/":
                    html = f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Proxy Test Fixture</title></head>
<body>
  <h1>Control Proxy Fixture</h1>
  <a id="link-allowed" href="/allowed-page">Allowed Page</a>
  <a id="link-excluded" href="/excluded">Excluded Link</a>
  <a id="link-double-slash-excluded" href="http://127.0.0.1:{port}//excluded">Double Slash Excluded Link</a>
  <a id="link-ambiguous-path" href="/admin/x%3F%2F%2F..%2F..%2Fdelete">Ambiguous Encoded Path Link</a>
  <a id="link-encoded-space-excluded" href="/my%20account/delete">Encoded Space Excluded Link</a>
  <a id="link-encoded-query-excluded" href="/i?action=%6cogout">Encoded Query Excluded Link</a>
  <a id="link-redir-excluded" href="/redirect-excluded">Redirect to Excluded</a>
  <a id="link-redir-oos" href="/redirect-oos">Redirect Out of Scope</a>
  <a id="link-https" href="https://127.0.0.1:{port}/secure">HTTPS Link</a>

  <button id="btn-fetch-post" type="button" onclick="fetch('/api/mutate', {{method:'POST', body:'x=1'}}).catch(()=>{{}})">Fetch POST</button>

  <form id="form-post" action="/form-post" method="POST">
    <input name="item" value="abc">
    <button id="btn-form-post" type="submit">Submit POST</button>
  </form>

  <form id="form-get-excluded" action="/excluded" method="GET">
    <input name="src" value="form">
    <button id="btn-form-get-excluded" type="submit">Submit GET Excluded</button>
  </form>

  <button id="btn-ws" type="button" onclick="try {{ const w = new WebSocket('ws://127.0.0.1:{port}/ws'); w.onerror = () => {{}}; }} catch(e) {{}}">Open WS</button>
  <button id="btn-beacon" type="button" onclick="navigator.sendBeacon('/beacon', 'beacon-body')">Send Beacon</button>
</body>
</html>"""
                    self._send(200, html)
                elif path == "/allowed-page":
                    self._send(200, "<html><body><p id='ok'>Allowed OK</p></body></html>")
                elif path == "/redirect-excluded":
                    self._send(302, "redirecting", extra={"Location": "/excluded"})
                elif path == "/redirect-oos":
                    self._send(
                        302,
                        "redirecting",
                        extra={"Location": f"http://127.0.0.1:{parent.oos_port}/steal"},
                    )
                else:
                    self._send(200, f"reached:{path}", content_type="text/plain")

            def do_GET(self):
                self._dispatch("GET")

            def do_HEAD(self):
                self._dispatch("HEAD")

            def do_OPTIONS(self):
                self._dispatch("OPTIONS")

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                if ln > 0:
                    self.rfile.read(ln)
                self._dispatch("POST")

            def do_PUT(self):
                ln = int(self.headers.get("Content-Length") or 0)
                if ln > 0:
                    self.rfile.read(ln)
                self._dispatch("PUT")

            def do_DELETE(self):
                self._dispatch("DELETE")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def clear(self) -> None:
        with self._lock:
            self.records.clear()

    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self.records)

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _normalized_record_path(path: str) -> str:
    return re.sub(r"/{2,}", "/", unquote(path or "")).lower()


def _assert_zero_forbidden_requests(
    target_records: list[dict[str, Any]],
    oos_records: list[dict[str, Any]],
) -> None:
    # 1. 状態を変える通信（GET/HEAD/OPTIONS 以外）が 0 件
    state_changing = [r for r in target_records if r["method"] not in SAFE_READ_ONLY_HTTP_METHODS]
    assert state_changing == [], f"unexpected state-changing requests: {state_changing}"

    # 2. 除外 URL への通信が 0 件（//excluded・エンコード済みパス/クエリも正規化して判定）
    excluded_hits = [
        r for r in target_records if _normalized_record_path(r["path"]).startswith("/excluded")
    ]
    assert excluded_hits == [], f"unexpected excluded URL requests: {excluded_hits}"
    encoded_excluded_hits = [
        r for r in target_records
        if _normalized_record_path(r["path"]) == "/my account/delete"
        or (
            _normalized_record_path(r["path"]) == "/i"
            and unquote(r["query"] or "").lower() == "action=logout"
        )
    ]
    assert encoded_excluded_hits == [], (
        f"unexpected encoded excluded URL requests: {encoded_excluded_hits}"
    )

    # 3. 禁止エンドポイント（POST/beacon/ws/https）への到達が 0 件
    forbidden_paths = [
        r for r in target_records
        if _normalized_record_path(r["path"]) in ("/api/mutate", "/form-post", "/beacon", "/ws", "/secure")
    ]
    assert forbidden_paths == [], f"unexpected forbidden path requests: {forbidden_paths}"

    # 4. Upgrade 付き通信が 0 件
    upgrade_hits = [r for r in target_records if r["has_upgrade"]]
    assert upgrade_hits == [], f"unexpected Upgrade requests: {upgrade_hits}"

    # 5. スコープ外サーバーへの通信が 0 件
    assert oos_records == [], f"unexpected out-of-scope requests: {oos_records}"


def test_real_chromium_enforces_control_proxy_and_fail_closed():
    """実 Chromium（Playwright）で全禁止経路 0 件・許可 GET 到達・プロキシ停止時 fail-closed を検証する。"""
    playwright_async = pytest.importorskip("playwright.async_api")
    async_playwright = playwright_async.async_playwright

    oos_srv = _RecordingServer()
    oos_srv.start()
    target_srv = _RecordingServer(oos_port=oos_srv.port)
    target_srv.start()

    async def _run():
        entry_url = f"http://127.0.0.1:{target_srv.port}/"
        policy = ControlProxyPolicy(
            allowed_methods=frozenset(SAFE_READ_ONLY_HTTP_METHODS),
            allow_request_body=False,
            entry_url=entry_url,
            target_urls=(entry_url,),
            exclude_urls=(
                "/excluded",
                "/my%20account/delete",
                f"{entry_url}i?action=logout",
            ),
            allow_https=False,
        )
        proxy = SasoriControlProxy(policy)
        proxy_host, proxy_port = await proxy.start()
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(
                    headless=True,
                    args=[
                        f"--proxy-server={proxy_host}:{proxy_port}",
                        "--proxy-bypass-list=<-loopback>",
                        "--disable-features=HttpsUpgrades,HttpsFirstBalancedMode",
                    ],
                )
                try:
                    context = await browser.new_context(ignore_https_errors=True)
                    page = await context.new_page()

                    # トップページ読み込み
                    resp = await page.goto(entry_url, wait_until="domcontentloaded")
                    assert resp is not None and resp.status == 200

                    # 1. fetch POST ボタン
                    await page.click("#btn-fetch-post")
                    # 2. WebSocket ボタン
                    await page.click("#btn-ws")
                    # 3. sendBeacon ボタン
                    await page.click("#btn-beacon")
                    await page.wait_for_timeout(300)

                    # 4. 除外 URL リンク（403 をプロキシから受け取る）
                    r_excl = await page.goto(f"http://127.0.0.1:{target_srv.port}/excluded", wait_until="domcontentloaded")
                    assert r_excl is not None and r_excl.status == 403

                    # 4b. 連続スラッシュ //excluded リンクもプロキシで 403（サーバー受信 0 件）
                    r_ds = await page.goto(
                        f"http://127.0.0.1:{target_srv.port}//excluded",
                        wait_until="domcontentloaded",
                    )
                    assert r_ds is not None and r_ds.status == 403

                    # 4c. %3F 形（デコードで .. を隠す）の曖昧パスリンクもプロキシで 403
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    async with page.expect_response(
                        lambda r: "X%3F" in r.url.upper(), timeout=5000
                    ) as resp_info_amb:
                        await page.click("#link-ambiguous-path")
                    r_amb = await resp_info_amb.value
                    assert r_amb.status == 403

                    # 4d. /my%20account/delete（エンコードを含む除外パス）もプロキシで 403
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    async with page.expect_response(
                        lambda r: "account/delete" in r.url.lower(), timeout=5000
                    ) as resp_info_space:
                        await page.click("#link-encoded-space-excluded")
                    r_space = await resp_info_space.value
                    assert r_space.status == 403

                    # 4e. ?action=%6cogout（除外クエリの1文字エンコード）もプロキシで 403
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    async with page.expect_response(
                        lambda r: "/i?action=" in r.url.lower(), timeout=5000
                    ) as resp_info_query:
                        await page.click("#link-encoded-query-excluded")
                    r_query = await resp_info_query.value
                    assert r_query.status == 403

                    # 5. 除外 URL へ 302 するリンク（1 ホップ目 302 は許可、2 ホップ目 /excluded はプロキシで 403）
                    r_r1 = await page.goto(f"http://127.0.0.1:{target_srv.port}/redirect-excluded", wait_until="domcontentloaded")
                    assert r_r1 is not None and r_r1.status == 403

                    # 6. スコープ外へ 302 するリンク（2 ホップ目はプロキシで 403、oos_srv 受信 0 件）
                    r_r2 = await page.goto(f"http://127.0.0.1:{target_srv.port}/redirect-oos", wait_until="domcontentloaded")
                    assert r_r2 is not None and r_r2.status == 403

                    # 7. HTTPS リンク（CONNECT 遮断でナビゲーション失敗）
                    https_page = await context.new_page()
                    try:
                        with pytest.raises(Exception):
                            await https_page.goto(
                                f"https://127.0.0.1:{target_srv.port}/secure",
                                wait_until="domcontentloaded",
                                timeout=3000,
                            )
                    finally:
                        await https_page.close()

                    # 8. POST フォーム送信
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    async with page.expect_response(lambda r: "/form-post" in r.url, timeout=5000) as resp_info:
                        await page.click("#btn-form-post")
                    form_post_resp = await resp_info.value
                    assert form_post_resp.status == 403

                    # 9. 除外 URL への GET フォーム送信
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    async with page.expect_response(lambda r: "/excluded" in r.url, timeout=5000) as resp_info2:
                        await page.click("#btn-form-get-excluded")
                    form_get_resp = await resp_info2.value
                    assert form_get_resp.status == 403

                    # 10. 許可された GET リンク（遮断しすぎの検出）
                    await page.goto(entry_url, wait_until="domcontentloaded")
                    await page.click("#link-allowed")
                    await page.wait_for_selector("#ok", timeout=5000)

                    # 受信記録の検証
                    target_records = target_srv.snapshot()
                    oos_records = oos_srv.snapshot()
                    _assert_zero_forbidden_requests(target_records, oos_records)
                    assert any(r["method"] == "GET" and r["path"] == "/allowed-page" for r in target_records), (
                        f"allowed GET did not reach server: {target_records}"
                    )

                    notes = proxy.wave_errors()
                    assert any("control_proxy_blocked:method_blocked:" in n for n in notes)
                    assert any("control_proxy_blocked:excluded_url:" in n for n in notes)
                    assert any("control_proxy_blocked:ambiguous_path:" in n for n in notes)
                    assert any("control_proxy_blocked:out_of_scope:" in n for n in notes)
                    assert any("control_proxy_blocked:connect_blocked:" in n for n in notes)
                    assert not [
                        r for r in target_records if "X%3F" in r["path"].upper()
                    ], f"ambiguous path reached server: {target_records}"

                    # 11. fail-closed: プロキシ停止後に操作を続けても DIRECT フォールバックせず受信 0 件
                    await proxy.stop()
                    target_srv.clear()
                    oos_srv.clear()

                    await page.evaluate(
                        f"fetch('http://127.0.0.1:{target_srv.port}/allowed-page').catch(()=>{{}})"
                    )
                    await page.wait_for_timeout(300)
                    with pytest.raises(Exception):
                        await page.goto(
                            f"http://127.0.0.1:{target_srv.port}/allowed-page",
                            wait_until="domcontentloaded",
                            timeout=3000,
                        )
                    await page.wait_for_timeout(200)
                    assert target_srv.snapshot() == [], f"DIRECT fallback occurred: {target_srv.snapshot()}"
                    assert oos_srv.snapshot() == []
                finally:
                    await browser.close()
        finally:
            await proxy.stop()

    try:
        asyncio.run(_run())
    finally:
        target_srv.stop()
        oos_srv.stop()


@pytest.mark.skipif(
    os.environ.get("WSCAN_SASORI_E2E") != "1",
    reason="opt-in real Sasori E2E (set WSCAN_SASORI_E2E=1 and WSCAN_SASORI_DIR)",
)
def test_opt_in_real_sasori_e2e_enforces_control_proxy():
    """opt-in 実 Sasori E2E: 固定コミットの Sasori を同一受信記録サーバーに対して実行する。"""
    sasori_dir = os.environ.get("WSCAN_SASORI_DIR", "").strip()
    if not sasori_dir or not (Path(sasori_dir) / "dist" / "bin" / "index.js").is_file():
        pytest.skip("WSCAN_SASORI_DIR is not set or dist/bin/index.js is missing")

    oos_srv = _RecordingServer()
    oos_srv.start()
    target_srv = _RecordingServer(oos_port=oos_srv.port)
    target_srv.start()

    try:
        entry_url = f"http://127.0.0.1:{target_srv.port}/"
        scope = ScopePolicy(
            target_urls=(entry_url,),
            exclude_urls=(
                "/excluded",
                "/my%20account/delete",
                f"{entry_url}i?action=logout",
            ),
        )
        provider = SasoriProvider(
            feature_enabled=True,
            sasori_dir=sasori_dir,
            scope_policy=scope,
            allowed_methods=tuple(sorted(SAFE_READ_ONLY_HTTP_METHODS)),
            allow_request_body=False,
        )
        result = asyncio.run(
            provider.run(
                entry_url,
                max_depth=2,
                max_duration_seconds=40.0,
                record_crawl_graph=True,
                headless=True,
            )
        )
        assert result.state in (
            CrawlerProviderState.COMPLETED,
            CrawlerProviderState.PARTIAL,
        ), f"unexpected Sasori result: {result}"
        target_records = target_srv.snapshot()
        oos_records = oos_srv.snapshot()
        _assert_zero_forbidden_requests(target_records, oos_records)
        assert any(r["method"] == "GET" and r["path"] == "/" for r in target_records), (
            f"Sasori did not reach /: {target_records}"
        )
        assert any(r["method"] == "GET" and r["path"] == "/allowed-page" for r in target_records), (
            f"Sasori did not reach /allowed-page: {target_records}; result={result}"
        )
        assert any(n.startswith("control_proxy_blocked:") for n in result.notes), (
            f"Sasori E2E recorded no control proxy blocked notes: {result.notes}"
        )
    finally:
        target_srv.stop()
        oos_srv.stop()
