"""Sasori 制御プロキシ（decide 純粋関数・プロキシ動作・プロバイダ連携・併用）の単体テスト。"""
from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import sys

import httpx
import pytest

from wscan.crawler_provider import CrawlerProviderState
from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_control_proxy import ControlProxyPolicy, SasoriControlProxy, decide
from wscan.sasori_provider import (
    SASORI_PINNED_SHA,
    SasoriProvider,
    build_phase3a_exclude_regexes,
    build_sasori_scan_payload,
)
from wscan.workspace_exploration import DEFAULT_EXPLORATION_BUDGET, WorkspaceExplorationManager


def _readonly_policy(**kwargs) -> ControlProxyPolicy:
    defaults = dict(
        allowed_methods=frozenset(SAFE_READ_ONLY_HTTP_METHODS),
        allow_request_body=False,
        entry_url="http://127.0.0.1:3000/",
        target_urls=("http://127.0.0.1:3000/",),
        exclude_urls=("/logout", "http://127.0.0.1:3000/admin/*"),
        allow_https=False,
    )
    defaults.update(kwargs)
    return ControlProxyPolicy(**defaults)


def test_decide_similar_origins_and_path_boundaries():
    """類似オリジン（:3000 vs :30001、前方一致ホスト）とパス境界・ドット正規化を厳密に拒否する。"""
    policy = _readonly_policy(
        entry_url="http://127.0.0.1:3000/app",
        target_urls=("http://127.0.0.1:3000/app",),
        exclude_urls=(),
    )

    assert decide("GET", "http://127.0.0.1:3000/app", {}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/app/items?q=1", {}, policy) == (True, "allowed")

    # 類似ポート・前方一致別ホスト
    assert decide("GET", "http://127.0.0.1:30001/app", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1.evil.test:3000/app", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://localhost:3000/app", {}, policy) == (False, "out_of_scope")

    # パス境界とドットセグメント逸脱
    assert decide("GET", "http://127.0.0.1:3000/application", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/other", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/app/../secret", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/app/%2e%2e/secret", {}, policy) == (False, "out_of_scope")

    # localhost の前方一致別ホスト
    localhost_policy = _readonly_policy(
        entry_url="http://localhost:3000/",
        target_urls=("http://localhost:3000/",),
        exclude_urls=(),
    )
    assert decide("GET", "http://localhost:3000/ok", {}, localhost_policy) == (True, "allowed")
    assert decide("GET", "http://localhost.evil:3000/ok", {}, localhost_policy) == (False, "out_of_scope")
    assert decide("GET", "http://localhost2:3000/ok", {}, localhost_policy) == (False, "out_of_scope")


def test_decide_exclude_urls_case_and_encoding_variants():
    """大小文字・パーセントエンコード・二重エンコード・ドット正規化差分の除外 URL をすべて遮断する。"""
    policy = _readonly_policy(
        exclude_urls=("/logout", "http://127.0.0.1:3000/admin/*", "/danger/delete"),
    )

    blocked_urls = [
        "http://127.0.0.1:3000/logout",
        "http://127.0.0.1:3000/Logout",
        "http://127.0.0.1:3000/LOGOUT?next=/",
        "http://127.0.0.1:3000/%6cogout",
        "http://127.0.0.1:3000/%4cogout",
        "http://127.0.0.1:3000/%256cogout",
        "http://127.0.0.1:3000/./logout",
        "http://127.0.0.1:3000/ok/../logout",
        "http://127.0.0.1:3000/ok/%2e%2e/logout",
        "http://127.0.0.1:3000/admin/users",
        "http://127.0.0.1:3000/ADMIN/users",
        "http://127.0.0.1:3000/%61dmin/users",
        "http://127.0.0.1:3000/danger%2fdelete",
    ]
    for url in blocked_urls:
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), f"expected excluded: {url}"

    assert decide("GET", "http://127.0.0.1:3000/login", {}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/allowed", {}, policy) == (True, "allowed")


def test_decide_methods_upgrade_body_connect_and_malformed():
    """各メソッド・CONNECT・Upgrade・本文付き・non-absolute・不正リクエストを遮断する。"""
    policy = _readonly_policy()

    # 許可メソッド
    for m in ("GET", "HEAD", "OPTIONS", "get", "head", "options"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (True, "allowed")

    # 状態変更・未許可メソッド
    for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (False, "method_blocked")

    # CONNECT / HTTPS
    assert decide("CONNECT", "127.0.0.1:443", {}, policy) == (False, "https_not_decryptable")
    assert decide("GET", "https://127.0.0.1:3000/page", {}, policy) == (False, "https_not_decryptable")

    # Upgrade ヘッダ
    assert decide("GET", "http://127.0.0.1:3000/ws", {"Upgrade": "websocket"}, policy) == (False, "upgrade_blocked")
    assert decide("GET", "http://127.0.0.1:3000/ws", {"Connection": "keep-alive, Upgrade"}, policy) == (
        False,
        "upgrade_blocked",
    )

    # 本文付きリクエスト
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "0"}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "12"}, policy) == (
        False,
        "request_body_blocked",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Transfer-Encoding": "chunked"}, policy) == (
        False,
        "request_body_blocked",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "abc"}, policy) == (
        False,
        "malformed_request",
    )

    # absolute-form でない / 不正リクエスト
    assert decide("GET", "/relative/path", {}, policy) == (False, "non_absolute_form")
    assert decide("OPTIONS", "*", {}, policy) == (False, "non_absolute_form")
    assert decide("GET", "http://user:pass@127.0.0.1:3000/page", {}, policy) == (False, "malformed_request")
    assert decide("GET", "http://127.0.0.1:3000/a\\b", {}, policy) == (False, "malformed_request")
    assert decide("", "http://127.0.0.1:3000/page", {}, policy) == (False, "malformed_request")

    # scan モードで状態変更許可時
    scan_policy = ControlProxyPolicy(
        allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}),
        allow_request_body=True,
        entry_url="http://127.0.0.1:3000/",
        target_urls=("http://127.0.0.1:3000/",),
        exclude_urls=("/logout",),
    )
    assert decide("POST", "http://127.0.0.1:3000/api", {"Content-Length": "10"}, scan_policy) == (True, "allowed")
    assert decide("POST", "http://127.0.0.1:3000/logout", {"Content-Length": "10"}, scan_policy) == (
        False,
        "excluded_url",
    )
    assert decide("CONNECT", "127.0.0.1:443", {}, scan_policy) == (False, "https_not_decryptable")


def test_build_phase3a_exclude_regexes_layer1():
    """第 1 層の excludeRegexes 変換がパス・フル URL・ワイルドカードを JS 正規表現へ変換する。"""
    rxs = build_phase3a_exclude_regexes([
        "/logout",
        "http://127.0.0.1:3000/admin/*",
        "/danger/＊",
        "/logout",  # 重複除去
    ])
    assert len(rxs) == 3
    import re

    assert re.search(rxs[0], "http://127.0.0.1:3000/logout")
    assert not re.search(rxs[0], "http://127.0.0.1:3000/logout2")
    assert re.search(rxs[1], "http://127.0.0.1:3000/admin/delete")
    assert re.search(rxs[2], "http://127.0.0.1:3000/danger/item")


def test_control_proxy_blocks_redacts_and_handles_upstream_502_and_empty_probe():
    """プロキシの 403 遮断・URL 秘匿・502 上流エラー・空 TCP 疎通（proxyCheck）を検証する。"""
    # 未使用ポートを上流エラー（502）テスト用に確保
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        dead_port = s.getsockname()[1]

    policy = ControlProxyPolicy(
        entry_url=f"http://127.0.0.1:{dead_port}/",
        target_urls=(f"http://127.0.0.1:{dead_port}/",),
        exclude_urls=("/secret",),
    )

    async def _run():
        proxy = SasoriControlProxy(policy, upstream_timeout=1.5)
        host, port = await proxy.start()
        try:
            # 1. Sasori proxyCheck 相当の空 TCP 接続→即クローズでエラーが記録されないこと
            reader, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
            await asyncio.sleep(0.05)
            assert proxy.wave_errors() == []
            assert proxy.is_alive() is True

            # 2. 除外 URL へのリクエスト（機密クエリ付き）-> 403 + redact_url
            async with httpx.AsyncClient(
                proxy=f"http://{host}:{port}",
                trust_env=False,
                timeout=3.0,
            ) as client:
                r_excl = await client.get(
                    f"http://127.0.0.1:{dead_port}/secret?token=supersecret123"
                )
                assert r_excl.status_code == 403

                # 3. 許可 URL だが上流が落ちている -> 502 + wave_errors 記録（token 秘匿）
                r_502 = await client.get(
                    f"http://127.0.0.1:{dead_port}/alive?api_key=mykey999"
                )
                assert r_502.status_code == 502

            notes = proxy.wave_errors()
            assert any(n.startswith("control_proxy_blocked:excluded_url:") for n in notes)
            assert any(n.startswith("control_proxy_upstream_error:") for n in notes)
            joined = "\n".join(notes)
            assert "supersecret123" not in joined
            assert "mykey999" not in joined
        finally:
            await proxy.stop()
            assert proxy.is_alive() is False

    asyncio.run(_run())


def test_sasori_provider_aborts_and_fails_when_control_proxy_crashes(tmp_path: Path):
    """プロキシのタスクが落ちたら Sasori 実行を中断して failed にし、停止を完了する。"""
    root = tmp_path / "mock_sasori"
    (root / "dist" / "bin").mkdir(parents=True)
    # 起動して health/start/running を返し続ける最小モック API
    (root / "dist" / "bin" / "index.js").write_text(
        """
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

host = "127.0.0.1"
port = int(sys.argv[sys.argv.index("--port") + 1])

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _j(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health":
            self._j(200, {"status": "ok"})
        elif self.path.startswith("/api/v1/scans/"):
            self._j(200, {"id": "s1", "status": "running"})
        else:
            self._j(404, {})
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        if ln: self.rfile.read(ln)
        self._j(201, {"id": "s1", "status": "running"})
    def do_DELETE(self):
        self._j(200, {"id": "s1", "status": "stopped"})

HTTPServer((host, port), H).serve_forever()
""",
        encoding="utf-8",
    )
    (root / "dist" / ".vulix-sasori-sha").write_text(SASORI_PINNED_SHA + "\n", encoding="utf-8")

    created_proxies: list[SasoriControlProxy] = []

    def _proxy_factory(policy: ControlProxyPolicy) -> SasoriControlProxy:
        p = SasoriControlProxy(policy)
        created_proxies.append(p)
        return p

    async def _run():
        provider = SasoriProvider(
            feature_enabled=True,
            sasori_dir=str(root),
            node_executable=sys.executable,
            state_base_dir=tmp_path / "state",
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            concurrency_semaphore=asyncio.Semaphore(1),
            control_proxy_factory=_proxy_factory,
        )

        async def _crash_proxy_soon():
            while not created_proxies or not created_proxies[0].is_alive():
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.1)
            # プロキシの serve_task を強制キャンセルして異常終了を模擬
            task = created_proxies[0]._serve_task
            assert task is not None
            task.cancel()

        crasher = asyncio.create_task(_crash_proxy_soon())
        try:
            res = await provider.run("http://127.0.0.1:9100/", max_duration_seconds=10.0)
        finally:
            await crasher
        return res

    result = asyncio.run(_run())
    assert result.state == CrawlerProviderState.FAILED
    assert result.reason == "control_proxy_crashed"
    assert result.completeness == "partial"
    assert created_proxies and created_proxies[0].is_alive() is False


def test_sasori_crawler_runs_independently_and_combined_with_http_and_manual(tmp_path: Path):
    """sasori_crawler が http_crawler / manual_observation と独立・併用で実行できることを確認する。"""
    # 最小 loopback HTTP サーバ（http_crawler の実通信先）
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class _SimpleHandler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            body = b"<html><body><a href='/p2'>p2</a></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), _SimpleHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        scope = ScopePolicy(
            target_urls=(f"http://127.0.0.1:{port}/",),
            exclude_urls=("/logout",),
        )
        captured_kwargs: list[dict] = []

        class _StubSasoriProvider:
            def __init__(self, **kw):
                captured_kwargs.append(kw)

            async def run(self, entry_url, **kw):
                from wscan.crawler_provider import CrawlerRunResult

                return CrawlerRunResult(
                    provider="sasori",
                    state=CrawlerProviderState.COMPLETED,
                    completeness="complete",
                    completeness_reasons=("scan_completed",),
                    node_count=2,
                )

        async def _run_combo():
            mgr = WorkspaceExplorationManager()
            await mgr.start_methods(
                principal="p1",
                assessment_id="default",
                scan_id="",
                methods=["http_crawler", "sasori_crawler", "manual_observation"],
                scope_policy=scope,
                budget=DEFAULT_EXPLORATION_BUDGET,
                exploration_only_enabled=True,
                sasori_crawl_enabled=True,
                sasori_provider_factory=lambda **kw: _StubSasoriProvider(**kw),
            )
            for mid in ("http_crawler", "sasori_crawler"):
                task = mgr._tasks.get(("p1", "default", mid))
                if task is not None:
                    await task
            states = mgr.get_method_states("p1", "default")
            await mgr.stop_methods(principal="p1", assessment_id="default", method="manual_observation")
            return states

        states = asyncio.run(_run_combo())
        assert states["http_crawler"]["state"] == "completed"
        assert states["sasori_crawler"]["state"] == "completed"
        assert states["sasori_crawler"]["observed_count"] == 2
        assert states["manual_observation"]["state"] == "running"
        assert len(captured_kwargs) == 1
        assert captured_kwargs[0]["scope_policy"] == scope
        assert set(captured_kwargs[0]["allowed_methods"]) == set(SAFE_READ_ONLY_HTTP_METHODS)
        assert captured_kwargs[0]["allow_request_body"] is False
    finally:
        srv.shutdown()
        srv.server_close()


def test_scan_engine_sasori_method_policy_follows_allow_state_changing_probes(monkeypatch):
    """ScanEngine 経路では allow_state_changing_probes に従い、既定は読み取りのみとする。"""
    from wscan.crawler_provider import CrawlerRunResult
    from wscan.engine import ScanEngine

    captured: list[dict] = []

    class _CaptureProvider:
        def __init__(self, **kw):
            captured.append(kw)

        async def run(self, entry_url, **kw):
            return CrawlerRunResult(
                provider="sasori",
                state=CrawlerProviderState.COMPLETED,
                completeness="complete",
                node_count=1,
            )

    import wscan.sasori_provider as sp_mod

    monkeypatch.setattr(sp_mod, "SasoriProvider", _CaptureProvider)

    eng_ro = ScanEngine.__new__(ScanEngine)
    eng_ro.sasori_crawl = True
    eng_ro.sasori_dir = ""
    eng_ro.sasori_required = False
    eng_ro.controller = None
    eng_ro.target_url = "http://127.0.0.1:8000/"
    eng_ro.target_urls = ["http://127.0.0.1:8000/"]
    eng_ro.access_urls = []
    eng_ro.exclude_urls = ["/logout"]
    eng_ro.login_url = ""
    eng_ro.allowed_external_origins = []
    eng_ro.depth = 2
    eng_ro.headless = True
    eng_ro.allow_state_changing_probes = False
    eng_ro.wave_errors = []
    asyncio.run(eng_ro._run_sasori_provider_phase2())

    eng_rw = ScanEngine.__new__(ScanEngine)
    eng_rw.sasori_crawl = True
    eng_rw.sasori_dir = ""
    eng_rw.sasori_required = False
    eng_rw.controller = None
    eng_rw.target_url = "http://127.0.0.1:8000/"
    eng_rw.target_urls = ["http://127.0.0.1:8000/"]
    eng_rw.access_urls = []
    eng_rw.exclude_urls = ["/logout"]
    eng_rw.login_url = ""
    eng_rw.allowed_external_origins = []
    eng_rw.depth = 2
    eng_rw.headless = True
    eng_rw.allow_state_changing_probes = True
    eng_rw.wave_errors = []
    asyncio.run(eng_rw._run_sasori_provider_phase2())

    assert len(captured) == 2
    assert set(captured[0]["allowed_methods"]) == set(SAFE_READ_ONLY_HTTP_METHODS)
    assert captured[0]["allow_request_body"] is False
    assert "POST" in captured[1]["allowed_methods"]
    assert captured[1]["allow_request_body"] is True


def test_normal_scan_engine_path_enforces_exclude_and_scope_via_control_proxy(tmp_path: Path):
    """通常スキャン経路（ScanEngine._run_sasori_provider_phase2）でも制御プロキシと excludeRegexes が効き、
    除外 URL とスコープ外への実送信が 0 件であることを確認する。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import threading
    from wscan.engine import ScanEngine

    target_hits: list[tuple[str, str]] = []
    oos_hits: list[tuple[str, str]] = []

    class _TargetH(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def _rec(self, m: str):
            target_hits.append((m, self.path))
            b = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_GET(self): self._rec("GET")
        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            if ln: self.rfile.read(ln)
            self._rec("POST")

    class _OosH(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            oos_hits.append(("GET", self.path))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"no")

    target_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TargetH)
    oos_srv = ThreadingHTTPServer(("127.0.0.1", 0), _OosH)
    t_port = target_srv.server_address[1]
    o_port = oos_srv.server_address[1]
    threading.Thread(target=target_srv.serve_forever, daemon=True).start()
    threading.Thread(target=oos_srv.serve_forever, daemon=True).start()

    # モック Sasori: POST /api/v1/scans で渡された browser.proxy 経由で許可/除外/スコープ外/POST を送る
    root = tmp_path / "mock_sasori_normal"
    (root / "dist" / "bin").mkdir(parents=True)
    payload_dump = tmp_path / "received_payload.json"
    (root / "dist" / "bin" / "index.js").write_text(
        f"""
import json, sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

host = "127.0.0.1"
port = int(sys.argv[sys.argv.index("--port") + 1])
TARGET_PORT = {t_port}
OOS_PORT = {o_port}
DUMP_PATH = {str(payload_dump)!r}

def send_via_proxy(proxy_url, method, url, body=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({{"http": proxy_url}}))
    req = urllib.request.Request(url, data=body, method=method)
    try:
        with opener.open(req, timeout=3) as resp:
            return resp.status
    except urllib.error.HTTPError as e:
        return e.code

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _j(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def do_GET(self):
        if self.path == "/health":
            self._j(200, {{"status": "ok"}})
        elif self.path == "/api/v1/scans/s1":
            self._j(200, {{"id": "s1", "status": "completed"}})
        elif self.path == "/api/v1/scans/s1/inventory":
            self._j(200, {{"states": [{{"url": f"http://127.0.0.1:{{TARGET_PORT}}/"}}], "stats": {{}}}})
        elif self.path == "/api/v1/scans/s1/crawl-graph":
            self._j(200, {{"nodes": [{{"url": f"http://127.0.0.1:{{TARGET_PORT}}/"}}], "edges": []}})
        else:
            self._j(404, {{}})
    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(ln).decode("utf-8"))
        with open(DUMP_PATH, "w", encoding="utf-8") as f:
            json.dump(body, f)
        px = body["browser"]["proxy"]
        proxy_url = f"http://{{px['host']}}:{{px['port']}}"
        send_via_proxy(proxy_url, "GET", f"http://127.0.0.1:{{TARGET_PORT}}/allowed")
        send_via_proxy(proxy_url, "GET", f"http://127.0.0.1:{{TARGET_PORT}}/logout")
        send_via_proxy(proxy_url, "GET", f"http://127.0.0.1:{{OOS_PORT}}/leak")
        send_via_proxy(proxy_url, "POST", f"http://127.0.0.1:{{TARGET_PORT}}/mutate", b"a=1")
        self._j(201, {{"id": "s1", "status": "running"}})
    def do_DELETE(self):
        self._j(200, {{"id": "s1", "status": "stopped"}})

HTTPServer((host, port), H).serve_forever()
""",
        encoding="utf-8",
    )
    (root / "dist" / ".vulix-sasori-sha").write_text(SASORI_PINNED_SHA + "\n", encoding="utf-8")

    try:
        import json
        import wscan.sasori_provider as sp_mod

        orig_init = sp_mod.SasoriProvider.__init__

        def _patched_init(self, *a, **kw):
            kw.setdefault("node_executable", sys.executable)
            kw.setdefault("state_base_dir", tmp_path / "state")
            kw.setdefault("poll_interval_seconds", 0.05)
            kw.setdefault("concurrency_semaphore", asyncio.Semaphore(1))
            orig_init(self, *a, **kw)

        sp_mod.SasoriProvider.__init__ = _patched_init
        try:
            eng = ScanEngine.__new__(ScanEngine)
            eng.sasori_crawl = True
            eng.sasori_dir = str(root)
            eng.sasori_required = False
            eng.controller = None
            eng.target_url = f"http://127.0.0.1:{t_port}/"
            eng.target_urls = [f"http://127.0.0.1:{t_port}/"]
            eng.access_urls = []
            eng.exclude_urls = ["/logout"]
            eng.login_url = ""
            eng.allowed_external_origins = []
            eng.depth = 2
            eng.headless = True
            eng.allow_state_changing_probes = False
            eng.wave_errors = []
            res = asyncio.run(eng._run_sasori_provider_phase2())
        finally:
            sp_mod.SasoriProvider.__init__ = orig_init

        assert res.state == CrawlerProviderState.COMPLETED
        dumped = json.loads(payload_dump.read_text(encoding="utf-8"))
        assert dumped["browser"]["proxy"]["enabled"] is True
        assert len(dumped["crawler"]["excludeRegexes"]) == 1

        # 許可 GET のみ到達し、除外 URL・POST・スコープ外は 0 件
        assert target_hits == [("GET", "/allowed")]
        assert oos_hits == []
        assert any("control_proxy_blocked:excluded_url:" in e for e in eng.wave_errors)
        assert any("control_proxy_blocked:out_of_scope:" in e for e in eng.wave_errors)
        assert any("control_proxy_blocked:method_blocked:" in e for e in eng.wave_errors)
    finally:
        target_srv.shutdown()
        target_srv.server_close()
        oos_srv.shutdown()
        oos_srv.server_close()
