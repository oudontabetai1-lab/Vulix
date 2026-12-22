"""Sasori 制御プロキシの結合テスト（loopback サーバー・実ソケット使用のため必須 CI からは除外）。

``decide`` の純粋判定と結線は ``test_sasori_control_proxy.py``（必須 CI）に残し、
ここでは実プロキシ・上流サーバー・プロバイダ/エンジン経路との結合を検証する。
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
import sys
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest

from wscan.crawler_provider import CrawlerProviderState, CrawlerRunResult
from wscan.passive_observation import ObservationConfig
from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from wscan.runtime_scope_guard import ScopePolicy
from wscan.sasori_control_proxy import ControlProxyPolicy, SasoriControlProxy, decide
from wscan.sasori_provider import (
    SASORI_PINNED_SHA,
    SasoriProvider,
    build_phase3a_exclude_regexes,
    build_sasori_scan_payload,
)
from wscan.workspace_exploration import (
    DEFAULT_EXPLORATION_BUDGET,
    WorkspaceExplorationManager,
    evaluate_exploration_methods,
    summarize_auth_session_status,
)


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


class _SimpleTargetServer:
    """http_crawler と scope 用の最小 loopback HTML サーバー。"""

    def __enter__(self) -> str:
        from http.server import BaseHTTPRequestHandler, HTTPServer

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                body = b"<html><body><a href='/p2'>p2</a></body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = HTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self._srv.server_address[1]}/"

    def __exit__(self, *exc_info):
        self._srv.shutdown()
        self._srv.server_close()


def _write_test_storage_state(path: Path) -> str:
    """認証済みセッション選択として検証される最小 storage_state を書き出す。"""
    path.write_text(
        json.dumps({
            "cookies": [{
                "name": "sid",
                "value": "test-session-value",
                "domain": "127.0.0.1",
                "path": "/",
            }],
            "origins": [],
        }),
        encoding="utf-8",
    )
    return str(path)


class _StubObservationPipeline:
    def __init__(self) -> None:
        self.config = ObservationConfig(enabled=False)
        self.started = False

    async def start(self) -> None:
        self.started = True

    def configure(self, config: ObservationConfig) -> None:
        self.config = config

    def list_envelopes(self, limit: int = 0) -> list:
        return []


class _StubExplorationServer:
    """WorkspaceExplorationManager の LLM 実行・手動観測・監査保存先を満たす最小サーバー。"""

    def __init__(self, *, scan_dir: Path, storage_state_path: str) -> None:
        self.scan_dir = scan_dir
        self.llm_cfg = {"provider": "ollama", "ollama_model": "fake-local-model"}
        self.default_scan_cfg = {
            "toggles": {"exploration_only_profile": True},
            "storage_state": storage_state_path,
        }
        self.observation_pipeline = _StubObservationPipeline()
        self._sasori_operator_cfg = None

    def _scan_dir(self, scan_id: str) -> Path | None:
        return self.scan_dir if scan_id else None


def _assert_llm_agent_available(server: _StubExplorationServer, scope: ScopePolicy) -> None:
    auth = summarize_auth_session_status(
        server.default_scan_cfg,
        storage_state_path=server.default_scan_cfg["storage_state"],
    )
    methods = {
        m["id"]: m
        for m in evaluate_exploration_methods(
            llm_cfg=server.llm_cfg,
            exploration_only_enabled=True,
            scope_policy=scope,
            auth_session=auth,
        )
    }
    assert methods["llm_browser_agent"]["available"] is True, methods["llm_browser_agent"]


def _make_fake_agent_scanner(captured: list[dict], run_impl):
    class _FakeAgentBrowserScanner:
        def __init__(self, **kwargs):
            captured.append(kwargs)

        async def run(self):
            return await run_impl()

    return _FakeAgentBrowserScanner


def _stub_sasori_provider(captured: list[dict]):
    class _StubSasoriProvider:
        def __init__(self, **kwargs):
            captured.append(kwargs)

        async def run(self, entry_url, **kwargs):
            return CrawlerRunResult(
                provider="sasori",
                state=CrawlerProviderState.COMPLETED,
                completeness="complete",
                completeness_reasons=("scan_completed",),
                node_count=2,
            )

    return _StubSasoriProvider


def test_sasori_crawler_runs_independently_and_combined_with_llm_browser_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """sasori_crawler と llm_browser_agent を併用し、独立完了・状態非上書き・停止分離を確認する。"""
    import wscan.llm_agent_browser as lab

    with _SimpleTargetServer() as target_url:
        scope = ScopePolicy(target_urls=(target_url,), exclude_urls=("/logout",))
        storage_path = _write_test_storage_state(tmp_path / "combo_llm_storage.json")
        scan_dir = tmp_path / "scan_combo_llm"
        (scan_dir / "exploration").mkdir(parents=True)
        server = _StubExplorationServer(scan_dir=scan_dir, storage_state_path=storage_path)
        _assert_llm_agent_available(server, scope)

        captured_scanner_kwargs: list[dict] = []
        scanner_run_calls: list[bool] = []

        async def _fake_run():
            scanner_run_calls.append(True)
            return SimpleNamespace(error=None)

        monkeypatch.setattr(
            lab,
            "AgentBrowserScanner",
            _make_fake_agent_scanner(captured_scanner_kwargs, _fake_run),
        )
        captured_provider_kwargs: list[dict] = []
        provider_cls = _stub_sasori_provider(captured_provider_kwargs)

        async def _run():
            mgr = WorkspaceExplorationManager(server=server)
            started = await mgr.start_methods(
                principal="p1",
                assessment_id="default",
                scan_id="scan_combo_llm",
                methods=["sasori_crawler", "llm_browser_agent"],
                scope_policy=scope,
                budget=DEFAULT_EXPLORATION_BUDGET,
                exploration_only_enabled=True,
                sasori_crawl_enabled=True,
                sasori_provider_factory=lambda **kw: provider_cls(**kw),
            )
            assert started["methods"]["sasori_crawler"]["state"] == "running"
            assert started["methods"]["llm_browser_agent"]["state"] == "running"
            for mid in ("sasori_crawler", "llm_browser_agent"):
                task = mgr._tasks.get(("p1", "default", mid))
                assert task is not None
                await asyncio.wait_for(task, timeout=10.0)

            states = mgr.get_method_states("p1", "default")
            assert states["sasori_crawler"]["state"] == "completed"
            assert states["llm_browser_agent"]["state"] == "completed"
            assert states["sasori_crawler"]["observed_count"] == 2
            assert states["llm_browser_agent"]["last_reason"] == "完了"
            assert states["http_crawler"]["state"] == "idle"
            assert states["manual_observation"]["state"] == "idle"

            # sasori_crawler を対象に停止しても llm_browser_agent の完了状態は上書きされない。
            await mgr.stop_methods(
                principal="p1", assessment_id="default", method="sasori_crawler"
            )
            after_stop = mgr.get_method_states("p1", "default")
            assert after_stop["llm_browser_agent"]["state"] == "completed"
            assert after_stop["llm_browser_agent"]["last_reason"] == "完了"
            return states

        states = asyncio.run(_run())
        assert states["sasori_crawler"]["state"] == "completed"
        assert states["llm_browser_agent"]["state"] == "completed"
        assert scanner_run_calls == [True]
        assert len(captured_scanner_kwargs) == 1
        assert captured_scanner_kwargs[0]["target_url"] == scope.target_urls[0]
        assert captured_scanner_kwargs[0]["execution_profile"] == "exploration_only"
        assert captured_scanner_kwargs[0]["exploration_only_feature_enabled"] is True
        assert captured_scanner_kwargs[0]["llm_provider"] == "ollama"
        assert len(captured_provider_kwargs) == 1
        assert captured_provider_kwargs[0]["scope_policy"] == scope
        assert set(captured_provider_kwargs[0]["allowed_methods"]) == set(
            SAFE_READ_ONLY_HTTP_METHODS
        )
        assert captured_provider_kwargs[0]["allow_request_body"] is False


def test_sasori_crawler_runs_combined_with_http_llm_and_manual(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """HTTP・LLM・手動・Sasori の 4 方式を同時に開始し、相互に上書きせず完了/継続することを確認する。"""
    import wscan.llm_agent_browser as lab

    with _SimpleTargetServer() as target_url:
        scope = ScopePolicy(target_urls=(target_url,), exclude_urls=("/logout",))
        storage_path = _write_test_storage_state(tmp_path / "combo_all_storage.json")
        scan_dir = tmp_path / "scan_combo_all"
        (scan_dir / "exploration").mkdir(parents=True)
        server = _StubExplorationServer(scan_dir=scan_dir, storage_state_path=storage_path)
        _assert_llm_agent_available(server, scope)

        captured_scanner_kwargs: list[dict] = []

        async def _fake_run():
            return SimpleNamespace(error=None)

        monkeypatch.setattr(
            lab,
            "AgentBrowserScanner",
            _make_fake_agent_scanner(captured_scanner_kwargs, _fake_run),
        )
        captured_provider_kwargs: list[dict] = []
        provider_cls = _stub_sasori_provider(captured_provider_kwargs)

        async def _run():
            mgr = WorkspaceExplorationManager(server=server)
            await mgr.start_methods(
                principal="p1",
                assessment_id="default",
                scan_id="scan_combo_all",
                methods=[
                    "http_crawler",
                    "llm_browser_agent",
                    "manual_observation",
                    "sasori_crawler",
                ],
                scope_policy=scope,
                budget=DEFAULT_EXPLORATION_BUDGET,
                exploration_only_enabled=True,
                sasori_crawl_enabled=True,
                sasori_provider_factory=lambda **kw: provider_cls(**kw),
            )
            for mid in ("http_crawler", "sasori_crawler", "llm_browser_agent"):
                task = mgr._tasks.get(("p1", "default", mid))
                if task is not None:
                    await asyncio.wait_for(task, timeout=10.0)

            states = mgr.get_method_states("p1", "default")
            assert states["http_crawler"]["state"] == "completed"
            assert states["http_crawler"]["observed_count"] >= 1
            assert states["sasori_crawler"]["state"] == "completed"
            assert states["sasori_crawler"]["observed_count"] == 2
            assert states["llm_browser_agent"]["state"] == "completed"
            assert states["llm_browser_agent"]["last_reason"] == "完了"
            assert states["manual_observation"]["state"] == "running"
            assert server.observation_pipeline.started is True

            stopped = await mgr.stop_methods(
                principal="p1", assessment_id="default", method="manual_observation"
            )
            assert stopped["methods"]["manual_observation"]["state"] == "stopped"
            assert stopped["methods"]["http_crawler"]["state"] == "completed"
            assert stopped["methods"]["sasori_crawler"]["state"] == "completed"
            assert stopped["methods"]["llm_browser_agent"]["state"] == "completed"

        asyncio.run(_run())
        assert len(captured_scanner_kwargs) == 1
        assert len(captured_provider_kwargs) == 1


def test_stop_sasori_crawler_does_not_affect_running_llm_browser_agent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """実行中に sasori_crawler を停止しても、llm_browser_agent は影響を受けず完了する。"""
    import wscan.llm_agent_browser as lab

    with _SimpleTargetServer() as target_url:
        scope = ScopePolicy(target_urls=(target_url,), exclude_urls=("/logout",))
        storage_path = _write_test_storage_state(tmp_path / "stop_isolation_storage.json")
        scan_dir = tmp_path / "scan_stop_isolation"
        (scan_dir / "exploration").mkdir(parents=True)
        server = _StubExplorationServer(scan_dir=scan_dir, storage_state_path=storage_path)
        _assert_llm_agent_available(server, scope)
        captured_scanner_kwargs: list[dict] = []

        async def _run():
            sasori_started = asyncio.Event()
            llm_started = asyncio.Event()
            llm_release = asyncio.Event()

            async def _fake_run():
                llm_started.set()
                await llm_release.wait()
                return SimpleNamespace(error=None)

            monkeypatch.setattr(
                lab,
                "AgentBrowserScanner",
                _make_fake_agent_scanner(captured_scanner_kwargs, _fake_run),
            )

            class _GatedSasoriProvider:
                def __init__(self, **kwargs):
                    self.kwargs = kwargs

                async def run(self, entry_url, **kwargs):
                    sasori_started.set()
                    await asyncio.Event().wait()

            mgr = WorkspaceExplorationManager(server=server)
            await mgr.start_methods(
                principal="p1",
                assessment_id="default",
                scan_id="scan_stop_isolation",
                methods=["sasori_crawler", "llm_browser_agent"],
                scope_policy=scope,
                budget=DEFAULT_EXPLORATION_BUDGET,
                exploration_only_enabled=True,
                sasori_crawl_enabled=True,
                sasori_provider_factory=lambda **kw: _GatedSasoriProvider(**kw),
            )
            llm_task = mgr._tasks.get(("p1", "default", "llm_browser_agent"))
            sasori_task = mgr._tasks.get(("p1", "default", "sasori_crawler"))
            assert llm_task is not None and sasori_task is not None
            await asyncio.wait_for(
                asyncio.gather(sasori_started.wait(), llm_started.wait()),
                timeout=5.0,
            )

            stopped = await mgr.stop_methods(
                principal="p1", assessment_id="default", method="sasori_crawler"
            )
            assert stopped["methods"]["sasori_crawler"]["state"] in ("cancelled", "stopped")
            assert stopped["methods"]["llm_browser_agent"]["state"] == "running"
            assert not llm_task.done()

            llm_release.set()
            await asyncio.wait_for(llm_task, timeout=5.0)
            states = mgr.get_method_states("p1", "default")
            assert states["llm_browser_agent"]["state"] == "completed"
            assert states["sasori_crawler"]["state"] in ("cancelled", "stopped")
            assert sasori_task.done()

        asyncio.run(_run())
        assert len(captured_scanner_kwargs) == 1


def test_normal_scan_engine_path_enforces_exclude_and_scope_via_control_proxy(tmp_path: Path):
    """通常スキャン経路（ScanEngine._run_sasori_provider_phase2）でも制御プロキシと excludeRegexes が効き、
    除外 URL とスコープ外への実送信が 0 件であることを確認する。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


# --- 実プロキシと loopback 上流サーバーによる結合テスト（H-C / M-A / Low） ---


async def _raw_proxy_request(
    proxy_host: str,
    proxy_port: int,
    method: str,
    url: str,
    extra_headers: tuple[tuple[str, str], ...] = (),
    *,
    timeout: float = 5.0,
) -> bytes:
    reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
    lines = [f"{method} {url} HTTP/1.1", f"Host: {urlsplit(url).netloc}"]
    lines.extend(f"{k}: {v}" for k, v in extra_headers)
    lines.append("Connection: close")
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
    await writer.drain()
    try:
        return await asyncio.wait_for(reader.read(), timeout=timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def _status_of(raw_response: bytes) -> int:
    first = raw_response.split(b"\r\n", 1)[0]
    parts = first.split(b" ")
    return int(parts[1]) if len(parts) >= 2 else 0


def test_control_proxy_stop_during_streaming_sse_returns_promptly(monkeypatch):
    """H-C: SSE 等の終わらない上流応答を処理中でも stop() はハンドラをキャンセルして即時復帰する。"""
    async def _run():
        sse_started = asyncio.Event()
        sse_ended = asyncio.Event()

        async def _sse_handler(reader, writer):
            try:
                while True:
                    line = await reader.readline()
                    if not line or line in (b"\r\n", b"\n"):
                        break
            except Exception:
                pass
            try:
                writer.write(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/event-stream\r\n"
                    b"Cache-Control: no-cache\r\n\r\n"
                )
                await writer.drain()
                sse_started.set()
                while True:
                    writer.write(b"data: tick\n\n")
                    await writer.drain()
                    await asyncio.sleep(0.02)
            except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
                pass
            finally:
                sse_ended.set()
                try:
                    writer.close()
                except Exception:
                    pass

        upstream = await asyncio.start_server(_sse_handler, "127.0.0.1", 0)
        upstream_port = int(upstream.sockets[0].getsockname()[1])
        entry = f"http://127.0.0.1:{upstream_port}/"
        proxy = SasoriControlProxy(
            ControlProxyPolicy(
                entry_url=entry,
                target_urls=(entry,),
                exclude_urls=(),
            )
        )
        proxy_host, proxy_port = await proxy.start()
        client_writer = None
        try:
            reader, client_writer = await asyncio.open_connection(proxy_host, proxy_port)
            client_writer.write(
                (
                    f"GET http://127.0.0.1:{upstream_port}/events HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{upstream_port}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("latin-1")
            )
            await client_writer.drain()
            await asyncio.wait_for(sse_started.wait(), timeout=5.0)
            await asyncio.sleep(0.1)  # プロキシのハンドラが上流ストリーム読み取り中になるのを待つ

            await asyncio.wait_for(proxy.stop(), timeout=2.0)
            assert proxy.is_alive() is False
            # 3.11 では wait_closed が待たなくても、ハンドラキャンセルにより上流接続が閉じることまで確認する
            await asyncio.wait_for(sse_ended.wait(), timeout=2.0)
        finally:
            # 後始末にも期限を付ける（修正前のコードでは stop() が戻らず、失敗でなくハングになるため）
            if client_writer is not None:
                client_writer.close()
                try:
                    await asyncio.wait_for(client_writer.wait_closed(), timeout=2.0)
                except Exception:
                    pass
            try:
                await asyncio.wait_for(proxy.stop(), timeout=2.0)
            except Exception:
                pass
            upstream.close()
            try:
                await asyncio.wait_for(upstream.wait_closed(), timeout=2.0)
            except Exception:
                pass

    # 修正前の stop() は CancelledError を握りつぶすため、イベントループ内の期限では止められない。
    # ループごと別スレッドで動かし、外側の join 期限で「ハングではなく失敗」にする。
    errors: list[BaseException] = []

    def _target() -> None:
        try:
            asyncio.run(_run())
        except BaseException as exc:  # noqa: BLE001 - スレッド外へ伝える
            errors.append(exc)

    worker = threading.Thread(target=_target, daemon=True)
    worker.start()
    worker.join(timeout=15.0)
    assert not worker.is_alive(), "control proxy stop() did not return during a streaming response"
    if errors:
        raise errors[0]


def test_control_proxy_enforces_request_deadline_and_response_size_limit():
    """H-C: リクエスト全体期限と応答サイズ上限を超えたら 502 を返し、理由を notes に記録する。"""
    async def _run():
        async def _handler(reader, writer):
            try:
                line = await reader.readline()
                while True:
                    hdr = await reader.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                target = line.split(b" ")[1].decode("latin-1") if b" " in line else "/"
                if "/slow" in target:
                    await asyncio.sleep(5.0)
                    body = b"late"
                else:
                    body = b"x" * 1024
                try:
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    await writer.drain()
                except Exception:
                    pass
            except asyncio.CancelledError:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        upstream = await asyncio.start_server(_handler, "127.0.0.1", 0)
        upstream_port = int(upstream.sockets[0].getsockname()[1])
        entry = f"http://127.0.0.1:{upstream_port}/"
        proxy = SasoriControlProxy(
            ControlProxyPolicy(entry_url=entry, target_urls=(entry,), exclude_urls=()),
            max_request_duration=0.4,
            max_response_bytes=64,
            upstream_timeout=5.0,
        )
        proxy_host, proxy_port = await proxy.start()
        try:
            slow_resp = await _raw_proxy_request(
                proxy_host, proxy_port, "GET", f"http://127.0.0.1:{upstream_port}/slow"
            )
            assert _status_of(slow_resp) == 502
            large_resp = await _raw_proxy_request(
                proxy_host, proxy_port, "GET", f"http://127.0.0.1:{upstream_port}/large"
            )
            assert _status_of(large_resp) == 502
            notes = proxy.wave_errors()
            assert any(
                n.startswith("control_proxy_upstream_error:request_deadline_exceeded:")
                for n in notes
            ), notes
            assert any(
                n.startswith("control_proxy_upstream_error:response_too_large:") for n in notes
            ), notes
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_control_proxy_does_not_carry_cookies_and_forwards_browser_cookie():
    """M-A: 上流 Set-Cookie を保持して後続へ付与せず、ブラウザが送った Cookie ヘッダはそのまま転送する。"""
    async def _run():
        seen: list[tuple[str, dict[str, str]]] = []

        async def _handler(reader, writer):
            try:
                line = await reader.readline()
                headers: dict[str, str] = {}
                while True:
                    hdr = await reader.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                    k, _, v = hdr.decode("latin-1").rstrip("\r\n").partition(":")
                    headers[k.strip().lower()] = v.strip()
                target = line.split(b" ")[1].decode("latin-1") if b" " in line else "/"
                seen.append((target, headers))
                body = b"ok"
                extra = "Set-Cookie: session=SECRET; Path=/\r\n" if target.endswith("/set") else ""
                writer.write(
                    (
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        + extra
                        + f"Content-Length: {len(body)}\r\n\r\n"
                    ).encode("latin-1")
                    + body
                )
                await writer.drain()
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        upstream = await asyncio.start_server(_handler, "127.0.0.1", 0)
        upstream_port = int(upstream.sockets[0].getsockname()[1])
        entry = f"http://127.0.0.1:{upstream_port}/"
        proxy = SasoriControlProxy(
            ControlProxyPolicy(entry_url=entry, target_urls=(entry,), exclude_urls=())
        )
        proxy_host, proxy_port = await proxy.start()
        try:
            r1 = await _raw_proxy_request(
                proxy_host, proxy_port, "GET", f"http://127.0.0.1:{upstream_port}/set"
            )
            assert _status_of(r1) == 200
            assert b"session=SECRET" in r1.lower() or b"set-cookie: session=secret" in r1.lower()

            r2 = await _raw_proxy_request(
                proxy_host, proxy_port, "GET", f"http://127.0.0.1:{upstream_port}/check"
            )
            assert _status_of(r2) == 200
            assert len(seen) == 2
            assert "cookie" not in seen[1][1], f"cookie carried over: {seen[1][1]}"

            r3 = await _raw_proxy_request(
                proxy_host,
                proxy_port,
                "GET",
                f"http://127.0.0.1:{upstream_port}/check",
                extra_headers=(("Cookie", "browser=1"),),
            )
            assert _status_of(r3) == 200
            assert seen[2][1].get("cookie") == "browser=1"
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_control_proxy_forces_identity_accept_encoding_and_does_not_follow_redirects():
    """Low: Accept-Encoding を identity 固定し、3xx は追従せず Location のまま返す。"""
    async def _run():
        seen: list[tuple[str, dict[str, str]]] = []

        async def _handler(reader, writer):
            try:
                line = await reader.readline()
                headers: dict[str, str] = {}
                while True:
                    hdr = await reader.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                    k, _, v = hdr.decode("latin-1").rstrip("\r\n").partition(":")
                    headers[k.strip().lower()] = v.strip()
                target = line.split(b" ")[1].decode("latin-1") if b" " in line else "/"
                seen.append((target, headers))
                if target.endswith("/redir"):
                    writer.write(
                        b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"
                    )
                else:
                    body = b"plain"
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                await writer.drain()
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        upstream = await asyncio.start_server(_handler, "127.0.0.1", 0)
        upstream_port = int(upstream.sockets[0].getsockname()[1])
        entry = f"http://127.0.0.1:{upstream_port}/"
        proxy = SasoriControlProxy(
            ControlProxyPolicy(entry_url=entry, target_urls=(entry,), exclude_urls=())
        )
        proxy_host, proxy_port = await proxy.start()
        try:
            r_ok = await _raw_proxy_request(
                proxy_host,
                proxy_port,
                "GET",
                f"http://127.0.0.1:{upstream_port}/page",
                extra_headers=(("Accept-Encoding", "br, zstd, gzip"),),
            )
            assert _status_of(r_ok) == 200
            assert seen[0][1].get("accept-encoding") == "identity"

            r_redir = await _raw_proxy_request(
                proxy_host, proxy_port, "GET", f"http://127.0.0.1:{upstream_port}/redir"
            )
            assert _status_of(r_redir) == 302
            assert b"location: /next" in r_redir.lower()
            # プロキシが 3xx を追従して /next へアクセスしていないこと
            assert [p for p, _ in seen] == ["/page", "/redir"]
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_control_proxy_rejects_non_ascii_and_huge_content_length_403():
    """Low: 非 ASCII 数字・巨大桁の Content-Length でも 403 に fail-closed する（例外で接続を落とさない）。"""
    policy = ControlProxyPolicy(
        entry_url="http://127.0.0.1:3000/",
        target_urls=("http://127.0.0.1:3000/",),
        exclude_urls=(),
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "²"}, policy) == (
        False,
        "malformed_request",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "9" * 5000}, policy) == (
        False,
        "malformed_request",
    )

    async def _run():
        async def _handler(reader, writer):
            # ここまで到達したら失敗（許可されていない）
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno")
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(_handler, "127.0.0.1", 0)
        upstream_port = int(upstream.sockets[0].getsockname()[1])
        entry = f"http://127.0.0.1:{upstream_port}/"
        proxy = SasoriControlProxy(
            ControlProxyPolicy(entry_url=entry, target_urls=(entry,), exclude_urls=())
        )
        proxy_host, proxy_port = await proxy.start()
        try:
            # 生ソケットで非 ASCII Content-Length を送る（httpx はヘッダ値の検証で送信前に弾くため）
            reader, writer = await asyncio.open_connection(proxy_host, proxy_port)
            raw = (
                f"GET http://127.0.0.1:{upstream_port}/page HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{upstream_port}\r\n"
                "Content-Length: \u00b2\r\n"
                "Connection: close\r\n\r\n"
            ).encode("utf-8")
            writer.write(raw)
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout=5.0)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            assert _status_of(data) == 403
            assert any(
                n.startswith("control_proxy_blocked:malformed_request:")
                for n in proxy.wave_errors()
            )
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())
