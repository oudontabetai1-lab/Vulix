"""Sasori Provider のライフサイクル結合テスト（loopback モックサーバー＋別セッション孫プロセス＋ScanEngine.run()）。

Sasori 実体は使わず、``sys.executable`` で起動するモック REST サーバー＋別セッション孫プロセス
（Puppeteer の ``detached: true`` Chromium 相当）を用いて以下を検証する:
- 正常完了 / 0 件完了（unknown） / 相対 sasori_dir / env 秘匿隔離 / --host 127.0.0.1 固定
- 起動失敗（crash / POST 400 例外捕捉と BFS フォールバック）
- 実行中クラッシュ・タイムアウトでの別セッション孫プロセス回収（孤児ゼロ）
- inventory / crawl-graph 取得失敗時に偽の complete を出さないこと
- ScanController 経由の取消（DELETE 後の協調停止猶予 → SIGTERM/SIGKILL）
- 実 ``ScanEngine.run()`` 配線（未導入→BFS 続行、required=true→failed）
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import textwrap
import time
from types import SimpleNamespace

import pytest

from wscan.crawler_provider import CrawlerProviderState
from wscan.engine import ScanEngine
from wscan.intervention import ScanController
from wscan.sasori_provider import SASORI_PINNED_SHA, SasoriProvider

_MOCK_SASORI_SCRIPT = textwrap.dedent(
    """\
    import json
    import os
    import signal
    import subprocess
    import sys
    import threading
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    args = sys.argv[1:]
    host = ""
    port = 0
    for idx, val in enumerate(args):
        if val == "--host" and idx + 1 < len(args):
            host = args[idx + 1]
        elif val == "--port" and idx + 1 < len(args):
            port = int(args[idx + 1])

    state_file = os.environ["MOCK_SASORI_STATE_FILE"]
    mode = os.environ.get("MOCK_SASORI_MODE", "complete")

    # 孫プロセスを 1 つ生む（MOCK_SASORI_SAME_GROUP=1 なら同一グループ、既定は別セッション）
    same_group = os.environ.get("MOCK_SASORI_SAME_GROUP", "") == "1"
    grandchild = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=(os.name == "posix" and not same_group),
    )
    meta = {
        "host": host,
        "port": port,
        "child_pid": os.getpid(),
        "grandchild_pid": grandchild.pid,
        "child_pgid": os.getpgid(0) if hasattr(os, "getpgid") else 0,
        "grandchild_pgid": os.getpgid(grandchild.pid) if hasattr(os, "getpgid") else 0,
        "cwd": os.getcwd(),
        "env_keys": sorted(os.environ.keys()),
        "delete_called": False,
        "delete_at": 0.0,
        "stopped_at": 0.0,
        "sigterm_at": 0.0,
        "payload": None,
    }

    def save_meta():
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)

    save_meta()

    if mode == "fail_start":
        sys.exit(2)

    polls = {"count": 0}
    scan_status = {"value": "running"}

    def _on_sigterm(signum, frame):
        meta["sigterm_at"] = time.monotonic()
        save_meta()
        if mode != "ignore_sigterm":
            os._exit(0)

    signal.signal(signal.SIGTERM, _on_sigterm)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            return

        def _send(self, code, body):
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"status": "ok"})
                return
            if self.path == "/api/v1/scans/scan-1":
                polls["count"] += 1
                if mode == "crash_mid_scan" and polls["count"] >= 2:
                    os._exit(3)
                if mode in ("complete", "empty", "inventory_500", "graph_500") and polls["count"] >= 2:
                    scan_status["value"] = "completed"
                elif mode == "remote_failed" and polls["count"] >= 2:
                    scan_status["value"] = "failed"
                self._send(200, {"id": "scan-1", "status": scan_status["value"]})
                return
            if self.path == "/api/v1/scans/scan-1/inventory":
                if mode == "inventory_500":
                    self._send(500, {"error": "inventory_error"})
                    return
                states = [] if mode == "empty" else [{"url": "http://127.0.0.1:9000/", "crawlDepth": 0}]
                self._send(200, {"stats": {"states": len(states)}, "states": states})
                return
            if self.path == "/api/v1/scans/scan-1/crawl-graph":
                if mode == "graph_500":
                    self._send(500, {"error": "graph_error"})
                    return
                nodes = [] if mode == "empty" else [{"id": "n1", "url": "http://127.0.0.1:9000/"}]
                self._send(200, {"nodes": nodes, "edges": []})
                return
            self._send(404, {"error": "not_found"})

        def do_POST(self):
            if self.path == "/api/v1/scans":
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                meta["payload"] = json.loads(raw.decode("utf-8"))
                save_meta()
                if mode == "post_400":
                    self._send(400, {"error": "validation_failed"})
                    return
                self._send(201, {"id": "scan-1", "status": "running"})
                return
            self._send(404, {"error": "not_found"})

        def do_DELETE(self):
            if self.path == "/api/v1/scans/scan-1":
                meta["delete_called"] = True
                meta["delete_at"] = time.monotonic()
                save_meta()
                if mode == "delayed_coop_stop":
                    def _finish_stop():
                        time.sleep(0.2)
                        scan_status["value"] = "stopped"
                        meta["stopped_at"] = time.monotonic()
                        save_meta()
                    threading.Thread(target=_finish_stop, daemon=True).start()
                    self._send(202, {"id": "scan-1", "status": "stopping"})
                    return
                scan_status["value"] = "stopped"
                meta["stopped_at"] = time.monotonic()
                save_meta()
                self._send(200, {"id": "scan-1", "status": "stopped"})
                return
            self._send(404, {"error": "not_found"})

    server = ThreadingHTTPServer((host, port), Handler)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
    """
)


def _setup_mock_install(tmp_path: Path) -> Path:
    root = tmp_path / "mock_sasori"
    (root / "dist" / "bin").mkdir(parents=True, exist_ok=True)
    (root / "dist" / "bin" / "index.js").write_text(_MOCK_SASORI_SCRIPT, encoding="utf-8")
    (root / "dist" / ".vulix-sasori-sha").write_text(SASORI_PINNED_SHA + "\n", encoding="utf-8")
    return root


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _assert_no_orphans_and_workdir_cleaned(state_file: Path, state_base: Path) -> dict:
    assert state_file.is_file()
    meta = json.loads(state_file.read_text(encoding="utf-8"))
    if os.name == "posix":
        # 孫が別セッション（detached）で起動されていることを確認（H4）
        assert meta["grandchild_pgid"] != meta["child_pgid"]
    deadline = time.monotonic() + 2.5
    while time.monotonic() < deadline and (
        _pid_alive(meta["child_pid"]) or _pid_alive(meta["grandchild_pid"])
    ):
        time.sleep(0.05)
    assert not _pid_alive(meta["child_pid"]), f"child orphan alive: {meta['child_pid']}"
    assert not _pid_alive(meta["grandchild_pid"]), f"grandchild orphan alive: {meta['grandchild_pid']}"
    cwd = Path(meta["cwd"])
    assert state_base.resolve() in cwd.resolve().parents
    assert not cwd.exists()
    return meta


def test_sasori_lifecycle_complete_relative_dir_and_env_isolation(tmp_path: Path, monkeypatch):
    """正常完了・相対 sasori_dir (M4)・--host 127.0.0.1 固定 (M6)・API キー非継承 (L3)。"""
    _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("OPENAI_API_KEY", "sk-must-not-leak")
    monkeypatch.setenv("WSCAN_AUTH_TOKEN", "tok-must-not-leak")
    monkeypatch.chdir(tmp_path)

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir="mock_sasori",  # 相対パス
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "complete"},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.COMPLETED
    assert result.completeness == "complete"
    assert result.node_count == 1
    meta = _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    assert meta["host"] == "127.0.0.1"
    assert meta["payload"]["browser"]["proxy"]["enabled"] is True
    assert meta["payload"]["browser"]["proxy"]["host"] == "127.0.0.1"
    assert int(meta["payload"]["browser"]["proxy"]["port"]) > 0
    assert "OPENAI_API_KEY" not in meta["env_keys"]
    assert "WSCAN_AUTH_TOKEN" not in meta["env_keys"]


def test_sasori_lifecycle_empty_scan_is_unknown(tmp_path: Path):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "empty"},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.UNKNOWN
    assert result.completeness == "unknown"
    assert "empty_scan" in result.completeness_reasons
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize("mode,expected_note", [
    ("inventory_500", "sasori_inventory_fetch_failed:"),
    ("graph_500", "sasori_crawl_graph_fetch_failed:"),
])
def test_sasori_lifecycle_fetch_error_never_returns_complete(tmp_path: Path, mode: str, expected_note: str):
    """M2: 完了後の inventory / crawl-graph 取得失敗を握りつぶさず partial とする。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": mode},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.PARTIAL
    assert result.completeness == "partial"
    assert any(n.startswith(expected_note) for n in result.notes)
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


def test_sasori_lifecycle_post_400_falls_back_instead_of_raising(tmp_path: Path):
    """H3: start_scan の HTTP 400 例外が抜けず FAILED + BFS フォールバックに変換される。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=False,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "post_400"},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=5.0))

    assert result.state == CrawlerProviderState.FAILED
    assert result.completeness == "partial"
    assert result.fallback_provider == "playwright_bfs"
    assert any("HTTPStatusError" in n for n in result.notes)
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize("sasori_required", [False, True])
def test_sasori_lifecycle_mid_scan_crash_kills_detached_grandchild(tmp_path: Path, sasori_required: bool):
    """H4: 実行中クラッシュでも別セッションの孫プロセスが孤児として残らない。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=sasori_required,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "crash_mid_scan"},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.FAILED
    assert result.completeness == "partial"
    assert result.fallback_provider == ("" if sasori_required else "playwright_bfs")
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize("sasori_required", [False, True])
def test_sasori_lifecycle_timeout_kills_detached_grandchild(tmp_path: Path, sasori_required: bool):
    """H4: タイムアウト + SIGTERM 無視でも SIGKILL で別セッション孫プロセスまで回収される。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=sasori_required,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        cooperative_stop_grace_seconds=0.3,
        term_grace_seconds=0.3,
        watchdog_grace_seconds=0.1,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "ignore_sigterm"},
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=0.2))

    assert result.reason == "sasori_timeout"
    assert result.completeness == "partial"
    if sasori_required:
        assert result.state == CrawlerProviderState.FAILED
        assert result.fallback_provider == ""
    else:
        assert result.state == CrawlerProviderState.PARTIAL
        assert result.fallback_provider == "playwright_bfs"
    meta = _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    assert meta["delete_called"] is True


def test_sasori_lifecycle_controller_cancel_waits_cooperative_grace(tmp_path: Path):
    """M5: 取消時の DELETE 後に協調停止猶予を待ってから SIGTERM を送る。"""
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    controller = ScanController()

    async def _run_and_cancel():
        provider = SasoriProvider(
            feature_enabled=True,
            sasori_dir=str(root),
            node_executable=sys.executable,
            controller=controller,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            cooperative_stop_grace_seconds=1.5,
            term_grace_seconds=0.5,
            concurrency_semaphore=asyncio.Semaphore(1),
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "delayed_coop_stop"},
        )

        async def _abort_soon():
            await asyncio.sleep(0.35)
            controller._abort = True

        task = asyncio.create_task(_abort_soon())
        try:
            return await provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0)
        finally:
            await task

    result = asyncio.run(_run_and_cancel())
    assert result.state == CrawlerProviderState.CANCELLED
    assert result.completeness == "partial"
    assert "scan_aborted" in result.completeness_reasons
    meta = _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    assert meta["delete_called"] is True
    assert meta["stopped_at"] >= meta["delete_at"] > 0
    assert meta["sigterm_at"] >= meta["stopped_at"]


class _StubBrowser:
    """実ブラウザを起動せず ScanEngine.run() の Phase 1 配線と終端状態を検証するスタブ。"""

    def __init__(self):
        self.visited: list[str] = []
        self.page = SimpleNamespace(
            url="http://127.0.0.1:9000/",
            context=SimpleNamespace(cookies=self._cookies, add_cookies=self._noop),
        )
        self.network = SimpleNamespace(
            pairs=[],
            clear=lambda: None,
            set_scope_guard=lambda *a, **kw: None,
        )

    async def _cookies(self):
        return []

    async def _noop(self, *a, **kw):
        return None

    async def init(self):
        return None

    async def start(self):
        return None

    async def close(self):
        return None

    def set_scope_guard(self, *a, **kw):
        return None

    def set_coverage_origins(self, *a, **kw):
        return None

    async def set_cookies(self, *a, **kw):
        return None

    async def set_extra_headers(self, *a, **kw):
        return None

    async def get_links(self, *a, **kw):
        return []

    async def get_forms(self, *a, **kw):
        return []

    async def get_external_scripts(self, *a, **kw):
        return []

    async def get_screenshot_b64(self, *a, **kw):
        return ""

    async def get_cookies(self, *a, **kw):
        return []

    async def navigate(self, url: str, retries: int = 0) -> bool:
        self.visited.append(url)
        return True

    async def get_page_source(self) -> str:
        return "<html><body><h1>Home</h1></body></html>"

    async def find_forms(self, max_forms: int = 50):
        return []

    async def get_url_params(self, url: str = ""):
        return []

    async def find_links(self):
        return []

    async def get_external_scripts(self):
        return []

    async def screenshot_b64(self, *a, **kw):
        return ""

    async def take_screenshot_b64(self):
        return ""


def test_scan_engine_run_sasori_unavailable_fallback_and_required_failed(tmp_path: Path, monkeypatch):
    """H1 + M1 + M6: 実 ScanEngine.run() を通し、未導入→BFS 続行と required=true→failed を検証する。"""
    monkeypatch.delenv("WSCAN_SASORI_DIR", raising=False)

    # 1. sasori_required=False: 未導入でも AttributeError 等で落ちず wave_errors に記録して BFS 続行
    eng_fallback = ScanEngine(
        url="http://127.0.0.1:9000/",
        depth=1,
        checks=["xss"],
        headless=True,
        llm_provider="none",
        use_planner=False,
        enable_ai_analysis=False,
        enable_waf_detection=False,
        enable_sitemap_crawl=False,
        open_report=False,
        sarif=False,
        enable_checkpoint=False,
        output_dir=str(tmp_path / "out_fallback"),
        sasori_crawl=True,
        sasori_required=False,
        sasori_dir="",
    )
    stub_fb = _StubBrowser()
    eng_fallback._browser = stub_fb

    asyncio.run(eng_fallback.run())
    assert eng_fallback.headless is True
    assert eng_fallback.sasori_last_result is not None
    assert eng_fallback.sasori_last_result.state == CrawlerProviderState.UNAVAILABLE
    assert "sasori_unavailable:sasori_binary_missing" in eng_fallback.wave_errors
    assert "sasori_fallback_to_bfs:sasori_binary_missing" in eng_fallback.wave_errors
    assert eng_fallback._terminal_status() == "done"
    assert "http://127.0.0.1:9000/" in stub_fb.visited

    # 2. sasori_required=True: フォールバックせず failed（aborted ではない）で中断する
    eng_required = ScanEngine(
        url="http://127.0.0.1:9000/",
        depth=1,
        checks=["xss"],
        headless=True,
        llm_provider="none",
        use_planner=False,
        enable_ai_analysis=False,
        enable_waf_detection=False,
        enable_sitemap_crawl=False,
        open_report=False,
        sarif=False,
        enable_checkpoint=False,
        output_dir=str(tmp_path / "out_required"),
        sasori_crawl=True,
        sasori_required=True,
        sasori_dir="",
    )
    stub_req = _StubBrowser()
    eng_required._browser = stub_req

    with pytest.raises(RuntimeError, match="Sasori required"):
        asyncio.run(eng_required.run())
    assert eng_required.scan_aborted is False
    assert eng_required._terminal_status() == "failed"
    assert "sasori_unavailable:sasori_binary_missing" in eng_required.wave_errors
    assert stub_req.visited == []


def test_pid_reuse_does_not_kill_unrelated_process(tmp_path: Path):
    """N1 + Low 2 回帰テスト: stop() 直前に注入した stale PID（lstart 不一致）を signal 再照合で弾き kill しない。"""
    import subprocess as _sp

    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    unrelated = _sp.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdout=_sp.DEVNULL,
        stderr=_sp.DEVNULL,
        start_new_session=(os.name == "posix"),
    )
    try:
        provider = SasoriProvider(
            feature_enabled=True,
            sasori_dir=str(root),
            node_executable=sys.executable,
            state_base_dir=state_base,
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            concurrency_semaphore=asyncio.Semaphore(1),
            extra_env={"MOCK_SASORI_STATE_FILE": str(state_file), "MOCK_SASORI_MODE": "complete"},
        )
        # run() 完了後・stop() の signal 送信直前に stale エントリを注入し、再照合経路を確実に通す
        orig_stop = provider.stop

        async def _stop_with_stale():
            provider._tracked_descendants[unrelated.pid] = "Mon Jan  1 00:00:00 2000"
            await orig_stop()

        provider.stop = _stop_with_stale  # type: ignore[method-assign]

        result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))
        assert result.state == CrawlerProviderState.COMPLETED
        # 無関係プロセスは SIGTERM/SIGKILL されず生存していること
        assert unrelated.poll() is None
        _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    finally:
        if unrelated.poll() is None:
            unrelated.kill()
            unrelated.wait(timeout=3)


def test_ps_missing_still_kills_same_group_grandchild_and_records_note(tmp_path: Path, monkeypatch):
    """Med 1 + R4: ps 不在でも未 reap リーダーの killpg で同一グループの孫を回収し、note も残す。"""
    import wscan.sasori_provider as sp_mod

    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setattr(sp_mod, "_read_process_table", lambda: ({}, "ps_missing"))

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
        extra_env={
            "MOCK_SASORI_STATE_FILE": str(state_file),
            "MOCK_SASORI_MODE": "complete",
            "MOCK_SASORI_SAME_GROUP": "1",
        },
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))
    assert "sasori_process_tracking_unavailable:ps_missing" in result.notes
    assert state_file.is_file()
    meta = json.loads(state_file.read_text(encoding="utf-8"))
    if os.name == "posix":
        assert meta["grandchild_pgid"] == meta["child_pgid"]
    deadline = time.monotonic() + 2.5
    while time.monotonic() < deadline and (
        _pid_alive(meta["child_pid"]) or _pid_alive(meta["grandchild_pid"])
    ):
        time.sleep(0.05)
    assert not _pid_alive(meta["child_pid"])
    assert not _pid_alive(meta["grandchild_pid"])


def test_sigterm_on_parent_runner_cleans_up_sasori_child_grandchild_and_workdir(tmp_path: Path):
    """R2: main の SIGTERM ハンドラ経由で子・別セッション孫・workdir が回収される。"""
    import signal as _sig
    import subprocess as _sp

    if os.name != "posix":
        pytest.skip("POSIX SIGTERM test")

    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"

    runner_code = textwrap.dedent(
        f"""\
        import asyncio, sys
        import main
        from pathlib import Path
        from wscan.sasori_provider import SasoriProvider

        main._install_sigterm_sasori_cleanup()
        provider = SasoriProvider(
            feature_enabled=True,
            sasori_dir={str(root)!r},
            node_executable=sys.executable,
            state_base_dir=Path({str(state_base)!r}),
            poll_interval_seconds=0.05,
            startup_timeout_seconds=5.0,
            extra_env={{"MOCK_SASORI_STATE_FILE": {str(state_file)!r}, "MOCK_SASORI_MODE": "hang_running"}},
        )
        asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=30.0))
        """
    )
    parent = _sp.Popen([sys.executable, "-c", runner_code], stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    try:
        # モックが起動して孫 PID を書き出すまで待機
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not state_file.is_file():
            time.sleep(0.05)
        assert state_file.is_file()
        # 親が子孫を追跡する 1 ポーリング分待つ
        time.sleep(0.25)
        parent.send_signal(_sig.SIGTERM)
        parent.wait(timeout=5)
        _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=3)
        if state_file.is_file():
            try:
                _meta = json.loads(state_file.read_text(encoding="utf-8"))
                for _pid in (_meta.get("child_pid", 0), _meta.get("grandchild_pid", 0)):
                    if _pid and _pid_alive(_pid):
                        try:
                            os.kill(_pid, _sig.SIGKILL)
                        except OSError:
                            pass
            except Exception:
                pass


def test_monitor_crawler_providers_query_override_and_no_path_leak():
    """R6 + L1: /api/crawler-providers?sasori_crawl=true|false がライブ反映され sasori_dir を露出しない。"""
    from fastapi.testclient import TestClient
    from wscan.monitor import MonitorServer

    srv = MonitorServer(port=0)
    srv.default_scan_cfg = {"toggles": {"sasori_crawl": False, "sasori_required": False}}
    srv._sasori_operator_cfg = {"sasori_dir": "/secret/operator/sasori"}

    with TestClient(srv.app) as client:
        r_off = client.get("/api/crawler-providers")
        assert r_off.status_code == 200
        d_off = r_off.json()
        assert d_off["providers"]["sasori"]["reason"] == "feature_disabled"
        assert d_off["providers"]["sasori"]["install_reason"] == "sasori_binary_missing"
        assert "/secret/operator/sasori" not in r_off.text

        r_on = client.get("/api/crawler-providers", params={"sasori_crawl": "true"})
        assert r_on.status_code == 200
        d_on = r_on.json()
        assert d_on["feature_enabled"] is True
        assert d_on["providers"]["sasori"]["reason"] == "sasori_binary_missing"
        assert "/secret/operator/sasori" not in r_on.text


def test_cli_scan_exits_promptly_on_sigterm_with_sasori_enabled(tmp_path: Path):
    """High 1 回帰テスト: main.py scan --no-monitor --sasori-crawl が SIGTERM でハングせず数秒以内に終了する。"""
    import signal as _sig
    import subprocess as _sp
    import threading as _th
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    if os.name != "posix":
        pytest.skip("POSIX SIGTERM test")

    hit_event = _th.Event()

    class _SlowHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            return

        def do_GET(self):
            hit_event.set()
            time.sleep(0.6)
            body = b'<html><body><form action="/s"><input name="q"></form></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    port = server.server_address[1]
    thread = _th.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    repo_root = Path(__file__).resolve().parents[1]
    cmd = [
        sys.executable,
        str(repo_root / "main.py"),
        "scan",
        f"http://127.0.0.1:{port}/",
        "--no-monitor",
        "--checks",
        "xss",
        "--llm",
        "none",
        "--no-planner",
        "--no-ai-analysis",
        "--no-waf-detection",
        "--no-sitemap-crawl",
        "--no-open-report",
        "--no-sarif",
        "--no-checkpoint",
        "--headless",
        "--sasori-crawl",
        "--output",
        str(tmp_path / "out"),
    ]
    proc = _sp.Popen(cmd, cwd=str(repo_root), stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    try:
        # ターゲットへ到達（Playwright が起動してスキャン進行中）まで待機
        assert hit_event.wait(timeout=20.0), "CLI scan did not reach loopback fixture in time"
        t0 = time.monotonic()
        proc.send_signal(_sig.SIGTERM)
        rc = proc.wait(timeout=5.0)
        elapsed = time.monotonic() - t0
        assert rc == -int(_sig.SIGTERM)
        assert elapsed < 5.0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)
        server.shutdown()
        server.server_close()

