"""Sasori Provider のライフサイクル結合テスト（loopback モックサーバー＋偽子・孫プロセス）。

Sasori 実体は使わず、``sys.executable`` で起動するモック REST サーバー＋孫プロセスを用いて
以下を検証する:
- 正常完了 / 0 件完了（unknown）
- 起動失敗（crash / health 失敗）
- 実行中クラッシュ
- ウォッチドッグタイムアウト
- ScanController 経由の取消（協調停止 DELETE → SIGTERM/SIGKILL）
- 停止後に子・孫プロセス（および PGID）が孤児として残らないこと
- 作業ディレクトリが state 配下に作られ、終了後に削除されること
- ``sasori_required=true`` と ``false`` のフォールバック境界差
"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
import textwrap
import time

import pytest

from wscan.crawler_provider import CrawlerProviderState
from wscan.intervention import ScanController
from wscan.sasori_provider import SASORI_PINNED_SHA, SasoriProvider

_MOCK_SASORI_SCRIPT = textwrap.dedent(
    """\
    import json
    import os
    import signal
    import subprocess
    import sys
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    args = sys.argv[1:]
    host = "127.0.0.1"
    port = 0
    for idx, val in enumerate(args):
        if val == "--host" and idx + 1 < len(args):
            host = args[idx + 1]
        elif val == "--port" and idx + 1 < len(args):
            port = int(args[idx + 1])

    state_file = os.environ["MOCK_SASORI_STATE_FILE"]
    mode = os.environ.get("MOCK_SASORI_MODE", "complete")

    # 孫プロセス（Chromium 相当）を 1 つ生み、PID と PGID を記録する
    grandchild = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    meta = {
        "child_pid": os.getpid(),
        "grandchild_pid": grandchild.pid,
        "pgid": os.getpgid(0) if hasattr(os, "getpgid") else 0,
        "cwd": os.getcwd(),
        "delete_called": False,
        "payload": None,
    }

    def save_meta():
        with open(state_file, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)

    save_meta()

    if mode == "fail_start":
        sys.exit(2)

    if mode == "health_hang":
        time.sleep(60)
        sys.exit(0)

    polls = {"count": 0}
    scan_status = {"value": "running"}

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
                if mode in ("complete", "empty") and polls["count"] >= 2:
                    scan_status["value"] = "completed"
                elif mode == "remote_failed" and polls["count"] >= 2:
                    scan_status["value"] = "failed"
                self._send(200, {"id": "scan-1", "status": scan_status["value"]})
                return
            if self.path == "/api/v1/scans/scan-1/inventory":
                states = [] if mode == "empty" else [{"url": "http://127.0.0.1:9000/", "crawlDepth": 0}]
                self._send(200, {"stats": {"states": len(states)}, "states": states})
                return
            if self.path == "/api/v1/scans/scan-1/crawl-graph":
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
                self._send(201, {"id": "scan-1", "status": "running"})
                return
            self._send(404, {"error": "not_found"})

        def do_DELETE(self):
            if self.path == "/api/v1/scans/scan-1":
                meta["delete_called"] = True
                scan_status["value"] = "stopped"
                save_meta()
                self._send(200, {"id": "scan-1", "status": "stopped"})
                return
            self._send(404, {"error": "not_found"})

    if mode == "ignore_sigterm":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)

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
    # 子プロセス・孫プロセスともに残っていないこと
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and (
        _pid_alive(meta["child_pid"]) or _pid_alive(meta["grandchild_pid"])
    ):
        time.sleep(0.05)
    assert not _pid_alive(meta["child_pid"]), f"child orphan alive: {meta['child_pid']}"
    assert not _pid_alive(meta["grandchild_pid"]), f"grandchild orphan alive: {meta['grandchild_pid']}"
    # 作業ディレクトリは state 配下に作られ、終了後に削除されていること
    cwd = Path(meta["cwd"])
    assert state_base.resolve() in cwd.resolve().parents
    assert not cwd.exists()
    return meta


def test_sasori_lifecycle_complete_and_cleanup(tmp_path: Path, monkeypatch):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "complete")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.COMPLETED
    assert result.completeness == "complete"
    assert result.node_count == 1
    assert result.fallback_provider == ""
    meta = _assert_no_orphans_and_workdir_cleaned(state_file, state_base)
    assert meta["payload"]["crawler"]["entryPoint"] == "http://127.0.0.1:9000/"


def test_sasori_lifecycle_empty_scan_is_unknown(tmp_path: Path, monkeypatch):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "empty")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.UNKNOWN
    assert result.completeness == "unknown"
    assert "empty_scan" in result.completeness_reasons
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


def test_sasori_lifecycle_start_failure_fallback_and_cleanup(tmp_path: Path, monkeypatch):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "fail_start")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=False,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=2.0,
        concurrency_semaphore=asyncio.Semaphore(1),
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=5.0))

    assert result.state == CrawlerProviderState.FAILED
    assert result.completeness == "partial"
    assert result.fallback_provider == "playwright_bfs"
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize("sasori_required", [False, True])
def test_sasori_lifecycle_mid_scan_crash_and_required_policy(tmp_path: Path, monkeypatch, sasori_required: bool):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "crash_mid_scan")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=sasori_required,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        concurrency_semaphore=asyncio.Semaphore(1),
    )
    result = asyncio.run(provider.run("http://127.0.0.1:9000/", max_duration_seconds=10.0))

    assert result.state == CrawlerProviderState.FAILED
    assert result.completeness == "partial"
    if sasori_required:
        assert result.fallback_provider == ""
    else:
        assert result.fallback_provider == "playwright_bfs"
    _assert_no_orphans_and_workdir_cleaned(state_file, state_base)


@pytest.mark.parametrize("sasori_required", [False, True])
def test_sasori_lifecycle_timeout_sends_delete_and_kills_pgid(tmp_path: Path, monkeypatch, sasori_required: bool):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "ignore_sigterm")

    provider = SasoriProvider(
        feature_enabled=True,
        sasori_dir=str(root),
        sasori_required=sasori_required,
        node_executable=sys.executable,
        state_base_dir=state_base,
        poll_interval_seconds=0.05,
        startup_timeout_seconds=5.0,
        cooperative_stop_grace_seconds=0.5,
        term_grace_seconds=0.3,
        watchdog_grace_seconds=0.1,
        concurrency_semaphore=asyncio.Semaphore(1),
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


def test_sasori_lifecycle_controller_cancel_triggers_cooperative_stop(tmp_path: Path, monkeypatch):
    root = _setup_mock_install(tmp_path)
    state_file = tmp_path / "mock_state.json"
    state_base = tmp_path / "state"
    monkeypatch.setenv("MOCK_SASORI_STATE_FILE", str(state_file))
    monkeypatch.setenv("MOCK_SASORI_MODE", "hang_running")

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
            cooperative_stop_grace_seconds=1.0,
            term_grace_seconds=0.5,
            concurrency_semaphore=asyncio.Semaphore(1),
        )

        async def _abort_soon():
            await asyncio.sleep(0.4)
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
