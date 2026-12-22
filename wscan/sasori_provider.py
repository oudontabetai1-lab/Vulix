"""OWASP Sasori Provider と管理起動ライフサイクル（ADR Phase 2）。

不変条件:
- 既定無効（``features.sasori_crawl=false``）。未導入時は ``unavailable`` で既存 BFS へフォールバック。
- ``browser.sasori_dir``（環境変数 ``WSCAN_SASORI_DIR``）はオペレーター専用設定。
- 固定バインド ``127.0.0.1`` + OS 空きエフェメラルポート。``PATH`` 上の ``sasori`` は使わない。
- Phase 2 では対象 URL が loopback（``127.0.0.1`` / ``localhost``）以外なら入口で拒否。
- 起動前に ``dist/bin/index.js`` の存在と ``dist/.vulix-sasori-sha`` の一致を検証（fail-closed）。
- 子プロセスはプロセスグループで起動し、停止時は ``DELETE /api/v1/scans/:id`` → SIGTERM → SIGKILL
  をプロセスグループ全体へ送り、孫プロセス（Chromium 等）を含め孤児を残さない。
- 作業ディレクトリはレポート出力ディレクトリ外の state 配下へ置き、終了時に削除する。
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import time
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit
import uuid

import httpx

from .crawler_provider import (
    CrawlerProviderState,
    CrawlerRunResult,
    ProviderAvailability,
    evaluate_provider_completeness,
)
from .intervention import AbortScan, ScanController
from .permission_boundary import PermissionBoundary
from .state_paths import default_state_dir

SASORI_PROVIDER_NAME = "sasori"
SASORI_PINNED_SHA = "bfaba964b589ec8143b2ee1954fdd8aa307c48dd"
SASORI_ENTRYPOINT_REL = Path("dist") / "bin" / "index.js"
SASORI_SHA_REL = Path("dist") / ".vulix-sasori-sha"
SASORI_BIND_HOST = "127.0.0.1"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})

# 同時実行上限（Phase 2 は 1 並列から）
_SASORI_CONCURRENCY_SEM = asyncio.Semaphore(1)


def resolve_sasori_dir(
    config: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """オペレーター専用設定（env ``WSCAN_SASORI_DIR`` > YAML ``browser.sasori_dir``）を解決する。"""
    source_env = os.environ if env is None else env
    from_env = str(source_env.get("WSCAN_SASORI_DIR", "") or "").strip()
    if from_env:
        return from_env
    if isinstance(config, Mapping):
        if "sasori_dir" in config:
            return str(config.get("sasori_dir") or "").strip()
        browser_cfg = config.get("browser")
        if isinstance(browser_cfg, Mapping):
            return str(browser_cfg.get("sasori_dir") or "").strip()
    return ""


def is_loopback_target_url(url: str) -> bool:
    """Phase 2 入口ガード: ``http(s)://127.0.0.1`` または ``localhost`` のみ許可する。"""
    try:
        parsed = urlsplit(str(url or "").strip())
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = (parsed.hostname or "").strip().lower()
    return host in _LOOPBACK_HOSTS


def build_phase2_include_regex(entry_url: str) -> str:
    """Phase 2 用の entry origin 固定 regex（``^<escaped_origin>(?:[/?#]|$)``）を生成する。"""
    parsed = urlsplit(str(entry_url or "").strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("invalid_entry_url")
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    origin = f"{parsed.scheme.lower()}://{netloc}"
    return f"^{re.escape(origin)}(?:[/?#]|$)"


def build_sasori_scan_payload(
    entry_url: str,
    *,
    max_depth: int = 2,
    max_duration_ms: int = 60_000,
    record_crawl_graph: bool = True,
    headless: bool = True,
) -> dict[str, Any]:
    """上流 ``POST /api/v1/scans`` 用の最小ペイロードを構築する（Phase 2 loopback 限定）。"""
    if not is_loopback_target_url(entry_url):
        raise ValueError("non_loopback_target_rejected")
    include_regex = build_phase2_include_regex(entry_url)
    return {
        "crawler": {
            "entryPoint": entry_url,
            "includeRegexes": [include_regex],
            "excludeRegexes": [],
            "maxDepth": max(1, min(100, int(max_depth))),
            "maxDuration": max(1000, min(3_600_000, int(max_duration_ms))),
            "recordCrawlGraph": bool(record_crawl_graph),
        },
        "browser": {
            "headless": bool(headless),
            "instances": 1,
        },
    }


def check_sasori_availability(
    *,
    feature_enabled: bool,
    sasori_dir: str = "",
    pinned_sha: str = SASORI_PINNED_SHA,
    node_executable: Optional[str] = None,
) -> ProviderAvailability:
    """ADR §5 の判定順序に従い Sasori Provider の利用可否を検証する（純粋・fail-closed）。

    判定順:
    1. ``features.sasori_crawl`` が false → ``feature_disabled``
    2. ``sasori_dir`` 未設定または ``dist/bin/index.js`` 欠如 → ``sasori_binary_missing``
    3. ``dist/.vulix-sasori-sha`` 欠如または固定 SHA 不一致 → ``unsupported_version``
    4. ``node`` 実行ファイル欠如 → ``node_missing``
    """
    if not feature_enabled:
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="feature_disabled",
        )

    install_dir = str(sasori_dir or "").strip()
    if not install_dir:
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="sasori_binary_missing",
        )

    root = Path(install_dir).expanduser()
    entrypoint = root / SASORI_ENTRYPOINT_REL
    if not entrypoint.is_file():
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="sasori_binary_missing",
        )

    sha_file = root / SASORI_SHA_REL
    if not sha_file.is_file():
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="unsupported_version",
        )
    try:
        recorded_sha = sha_file.read_text(encoding="utf-8").strip().lower()
    except OSError:
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="unsupported_version",
        )
    if not recorded_sha or recorded_sha != str(pinned_sha or "").strip().lower():
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="unsupported_version",
        )

    resolved_node = node_executable if node_executable is not None else shutil.which("node")
    if not resolved_node or (not Path(resolved_node).is_file() and shutil.which(resolved_node) is None):
        return ProviderAvailability(
            provider=SASORI_PROVIDER_NAME,
            available=False,
            reason="node_missing",
        )

    return ProviderAvailability(
        provider=SASORI_PROVIDER_NAME,
        available=True,
        reason="",
    )


def should_fallback_to_bfs(
    result: CrawlerRunResult,
    *,
    sasori_required: bool = False,
) -> bool:
    """``browser.sasori_required`` に従い既存 BFS へフォールバックすべきか判定する。

    - ``sasori_required=True``: 利用不可・実行中クラッシュ・タイムアウトは中断扱い（フォールバックしない）。
    - ``sasori_required=False``: 利用不可・クラッシュ・タイムアウト時に既存 BFS へフォールバックする。
    """
    if sasori_required:
        return False
    if result.state in (CrawlerProviderState.UNAVAILABLE, CrawlerProviderState.FAILED):
        return True
    if result.state == CrawlerProviderState.PARTIAL and result.reason in (
        "sasori_timeout",
        "service_unreachable",
    ):
        return True
    return False


def _pick_ephemeral_port(host: str = SASORI_BIND_HOST) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _process_group_alive(pgid: int) -> bool:
    if os.name != "posix" or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _signal_process_group(pgid: int, sig: int) -> None:
    if os.name != "posix" or pgid <= 0:
        return
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        pass


class SasoriApiClient:
    """ADR §1 に記録された上流 REST API のみを呼ぶ薄い非同期クライアント。"""

    def __init__(self, base_url: str, *, timeout: float = 5.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self) -> "SasoriApiClient":
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(base_url=self.base_url, timeout=self.timeout)
        return self._client

    async def health(self) -> bool:
        client = self._ensure_client()
        resp = await client.get("/health")
        if resp.status_code != 200:
            return False
        data = resp.json()
        return isinstance(data, dict) and data.get("status") == "ok"

    async def start_scan(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        client = self._ensure_client()
        resp = await client.post("/api/v1/scans", json=dict(payload))
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def get_scan(self, scan_id: str) -> dict[str, Any]:
        client = self._ensure_client()
        resp = await client.get(f"/api/v1/scans/{scan_id}")
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def get_inventory(self, scan_id: str) -> dict[str, Any]:
        client = self._ensure_client()
        resp = await client.get(f"/api/v1/scans/{scan_id}/inventory")
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def get_crawl_graph(self, scan_id: str) -> Optional[dict[str, Any]]:
        client = self._ensure_client()
        resp = await client.get(f"/api/v1/scans/{scan_id}/crawl-graph")
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else None

    async def stop_scan(self, scan_id: str) -> bool:
        client = self._ensure_client()
        resp = await client.delete(f"/api/v1/scans/{scan_id}")
        return resp.status_code in (200, 202, 204, 404)


class SasoriProvider:
    """OWASP Sasori のローカル管理起動・REST 監視・協調停止を担う Provider。"""

    name = SASORI_PROVIDER_NAME
    method_id = "browser_crawler"

    def __init__(
        self,
        *,
        feature_enabled: bool = False,
        sasori_dir: str = "",
        sasori_required: bool = False,
        pinned_sha: str = SASORI_PINNED_SHA,
        node_executable: Optional[str] = None,
        permission_boundary: Optional[PermissionBoundary] = None,
        controller: Optional[ScanController] = None,
        startup_timeout_seconds: float = 15.0,
        poll_interval_seconds: float = 0.25,
        cooperative_stop_grace_seconds: float = 2.0,
        term_grace_seconds: float = 2.0,
        watchdog_grace_seconds: float = 5.0,
        state_base_dir: Optional[Path] = None,
        concurrency_semaphore: Optional[asyncio.Semaphore] = None,
    ) -> None:
        self.feature_enabled = bool(feature_enabled)
        self.sasori_dir = str(sasori_dir or "").strip()
        self.sasori_required = bool(sasori_required)
        self.pinned_sha = str(pinned_sha or SASORI_PINNED_SHA).strip()
        self.node_executable = node_executable
        self.permission_boundary = permission_boundary
        self.controller = controller
        self.startup_timeout_seconds = max(0.2, float(startup_timeout_seconds))
        self.poll_interval_seconds = max(0.02, float(poll_interval_seconds))
        self.cooperative_stop_grace_seconds = max(0.1, float(cooperative_stop_grace_seconds))
        self.term_grace_seconds = max(0.1, float(term_grace_seconds))
        self.watchdog_grace_seconds = max(0.1, float(watchdog_grace_seconds))
        self.state_base_dir = state_base_dir
        self._sem = concurrency_semaphore or _SASORI_CONCURRENCY_SEM

        self.state = CrawlerProviderState.UNAVAILABLE
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._pgid: int = 0
        self._port: int = 0
        self._active_scan_id: str = ""
        self._workdir: Optional[Path] = None
        self._client: Optional[SasoriApiClient] = None

    def check_availability(self) -> ProviderAvailability:
        return check_sasori_availability(
            feature_enabled=self.feature_enabled,
            sasori_dir=self.sasori_dir,
            pinned_sha=self.pinned_sha,
            node_executable=self.node_executable,
        )

    def _build_launch_command(self, port: int) -> list[str]:
        node_bin = self.node_executable or shutil.which("node") or "node"
        entrypoint = Path(self.sasori_dir).expanduser() / SASORI_ENTRYPOINT_REL
        return [
            str(node_bin),
            str(entrypoint),
            "api",
            "--host",
            SASORI_BIND_HOST,
            "--port",
            str(port),
        ]

    def _create_workdir(self) -> Path:
        base = self.state_base_dir if self.state_base_dir is not None else default_state_dir()
        workdir = Path(base) / "sasori_runs" / f"run_{uuid.uuid4().hex[:12]}"
        workdir.mkdir(parents=True, exist_ok=True)
        return workdir

    def _cleanup_workdir(self) -> None:
        if self._workdir is not None:
            shutil.rmtree(self._workdir, ignore_errors=True)
            self._workdir = None

    async def _wait_for_health(self, client: SasoriApiClient, proc: asyncio.subprocess.Process) -> bool:
        deadline = time.monotonic() + self.startup_timeout_seconds
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                return False
            try:
                if await client.health():
                    return True
            except Exception:
                pass
            await asyncio.sleep(min(0.1, self.poll_interval_seconds))
        return False

    async def stop(self) -> None:
        """協調停止（DELETE）→ SIGTERM → SIGKILL をプロセスグループ全体へ送り、作業ディレクトリを削除する。"""
        scan_id = self._active_scan_id
        self._active_scan_id = ""
        client = self._client

        if scan_id and client is not None:
            try:
                await asyncio.wait_for(
                    client.stop_scan(scan_id),
                    timeout=self.cooperative_stop_grace_seconds,
                )
            except Exception:
                pass

        proc = self._proc
        pgid = self._pgid
        if proc is not None:
            if proc.returncode is None:
                if os.name == "posix" and pgid > 0:
                    _signal_process_group(pgid, signal.SIGTERM)
                else:
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
                except asyncio.TimeoutError:
                    if os.name == "posix" and pgid > 0:
                        _signal_process_group(pgid, signal.SIGKILL)
                    else:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
                    except asyncio.TimeoutError:
                        pass
            # 親プロセス終了後も孫プロセスが同一 PGID に残っていないか確認して確実に回収
            if os.name == "posix" and pgid > 0 and _process_group_alive(pgid):
                _signal_process_group(pgid, signal.SIGKILL)
                deadline = time.monotonic() + self.term_grace_seconds
                while time.monotonic() < deadline and _process_group_alive(pgid):
                    await asyncio.sleep(0.05)

        if client is not None:
            await client.close()
        self._client = None
        self._proc = None
        self._pgid = 0
        self._port = 0
        self._cleanup_workdir()

    def _result(
        self,
        *,
        state: CrawlerProviderState,
        reason: str = "",
        scan_id: str = "",
        node_count: int = 0,
        elapsed_seconds: float = 0.0,
        scan_gaps: tuple[str, ...] = (),
        duration_exhausted: bool = False,
        record_crawl_graph: bool = True,
        notes: tuple[str, ...] = (),
        payload: Optional[Mapping[str, Any]] = None,
    ) -> CrawlerRunResult:
        self.state = state
        completeness, comp_reasons = evaluate_provider_completeness(
            state,
            node_count=node_count,
            scan_gaps=scan_gaps,
            duration_exhausted=duration_exhausted,
            record_crawl_graph=record_crawl_graph,
        )
        fallback = ""
        final_notes = list(notes)
        provisional = CrawlerRunResult(
            provider=self.name,
            state=state,
            completeness=completeness,
            completeness_reasons=tuple(comp_reasons),
            reason=reason,
            fallback_provider="",
            scan_id=scan_id,
            node_count=node_count,
            elapsed_seconds=elapsed_seconds,
            notes=tuple(final_notes),
            payload=dict(payload or {}),
        )
        if should_fallback_to_bfs(provisional, sasori_required=self.sasori_required):
            fallback = "playwright_bfs"
            if reason:
                final_notes.append(f"sasori_fallback_to_bfs:{reason}")
        return CrawlerRunResult(
            provider=self.name,
            state=state,
            completeness=completeness,
            completeness_reasons=tuple(comp_reasons),
            reason=reason,
            fallback_provider=fallback,
            scan_id=scan_id,
            node_count=node_count,
            elapsed_seconds=elapsed_seconds,
            notes=tuple(dict.fromkeys(final_notes)),
            payload=dict(payload or {}),
        )

    async def run(
        self,
        entry_url: str,
        *,
        max_depth: int = 2,
        max_duration_seconds: float = 60.0,
        record_crawl_graph: bool = True,
        headless: bool = True,
    ) -> CrawlerRunResult:
        """Sasori を管理起動してクロールを監視実行する（Phase 2 ライフサイクル）。"""
        availability = self.check_availability()
        if not availability.available:
            return self._result(
                state=CrawlerProviderState.UNAVAILABLE,
                reason=availability.reason,
                notes=(f"sasori_unavailable:{availability.reason}",),
            )

        if self.permission_boundary is not None:
            launch_decision = self.permission_boundary.check_launch()
            if launch_decision.denied:
                reason = launch_decision.reason_code
                return self._result(
                    state=CrawlerProviderState.UNAVAILABLE,
                    reason=reason,
                    notes=(f"sasori_boundary_denied:{reason}",),
                )
            net_decision = self.permission_boundary.check_network_request(
                entry_url,
                method="GET",
                actor="scanner",
                consume_budget=False,
            )
            if net_decision.denied:
                reason = net_decision.reason_code
                return self._result(
                    state=CrawlerProviderState.UNAVAILABLE,
                    reason=reason,
                    notes=(f"sasori_boundary_denied:{reason}",),
                )

        if not is_loopback_target_url(entry_url):
            return self._result(
                state=CrawlerProviderState.UNAVAILABLE,
                reason="non_loopback_target_rejected",
                notes=("sasori_rejected:non_loopback_target_rejected",),
            )

        if self.controller is not None and self.controller.abort_requested():
            return self._result(
                state=CrawlerProviderState.CANCELLED,
                reason="scan_aborted",
                notes=("sasori_cancelled:scan_aborted",),
            )

        max_duration_s = max(0.1, float(max_duration_seconds))
        payload = build_sasori_scan_payload(
            entry_url,
            max_depth=max_depth,
            max_duration_ms=int(max_duration_s * 1000),
            record_crawl_graph=record_crawl_graph,
            headless=headless,
        )

        async with self._sem:
            started_at = time.monotonic()
            self.state = CrawlerProviderState.STARTING
            try:
                self._workdir = self._create_workdir()
                self._port = _pick_ephemeral_port(SASORI_BIND_HOST)
                cmd = self._build_launch_command(self._port)
                popen_kwargs: dict[str, Any] = {
                    "cwd": str(self._workdir),
                    "stdout": asyncio.subprocess.DEVNULL,
                    "stderr": asyncio.subprocess.DEVNULL,
                }
                if os.name == "posix":
                    popen_kwargs["start_new_session"] = True
                else:
                    popen_kwargs["creationflags"] = getattr(
                        asyncio.subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                    )
                self._proc = await asyncio.create_subprocess_exec(*cmd, **popen_kwargs)
                if os.name == "posix" and self._proc.pid:
                    self._pgid = self._proc.pid
                self._client = SasoriApiClient(
                    f"http://{SASORI_BIND_HOST}:{self._port}",
                    timeout=min(5.0, self.startup_timeout_seconds),
                )

                healthy = await self._wait_for_health(self._client, self._proc)
                if not healthy:
                    reason = "sasori_process_crashed" if self._proc.returncode is not None else "service_unreachable"
                    return self._result(
                        state=CrawlerProviderState.FAILED,
                        reason=reason,
                        elapsed_seconds=time.monotonic() - started_at,
                        scan_gaps=(reason,),
                        record_crawl_graph=record_crawl_graph,
                        notes=(f"sasori_start_failed:{reason}",),
                    )

                record = await self._client.start_scan(payload)
                scan_id = str(record.get("id") or record.get("scanId") or "").strip()
                if not scan_id:
                    return self._result(
                        state=CrawlerProviderState.FAILED,
                        reason="invalid_scan_response",
                        elapsed_seconds=time.monotonic() - started_at,
                        scan_gaps=("invalid_scan_response",),
                        record_crawl_graph=record_crawl_graph,
                        notes=("sasori_failed:invalid_scan_response",),
                    )
                self._active_scan_id = scan_id
                self.state = CrawlerProviderState.RUNNING

                watchdog_deadline = started_at + max_duration_s + self.watchdog_grace_seconds
                while True:
                    if self.controller is not None:
                        try:
                            await self.controller.wait_if_paused_or_abort()
                        except AbortScan:
                            return self._result(
                                state=CrawlerProviderState.CANCELLED,
                                reason="scan_aborted",
                                scan_id=scan_id,
                                elapsed_seconds=time.monotonic() - started_at,
                                record_crawl_graph=record_crawl_graph,
                                notes=("sasori_cancelled:scan_aborted",),
                            )

                    if self._proc.returncode is not None:
                        return self._result(
                            state=CrawlerProviderState.FAILED,
                            reason="sasori_process_crashed",
                            scan_id=scan_id,
                            elapsed_seconds=time.monotonic() - started_at,
                            scan_gaps=("sasori_process_crashed",),
                            record_crawl_graph=record_crawl_graph,
                            notes=("sasori_crashed:process_exited",),
                        )

                    if time.monotonic() >= watchdog_deadline:
                        timeout_state = (
                            CrawlerProviderState.FAILED
                            if self.sasori_required
                            else CrawlerProviderState.PARTIAL
                        )
                        return self._result(
                            state=timeout_state,
                            reason="sasori_timeout",
                            scan_id=scan_id,
                            elapsed_seconds=time.monotonic() - started_at,
                            scan_gaps=("sasori_timeout",),
                            record_crawl_graph=record_crawl_graph,
                            notes=("sasori_timeout:watchdog_expired",),
                        )

                    try:
                        status_record = await self._client.get_scan(scan_id)
                    except Exception as exc:
                        err_reason = "sasori_process_crashed" if self._proc.returncode is not None else f"poll_error:{type(exc).__name__}"
                        return self._result(
                            state=CrawlerProviderState.FAILED,
                            reason=err_reason,
                            scan_id=scan_id,
                            elapsed_seconds=time.monotonic() - started_at,
                            scan_gaps=(err_reason,),
                            record_crawl_graph=record_crawl_graph,
                            notes=(f"sasori_failed:{err_reason}",),
                        )

                    remote_status = str(status_record.get("status") or "").strip().lower()
                    elapsed = time.monotonic() - started_at

                    if remote_status == "failed":
                        return self._result(
                            state=CrawlerProviderState.FAILED,
                            reason="sasori_scan_failed",
                            scan_id=scan_id,
                            elapsed_seconds=elapsed,
                            scan_gaps=("sasori_scan_failed",),
                            record_crawl_graph=record_crawl_graph,
                            notes=("sasori_failed:remote_failed",),
                            payload={"scan": status_record},
                        )

                    if remote_status == "stopped":
                        return self._result(
                            state=CrawlerProviderState.CANCELLED,
                            reason="sasori_scan_stopped",
                            scan_id=scan_id,
                            elapsed_seconds=elapsed,
                            record_crawl_graph=record_crawl_graph,
                            notes=("sasori_cancelled:remote_stopped",),
                            payload={"scan": status_record},
                        )

                    if remote_status == "completed":
                        inventory: dict[str, Any] = {}
                        crawl_graph: Optional[dict[str, Any]] = None
                        try:
                            inventory = await self._client.get_inventory(scan_id)
                        except Exception:
                            inventory = {}
                        if record_crawl_graph:
                            try:
                                crawl_graph = await self._client.get_crawl_graph(scan_id)
                            except Exception:
                                crawl_graph = None

                        states_list = inventory.get("states") if isinstance(inventory, Mapping) else None
                        nodes_list = crawl_graph.get("nodes") if isinstance(crawl_graph, Mapping) else None
                        node_count = max(
                            len(states_list) if isinstance(states_list, list) else 0,
                            len(nodes_list) if isinstance(nodes_list, list) else 0,
                        )
                        duration_exhausted = elapsed >= max_duration_s
                        final_state = (
                            CrawlerProviderState.PARTIAL
                            if duration_exhausted
                            else (
                                CrawlerProviderState.UNKNOWN
                                if node_count == 0
                                else CrawlerProviderState.COMPLETED
                            )
                        )
                        extra_notes = (
                            ("sasori_duration_exhausted",) if duration_exhausted else ()
                        )
                        return self._result(
                            state=final_state,
                            reason="sasori_duration_exhausted" if duration_exhausted else "",
                            scan_id=scan_id,
                            node_count=node_count,
                            elapsed_seconds=elapsed,
                            duration_exhausted=duration_exhausted,
                            record_crawl_graph=record_crawl_graph,
                            notes=extra_notes,
                            payload={
                                "scan": status_record,
                                "inventory_stats": inventory.get("stats", {}) if isinstance(inventory, Mapping) else {},
                                "crawl_graph_present": crawl_graph is not None,
                            },
                        )

                    await asyncio.sleep(self.poll_interval_seconds)
            except asyncio.CancelledError:
                self.state = CrawlerProviderState.CANCELLED
                raise
            finally:
                await self.stop()
