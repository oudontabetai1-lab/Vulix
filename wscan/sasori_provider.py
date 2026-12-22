"""OWASP Sasori Provider と管理起動ライフサイクル（ADR Phase 2）。

不変条件:
- 既定無効（``features.sasori_crawl=false``）。未導入時は ``unavailable`` で既存 BFS へフォールバック。
- ``browser.sasori_dir``（環境変数 ``WSCAN_SASORI_DIR``）はオペレーター専用設定。
- 固定バインド ``127.0.0.1`` + OS 空きエフェメラルポート。``PATH`` 上の ``sasori`` は使わない。
- Phase 2 では対象 URL が loopback（``127.0.0.1`` / ``localhost``）以外なら入口で拒否。
- 起動前に ``dist/bin/index.js`` の存在と ``dist/.vulix-sasori-sha`` の一致を検証（fail-closed）。
- 子プロセスは最小 env allowlist・プロセスグループで起動し、追跡子孫は ``(pid, lstart)`` の組で
  同一プロセスであることを送信直前に再検証したうえで ``DELETE /api/v1/scans/:id`` 猶予後に
  SIGTERM → SIGKILL を送る（PID 再利用による無関係プロセスの誤 kill を防止）。
- 作業ディレクトリはレポート出力ディレクトリ・ソース checkout 外の state 配下へ置き、終了時に削除する。
"""
from __future__ import annotations

import asyncio
import atexit
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlsplit
import uuid
import weakref

import httpx

from .crawler_provider import (
    CrawlerProviderState,
    CrawlerRunResult,
    ProviderAvailability,
    evaluate_provider_completeness,
)
from .intervention import AbortScan, ScanController
from .permission_boundary import PermissionBoundary, SAFE_READ_ONLY_HTTP_METHODS
from .runtime_scope_guard import ScopePolicy
from .sasori_control_proxy import ControlProxyPolicy, SasoriControlProxy
from .state_paths import INSTALL_ROOT, default_state_dir

SASORI_PROVIDER_NAME = "sasori"
SASORI_PINNED_SHA = "bfaba964b589ec8143b2ee1954fdd8aa307c48dd"
SASORI_ENTRYPOINT_REL = Path("dist") / "bin" / "index.js"
SASORI_SHA_REL = Path("dist") / ".vulix-sasori-sha"
SASORI_BIND_HOST = "127.0.0.1"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost"})

# 上流 configModel.ts (bfaba964b589ec8143b2ee1954fdd8aa307c48dd) の必須要素
_DEFAULT_CRAWLER_ELEMENTS: tuple[str, ...] = (
    "a",
    "button",
    'input[type="submit"]',
    "[click]",
)

# 子プロセスへ渡す最小環境変数 allowlist（LLM API キー・NODE_AUTH_TOKEN・WSCAN_* 等を継承しない）
_CHILD_ENV_EXACT_KEYS: frozenset[str] = frozenset({
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "COMSPEC",
    "LOCALAPPDATA",
    "APPDATA",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_ENV",
    "NODE_PATH",
    "NODE_ICU_DATA",
    "UV_THREADPOOL_SIZE",
})
_CHILD_ENV_PREFIXES: tuple[str, ...] = ("PUPPETEER_",)

# 同時実行上限（Phase 2 は 1 並列から）
_SASORI_CONCURRENCY_SEM = asyncio.Semaphore(1)

# Vulix 本体終了時（atexit / SIGTERM）の残存子プロセス・作業ディレクトリ回収用レジストリ
_ACTIVE_PROVIDERS: "weakref.WeakSet[SasoriProvider]" = weakref.WeakSet()


def cleanup_active_providers_sync() -> None:
    """起動中の SasoriProvider をすべて同期回収する（atexit / SIGTERM 用）。"""
    for provider in list(_ACTIVE_PROVIDERS):
        try:
            provider._force_cleanup_sync()
        except Exception:
            pass


atexit.register(cleanup_active_providers_sync)


def build_child_env(
    env: Optional[Mapping[str, str]] = None,
    *,
    extra_env: Optional[Mapping[str, str]] = None,
) -> dict[str, str]:
    """子プロセスへ渡す最小の環境変数辞書を構築する（API キーや NODE_AUTH_TOKEN を除外）。"""
    source = os.environ if env is None else env
    filtered: dict[str, str] = {}
    for key, val in source.items():
        if key in _CHILD_ENV_EXACT_KEYS or key.startswith(_CHILD_ENV_PREFIXES):
            filtered[str(key)] = str(val)
    if extra_env:
        for key, val in extra_env.items():
            filtered[str(key)] = str(val)
    return filtered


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
    """Phase 2 入口ガード: ``http(s)://127.0.0.1`` または ``localhost`` のみ許可する。

    バックスラッシュ（``\\``）、空白・制御文字、userinfo（``user@host``）、
    不正なポート番号はすべて拒否する。
    """
    raw = str(url or "")
    if not raw.strip():
        return False
    if "\\" in raw or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        return False
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        return False
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False
    host = (parsed.hostname or "").strip().lower()
    return host in _LOOPBACK_HOSTS


def is_https_url(url: str) -> bool:
    """URL のスキームが ``https`` かどうかを返す（TLS 復号未実装の fail-closed 判定用）。"""
    raw = str(url or "").strip()
    if not raw:
        return False
    try:
        return urlsplit(raw).scheme.lower() == "https"
    except ValueError:
        return False


def build_phase2_include_regex(entry_url: str) -> str:
    """Phase 2 用の entry origin 固定 regex を生成する（既定ポート :80 / :443 も正規化）。"""
    if not is_loopback_target_url(entry_url):
        raise ValueError("invalid_entry_url")
    parsed = urlsplit(str(entry_url).strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    default_port = 80 if scheme == "http" else 443
    if port is None or port == default_port:
        origin_base = re.escape(f"{scheme}://{host}")
        return f"^{origin_base}(?::{default_port})?(?:[/?#]|$)"
    origin = f"{scheme}://{host}:{port}"
    return f"^{re.escape(origin)}(?:[/?#]|$)"


def build_phase3a_exclude_regexes(exclude_urls: Sequence[str]) -> list[str]:
    """第 1 層（defense-in-depth）として ``exclude_urls`` を Sasori ``excludeRegexes`` へ変換する。

    正典の強制判定は第 2 層（``SasoriControlProxy`` の ``decide``）が担う。
    """
    result: list[str] = []
    seen: set[str] = set()
    for raw in exclude_urls or ():
        pat = str(raw or "").strip().replace("＊", "*")
        if not pat:
            continue
        low = pat.lower()
        is_full = low.startswith(("http://", "https://"))
        if "*" in pat:
            escaped = ".*".join(re.escape(part) for part in pat.split("*"))
            if is_full:
                rx = f"^{escaped}"
            elif pat.startswith("/"):
                rx = f"^https?://[^/?#]+{escaped}"
            else:
                rx = escaped
        else:
            trimmed = pat.rstrip("/")
            if is_full:
                rx = f"^{re.escape(trimmed)}(?:[/?#]|$)"
            elif pat.startswith("/"):
                if not trimmed:
                    rx = r"^https?://[^/?#]+(?:/|$)"
                else:
                    rx = f"^https?://[^/?#]+{re.escape(trimmed)}(?:[/?#]|$)"
            else:
                rx = re.escape(pat)
        if rx not in seen:
            seen.add(rx)
            result.append(rx)
    return result


def build_sasori_scan_payload(
    entry_url: str,
    *,
    max_depth: int = 2,
    max_duration_ms: int = 60_000,
    record_crawl_graph: bool = True,
    headless: bool = True,
    event_timeout_ms: int = 10_000,
    navigation_timeout_ms: int = 30_000,
    event_wait_ms: int = 500,
    max_children: int = 100,
    proxy_host: str = "",
    proxy_port: int = 0,
    include_regexes: Optional[Sequence[str]] = None,
    exclude_regexes: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """上流 ``configModel.ts`` 必須キーを満たす ``POST /api/v1/scans`` ペイロードを構築する。"""
    if not is_loopback_target_url(entry_url):
        raise ValueError("non_loopback_target_rejected")
    include_list = list(include_regexes) if include_regexes else [build_phase2_include_regex(entry_url)]
    proxy_enabled = bool(str(proxy_host or "").strip() and int(proxy_port or 0) > 0)
    return {
        "browser": {
            "headless": bool(headless),
            "maximize": False,
            "proxy": {
                "enabled": proxy_enabled,
                "host": str(proxy_host).strip() if proxy_enabled else "",
                "port": int(proxy_port) if proxy_enabled else 0,
            },
            "instances": 1,
        },
        "crawler": {
            "entryPoint": entry_url,
            "eventTimeout": max(1000, min(300_000, int(event_timeout_ms))),
            "navigationTimeout": max(1000, min(300_000, int(navigation_timeout_ms))),
            "eventWait": max(0, min(10_000, int(event_wait_ms))),
            "maxDuration": max(1000, min(3_600_000, int(max_duration_ms))),
            "elements": list(_DEFAULT_CRAWLER_ELEMENTS),
            "maxChildren": max(0, min(1000, int(max_children))),
            "maxDepth": max(1, min(100, int(max_depth))),
            "authentication": {
                "basicAuth": {"enabled": False, "username": "", "password": ""},
                "recorderAuth": {"enabled": False, "pptrRecording": ""},
                "sessionCheck": {"enabled": False},
            },
            "includeRegexes": include_list,
            "excludeRegexes": list(exclude_regexes or []),
            "recordCrawlGraph": bool(record_crawl_graph),
            "sitemap": {"enabled": False},
        },
    }


def _resolve_node_executable(node_executable: Optional[str]) -> Optional[str]:
    if node_executable is None:
        return shutil.which("node")
    candidate = str(node_executable).strip()
    if not candidate:
        return None
    p = Path(candidate)
    if p.is_file():
        if os.name == "posix" and not os.access(str(p), os.X_OK):
            return None
        return str(p.resolve())
    return shutil.which(candidate)


def check_sasori_availability(
    *,
    feature_enabled: bool,
    sasori_dir: str = "",
    pinned_sha: str = SASORI_PINNED_SHA,
    node_executable: Optional[str] = None,
) -> ProviderAvailability:
    """ADR §5 の判定順序に従い Sasori Provider の利用可否を検証する（純粋・fail-closed）。"""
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

    root = Path(install_dir).expanduser().resolve()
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

    if not _resolve_node_executable(node_executable):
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
    """``browser.sasori_required`` に従い既存 BFS へフォールバックすべきか判定する。"""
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


def _default_sasori_state_base() -> Path:
    """ソース checkout 配下の ``config/`` を避けた state ディレクトリを返す。"""
    candidate = default_state_dir()
    checkout_config = (INSTALL_ROOT / "config").resolve()
    try:
        if (INSTALL_ROOT / ".git").exists() and candidate.resolve() == checkout_config:
            xdg = os.environ.get("XDG_STATE_HOME", "").strip()
            if xdg:
                return Path(xdg).expanduser() / "vulix"
            return Path.home() / ".local" / "state" / "vulix"
    except OSError:
        pass
    return candidate


def _signal_process_group(pgid: int, sig: int) -> None:
    if os.name != "posix" or pgid <= 0:
        return
    try:
        if pgid == os.getpgid(0):
            return
    except OSError:
        pass
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        pass


def _signal_pid(pid: int, sig: int) -> None:
    if pid <= 0 or pid == os.getpid():
        return
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass
    except PermissionError:
        pass


def _read_process_table() -> tuple[dict[int, tuple[int, int, str]], Optional[str]]:
    """POSIX ``ps`` から ``{pid: (ppid, pgid, lstart)}`` を取得する。失敗時は理由を返す。"""
    if os.name != "posix":
        return {}, None
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"}
    try:
        completed = subprocess.run(
            ["ps", "-eo", "pid=,ppid=,pgid=,lstart="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
            env=env,
        )
    except FileNotFoundError:
        return {}, "ps_missing"
    except Exception:
        return {}, "ps_failed"
    if completed.returncode != 0:
        return {}, "ps_failed"

    table: dict[int, tuple[int, int, str]] = {}
    for line in completed.stdout.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
            pgid = int(parts[2])
        except ValueError:
            continue
        lstart = parts[3].strip()
        if lstart:
            table[pid] = (ppid, pgid, lstart)
    return table, None


def _discover_descendants_from_table(
    root_pid: int,
    table: Mapping[int, tuple[int, int, str]],
) -> dict[int, str]:
    """プロセス表から ``root_pid`` 配下の全子孫 ``{pid: lstart}`` を抽出する（純粋）。"""
    if root_pid <= 0 or not table:
        return {}
    children: dict[int, list[int]] = {}
    for pid, (ppid, _pgid, _lstart) in table.items():
        children.setdefault(ppid, []).append(pid)

    self_pid = os.getpid()
    found: dict[int, str] = {}
    queue = [root_pid]
    seen = {root_pid}
    while queue:
        cur = queue.pop(0)
        for child in children.get(cur, ()):
            if child in seen or child == self_pid:
                continue
            seen.add(child)
            found[child] = table[child][2]
            queue.append(child)
    return found


def _filter_verified_targets(
    tracked: Mapping[int, str],
    table: Mapping[int, tuple[int, int, str]],
) -> tuple[set[int], set[int]]:
    """送信直前のプロセス表と ``(pid, lstart)`` が一致する PID とその PGID だけを返す。"""
    self_pid = os.getpid()
    try:
        self_pgid = os.getpgid(0)
    except OSError:
        self_pgid = 0

    verified_pids: set[int] = set()
    verified_pgids: set[int] = set()
    for pid, expected_lstart in tracked.items():
        if pid <= 0 or pid == self_pid or not expected_lstart:
            continue
        entry = table.get(pid)
        if entry is None:
            continue
        _ppid, pgid, current_lstart = entry
        if current_lstart != expected_lstart:
            continue
        verified_pids.add(pid)
        if pgid > 0 and pgid != self_pgid:
            verified_pgids.add(pgid)
    return verified_pids, verified_pgids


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
        extra_env: Optional[Mapping[str, str]] = None,
        scope_policy: Optional[ScopePolicy] = None,
        allowed_methods: Optional[Sequence[str]] = None,
        allow_request_body: bool = False,
        control_proxy_factory: Any = None,
    ) -> None:
        self.feature_enabled = bool(feature_enabled)
        raw_dir = str(sasori_dir or "").strip()
        self.sasori_dir = str(Path(raw_dir).expanduser().resolve()) if raw_dir else ""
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
        self._extra_env = dict(extra_env) if extra_env else None
        self.scope_policy = scope_policy
        self.allowed_methods = (
            tuple(str(m).strip().upper() for m in allowed_methods if str(m).strip())
            if allowed_methods is not None
            else tuple(sorted(SAFE_READ_ONLY_HTTP_METHODS))
        )
        self.allow_request_body = bool(allow_request_body)
        self._control_proxy_factory = control_proxy_factory
        self._control_proxy: Optional[SasoriControlProxy] = None

        self.state = CrawlerProviderState.UNAVAILABLE
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._pgid: int = 0
        self._port: int = 0
        self._active_scan_id: str = ""
        self._workdir: Optional[Path] = None
        self._client: Optional[SasoriApiClient] = None
        # (pid -> lstart) で追跡し、PID 再利用時の誤 kill を防ぐ
        self._child_lstart: str = ""
        self._tracked_descendants: dict[int, str] = {}
        self._ps_error: str = ""

    def check_availability(self) -> ProviderAvailability:
        return check_sasori_availability(
            feature_enabled=self.feature_enabled,
            sasori_dir=self.sasori_dir,
            pinned_sha=self.pinned_sha,
            node_executable=self.node_executable,
        )

    def _build_launch_command(self, port: int) -> list[str]:
        node_bin = _resolve_node_executable(self.node_executable) or "node"
        entrypoint = Path(self.sasori_dir).expanduser().resolve() / SASORI_ENTRYPOINT_REL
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
        base = self.state_base_dir if self.state_base_dir is not None else _default_sasori_state_base()
        try:
            workdir = Path(base) / "sasori_runs" / f"run_{uuid.uuid4().hex[:12]}"
            workdir.mkdir(parents=True, exist_ok=True)
            return workdir
        except OSError:
            if self.state_base_dir is not None:
                raise
            fallback = Path(tempfile.gettempdir()) / "vulix-sasori" / f"run_{uuid.uuid4().hex[:12]}"
            fallback.mkdir(parents=True, exist_ok=True)
            return fallback

    def _cleanup_workdir(self) -> None:
        if self._workdir is not None:
            shutil.rmtree(self._workdir, ignore_errors=True)
            self._workdir = None

    def _update_tracked_from_table(
        self,
        table: Mapping[int, tuple[int, int, str]],
        error: Optional[str],
    ) -> None:
        if error:
            self._ps_error = error
            return
        proc = self._proc
        # 親が終了・reap 済みなら新規の子孫探索はしない（PID 再利用防止）
        if proc is None or not proc.pid or proc.returncode is not None:
            return
        if not self._child_lstart and proc.pid in table:
            self._child_lstart = table[proc.pid][2]
        # 既知の追跡対象のうち終了または別プロセスに変わったものは削除
        stale = [
            pid for pid, expected in self._tracked_descendants.items()
            if pid not in table or table[pid][2] != expected
        ]
        for pid in stale:
            self._tracked_descendants.pop(pid, None)
        # 親が同一プロセスであることを確認した上で子孫を追記
        if proc.pid in table and (not self._child_lstart or table[proc.pid][2] == self._child_lstart):
            for pid, lstart in _discover_descendants_from_table(proc.pid, table).items():
                self._tracked_descendants[pid] = lstart

    async def _track_descendants_async(self) -> None:
        proc = self._proc
        if os.name != "posix" or proc is None or not proc.pid or proc.returncode is not None:
            return
        table, err = await asyncio.to_thread(_read_process_table)
        self._update_tracked_from_table(table, err)

    def _collect_verified_signal_targets(
        self,
        table: Mapping[int, tuple[int, int, str]],
        error: Optional[str],
    ) -> tuple[set[int], set[int]]:
        """送信直前にプロセス表と ``(pid, lstart)`` を再照合し、一致する PID/PGID のみ返す。"""
        if error:
            self._ps_error = error
            return set(), set()
        candidates = dict(self._tracked_descendants)
        proc = self._proc
        if proc is not None and proc.pid and self._child_lstart:
            candidates[proc.pid] = self._child_lstart
        return _filter_verified_targets(candidates, table)

    def _should_kill_own_pgid(
        self,
        table: Mapping[int, tuple[int, int, str]],
        error: Optional[str],
    ) -> bool:
        """自プロセスグループ ``self._pgid`` へ安全に ``killpg`` できるか判定する。

        - リーダーが未 reap（``returncode is None``）の間は PID/PGID が再利用されないため
          ``ps`` 不在でも安全に ``killpg`` できる。
        - reap 後は ``ps`` が取得できた場合に限り、リーダー PID が存在しない（同一グループの
          残存子孫がいる間は POSIX 上 PGID が再利用されない）か、``lstart`` が一致する場合のみ許可する。
        """
        if os.name != "posix" or self._pgid <= 0:
            return False
        proc = self._proc
        if proc is not None and proc.returncode is None:
            return True
        if error:
            return False
        leader_entry = table.get(self._pgid)
        if leader_entry is None:
            return True
        return bool(self._child_lstart and leader_entry[2] == self._child_lstart)

    def _force_cleanup_sync(self) -> None:
        """プロセス終了時（atexit / SIGTERM）用の同期強制クリーンアップ（(pid, lstart) 検証付き）。"""
        proc = self._proc
        if os.name == "posix":
            table, err = _read_process_table()
            if proc is not None and proc.returncode is None:
                self._update_tracked_from_table(table, err)
            verified_pids, verified_pgids = self._collect_verified_signal_targets(table, err)
            if self._should_kill_own_pgid(table, err):
                verified_pgids.add(self._pgid)
            for pgid in verified_pgids:
                _signal_process_group(pgid, signal.SIGKILL)
            for pid in verified_pids:
                _signal_pid(pid, signal.SIGKILL)
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except Exception:
                pass
        self._cleanup_workdir()

    async def _wait_for_health(self, client: SasoriApiClient, proc: asyncio.subprocess.Process) -> bool:
        deadline = time.monotonic() + self.startup_timeout_seconds
        while time.monotonic() < deadline:
            if proc.returncode is not None:
                return False
            await self._track_descendants_async()
            try:
                if await client.health() and proc.returncode is None:
                    await self._track_descendants_async()
                    return True
            except Exception:
                pass
            await asyncio.sleep(min(0.1, self.poll_interval_seconds))
        return False

    async def _wait_cooperative_stop_grace(
        self,
        client: SasoriApiClient,
        scan_id: str,
        proc: Optional[asyncio.subprocess.Process],
    ) -> None:
        """DELETE 応答後に上流の協調停止（ブラウザ終了等）が完了する猶予を待つ。"""
        deadline = time.monotonic() + self.cooperative_stop_grace_seconds
        while time.monotonic() < deadline:
            await self._track_descendants_async()
            if proc is not None and proc.returncode is not None:
                return
            try:
                rec = await asyncio.wait_for(client.get_scan(scan_id), timeout=0.3)
                status = str(rec.get("status") or "").strip().lower()
                if status in ("stopped", "completed", "failed"):
                    return
            except Exception:
                pass
            await asyncio.sleep(min(0.05, max(0.01, deadline - time.monotonic())))

    async def stop(self) -> None:
        """協調停止（DELETE + 猶予）→ ``(pid, lstart)`` 検証付き SIGTERM → SIGKILL と作業ディレクトリ削除。"""
        scan_id = self._active_scan_id
        self._active_scan_id = ""
        client = self._client
        proc = self._proc

        if proc is not None and proc.returncode is None:
            await self._track_descendants_async()

        if scan_id and client is not None and (proc is None or proc.returncode is None):
            delete_ok = False
            try:
                delete_ok = await asyncio.wait_for(
                    client.stop_scan(scan_id),
                    timeout=self.cooperative_stop_grace_seconds,
                )
            except Exception:
                delete_ok = False
            if delete_ok:
                await self._wait_cooperative_stop_grace(client, scan_id, proc)

        if proc is not None and proc.returncode is None:
            await self._track_descendants_async()

        # 送信直前にプロセス表を取り直し、(pid, lstart) が一致するプロセス・PGID と
        # 安全に killpg できる自プロセスグループに SIGTERM を送る
        if os.name == "posix":
            table, err = await asyncio.to_thread(_read_process_table)
            verified_pids, verified_pgids = self._collect_verified_signal_targets(table, err)
            own_pgid_safe = self._should_kill_own_pgid(table, err)
            if own_pgid_safe:
                verified_pgids.add(self._pgid)
            if proc is not None and proc.returncode is None:
                for pgid in verified_pgids:
                    _signal_process_group(pgid, signal.SIGTERM)
                for pid in verified_pids:
                    _signal_pid(pid, signal.SIGTERM)
                if not verified_pids and not verified_pgids:
                    try:
                        proc.terminate()
                    except ProcessLookupError:
                        pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
                except asyncio.TimeoutError:
                    pass
            elif verified_pids or verified_pgids:
                for pgid in verified_pgids:
                    _signal_process_group(pgid, signal.SIGTERM)
                for pid in verified_pids:
                    _signal_pid(pid, signal.SIGTERM)

            # 猶予後に再照合し、なお生存する一致プロセス・PGID と自プロセスグループに SIGKILL を送る
            table2, err2 = await asyncio.to_thread(_read_process_table)
            still_pids, still_pgids = self._collect_verified_signal_targets(table2, err2)
            if self._should_kill_own_pgid(table2, err2) or (err2 is not None and own_pgid_safe):
                still_pgids.add(self._pgid)
            if still_pids or still_pgids:
                for pgid in still_pgids:
                    _signal_process_group(pgid, signal.SIGKILL)
                for pid in still_pids:
                    _signal_pid(pid, signal.SIGKILL)
            if proc is not None and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
                except asyncio.TimeoutError:
                    pass
            if still_pids or still_pgids:
                deadline = time.monotonic() + self.term_grace_seconds
                while time.monotonic() < deadline:
                    t_chk, e_chk = await asyncio.to_thread(_read_process_table)
                    rem_pids, _ = self._collect_verified_signal_targets(t_chk, e_chk)
                    if not rem_pids or e_chk:
                        break
                    await asyncio.sleep(0.05)
        elif proc is not None and proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
            except asyncio.TimeoutError:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                try:
                    await asyncio.wait_for(proc.wait(), timeout=self.term_grace_seconds)
                except asyncio.TimeoutError:
                    pass

        if client is not None:
            await client.close()
        self._client = None
        self._proc = None
        self._pgid = 0
        self._port = 0
        self._child_lstart = ""
        self._tracked_descendants.clear()
        _ACTIVE_PROVIDERS.discard(self)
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
        if self._control_proxy is not None:
            final_notes.extend(self._control_proxy.wave_errors())
        if self._ps_error:
            final_notes.append(f"sasori_process_tracking_unavailable:{self._ps_error}")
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
        self._ps_error = ""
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

        if is_https_url(entry_url) or (
            self.scope_policy is not None
            and any(
                is_https_url(u)
                for u in (
                    *(self.scope_policy.target_urls or ()),
                    *(self.scope_policy.access_urls or ()),
                )
            )
        ):
            return self._result(
                state=CrawlerProviderState.UNAVAILABLE,
                reason="https_target_unsupported",
                notes=("sasori_unavailable:https_target_unsupported",),
            )

        if self.controller is not None and self.controller.abort_requested():
            return self._result(
                state=CrawlerProviderState.CANCELLED,
                reason="scan_aborted",
                notes=("sasori_cancelled:scan_aborted",),
            )

        max_duration_s = max(0.1, float(max_duration_seconds))

        async with self._sem:
            started_at = time.monotonic()
            self.state = CrawlerProviderState.STARTING
            _ACTIVE_PROVIDERS.add(self)
            try:
                proxy_policy = ControlProxyPolicy.from_scope(
                    entry_url=entry_url,
                    scope_policy=self.scope_policy,
                    allowed_methods=self.allowed_methods,
                    allow_request_body=self.allow_request_body,
                    allow_https=False,
                )
                if callable(self._control_proxy_factory):
                    proxy = self._control_proxy_factory(proxy_policy)
                else:
                    proxy = SasoriControlProxy(proxy_policy)
                self._control_proxy = proxy
                proxy_host, proxy_port = await proxy.start()

                include_candidates: list[str] = [entry_url]
                if self.scope_policy is not None:
                    for u in (*(self.scope_policy.target_urls or ()), *(self.scope_policy.access_urls or ())):
                        if is_loopback_target_url(u) and not is_https_url(u):
                            include_candidates.append(u)
                include_regexes = list(dict.fromkeys(
                    build_phase2_include_regex(u) for u in include_candidates
                ))
                exclude_regexes = build_phase3a_exclude_regexes(
                    self.scope_policy.exclude_urls if self.scope_policy is not None else ()
                )

                payload = build_sasori_scan_payload(
                    entry_url,
                    max_depth=max_depth,
                    max_duration_ms=int(max_duration_s * 1000),
                    record_crawl_graph=record_crawl_graph,
                    headless=headless,
                    proxy_host=proxy_host,
                    proxy_port=proxy_port,
                    include_regexes=include_regexes,
                    exclude_regexes=exclude_regexes,
                )
                self._workdir = self._create_workdir()
                self._port = _pick_ephemeral_port(SASORI_BIND_HOST)
                cmd = self._build_launch_command(self._port)
                popen_kwargs: dict[str, Any] = {
                    "cwd": str(self._workdir),
                    "env": build_child_env(extra_env=self._extra_env),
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
                await self._track_descendants_async()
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

                if not proxy.is_alive():
                    proxy_reason = proxy.failure_reason or "control_proxy_crashed"
                    return self._result(
                        state=CrawlerProviderState.FAILED,
                        reason="control_proxy_crashed",
                        elapsed_seconds=time.monotonic() - started_at,
                        scan_gaps=("control_proxy_crashed",),
                        record_crawl_graph=record_crawl_graph,
                        notes=(f"sasori_failed:control_proxy_crashed:{proxy_reason}",),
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
                    await self._track_descendants_async()
                    if not proxy.is_alive():
                        proxy_reason = proxy.failure_reason or "control_proxy_crashed"
                        return self._result(
                            state=CrawlerProviderState.FAILED,
                            reason="control_proxy_crashed",
                            scan_id=scan_id,
                            elapsed_seconds=time.monotonic() - started_at,
                            scan_gaps=("control_proxy_crashed",),
                            record_crawl_graph=record_crawl_graph,
                            notes=(f"sasori_failed:control_proxy_crashed:{proxy_reason}",),
                        )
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
                        err_reason = (
                            "sasori_process_crashed"
                            if self._proc.returncode is not None
                            else f"poll_error:{type(exc).__name__}"
                        )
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
                        fetch_gaps: list[str] = []
                        fetch_notes: list[str] = []
                        try:
                            inventory = await self._client.get_inventory(scan_id)
                        except Exception as exc:
                            fetch_gaps.append("inventory_fetch_failed")
                            fetch_notes.append(f"sasori_inventory_fetch_failed:{type(exc).__name__}")
                        if record_crawl_graph:
                            try:
                                crawl_graph = await self._client.get_crawl_graph(scan_id)
                            except Exception as exc:
                                fetch_gaps.append("crawl_graph_fetch_failed")
                                fetch_notes.append(f"sasori_crawl_graph_fetch_failed:{type(exc).__name__}")

                        states_list = inventory.get("states") if isinstance(inventory, Mapping) else None
                        nodes_list = crawl_graph.get("nodes") if isinstance(crawl_graph, Mapping) else None
                        node_count = max(
                            len(states_list) if isinstance(states_list, list) else 0,
                            len(nodes_list) if isinstance(nodes_list, list) else 0,
                        )
                        duration_exhausted = elapsed >= max_duration_s
                        if duration_exhausted:
                            fetch_notes.append("sasori_duration_exhausted")

                        if duration_exhausted or fetch_gaps:
                            final_state = CrawlerProviderState.PARTIAL
                            reason = "sasori_duration_exhausted" if duration_exhausted else fetch_gaps[0]
                        elif node_count == 0:
                            final_state = CrawlerProviderState.UNKNOWN
                            reason = ""
                        else:
                            final_state = CrawlerProviderState.COMPLETED
                            reason = ""

                        return self._result(
                            state=final_state,
                            reason=reason,
                            scan_id=scan_id,
                            node_count=node_count,
                            elapsed_seconds=elapsed,
                            scan_gaps=tuple(fetch_gaps),
                            duration_exhausted=duration_exhausted,
                            record_crawl_graph=record_crawl_graph,
                            notes=tuple(fetch_notes),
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
            except Exception as exc:
                err_code = f"sasori_error:{type(exc).__name__}"
                return self._result(
                    state=CrawlerProviderState.FAILED,
                    reason=err_code,
                    scan_id=self._active_scan_id,
                    elapsed_seconds=time.monotonic() - started_at,
                    scan_gaps=(err_code,),
                    record_crawl_graph=record_crawl_graph,
                    notes=(f"sasori_failed:{err_code}",),
                )
            finally:
                try:
                    await self.stop()
                except asyncio.CancelledError:
                    self._force_cleanup_sync()
                    raise
                finally:
                    if self._control_proxy is not None:
                        try:
                            await self._control_proxy.stop()
                        except asyncio.CancelledError:
                            self._control_proxy.force_close_sync()
                            raise
                        finally:
                            self._control_proxy = None
