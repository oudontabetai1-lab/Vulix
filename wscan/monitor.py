"""
WScan Monitor Server
FastAPI + WebSocket server for real-time scan monitoring dashboard.
"""
import asyncio
import collections
import copy
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import tempfile
import ssl
import time
import threading
import uuid
import zipfile
from contextlib import asynccontextmanager, contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Set, Any, Iterable, Mapping, Optional
from urllib.parse import unquote, urlparse

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

import idna
from fastapi import FastAPI, File, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    FileResponse,
    RedirectResponse,
    StreamingResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from starlette.background import BackgroundTask

from wscan import output_masks
from wscan.audit_detail import redact_audit_detail_for_write, sanitize_audit_entry
from wscan import scan_resume
from wscan.request_paths import RequestPathError, resolve_request_path, resolve_request_paths, is_recording_lock_name
from wscan.url_scope import (
    apply_url_masks, cross_site_rejection, host_header_allowed, is_local_resource_url,
    redact_config_url, redact_config_urls, redact_event_data, restore_config_urls,
    restored_url_masks, split_config_url, unrestored_config_url_keys, ws_origin_allowed,
)
from wscan.eta_estimator import EtaEstimator, EtaEstimate


TEMPLATES_DIR = Path(__file__).parent.parent / "templates"
_logger = logging.getLogger(__name__)
# Where ScanEngine writes each scan's artifacts (output/<timestamp>/...).
# Defined here to avoid importing the heavy engine module (pulls in Playwright).
OUTPUT_BASE = Path.cwd() / "output"

_UPLOAD_MAX_BYTES = 8 * 1024 * 1024
_UPLOAD_DIR_MAX_BYTES = 200 * 1024 * 1024
_UPLOAD_MAX_AGE_SECONDS = 7 * 24 * 3600
_UPLOAD_ALLOWED_EXT = {
    ".crt", ".pem", ".cer", ".key", ".p12", ".pfx", ".yaml", ".yml",
    ".json", ".xml", ".har", ".txt", ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif",
}
# OUTPUT_BASE 直下だが「スキャン成果物」ではない予約ディレクトリ。scan_id として
# 解決させず、artifact 配信/削除ルートから隔離する（アップロードした秘匿ファイル保護）。
_RESERVED_OUTPUT_NAMES = {"uploads", "context_chat", "flows", ".phase_lineages"}
_NO_RESUME_BOUNDARY = "この検査には、続きから始められる区切りがありません。"
# 画面が scan の ID として扱える名前（templates/ui の判定すべてが受け付ける範囲）。
_SCREEN_SCAN_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")
_SCREEN_SCAN_ID_REFUSED = {".", "..", "__proto__", "constructor", "prototype", "null", "undefined"}


def screen_scan_id(name: str) -> str:
    """*name* を画面の scan ID に使えればそのまま、使えなければ空。"""
    usable = (_SCREEN_SCAN_ID_RE.fullmatch(name) and name not in _SCREEN_SCAN_ID_REFUSED
              and name.lower() not in _RESERVED_OUTPUT_NAMES)
    return name if usable else ""
ABORT_IDLE_MESSAGE = "実行中のスキャンはありません。"
_DEFAULT_CRAWL_OUTPUT = "output/flows/manual_crawl.json"
_LOCAL_URL_MESSAGE = "URL には http:// か https:// を指定してください。"
_HOST_REJECTED_MESSAGE = (
    "この接続先の名前は許可されていないため拒否しました。認証トークンを設定する"
    "（--auth-token / WSCAN_AUTH_TOKEN）か、このホストの Origin を許可ホストとして "
    "monitor.allowed_ws_origins / WSCAN_ALLOWED_WS_ORIGINS に追加してください。"
    "IP アドレスと localhost は追加なしで使えます。"
)


class _HostGuard:
    """認証トークンが無いとき、``Host`` が想定外の要求を HTTP / WebSocket とも拒否する。

    素の ASGI ミドルウェアを一番外側に置くので、mount・静的ファイル・WebSocket を含む
    全経路に効く（``@app.middleware("http")`` は WebSocket を通らない）。
    """

    def __init__(self, app, server: "MonitorServer"):
        self.app = app
        self.server = server

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind not in ("http", "websocket") or self.server.auth_token:
            return await self.app(scope, receive, send)
        hosts = [v.decode("latin-1") for k, v in scope.get("headers", []) if k.lower() == b"host"]
        if host_header_allowed(hosts, self.server.allowed_ws_origins, self.server.bind_host):
            return await self.app(scope, receive, send)
        # ログや応答へ出すのは、安全な文字だけに置き換えて切り詰めた値。
        shown = re.sub(r"[^A-Za-z0-9._:\[\]-]", "?", ", ".join(hosts))[:100]
        _logger.warning("Rejected %s request (403, Host %r). %s", kind, shown, _HOST_REJECTED_MESSAGE)
        if kind == "websocket":
            await receive()  # websocket.connect
            return await send({"type": "websocket.close", "code": 4403})
        response = JSONResponse(
            {"error": _HOST_REJECTED_MESSAGE, "host": shown}, status_code=403,
            headers={"X-Content-Type-Options": "nosniff"},
        )
        await response(scope, receive, send)

# Name of the session cookie set after a successful token login.
SESSION_COOKIE = "wscan_session"
# Paths that never require authentication (health checks, login page, public login assets/favicons).
_PUBLIC_PATHS = {
    "/health",
    "/login",
    "/favicon.ico",
    "/apple-touch-icon.png",
    "/ui/favicon.png",
    "/ui/favicon.ico",
    "/ui/apple-touch-icon.png",
    "/ui/vulix-logo-mark.png",
}


SCANS_DEFAULT_LIMIT = 50
SCANS_MAX_LIMIT = 200
SCANS_MAX_OFFSET = 9_007_199_254_740_991  # JS Number.MAX_SAFE_INTEGER (2**53 - 1)
_MAX_PAGINATION_DIGITS = 20
_INT_RE = re.compile(r"^[+-]?[0-9]+$")


def _parse_bounded_int(raw: str, *, low: int, high: int) -> Optional[int]:
    """桁数上限付きで 10 進整数を検証し、範囲内なら int、不正なら None を返す。"""
    text = str(raw).strip()
    if not _INT_RE.fullmatch(text):
        return None
    if len(text.lstrip("+-")) > _MAX_PAGINATION_DIGITS:
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    return value if low <= value <= high else None


def parse_scans_pagination(
    offset_raw: Optional[str],
    limit_raw: Optional[str],
) -> tuple[Optional[tuple[int, int]], Optional[str]]:
    """GET /api/v1/scans の任意 offset / limit クエリを検証する純粋関数。

    両方未指定なら (None, None) を返し、従来の全件応答を維持する。
    不正値や上限超過は入力値を反射せずエラー文を返す。
    """
    if offset_raw is None and limit_raw is None:
        return None, None
    offset = 0
    limit = SCANS_DEFAULT_LIMIT
    if offset_raw is not None:
        parsed_offset = _parse_bounded_int(offset_raw, low=0, high=SCANS_MAX_OFFSET)
        if parsed_offset is None:
            return None, f"offset は 0 以上 {SCANS_MAX_OFFSET} 以下の整数で指定してください"
        offset = parsed_offset
    if limit_raw is not None:
        parsed_limit = _parse_bounded_int(limit_raw, low=1, high=SCANS_MAX_LIMIT)
        if parsed_limit is None:
            return None, f"limit は 1 以上 {SCANS_MAX_LIMIT} 以下の整数で指定してください"
        limit = parsed_limit
    return (offset, limit), None


def paginate_scans(scans: list[dict], offset: int, limit: int) -> tuple[list[dict], bool]:
    """安定順序済みのスキャン一覧から指定範囲を切り出し、(page_scans, has_more) を返す。"""
    page = scans[offset:offset + limit]
    return page, (offset + len(page)) < len(scans)


def _upload_destination(filename: str) -> tuple[str, Path, Path]:
    """アップロード名を安全化し、uploads 配下の保存先を返す。"""
    # ブラウザが Windows 形式のフルパスを送る場合も basename だけを使う。
    name = os.path.basename((filename or "upload").replace("\\", "/"))
    ext = os.path.splitext(name)[1].lower()
    if ext not in _UPLOAD_ALLOWED_EXT:
        raise ValueError(f"許可されない拡張子: {ext}")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80] or "upload"
    updir = (OUTPUT_BASE / "uploads").resolve()
    dest = (updir / f"{uuid.uuid4().hex}_{safe}").resolve()
    # _scan_dir と同じ resolve + relative_to で保存先トラバーサルを拒否する。
    try:
        dest.relative_to(updir)
    except ValueError as exc:
        raise ValueError("invalid path") from exc
    return safe, updir, dest


def _upload_dir_total_bytes(updir: Path) -> Optional[int]:
    """uploads 直下の通常ファイル合計を返す。確認不能なら安全側で None。"""
    try:
        paths = list(updir.iterdir())
    except FileNotFoundError:
        return 0
    except Exception:
        return None

    total = 0
    for path in paths:
        try:
            if path.is_file():
                total += path.stat().st_size
        except Exception:
            # 容量を確認できないファイルを無視すると上限を超え得るため保存を拒否する。
            return None
    return total


def prune_upload_dir(
    updir: Path,
    max_bytes: int,
    max_age_seconds: int,
    now: float,
) -> list[Path]:
    """保持期間超過を削除し、なお上限超過なら古い順に削除する。"""
    try:
        paths = list(updir.iterdir())
    except Exception:
        return []

    entries: list[tuple[Path, int, float]] = []
    for path in paths:
        try:
            if path.is_file():
                stat_result = path.stat()
                entries.append((path, stat_result.st_size, stat_result.st_mtime))
        except Exception:
            # 個別ファイルの権限・競合エラーで他の掃除を止めない。
            continue

    deleted: list[Path] = []
    total_bytes = sum(size for _path, size, _mtime in entries)
    cutoff = now - max_age_seconds
    remaining: list[tuple[Path, int, float]] = []

    for path, size, mtime in entries:
        if mtime < cutoff:
            try:
                path.unlink()
            except Exception:
                remaining.append((path, size, mtime))
            else:
                deleted.append(path)
                total_bytes -= size
        else:
            remaining.append((path, size, mtime))

    for path, size, _mtime in sorted(remaining, key=lambda item: (item[2], item[0].name)):
        if total_bytes <= max_bytes:
            break
        try:
            path.unlink()
        except Exception:
            continue
        deleted.append(path)
        total_bytes -= size

    return deleted


def _session_value(token: str) -> str:
    """Derive an opaque cookie value from the shared token.

    The raw token is never stored in the browser cookie; instead we store a
    SHA-256 digest so a leaked cookie cannot be replayed against the Bearer
    API and the token itself is not exposed in client storage.
    """
    return hashlib.sha256(("wscan:" + token).encode("utf-8")).hexdigest()


def select_resync_events(
    history: Iterable[dict],
    *,
    since_seq: int,
    run_id: str,
    current_run_id: str,
    current_seq: int,
) -> dict:
    """再接続クライアントの最後に受け取った seq から、差分再送または snapshot 再同期を選ぶ純粋関数。"""
    if not run_id or run_id != current_run_id or since_seq < 0 or since_seq > current_seq:
        return {"mode": "snapshot_required", "events": [], "current_seq": current_seq}
    if since_seq == current_seq:
        return {"mode": "up_to_date", "events": [], "current_seq": current_seq}
    items = list(history)
    if not items:
        return {"mode": "snapshot_required", "events": [], "current_seq": current_seq}
    oldest_seq = int(items[0].get("sequence") or 0)
    if oldest_seq > since_seq + 1:
        return {"mode": "snapshot_required", "events": [], "current_seq": current_seq}
    delta = [
        ev for ev in items
        if ev.get("run_id") == current_run_id and int(ev.get("sequence") or 0) > since_seq
    ]
    if not delta:
        return {"mode": "snapshot_required", "events": [], "current_seq": current_seq}
    return {"mode": "delta", "events": delta, "current_seq": current_seq}


def select_scans_to_prune(
    scans: list,
    *,
    max_age_days: float = 0,
    max_scans: int = 0,
    max_total_bytes: int = 0,
    now_epoch: Optional[float] = None,
    protected_ids: Optional[set] = None,
) -> list:
    """保持ポリシーに基づき「削除対象スキャンの id」を返す純粋関数。

    - ``max_age_days > 0``    … 経過日数がこれを超えるスキャンを削除対象にする。
    - ``max_scans   > 0``     … 新しい順に ``max_scans`` 件を残し、超過分を削除対象にする。
    - ``max_total_bytes > 0`` … 新しい順に合計サイズが上限以内になるよう古いスキャンを削除対象にする。
    - ``protected_ids``       … 実行中スキャン等、決して削除しない id の集合。
    値が 0/未設定のポリシーは無効（＝何も削除しない。後方互換のため既定で無効）。

    ``scans`` の各要素は ``{"id", "started_at"}`` を持つ想定。スキャン id が
    数値(エポック秒)ならそれを、そうでなければ ``started_at`` の ISO 文字列を
    時刻として用いる。FS/HTTP に依存しないためテスト容易。
    """
    if now_epoch is None:
        now_epoch = time.time()
    protected = {str(p) for p in (protected_ids or set())}

    def _epoch(s) -> Optional[float]:
        sid = str(s.get("id", ""))
        if sid.isdigit():
            return float(sid)
        ts = s.get("started_at") or ""
        try:
            return datetime.datetime.fromisoformat(ts).timestamp()
        except Exception:
            return None

    ordered = sorted(scans, key=lambda s: (_epoch(s) or 0.0), reverse=True)  # newest first
    doomed: set = set()

    if max_age_days and max_age_days > 0:
        cutoff = now_epoch - max_age_days * 86400
        for s in ordered:
            e = _epoch(s)
            if e is not None and e < cutoff:
                doomed.add(str(s.get("id", "")))

    if max_scans and max_scans > 0:
        for s in ordered[int(max_scans):]:
            doomed.add(str(s.get("id", "")))

    if max_total_bytes and max_total_bytes > 0:
        kept_bytes = sum(
            max(0, int(s.get("size_bytes") or 0))
            for s in ordered
            if str(s.get("id", "")) in protected
        )
        for s in ordered:
            sid = str(s.get("id", ""))
            if sid in doomed or sid in protected:
                continue
            sz = max(0, int(s.get("size_bytes") or 0))
            if kept_bytes + sz > int(max_total_bytes):
                doomed.add(sid)
            else:
                kept_bytes += sz

    doomed -= protected
    doomed.discard("")
    return [str(s.get("id", "")) for s in ordered if str(s.get("id", "")) in doomed]


def _host_of(url: str) -> str:
    try:
        # DNS 末尾ドット（"example.com."）は "example.com" と同一ホストなので
        # 正規化しておく。これを残すと deny/allow 照合を末尾ドットで回避できる。
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except Exception:
        return ""


def _url_list_error(key: str, value) -> Optional[str]:
    """URL 一覧設定（target_urls / access_urls 等）の型を検査する。

    None・文字列・文字列の配列（list/tuple）だけを受理する。空文字の要素は
    呼び出し側で無視する。object を配列扱いするとキー文字列が URL として
    解釈されたり、要素の dict が str() で URL に化けるのを防ぐ。
    """
    if value is None or isinstance(value, str):
        return None
    if isinstance(value, (list, tuple)):
        for item in value:
            if not isinstance(item, str):
                return f"{key} の要素は文字列で指定してください。"
        return None
    return f"{key} は文字列または文字列の配列で指定してください。"


def _url_list_values(value) -> list[str]:
    """検査済みの URL 一覧設定を URL のリストへ正規化する。"""
    if value is None:
        return []
    if isinstance(value, str):
        return [u.strip() for u in value.replace(",", "\n").splitlines() if u.strip()]
    return [u.strip() for u in value if u.strip()]


def _flow_validation_error(flows) -> Optional[str]:
    """フロー定義の受け付ける形を検査する。

    engine の ScanFlow.from_dict / FlowStep.from_dict は action 欠落を navigate と
    みなすため、入口で構造を確認しておく（scope 検査が読まない形の URL で回避
    されないようにする）。None・配列（要素は dict、steps は配列で要素は dict、
    action は文字列、navigate 系の url は空でない文字列）だけを受理する。
    """
    from wscan.flow_runner import MAX_STEP_TIMEOUT_S, FlowStep

    if flows is None:
        return None
    if not isinstance(flows, (list, tuple)):
        return "flows は配列で指定してください。"
    for flow in flows:
        if not isinstance(flow, dict):
            return "flows の要素はオブジェクトで指定してください。"
        steps = flow.get("steps", [])
        if not isinstance(steps, (list, tuple)):
            return "flows の steps は配列で指定してください。"
        for step in steps:
            if not isinstance(step, dict):
                return "flows の steps の要素はオブジェクトで指定してください。"
            action = step.get("action", "navigate")
            if not isinstance(action, str):
                return "flows の step の action は文字列で指定してください。"
            url = step.get("url", "")
            if action in ("navigate", "goto"):
                if not isinstance(url, str) or not url.strip():
                    return "flows の navigate step には空でない文字列の url を指定してください。"
            elif "url" in step and step["url"] is not None and not isinstance(step["url"], str):
                return "flows の step の url は文字列で指定してください。"
            # engine は構築時に同じ変換をする。ここで断らないと、受け付けた検査が始まらずに失敗する。
            try:
                FlowStep.from_dict(step)
            except (TypeError, ValueError, OverflowError):
                return ("flows の step の数値が正しくありません。待ち時間は 0〜"
                        f"{MAX_STEP_TIMEOUT_S * 1000:.0f} ミリ秒で指定してください。")
    return None


# URL のホストに現れない文字（ブラウザはその URL を開かない）。
_FORBIDDEN_HOST_RE = re.compile(r"[\x00-\x20\x7f%/\\@#?<>\[\]^|:]")
_IPV4_HOST_RE = re.compile(r"(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+)){0,3}")


def _scope_host(host: str) -> str:
    """許可・拒否の照合に使う形。ブラウザが同じ宛先とみなす表記をそろえ、読めないホストは空にする。"""
    host = unquote(host or "")
    try:
        if ":" in host:  # IPv6（ゾーン ID は宛先の比較に使わない）
            address = ipaddress.IPv6Address(host.strip("[]").split("%")[0])
            return str(address.ipv4_mapped or address)
        # UTS-46: 全角、不可視文字、「。」などをそろえる。
        host = idna.uts46_remap(host, std3_rules=False).strip(".")
        if _FORBIDDEN_HOST_RE.search(host):
            return ""
        if _IPV4_HOST_RE.fullmatch(host):  # 127.1 や 0x7f000001（名前解決はしない）
            return socket.inet_ntoa(socket.inet_aton(host))
    except (OSError, ValueError, idna.IDNAError):
        return ""
    return ".".join(label if label.isascii() else "xn--" + label.encode("punycode").decode("ascii")
                    for label in host.split("."))


# 「\」はブラウザとほかの HTTP クライアントで宛先が変わる（``http://a\@b/``）ので通さない。
_BACKSLASH_MESSAGE = (
    "URL の「?」より前に「\\」があるため受け付けません。ブラウザとほかの HTTP クライアントで"
    "宛先が変わります。「/」に直してください。"
)


def _backslash_before_query(url: str) -> bool:
    return "\\" in re.split(r"[?#]", str(url))[0]


def target_in_scope(url: str, allowed: list, denied: list) -> bool:
    """対象URLのホストがスキャン許可スコープ内かを判定する純粋関数。

    - denied に一致（完全一致 or サブドメイン）すれば常に拒否。
    - allowed が非空なら、そのいずれかに一致するホストのみ許可。
    - allowed が空なら（denied 以外は）許可。
    共有サーバーで範囲外/内部資産への誤爆・悪用を防ぐためのガード。
    """
    if _backslash_before_query(url):
        return False
    # URL の前後の空白は engine も落とす。ホストの中の空白は落とさない。
    host = _scope_host(_host_of(str(url).strip()))
    if not host:
        return False
    for d in (denied or []):
        d = _scope_host((d or "").strip())
        if d and (host == d or host.endswith("." + d)):
            return False
    allow = [_scope_host(a.strip()) for a in (allowed or []) if (a or "").strip()]
    if allow:
        return any(host == a or host.endswith("." + a) for a in allow)
    return True


def due_schedule_ids(schedules: list, now_epoch: Optional[float] = None) -> list:
    """実行すべき（有効かつ next_run <= 現在）スケジュール id を返す純粋関数。"""
    if now_epoch is None:
        now_epoch = time.time()
    out = []
    for s in schedules or []:
        if not s.get("enabled", True):
            continue
        try:
            nxt = float(s.get("next_run", 0) or 0)
        except (TypeError, ValueError):
            nxt = 0
        if nxt <= now_epoch:
            out.append(str(s.get("id", "")))
    return [i for i in out if i]


def _completion_status_message(status: str) -> str:
    """Compatibility wrapper for the canonical terminal outcome label."""
    from wscan.terminal_outcome import terminal_outcome
    return terminal_outcome(status)["label"]


# /api/config/defaults が表示用に足す派生キー。応答をそのまま送り返されても
# スキャン設定には取り込まない（REST・WebSocket・ヘルパーの全受付経路で除く）。
_DERIVED_CONFIG_KEYS = (
    "llm_effective_roles", "llm_profile_warnings", "env_locked",
    "configured_secrets", "locked_exclusions", "setting_sources",
    # 確認済みの印はこの要求限り。保存・再実行へ持ち越さない。
    "confirm",
)


def _without_derived_keys(config) -> dict:
    return {k: v for k, v in dict(config or {}).items() if k not in _DERIVED_CONFIG_KEYS}


class MonitorServer:
    """Real-time monitoring server for scan progress."""

    def __init__(self, port: int = 8765, auth_token: str = "", output_dir: Optional[Any] = None,
                 assessment_memory_config: Optional[dict] = None):
        self.port = port
        self.output_dir: Optional[Path] = Path(output_dir) if output_dir else None
        # Shared access token. Empty string => authentication disabled.
        self.auth_token: str = (auth_token or "").strip()
        self._session_value: str = _session_value(self.auth_token) if self.auth_token else ""
        self.assessment_memory_config = dict(assessment_memory_config or {})
        self.workspace_cfg: dict = {}
        self._scan_assessments: dict[str, str] = {}
        self.clients: Set[WebSocket] = set()
        self.unattended_scan = False  # 定期実行など、操作者を前提にしないスキャン
        self._ws_sync_buffers: dict[WebSocket, asyncio.Queue] = {}
        self._ws_queue_limit = 256
        self._ws_send_timeout = 2.0
        self._event_history_limit = 1000
        self._event_history_evicted = 0
        self._ws_dropped = 0
        self._ws_slow_disconnects = 0
        self._ws_send_timeouts = 0
        self._ws_queue_peak = 0
        self._ws_delta_resyncs = 0
        self._ws_snapshot_resyncs = 0
        self._ws_max_delivery_delay_ms = 0.0
        self._last_emitted_at = None
        self._storage_bundle_cache = None
        self._queue: asyncio.Queue = asyncio.Queue()
        self.app = self._create_app()
        self._started = False
        self.event_history: collections.deque = collections.deque(maxlen=self._event_history_limit)
        self._server_instance_id = uuid.uuid4().hex
        self._scan_run_id = ""
        self._scan_sequence = 0
        self._scan_page_count = 0
        self._scan_check_counts: dict[str, int] = {}
        self._scan_url_order: list[str] = []
        self._scan_url_statuses: dict[str, str] = {}
        self._scan_config: dict = {}
        self._scan_started_config: dict = {}
        self._scan_complete_data: dict = {}
        self._scan_status_message = ""
        self._scan_status_reason = ""
        self._scan_paused = False
        self._scan_gaps: list[dict] = []
        self._scan_page_graph: dict[str, dict] = {}
        self._scan_crawl_review_pages: list[dict] = []
        # 一過性の操作待ちモーダルは履歴ではなく、未解決の1件だけを
        # 状態 snapshot に含める。None なら未解決のモーダルは無い。
        self.pending_interactive: Optional[dict] = None

        # ── Intervention / plan-confirm channels ──────────────────────
        # Commands arriving from the web UI (pause / resume / skip_field / skip_page / abort)
        self.command_queue: asyncio.Queue = asyncio.Queue()
        self.discarded_scan_commands: collections.deque = collections.deque(maxlen=100)
        # Persistent for the lifetime of one scan; queue consumers may drain commands.
        self.scan_abort_event: asyncio.Event = asyncio.Event()
        # Set when the operator clicks "Start Attack" in the plan review modal
        self.plan_confirm_event: asyncio.Event = asyncio.Event()
        # Plan edits returned by the operator (field overrides sent from web UI)
        self.confirmed_plan_edits: dict = {}   # {url: {field_name: {risk, checks, payloads}}}
        # U-3: Manual payload requests from web UI
        self.manual_payload_queue: asyncio.Queue = asyncio.Queue()
        # Scan config submitted from the dashboard (serve mode)
        self.scan_request_event: asyncio.Event = asyncio.Event()
        self.scan_request_data: dict = {}
        # True while a scan is actually executing in persistent serve mode.
        # Used to reject (rather than silently drop) concurrent scan requests.
        self.scan_in_progress: bool = False
        # Output directory name (timestamp) of the scan currently running, set by
        # the engine. Lets the portal map the live scan to its artifacts folder.
        self.current_scan_id: str = ""
        # Crawl review (crawl と plan の間の一時停止レビュー)
        self.crawl_review_event: asyncio.Event = asyncio.Event()
        self.crawl_review_action: dict = {}
        # LLM config for auto-config HTTP endpoint (set by main.py after init)
        self.llm_cfg: dict = {}
        self.llm_provider_explicit = False  # llm_cfg の provider が検査の要求で選ばれたもの
        # 設定ファイル（YAML）の生の llm 節。検査の要求では書き換えない（serve が設定）。
        self.llm_yaml_cfg: Optional[dict] = None
        self.default_scan_cfg: dict = {}
        # 危険な変更を比べる基準。serve が設定ファイルを解決した値を入れる（伏せていない）。
        self.risk_baseline: dict = {}
        # 設定ファイルが指定したサーバー設定（server_settings.file_values。serve が設定する）。
        self.server_configured: Optional[dict] = None  # serve だけが設定ファイルの指定を入れる
        self._settings_lock = threading.RLock()
        self._settings_lock_local = threading.local()
        self._settings_lock_timeout: float = 2.0
        # サーバーの秘密のうち要求に使わないものを返す関数（serve が差し込む）と、直近の検査の分。
        self.secret_binder = None
        self.withheld: list[dict] = []
        # serve の --host（名前を指定した場合は接続先として許可する）。
        self.bind_host: str = ""
        # 運用者が YAML / 環境変数で指定したパス（項目名 → 値の並び）。要求の同じ値は通す。
        self.operator_paths: dict[str, tuple] = {}
        # config/wscan.yaml の notifications（serve が設定。保存値が無いときだけ使う）。
        self.notify_defaults: dict = {}
        # D: CI/CD REST API state
        self.api_scan_id: str = ""
        self.reserved_scan_id: str = ""  # 受付時に決めた ID（reserve_scan_id）
        self._reserved_ids: set[str] = set()  # このプロセスで決めた ID（使い回さない）
        self._id_dirs: dict[str, str] = {}  # 名前を ID にしない出力先（ID → フォルダ名）
        self._api_scan_status: str = "idle"
        self._final_scan_status: Optional[str] = None
        self._terminal_status_event_emitted = False
        self._scan_complete_event_emitted = False
        self._terminal_status_conflicts: list[dict] = []
        # 実値へ戻した URL を出力から消す対応表（スキャンごとに serve が設定する）。
        self.url_masks: tuple = ()
        self._manual_crawl_masks: tuple = ()
        self.api_findings: list[dict] = []   # emit_finding() で自動蓄積
        self.api_report_path: Optional[str] = None
        # 進捗のスナップショット（ポータルが /api/v1/scan/status でモニターを
        # 開かずに確認できるようにする）。emit_phase/emit_progress が更新。
        self.api_target: str = ""
        self.api_phase: str = ""             # crawl / plan / attack / report
        self.api_progress: dict = {"current": 0, "total": 0, "percent": 0}
        self.eta_estimator: EtaEstimator = EtaEstimator()
        self.manual_crawl_session = None
        from wscan.manual_crawl import RemoteBrowserWatchdog
        self._manual_crawl_watchdog = RemoteBrowserWatchdog(
            on_auto_stop=self._on_remote_browser_auto_stop,
        )
        # 出力(output/)の保持ポリシー。0 = 無制限(既定・後方互換)。
        #   retention_days       … 経過日数を超えたスキャンを自動削除
        #   retention_max_scans  … 直近この件数のみ残し超過分を自動削除
        #   retention_max_bytes  … 合計サイズ上限（超過分を古い順に整理）
        # serve 起動時と各 scan 終了時に prune_old_scans() が適用する。
        self.retention_days: float = 0
        self.retention_max_scans: int = 0
        self.retention_max_bytes: int = 0
        # スキャン対象スコープ（共有サーバーでの誤爆・悪用防止）。0件なら無制限。
        self.allowed_target_hosts: list = []
        self.denied_target_hosts: list = []
        # ログイン失敗のレート制限（IP単位の総当たり対策）。
        self._login_fail: dict = {}
        # リバースプロキシ配下で実クライアントIPを X-Forwarded-For から取るか。
        # 既定 False（XFF は偽装可能なため、信頼できるプロキシ配下のときだけ有効化）。
        self.trust_proxy: bool = False
        # /ws で同一オリジン以外に信頼する Origin（完全一致。空=同一オリジンのみ）。
        self.allowed_ws_origins: list = []
        # 監査ログ書き込み失敗を一度だけ警告するためのフラグ。
        self._audit_warned: bool = False
        # スキャンのウォッチドッグ（ハング対策。0=無効）。
        self.scan_max_seconds: float = 0
        self._scan_started_at: float = 0.0
        self._scan_limit: float = 0  # この検査の時間制限（開始時に固定。途中の保存は次の検査から）
        self._watchdog_fired: bool = False
        # Optional RequestLogger (set by ScanEngine). Persists tested payloads
        # to payloads.jsonl alongside the HTTP request audit log.
        self.request_logger = None
        # 常時受動観測パイプライン（既定は無効・fail closed。明示設定時のみ記録）。
        from wscan.passive_observation import ObservationConfig, PassiveObservationPipeline
        self.observation_pipeline = PassiveObservationPipeline(ObservationConfig(enabled=False))
        self.scan_observation_pipelines = {}
        # コンテキストチャット（Advisor 専用）ストアと非同期 LLM 分析ランタイム
        self._context_chat_store = None
        # base_dir ごとに 1 インスタンスを共有する（RLock が同一ファイルの書き手を排他するため）。
        self._context_chat_stores: dict[Path, Any] = {}
        self._context_chat_stores_lock = threading.Lock()
        self.context_chat_runtime = None
        self._context_chat_runtime_auto = None

    # ------------------------------------------------------------------
    # Authentication helpers
    # ------------------------------------------------------------------

    def _token_ok(self, token: Optional[str]) -> bool:
        """Constant-time comparison of a presented raw token."""
        if not self.auth_token:
            return True
        if not token:
            return False
        return secrets.compare_digest(token, self.auth_token)

    def _request_authorized(self, request: Request) -> bool:
        """True if the HTTP request carries valid credentials."""
        if not self.auth_token:
            return True
        # 1. Session cookie set by the login page.
        cookie = request.cookies.get(SESSION_COOKIE)
        if cookie and secrets.compare_digest(cookie, self._session_value):
            return True
        # 2. Authorization: Bearer <token>  (API / CI clients).
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            if self._token_ok(auth[7:].strip()):
                return True
        # 3. X-Auth-Token header (convenience for scripts).
        if self._token_ok(request.headers.get("x-auth-token")):
            return True
        return False

    def _ws_authorized(self, ws: WebSocket) -> bool:
        """True if a WebSocket upgrade request is authenticated."""
        if not self.auth_token:
            return True
        cookie = ws.cookies.get(SESSION_COOKIE)
        if cookie and secrets.compare_digest(cookie, self._session_value):
            return True
        # Non-browser clients may pass ?token=... on the WS URL.
        token = ws.query_params.get("token")
        return self._token_ok(token)

    def _ws_origin_ok(self, ws: WebSocket) -> bool:
        """認証に加える接続元の確認。拒否は Origin の値だけをログに残す。"""
        origin = ws.headers.get("origin")
        if ws_origin_allowed(origin, ws.headers.get("host"), ws.url.scheme, self.allowed_ws_origins):
            return True
        _logger.warning(
            "Rejected /ws connection from untrusted Origin %r "
            "(add it to monitor.allowed_ws_origins if it is yours)", origin[:200],
        )
        return False

    # ── Login brute-force throttling ──────────────────────────────────
    _LOGIN_MAX_FAILS = 5      # この回数失敗すると
    _LOGIN_WINDOW = 300       # この秒数だけロックアウト

    def _client_ip(self, request: Request) -> str:
        # 信頼できるプロキシ配下では X-Forwarded-For の先頭(=実クライアント)を使う。
        # これによりプロキシ配下で全利用者が同一IP扱いになりロックアウトが
        # 巻き添えになる問題を避ける。trust_proxy=False のときは偽装防止のため
        # ソケットの接続元IPのみを用いる。
        if self.trust_proxy:
            xff = request.headers.get("x-forwarded-for", "")
            if xff:
                first = xff.split(",")[0].strip()
                if first:
                    return first
        return (request.client.host if request.client else "") or "unknown"

    def _login_locked(self, ip: str) -> bool:
        now = time.time()
        fails = [t for t in self._login_fail.get(ip, []) if now - t < self._LOGIN_WINDOW]
        self._login_fail[ip] = fails
        return len(fails) >= self._LOGIN_MAX_FAILS

    def _record_login_fail(self, ip: str) -> None:
        self._login_fail.setdefault(ip, []).append(time.time())

    def _clear_login_fail(self, ip: str) -> None:
        self._login_fail.pop(ip, None)

    # ── Target scope (allow/deny) ─────────────────────────────────────
    @property
    def api_findings(self) -> list:
        return self._api_findings

    @api_findings.setter
    def api_findings(self, findings: list) -> None:
        # engine が直接代入する経路があるので、イベント配信とは別にここでも伏せる。
        self._api_findings = self._masked(findings)

    def _masked(self, value):
        """画面・API へ返す値の伏せ方。配るコピーだけでなく、保持する状態にも使う。"""
        return redact_event_data(apply_url_masks(
            value, self.url_masks + output_masks.current_rules()))

    def shown_url(self, url: str) -> str:
        """実 URL の画面上の表示形。"""
        return self._masked({"url": url})["url"]

    def _manual_status(self) -> dict:
        return apply_url_masks(self.manual_crawl_session.status(), self._manual_crawl_masks)

    async def _on_remote_browser_auto_stop(self, session, _reason: str, _message: str) -> None:
        if self.manual_crawl_session is session:
            await self.emit("manual_crawl_status", self._manual_status())

    def _scope_error(self, url: str, shown: str = "") -> Optional[str]:
        """対象URLが許可スコープ外なら理由文字列、許可内なら None。"""
        if _backslash_before_query(url):
            return _BACKSLASH_MESSAGE
        if target_in_scope(url, self.allowed_target_hosts, self.denied_target_hosts):
            return None
        # エラー文は伏せた後の値（*shown* は分割前の値を伏せたもの）からだけ組み立てる。
        shown = shown or redact_config_url(str(url))
        return f"対象ホストがスキャン許可スコープ外です: {_host_of(shown) or shown}"

    def _target_error(self, url: str, shown: str = "") -> Optional[str]:
        """開始を断る理由。制限が無いときも「\\」は断る。"""
        if self.allowed_target_hosts or self.denied_target_hosts or _backslash_before_query(url):
            return self._scope_error(url, shown)
        return None

    def _resolve_config_urls(self, config: dict) -> tuple[dict, Optional[str]]:
        """画面が伏せた URL を実値へ戻す。伏字が残るなら拒否理由も返す。"""
        resolved = restore_config_urls(config, self.default_scan_cfg)
        keys = unrestored_config_url_keys(resolved)
        if not keys:
            return resolved, None
        return resolved, (
            f"URL に伏字 __redacted__ が残り、設定の値と一意に対応しません（{', '.join(keys)}）。"
            "伏せた URL を書き換える場合は、資格情報を含む URL 全体を入力し直してください。"
        )

    def _config_scope_error(self, config: dict) -> Optional[str]:
        """スキャン設定に含まれる全ての対象URLをスコープ検査する。

        url だけでなく target_urls / access_urls / login_url も対象。これらは
        エンジンが実際にアクセス/攻撃するため、in-scope の url を指定しつつ
        ここに範囲外ホストを混ぜる回避を防ぐ。
        """
        config = config or {}
        if not isinstance(config, dict):
            return "config はオブジェクトで指定してください。"
        raw_url = config.get("url")
        if raw_url is not None and not isinstance(raw_url, str):
            return "url は文字列で指定してください。"
        raw_login = config.get("login_url")
        if raw_login is not None and not isinstance(raw_login, str):
            return "login_url は文字列で指定してください。"
        for key in ("target_urls", "access_urls", "exclude_urls", "exclude_fields"):
            err = _url_list_error(key, config.get(key))
            if err:
                return err
        flows_err = _flow_validation_error(config.get("flows"))
        if flows_err:
            return flows_err
        urls: list = []
        shown: dict = {}
        if config.get("url"):
            urls.append(config["url"])
        for key in ("target_urls", "access_urls"):
            v = config.get(key)
            if isinstance(v, str):
                for line in v.splitlines():
                    # カンマは URL の一部にもなる。次が scheme の所と、userinfo が無い行の
                    # 「カンマ＋空白」（URL に生の空白は入らない）だけを URL の区切りとみなす。
                    split_at = r",(?=\s*[A-Za-z][A-Za-z0-9+.-]*://)" + ("" if "@" in line else r"|,(?=\s)")
                    for segment in re.split(split_at, line):
                        form = redact_config_url(segment)
                        # ``?`` ``#`` より前から始まる値はその値のホストを示す。後ろや ``@`` を含む
                        # 区切りは秘密の一部かもしれないので、区切り全体の表示形を使う。
                        public = "" if "@" in segment else re.split(r"[?#]", segment)[0]
                        start = 0
                        for part in segment.split(","):
                            u = part.strip()
                            if u:
                                urls.append(u)
                                shown[u] = redact_config_url(u) if start < len(public) else form
                            start += len(part) + 1
            else:
                urls += _url_list_values(v)
        if config.get("login_url"):
            urls.append(config["login_url"])
        # 攻撃フロー/シナリオの navigate 先もブラウザが実際に開くため検査対象。
        # in-scope の url を指定しつつ、フローで範囲外へ navigate する回避を防ぐ。
        urls += self._flow_nav_urls(config.get("flows"))
        if any(is_local_resource_url(str(u)) for u in urls):
            return _LOCAL_URL_MESSAGE
        for u in urls:
            err = self._target_error(u, shown.get(u, "") if isinstance(u, str) else "")
            if err:
                return err
        return None

    def _llm_policy_error(self, config: dict) -> Optional[str]:
        """設定ファイルで固定した LLM の送信制限（disabled・許可一覧）を緩める要求の拒否理由。"""
        from wscan import llm_privacy

        server = self.risk_baseline
        # 環境変数の指定はどの要求よりも優先するので、そのときは拒否する必要が無い。
        if llm_privacy.env_send_policy() is None and "llm_send_policy" in config:
            mode = str(server.get("llm_send_policy") or "local_only").strip()
            requested = config["llm_send_policy"]
            # null は engine の既定（local_only）になる。
            requested = "local_only" if requested is None else str(requested).strip()
            if mode not in ("local_only", "external_explicit") and requested in ("local_only", "external_explicit"):
                return "設定ファイルで LLM 送信が無効（llm.send_policy: disabled）のため、要求から有効にできません。"
        allowed = llm_privacy.normalize_allowed_endpoints(server.get("allowed_llm_endpoints"))
        if allowed and "allowed_llm_endpoints" in config:
            config = restore_config_urls(config, self.default_scan_cfg)
            requested = llm_privacy.normalize_allowed_endpoints(config["allowed_llm_endpoints"])
            # 空の指定は「制限なし」になるので、一覧の外を足すのと同じ扱い。
            if not requested or not all(llm_privacy._endpoint_matches_allowlist(e, allowed) for e in requested):
                return ("LLM の許可送信先は設定ファイル（llm.allowed_endpoints）の一覧の中だけ指定できます。"
                        "一覧の外の送信先の追加や、空にする指定はできません。")
        return None

    def scan_warnings(self, config: dict, confirm=None) -> list[dict]:
        """検査の要求のうち、確認が済んでいない危険な変更。受け付けは止めない。"""
        from wscan.settings_schema import missing_confirmations, scan_risk_baseline, scan_risk_values

        config = restore_config_urls(config, self.default_scan_cfg)
        values, baseline = scan_risk_values(config), scan_risk_baseline(self.risk_baseline)
        budgets = self._requested_llm_budget(config)
        if budgets is not None:
            baseline["llm_budget"], values["llm_budget"] = budgets
        return missing_confirmations(
            values, baseline, config.get("confirm") if confirm is None else confirm,
        )

    def _requested_llm_budget(self, config: dict):
        """要求が検査の LLM 予算を指定したとき (指定なしの場合の上限, 指定後の上限)。"""
        from wscan import llm_budget, llm_settings

        asked = {key: config.get(f"llm_budget_{key}") for key in llm_budget.ENV_BUDGET
                 if config.get(f"llm_budget_{key}") not in (None, "")}
        if not asked:
            return None
        saved = llm_settings.load_saved_llm(self._load_settings().get("llm")).budget
        layers = (llm_budget.env_budget(), self.risk_baseline.get("llm_budget"), saved)
        try:
            return (asdict(llm_budget.resolve_scan_budget(*layers)),
                    asdict(llm_budget.resolve_scan_budget(asked, *layers)))
        except llm_budget.BudgetConfigError:
            return None  # 不正な値は検査の開始で断る

    def withheld_secrets(self, config: dict) -> list[dict]:
        """送り先が違うため、この要求には使わないサーバーの秘密 [{key, reason}]（値は含まない）。"""
        if self.secret_binder is None:
            return []
        return self.secret_binder(restore_config_urls(config, self.default_scan_cfg))[1]

    def _scan_running(self, scan_id: str) -> bool:
        # 実行中の検査の ID は受付で決めた api_scan_id。current_scan_id は直前の検査の
        # 出力先を残す（engine が bind_scan_dir するまで）。再開の再検証は受付直後で
        # その間なので、古い current_scan_id を実行中と見なすと元の検査を再開できない。
        active = self.api_scan_id or self.current_scan_id
        return bool(self.scan_in_progress and active and scan_id == active)

    def resume_error(self, config: dict, intent=None) -> Optional[tuple[int, str]]:
        """``resume_scan_id`` を持つ開始要求を断る ``(HTTP status, 理由)``。再開でなければ None。"""
        scan_id = config.get("resume_scan_id")
        if scan_id in (None, ""):
            return None
        if not isinstance(scan_id, str) or re.search(r"[/\\]", scan_id) or scan_id in (".", ".."):
            return 400, "resume_scan_id は検査 ID で指定してください（パスは指定できません）。"
        d = self._scan_dir(scan_id)
        if d is None or not d.is_dir():
            return 404, "再開する検査が見つかりません。"
        checks, args = self._engine_checks(config)
        from wscan.phase_contract import StartIntentKind
        if intent is None and self._typed_resume:
            intent = self._typed_resume[0]  # serve の実行ループは intent を持たずに確かめ直す
        return scan_resume.request_error(
            d, config, checks,
            running=self._scan_running(scan_id), checkpoint=bool(args.get("enable_checkpoint", True)),
            rerun=getattr(intent, "kind", None) == StartIntentKind.PHASE_RERUN)

    @staticmethod
    def _engine_checks(config: dict) -> tuple[list, dict]:
        """engine が実際に使う検査項目と、要求から作る engine 引数。"""
        from wscan.engine import resolve_engine_checks
        from wscan.settings_schema import engine_args_from_request

        checks = config.get("checks")
        args = engine_args_from_request(config, {})
        return resolve_engine_checks(
            checks if isinstance(checks, list) else None, ctf_mode=args.get("ctf_mode"),
            component_intel=args.get("enable_component_intel"),
            tls_scan=args.get("enable_tls_scan")), args

    # ── 型付きの開始（権限付きの検査） ─────────────────────────────
    _typed_owner = None
    _typed_resume = None

    def typed_scan_start(self, intent, config: dict, resolved: dict, read_approval,
                         client_ip: str) -> tuple[dict, int]:
        """通常の開始の検査を通った要求を、権限付きの owner で受け付ける。

        receipt を保存してから driver（serve の実行ループ）へ渡す。同じ要求の再送は保存済みの
        receipt だけを返し、2 つ目の検査を作らない。
        """
        from wscan import phase_api, phase_contract as pc
        from wscan.phase_settings import normalize_execution

        if intent is None:
            return phase_api.error("invalid_start_intent", 400)
        if resolved.get("agent_mode") or resolved.get("hybrid_mode"):
            return phase_api.error("unsupported_execution_contract", 422, reasons=["mode_unsupported"])
        if str(resolved.get("output_dir") or "").strip():  # 検査 ID と出力先を一致させる
            return phase_api.error("unsupported_execution_contract", 422,
                                   reasons=["output_dir_unsupported"])
        settings = normalize_execution(resolved)
        if settings is None or isinstance(settings, pc.Rejection):
            return phase_api.start_refusal(settings)
        resume_id = resolved.get("resume_scan_id") or ""
        if ((intent.kind == pc.StartIntentKind.START) == bool(resume_id)
                or (resume_id and intent.source.scan_id != resume_id)):
            return phase_api.error("invalid_start_intent", 400)
        if settings.read_plan is not None:
            if not settings.approves(read_approval):
                return phase_api.error("read_approval_required", 409,
                                       read_targets=settings.read_targets(),
                                       read_approval=settings.read_approval())
        elif read_approval is not None:
            return phase_api.error("invalid_start_intent", 400)

        principal = self._execution_principal()
        checks, _ = self._engine_checks(resolved)
        source_dir = self._scan_dir(resume_id) if resume_id else None
        lineage = (scan_resume.source_lineage(source_dir) if resume_id
                   else phase_api.start_lineage(principal, intent.command_id))
        try:  # 二重の開始の照合は、実行中かどうかより先
            saved = lineage and phase_api.saved_start(OUTPUT_BASE, lineage, intent)
        except Exception as exc:
            _logger.warning("typed scan start lookup failed: %s", type(exc).__name__)
            return phase_api.error("phase_storage_unavailable", 503)
        if saved:
            return self._typed_accepted(*saved)
        from wscan.phase_depth import RERUN_PHASES, restart_available
        if intent.kind == pc.StartIntentKind.PHASE_RERUN and intent.rerun_phase not in RERUN_PHASES:
            # 巡回結果と計画の本文は保存していないので、前の送信を繰り返して補わない。
            return phase_api.error("continuation_artifact_unavailable", 409)
        if resume_id:
            source, failed = scan_resume.phase_source_ingress_check(
                source_dir, intent, output_base=OUTPUT_BASE,
                target_url=str(resolved.get("url") or "").strip(), checks=checks,
                running=self._scan_running(resume_id), capabilities=settings.capabilities)
            if failed:
                return phase_api.error(failed[1], failed[0])
            limits = source[3].budget_ref.limits
            if settings.limits is not None and any(limits.get(k) != v for k, v in settings.limits.items()):
                # 上限は元の検査から引き継ぐ。違う値は渡せないので断る。
                return phase_api.error("budget_limits_mismatch", 409)
            if not restart_available(source[3], intent):
                return phase_api.error("continuation_artifact_unavailable", 409)
            artifacts = source[3].artifact_refs
            if not artifacts or any(a.policy_revision == "policy-v1" for a in artifacts):
                return phase_api.error("approval_required", 409)  # engine まで進んでいない検査
        if self.scan_in_progress or self.scan_request_event.is_set():
            return phase_api.error("scan_already_running", 409, scan_id=self.api_scan_id)
        warnings = self.scan_warnings(resolved, config.get("confirm"))
        warnings += self.withheld_secrets(resolved)
        from wscan.engine import env_overridden_settings
        overridden = env_overridden_settings(config)  # 通常の受付の応答と同じ
        notes = {**({"overridden": overridden} if overridden else {}),
                 **({"warnings": warnings} if warnings else {})}
        reserved = (self.reserved_scan_id, self.api_scan_id)

        def reserve() -> str:
            self.reserve_scan_id(resolved)
            return str(OUTPUT_BASE / self.reserved_scan_id)

        def accept(owner=None) -> None:
            self._begin_scan_snapshot()
            if owner is not None:
                self.bind_phase_owner(owner)
                self._typed_owner = owner
            self.scan_request_data = _without_derived_keys(config)
            self.scan_request_event.set()
            assessment = str(config.get("assessment_id") or "").strip()
            if assessment and len(self._scan_assessments) < 256:
                self._scan_assessments[self.api_scan_id] = assessment
            self.api_scan_status = "scanning"
            self.api_findings = []
            self.api_report_path = None
            self.api_target = redact_event_data(config.get("url", "") or "")
            self.api_phase = ""
            self.api_progress = {"current": 0, "total": 0, "percent": 0}
            self._audit("scan_start", client_ip, config.get("url", ""))

        if resume_id:
            # 再開の receipt は engine の方針指紋が要るので、driver が保存する。
            reserve()
            accept()
            self._typed_resume = (intent, settings.read_plan)
            return {"status": "accepted", "scan_id": self.api_scan_id, **notes}, 200

        _, (payload, status) = phase_api.commit_start(
            intent, output_base=OUTPUT_BASE, principal=principal, validate=lambda: None,
            driver=accept, config=resolved, checks=checks, reserve=reserve)
        if status != 200 and not self.scan_request_event.is_set():
            self.reserved_scan_id, self.api_scan_id = reserved  # 受け付けなければ ID を残さない
        return self._typed_accepted(payload, status, notes)

    @staticmethod
    def _typed_accepted(payload: dict, status: int, notes=None) -> tuple[dict, int]:
        if status != 200:
            return payload, status
        return {"status": "accepted", "scan_id": payload["receipt"]["identity"]["scan_id"],
                "receipt": payload["receipt"], "execution_status": payload["status"],
                "driver_dispatched": payload["driver_dispatched"], **(notes or {})}, status

    def open_phase_resume(self, engine) -> None:
        """受け付けた型付き再開を、送信前に canonical な再開として engine へ結ぶ。"""
        resume, self._typed_resume = self._typed_resume, None
        if resume:
            from wscan import phase_depth
            phase_depth.open_continuation(engine, *resume)
            self.bind_phase_owner(engine.phase_owner)
            self._typed_owner = engine.phase_owner

    def release_phase_start(self) -> None:
        """型付き開始の 1 回分を終える。engine が送信前の検査まで進まなければ中止を記録する。"""
        self._typed_resume = None
        owner, self._typed_owner = self._typed_owner, None
        if owner is None:
            return
        try:
            if owner.fact_provider is None:  # cancel だけでは stopping のまま残り、再開できない
                owner.cancel_for_abort(self._execution_principal())
                owner.finish_execution("aborted")
        except Exception as exc:
            _logger.warning("Unstarted run was not closed: %s", type(exc).__name__)
        finally:
            owner.close()

    def resume_dir(self, config: dict) -> str:
        """``resume_error`` を通った要求の、engine へ渡す元の出力先（再開でなければ空）。"""
        scan_id = config.get("resume_scan_id")
        return str(self._scan_dir(scan_id)) if scan_id else ""

    def budget_error(self, config: dict) -> str:
        from . import llm_budget
        try:
            llm_budget.resolve_scan_budget({key: config.get(f"llm_budget_{key}")
                                            for key in llm_budget.ENV_BUDGET})
        except llm_budget.BudgetConfigError:
            return "LLM の予算は 0 より大きい数値で指定してください。"
        return ""

    def test_values_error(self, config: dict) -> str:
        """要求の正常入力値・プロファイル・個別指定を検証し、未知プロファイルや不正指定を拒否する。"""
        if not isinstance(config, dict) or config.get("resume_scan_id"):
            return ""
        profile = config.get("test_value_profile")
        if profile is not None and not isinstance(profile, str):
            return "正常入力値プロファイルは文字列で指定してください。"
        profile_str = (profile or "").strip()
        req_values = config.get("test_values")
        req_overrides = config.get("test_value")
        if not profile_str and req_values is None and req_overrides is None:
            return ""
        from wscan.test_values import ValueErrorConfig, parse_overrides, select_config
        try:
            saved = self._load_settings().get("test_values")
            yaml_cfg = getattr(self, "yaml_test_values", None)
            select_config(saved=saved, yaml=yaml_cfg, request=req_values, profile=profile_str)
            parse_overrides(req_overrides)
        except ValueErrorConfig as exc:
            return str(exc)
        except Exception:
            return "正常入力値の設定を検証できませんでした。"
        return ""

    def request_paths(self, config: dict) -> dict[str, str]:
        """要求の設定にあるパス項目を検査し、使う値を返す（拒否は RequestPathError）。"""
        return resolve_request_paths(config, base=OUTPUT_BASE, operator=self.operator_paths)

    def request_path(self, field: str, value) -> str:
        return resolve_request_path(field, value, base=OUTPUT_BASE, operator=self.operator_paths)

    def _execution_profile_denial(self, config: dict):
        """起動前の実行プロファイル／権限境界チェック（拒否時のみ BoundaryDecision を返す）。"""
        from wscan.permission_boundary import scan_config_launch_denial
        default_flag = bool(
            (self.default_scan_cfg.get("toggles") or {}).get("exploration_only_profile", False)
        )
        return scan_config_launch_denial(
            config or {},
            default_feature_enabled=default_flag,
        )

    @staticmethod
    def _flow_nav_urls(flows) -> list:
        """フロー定義から navigate 系ステップの URL を抽出する。"""
        out: list = []
        if not isinstance(flows, (list, tuple)):
            return out
        for flow in flows:
            if not isinstance(flow, dict):
                continue
            steps = flow.get("steps")
            if not isinstance(steps, (list, tuple)):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                # FlowStep.from_dict は action 欠落を navigate として扱うため、
                # 欠落 step の URL も移動先として検査する。
                if step.get("action", "navigate") in ("navigate", "goto"):
                    url = step.get("url")
                    if isinstance(url, str) and url.strip():
                        out.append(url)
        return out

    # ── Scan watchdog (hang protection) ───────────────────────────────
    def mark_scan_started(self) -> None:
        """スキャン開始時刻を記録し watchdog をリセットする。"""
        self._scan_started_at = time.time()
        self._scan_limit = self.scan_max_seconds
        self._watchdog_fired = False
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            self.eta_estimator.reset()
            self.eta_estimator.start()

    def get_eta_estimate(self) -> EtaEstimate:
        """Return canonical monotonic-clock-based EtaEstimate."""
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            return self.eta_estimator.estimate()
        return EtaEstimate(
            elapsed_seconds=0.0,
            eta_seconds=None,
            eta_range_seconds=None,
            progress_percent=0.0,
            confidence="indeterminate",
            status_label="indeterminate",
            reason_code="insufficient_samples",
        )

    def watchdog_check(self) -> bool:
        """実行中スキャンが上限時間を超えていたら一度だけ abort を要求する。

        ブラウザのハング等で完了しないスキャンを自動停止し、serve を次の
        スキャンへ進ませる。開始時の ``scan_max_seconds`` が 0 なら無効。
        """
        if not (self._scan_limit and self.scan_in_progress and self._scan_started_at):
            return False
        if self._watchdog_fired:
            return False
        if time.time() - self._scan_started_at > self._scan_limit:
            self._watchdog_fired = True
            try:
                self.request_abort()
            except Exception:
                pass
            return True
        return False

    def _create_app(self) -> FastAPI:
        app = FastAPI(title="WScan Monitor", docs_url=None, redoc_url=None)
        from wscan.advisor_api import register_advisor_routes
        register_advisor_routes(app, self)
        from wscan.workspace_api import register_workspace_routes
        register_workspace_routes(app, self)
        from wscan.assessment_memory_api import assessment_memory_router
        app.include_router(assessment_memory_router(self))
        from wscan.server_settings_api import server_settings_router
        app.include_router(server_settings_router(self))
        from wscan.test_values_api import payload_catalog_router, test_values_router
        app.include_router(test_values_router(self))
        app.include_router(payload_catalog_router(self))
        from wscan.llm_settings_api import llm_settings_router
        app.include_router(llm_settings_router(self))
        app.mount("/ui", StaticFiles(directory=str(TEMPLATES_DIR / "ui")), name="ui")
        app.router.add_event_handler("shutdown", self.cancel_disconnect_grace)

        @app.middleware("http")
        async def _auth_middleware(request: Request, call_next):
            if not self.auth_token:
                return await call_next(request)
            path = request.url.path
            if path in _PUBLIC_PATHS or self._request_authorized(request):
                return await call_next(request)
            # Browsers asking for HTML get redirected to the login page;
            # API/XHR callers get a clean 401 so they can react.
            accept = request.headers.get("accept", "")
            wants_html = "text/html" in accept and not path.startswith("/api/")
            if wants_html:
                return RedirectResponse(url="/login", status_code=303)
            return JSONResponse(
                {"error": "認証が必要です。Authorization: Bearer <token> ヘッダーを付与してください。"},
                status_code=401,
            )

        # 後から登録した方が外側になるので、認証より先に（認証の有無に関係なく）効く。
        @app.middleware("http")
        async def _cross_site_middleware(request: Request, call_next):
            rejected = cross_site_rejection(
                request.method, request.url.path, request.headers,
                request.url.scheme, self.allowed_ws_origins,
            )
            if rejected is None:
                return await call_next(request)
            status, message = rejected
            _logger.warning(
                "Rejected %s %r (%d, Origin %r)", request.method, request.url.path[:200],
                status, request.headers.get("origin", "")[:200],
            )
            return JSONResponse({"error": message}, status_code=status)

        # 最後に登録するので一番外側になり、認証や Origin の判定より先に効く。
        app.add_middleware(_HostGuard, server=self)

        @app.get("/favicon.ico", include_in_schema=False)
        async def favicon():
            ico = TEMPLATES_DIR / "ui" / "favicon.ico"
            if ico.is_file():
                return FileResponse(ico, media_type="image/x-icon")
            png = TEMPLATES_DIR / "ui" / "favicon.png"
            if png.is_file():
                return FileResponse(png, media_type="image/png")
            return Response(status_code=404)

        @app.get("/apple-touch-icon.png", include_in_schema=False)
        async def apple_touch_icon():
            icon = TEMPLATES_DIR / "ui" / "apple-touch-icon.png"
            if icon.is_file():
                return FileResponse(icon, media_type="image/png")
            return Response(status_code=404)

        @app.get("/login", response_class=HTMLResponse)
        async def login_page(request: Request):
            if not self.auth_token or self._request_authorized(request):
                return RedirectResponse(url="/", status_code=303)
            return HTMLResponse(self._login_html())

        @app.post("/login")
        async def login_submit(request: Request):
            ip = self._client_ip(request)
            if self._login_locked(ip):
                return HTMLResponse(self._login_html(locked=True), status_code=429)
            form = await request.form()
            token = (form.get("token") or "").strip()
            if self._token_ok(token):
                self._clear_login_fail(ip)
                resp = RedirectResponse(url="/", status_code=303)
                resp.set_cookie(
                    SESSION_COOKIE,
                    self._session_value,
                    httponly=True,
                    samesite="lax",
                    max_age=60 * 60 * 12,  # 12 hours
                )
                return resp
            self._record_login_fail(ip)
            return HTMLResponse(self._login_html(error=True), status_code=401)

        @app.get("/logout")
        async def logout():
            resp = RedirectResponse(url="/login", status_code=303)
            resp.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="lax")
            return resp

        @app.post("/logout")
        async def logout_post(request: Request):
            """この端末のセッション Cookie を削除してログアウトする（別サイト要求の検査対象）。"""
            accept = request.headers.get("accept", "")
            if "application/json" in accept:
                resp: Response = JSONResponse({"status": "ok", "redirect": "/login"})
            else:
                resp = RedirectResponse(url="/login", status_code=303)
            resp.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="lax")
            return resp

        @app.get("/", response_class=HTMLResponse)
        async def portal():
            # Server front door: scan history, report viewing, scan management.
            html_path = TEMPLATES_DIR / "portal.html"
            if html_path.exists():
                return await asyncio.to_thread(html_path.read_text, encoding="utf-8")
            # Fall back to the live monitor if the portal template is missing.
            return RedirectResponse(url="/monitor", status_code=307)

        @app.get("/monitor", response_class=HTMLResponse)
        async def dashboard():
            html_path = TEMPLATES_DIR / "dashboard.html"
            if html_path.exists():
                return await asyncio.to_thread(html_path.read_text, encoding="utf-8")
            return "<h1>Dashboard not found</h1>"

        @app.get("/app", response_class=HTMLResponse)
        async def app_shell():
            html_path = TEMPLATES_DIR / "app.html"
            if html_path.exists():
                return await asyncio.to_thread(html_path.read_text, encoding="utf-8")
            return HTMLResponse("<h1>Application unavailable</h1>", status_code=503)

        @app.websocket("/ws")
        async def websocket_endpoint(ws: WebSocket):
            if not self._ws_origin_ok(ws):
                # accept せずに閉じる(ブラウザには HTTP 403)。再ログインを促す 4401 は使わない。
                await ws.close(code=4403)
                return
            if not self._ws_authorized(ws):
                # accept 前の close は HTTP 403 になり、ブラウザには 1006 しか届かない。
                # 受理して直ちに閉じる。何も送受信せず、配信先(clients)にも加えない。
                await ws.accept()
                await ws.close(code=4401)  # 4401: custom "unauthorized"
                return
            execution_principal = self._execution_principal()
            await ws.accept()
            self.clients.add(ws)
            self.notify_operator_connected()
            self._manual_crawl_watchdog.on_clients_changed(len(self.clients))
            queue = asyncio.Queue(maxsize=self._ws_queue_limit)
            self._ws_sync_buffers[ws] = queue
            raw_since = ws.query_params.get("since_seq")
            req_run_id = (ws.query_params.get("run_id") or "").strip()
            initial_payloads: list[str] = []
            if raw_since is not None and raw_since != "":
                try:
                    since_seq = int(raw_since)
                except ValueError:
                    since_seq = -1
                resync = select_resync_events(
                    self.event_history,
                    since_seq=since_seq,
                    run_id=req_run_id,
                    current_run_id=self._scan_run_id,
                    current_seq=self._scan_sequence,
                )
                if resync["mode"] == "delta":
                    self._ws_delta_resyncs += 1
                    initial_payloads = [json.dumps(ev) for ev in resync["events"]]
                elif resync["mode"] == "up_to_date":
                    self._ws_delta_resyncs += 1
                else:
                    self._ws_snapshot_resyncs += 1
                    initial_payloads = [json.dumps(self._scan_snapshot_event())]
            else:
                initial_payloads = [json.dumps(self._scan_snapshot_event())]

            stop_marker = object()

            async def writer():
                try:
                    for initial in initial_payloads:
                        await asyncio.wait_for(ws.send_text(initial), self._ws_send_timeout)
                    while True:
                        try:
                            item = await asyncio.wait_for(queue.get(), timeout=30)
                        except asyncio.TimeoutError:
                            item = (None, json.dumps({"type": "ping"}))
                        if item is stop_marker:
                            return
                        if item is None:
                            try:
                                await asyncio.wait_for(ws.close(code=1013), self._ws_send_timeout)
                            except Exception:
                                pass
                            return
                        enqueued_at, payload = item if isinstance(item, tuple) else (None, item)
                        if enqueued_at is not None:
                            delay_ms = max(0.0, (time.monotonic() - enqueued_at) * 1000.0)
                            if delay_ms > self._ws_max_delivery_delay_ms:
                                self._ws_max_delivery_delay_ms = round(delay_ms, 2)
                        await asyncio.wait_for(ws.send_text(payload), self._ws_send_timeout)
                except asyncio.TimeoutError:
                    self._ws_send_timeouts += 1
                    self._ws_slow_disconnects += 1
                    self._ws_dropped += queue.qsize() + 1
                    try:
                        await asyncio.wait_for(ws.close(code=1013), self._ws_send_timeout)
                    except Exception:
                        pass
                except (WebSocketDisconnect, asyncio.CancelledError, Exception):
                    return

            writer_task = asyncio.create_task(writer())
            try:
                while True:
                    raw = await ws.receive_text()
                    ws_ip = (ws.client.host if ws.client else "") or "ws"
                    if await self._execution_ws_message(ws, raw, execution_principal, ws_ip):
                        continue
                    rejection = self._handle_client_message(raw, ws_ip)
                    if rejection:
                        self._enqueue_ws(ws, json.dumps({
                            "type": "status", "timestamp": time.time(),
                            "backend_version": self._capability_schema_version(),
                            "data": {"message": rejection, "state": "warning"},
                        }))
            except (WebSocketDisconnect, Exception):
                pass
            finally:
                self._ws_sync_buffers.pop(ws, None)
                self.clients.discard(ws)
                self._manual_crawl_watchdog.on_clients_changed(len(self.clients))
                if not self.clients:
                    self.notify_operator_disconnected()
                if not writer_task.done():
                    while queue.full():
                        try:
                            queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                    try:
                        queue.put_nowait(stop_marker)
                    except asyncio.QueueFull:
                        pass
                    try:
                        await asyncio.wait_for(writer_task, timeout=self._ws_send_timeout)
                    except Exception:
                        writer_task.cancel()
                        try:
                            await writer_task
                        except BaseException:
                            pass
                else:
                    try:
                        await writer_task
                    except BaseException:
                        pass

        @app.get("/health")
        async def health():
            return {"status": "ok", "clients": len(self.clients)}

        @app.get("/api/v1/monitor/metrics")
        async def monitor_metrics():
            return self.monitor_metrics()

        @app.get("/api/v1/monitor/events")
        async def monitor_events_resync(since_seq: int = 0, run_id: str = ""):
            """最後に受け取った seq からの差分イベント、または snapshot 再同期情報を返す。"""
            resync = select_resync_events(
                self.event_history,
                since_seq=since_seq,
                run_id=run_id.strip(),
                current_run_id=self._scan_run_id,
                current_seq=self._scan_sequence,
            )
            if resync["mode"] == "snapshot_required":
                self._ws_snapshot_resyncs += 1
                resync["snapshot"] = self._scan_snapshot_event()
            else:
                self._ws_delta_resyncs += 1
            return JSONResponse(resync)

        @app.post("/api/v1/mfa/totp/preview")
        async def api_totp_preview(file: UploadFile = File(...)):
            """登録用 QR を保存・配信履歴へ記録せず、要求元だけに読取結果を返す。"""
            from .totp import decode_qr_bytes, inspect_totp_payload
            headers = {"Cache-Control": "no-store"}
            try:
                raw = await file.read(_UPLOAD_MAX_BYTES + 1)
                if len(raw) > _UPLOAD_MAX_BYTES:
                    return JSONResponse({"error": "ファイルが大きすぎます（最大8MB）"},
                                        status_code=413, headers=headers)
                decoded = await asyncio.to_thread(decode_qr_bytes, raw)
                result = inspect_totp_payload(decoded)
                return JSONResponse(result, headers=headers)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400, headers=headers)
            except Exception:
                return JSONResponse({"error": "QR の読取に失敗しました。PNG/JPG で再度選択してください"},
                                    status_code=400, headers=headers)
            finally:
                await file.close()

        @app.post("/api/v1/upload")
        async def api_upload(request: Request, file: UploadFile = File(...)):
            """UIで選択した入力ファイルを認証済みサーバーへ保存する。"""
            try:
                safe, updir, dest = _upload_destination(file.filename or "upload")
            except ValueError as exc:
                await file.close()
                return JSONResponse({"error": str(exc)}, status_code=400)

            # 書き込む前に、アップロード先（リンク解決後）が output/ の中であることを検査する。
            try:
                rel_path = resolve_request_path("payloads_file", str(dest), base=OUTPUT_BASE)
            except RequestPathError:
                await file.close()
                return JSONResponse(
                    {"error": "アップロード先が許可された出力ディレクトリの外を指しています"},
                    status_code=400,
                )

            try:
                raw = await file.read(_UPLOAD_MAX_BYTES + 1)
                if len(raw) > _UPLOAD_MAX_BYTES:
                    return JSONResponse(
                        {"error": "ファイルが大きすぎます（最大8MB）"},
                        status_code=413,
                    )
                updir.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(updir, 0o700)
                except OSError:
                    # Windows 等、POSIX パーミッションを適用できない環境では継続する。
                    pass
                now = time.time()
                # 新規ファイル分を予約した上限で先に掃除し、保存後の総量超過を防ぐ。
                prune_upload_dir(
                    updir,
                    _UPLOAD_DIR_MAX_BYTES - len(raw),
                    _UPLOAD_MAX_AGE_SECONDS,
                    now,
                )
                current_bytes = _upload_dir_total_bytes(updir)
                if (
                    current_bytes is None
                    or current_bytes + len(raw) > _UPLOAD_DIR_MAX_BYTES
                ):
                    return JSONResponse(
                        {"error": "アップロード容量の上限に達しました"},
                        status_code=507,
                    )
                dest.write_bytes(raw)
                try:
                    os.chmod(dest, 0o600)
                except OSError:
                    # 保存先を読むエンジンとの互換性を優先し、chmod 非対応環境では継続する。
                    pass
                prune_upload_dir(
                    updir,
                    _UPLOAD_DIR_MAX_BYTES,
                    _UPLOAD_MAX_AGE_SECONDS,
                    time.time(),
                )
            except Exception:
                # ファイル内容や証明書情報を例外メッセージ経由で返さない。
                return JSONResponse({"error": "アップロードの保存に失敗しました"}, status_code=500)
            finally:
                await file.close()

            # 監査には sanitize 済みファイル名だけを記録し、内容・保存パス・秘匿値は
            # 残さない（誰が何をアップロードしたかは運用上の監査に必要な情報）。
            self._audit("upload", self._client_ip(request), safe)
            return JSONResponse({"path": rel_path, "name": safe, "size": len(raw)})

        @app.get("/api/v1/settings")
        async def api_get_settings():
            """通知設定を返す（Webhook URL はマスクして返す）。"""
            n = self._notify_settings()
            return JSONResponse({
                "notifications": {
                    "enabled": n["enabled"],
                    "min_severity": n["min_severity"],
                    "notify_complete": n["notify_complete"],
                    "webhook_set": bool(n["webhook_url"]),
                    # config 由来の URL は一部の文字も出さない。
                    "webhook_hint": "••••（config/wscan.yaml）" if n["webhook_from_config"]
                                    else self._mask_webhook_url(n["webhook_url"]),
                    "webhook_from_config": n["webhook_from_config"],
                }
            })

        @app.post("/api/v1/settings")
        async def api_set_settings(request: Request):
            """通知設定を更新する。webhook_url 未指定なら既存値を保持。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            n = body.get("notifications") or {}
            cur = self._notify_settings()
            from wscan.settings_schema import missing_confirmations
            entered = str(n.get("webhook_url") or "").strip()
            warnings = missing_confirmations(
                {"webhook_url": entered}, {"webhook_url": cur["webhook_url"]}, body.get("confirm"))
            if body.get("check") is True:
                return JSONResponse({"warnings": warnings})
            # config 由来の値を保存ファイルへ複製しないよう、維持するのは保存値だけ。
            saved_out: dict = {}

            def change(settings):
                saved = settings.get("notifications") or {}
                new_url = n.get("webhook_url", None)
                if new_url is None:
                    new_url = saved.get("webhook_url", "") or ""  # 未指定 → 既存維持
                new_url = str(new_url).strip()
                min_sev = n.get("min_severity") or saved.get("min_severity")
                if min_sev and min_sev not in ("critical", "high", "medium", "low"):
                    min_sev = "high"
                settings["notifications"] = {
                    "webhook_url": new_url,
                    **({"min_severity": min_sev} if min_sev else {}),
                    "notify_complete": bool(n.get("notify_complete", cur["notify_complete"])),
                    "enabled": bool(n.get("enabled", cur["enabled"])),
                }
                saved_out.update(settings["notifications"])

            try:
                self._update_settings(change)
            except Exception as exc:
                return JSONResponse({"error": f"保存に失敗しました: {exc}"}, status_code=500)
            self._audit("settings_update", self._client_ip(request),
                        f"webhook_set={bool(saved_out.get('webhook_url'))} enabled={saved_out.get('enabled')}")
            return JSONResponse({"status": "ok", **({"warnings": warnings} if warnings else {})})

        @app.post("/api/v1/settings/test")
        async def api_test_notification():
            """現在の通知設定でテスト通知を送信する。"""
            cfg = self._notify_settings()
            if not cfg["webhook_url"]:
                return JSONResponse({"error": "Webhook URL が未設定です。"}, status_code=400)
            try:
                from wscan.notification import NotificationManager
                mgr = NotificationManager(
                    webhook_url=cfg["webhook_url"],
                    min_severity=cfg["min_severity"],
                    notify_complete=True,
                )
                await mgr.notify_scan_complete(
                    {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
                    target_url="(WScan テスト通知)",
                )
                return JSONResponse({"status": "sent"})
            except Exception as exc:
                return JSONResponse({"error": str(exc)}, status_code=500)

        @app.post("/api/v1/settings/llm/test")
        async def api_test_llm_connection(request: Request):
            """LLM エンドポイントへの接続テスト（送信ポリシー・許可エンドポイントを強制）。"""
            try:
                body = await request.json()
            except Exception:
                body = {}
            if not isinstance(body, dict):
                return JSONResponse({"ok": False, "error": "Invalid request body"}, status_code=400)
            from wscan import llm_endpoint, llm_gate, llm_privacy

            url_err = self._resolve_config_urls(body)[1]
            if url_err:
                return JSONResponse({"ok": False, "error": url_err, "reason": "redacted_url"}, status_code=400)
            try:
                ctx = self._llm_probe_context(body)
            except Exception as exc:
                from wscan.llm_profiles import RequestConnectionError
                if isinstance(exc, RequestConnectionError):
                    return JSONResponse({"ok": False, "error": exc.message, "reason": exc.reason_code}, status_code=exc.status)
                raise
            if ctx.get("corrupt_blocked"):
                reason = (ctx.get("unusable_reasons") or ("settings_corrupt",))[0]
                return JSONResponse({"ok": False, "error": reason, "reason": "settings_corrupt"}, status_code=409)
            provider, endpoint, policy = ctx["provider"], ctx["endpoint"], ctx["policy"]
            decision = llm_privacy.evaluate_egress_policy(
                policy, provider=provider, endpoint=endpoint
            )
            self._audit(
                "llm_connection_test",
                detail=f"provider={provider} destination={decision.destination} allowed={decision.allowed} reason={decision.reason}",
            )
            if not decision.allowed:
                return JSONResponse(
                    {
                        "ok": False,
                        "provider": provider,
                        "destination": decision.destination,
                        "reason": decision.reason,
                    },
                    status_code=403,
                )

            canon = llm_endpoint.canonical_provider(provider)
            saved_conn = ctx.get("saved_connection")
            store = ctx.get("secret_store")
            try:
                async with self._llm_probe_client(ctx, canon) as (client, spec):
                    if canon == "ollama":
                        headers = (llm_gate.apply_saved_headers(spec, store, endpoint)
                                   if (saved_conn and store) else {})
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                        ok = resp.status_code == 200
                        return JSONResponse({
                            "ok": ok,
                            "provider": provider,
                            "destination": decision.destination,
                            "status_code": resp.status_code,
                        }, status_code=200 if ok else 502)
                    if canon == "openai":
                        # サーバー保存の API キーは設定済み base URL と完全一致する送信先にだけ付ける。
                        headers = {}
                        if saved_conn and store:
                            if saved_conn.auth_type != "none" and not saved_conn.api_key_set:
                                return JSONResponse({
                                    "ok": False, "provider": provider,
                                    "destination": decision.destination, "reason": "missing_api_key",
                                }, status_code=400)
                            headers = llm_gate.apply_saved_headers(spec, store, endpoint)
                        elif ctx["key_bound"] or ctx.get("selected_key") is not None:
                            api_key = self._llm_probe_key(ctx)
                            if not api_key:
                                return JSONResponse({
                                    "ok": False, "provider": provider,
                                    "destination": decision.destination, "reason": "missing_api_key",
                                }, status_code=400)
                            headers["Authorization"] = f"Bearer {api_key}"
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                        ok = resp.status_code == 200
                        return JSONResponse({
                            "ok": ok,
                            "provider": provider,
                            "destination": decision.destination,
                            "status_code": resp.status_code,
                        }, status_code=200 if ok else 502)
                    if canon == "claude":
                        if saved_conn and store:
                            if saved_conn.auth_type != "none" and not saved_conn.api_key_set:
                                return JSONResponse({
                                    "ok": False, "provider": provider,
                                    "destination": decision.destination, "reason": "missing_api_key",
                                }, status_code=400)
                            headers = llm_gate.apply_saved_headers(
                                spec, store, endpoint, {"anthropic-version": "2023-06-01"})
                            resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                            ok = resp.status_code == 200
                            return JSONResponse({
                                "ok": ok, "provider": provider,
                                "destination": decision.destination, "status_code": resp.status_code,
                            }, status_code=200 if ok else 502)
                        ok = bool(os.environ.get("ANTHROPIC_API_KEY"))
                        return JSONResponse({
                            "ok": ok,
                            "provider": provider,
                            "destination": decision.destination,
                            "reason": "api_key_configured" if ok else "missing_api_key",
                        }, status_code=200 if ok else 400)
                    if canon == "gemini":
                        if saved_conn and store:
                            ok = saved_conn.auth_type == "none" or saved_conn.api_key_set
                            return JSONResponse({
                                "ok": ok, "provider": provider,
                                "destination": decision.destination,
                                "reason": "api_key_configured" if ok else "missing_api_key",
                            }, status_code=200 if ok else 400)
                        ok = bool(os.environ.get("GEMINI_API_KEY"))
                        return JSONResponse({
                            "ok": ok,
                            "provider": provider,
                            "destination": decision.destination,
                            "reason": "api_key_configured" if ok else "missing_api_key",
                        }, status_code=200 if ok else 400)
            except llm_gate.LLMDenied as exc:
                return JSONResponse({
                    "ok": False,
                    "provider": provider,
                    "destination": decision.destination,
                    "reason": exc.reason,
                }, status_code=403)
            except llm_gate.LLMRedirect as exc:
                return JSONResponse({
                    "ok": False,
                    "provider": provider,
                    "destination": decision.destination,
                    "status_code": exc.status_code,
                }, status_code=502)
            except Exception as exc:
                return JSONResponse({
                    "ok": False,
                    "provider": provider,
                    "destination": decision.destination,
                    "reason": f"connection_error:{type(exc).__name__}",
                }, status_code=502)
            return JSONResponse({"ok": False, "reason": "unsupported_provider"}, status_code=400)

        @app.post("/api/v1/settings/llm/models")
        async def api_list_llm_models(request: Request):
            """許可された LLM エンドポイントからモデル候補一覧を取得する（fail closed）。"""
            try:
                body = await request.json()
            except Exception:
                body = {}
            if not isinstance(body, dict):
                return JSONResponse({"ok": False, "models": [], "error": "Invalid request body"}, status_code=400)
            from wscan import llm_endpoint, llm_gate, llm_privacy

            url_err = self._resolve_config_urls(body)[1]
            if url_err:
                return JSONResponse({"ok": False, "error": url_err, "reason": "redacted_url"}, status_code=400)
            try:
                ctx = self._llm_probe_context(body)
            except Exception as exc:
                from wscan.llm_profiles import RequestConnectionError
                if isinstance(exc, RequestConnectionError):
                    return JSONResponse({"ok": False, "models": [], "error": exc.message, "reason": exc.reason_code}, status_code=exc.status)
                raise
            if ctx.get("corrupt_blocked"):
                reason = (ctx.get("unusable_reasons") or ("settings_corrupt",))[0]
                return JSONResponse({"ok": False, "models": [], "error": reason, "reason": "settings_corrupt"}, status_code=409)
            provider, endpoint, policy = ctx["provider"], ctx["endpoint"], ctx["policy"]
            decision = llm_privacy.evaluate_egress_policy(
                policy, provider=provider, endpoint=endpoint
            )
            self._audit(
                "llm_models_fetch",
                detail=f"provider={provider} destination={decision.destination} allowed={decision.allowed} reason={decision.reason}",
            )
            if not decision.allowed:
                return JSONResponse({
                    "ok": False,
                    "models": [],
                    "destination": decision.destination,
                    "reason": decision.reason,
                }, status_code=403)

            canon = llm_endpoint.canonical_provider(provider)
            saved_conn = ctx.get("saved_connection")
            store = ctx.get("secret_store")
            try:
                async with self._llm_probe_client(ctx, canon) as (client, spec):
                    if canon == "ollama":
                        headers = (llm_gate.apply_saved_headers(spec, store, endpoint)
                                   if (saved_conn and store) else {})
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                        if resp.status_code != 200:
                            return JSONResponse({"ok": False, "models": [], "status_code": resp.status_code}, status_code=502)
                        data = resp.json()
                        models = [
                            str(m.get("name"))
                            for m in (data.get("models") or [])
                            if isinstance(m, dict) and m.get("name")
                        ]
                        models = apply_url_masks(models, output_masks.current_rules())
                        return JSONResponse({"ok": True, "models": models, "destination": decision.destination})
                    if canon == "openai":
                        headers = {}
                        if saved_conn and store:
                            if saved_conn.auth_type != "none" and not saved_conn.api_key_set:
                                return JSONResponse({"ok": False, "models": [], "reason": "missing_api_key"}, status_code=400)
                            headers = llm_gate.apply_saved_headers(spec, store, endpoint)
                        elif ctx["key_bound"] or ctx.get("selected_key") is not None:
                            api_key = self._llm_probe_key(ctx)
                            if not api_key:
                                return JSONResponse({"ok": False, "models": [], "reason": "missing_api_key"}, status_code=400)
                            headers["Authorization"] = f"Bearer {api_key}"
                        resp = await client.get(endpoint, headers=headers, follow_redirects=False)
                        if resp.status_code != 200:
                            return JSONResponse({"ok": False, "models": [], "status_code": resp.status_code}, status_code=502)
                        data = resp.json()
                        models = [
                            str(m.get("id"))
                            for m in (data.get("data") or [])
                            if isinstance(m, dict) and m.get("id")
                        ]
                        models = apply_url_masks(models, output_masks.current_rules())
                        return JSONResponse({"ok": True, "models": models, "destination": decision.destination})
            except llm_gate.LLMDenied as exc:
                return JSONResponse({"ok": False, "models": [], "reason": exc.reason}, status_code=403)
            except llm_gate.LLMRedirect as exc:
                return JSONResponse(
                    {"ok": False, "models": [], "status_code": exc.status_code}, status_code=502)
            except Exception as exc:
                return JSONResponse({
                    "ok": False,
                    "models": [],
                    "destination": decision.destination,
                    "reason": f"connection_error:{type(exc).__name__}",
                }, status_code=502)
            return JSONResponse({"ok": False, "models": [], "reason": "discovery_not_supported"}, status_code=400)

        @app.get("/api/v1/settings/retention")
        async def api_get_retention_settings():
            """保持ポリシーと配信バッファ設定を返す。"""
            saved = self._load_settings().get("retention")
            merged = {**self.retention_policy(), **(saved if isinstance(saved, dict) else {})}
            from wscan.storage_ports import RetentionPolicy
            from wscan.state_paths import storage_root_dir
            policy = RetentionPolicy.from_mapping(merged).to_dict()
            return JSONResponse({
                "retention": policy,
                "env_locked": self._retention_env(),
                "storage_root": str(storage_root_dir()),
                "summary": await asyncio.to_thread(self.storage_summary),
            })

        @app.post("/api/v1/settings/retention")
        async def api_set_retention_settings(request: Request):
            """保持ポリシーと配信バッファ上限を更新し、即時反映・保存する。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)
            raw_policy = body.get("retention") if isinstance(body.get("retention"), dict) else body
            merged = {**self.retention_policy(), **raw_policy}
            locked = self._retention_env()
            if locked:
                return JSONResponse(
                    {"error": f"環境変数（{', '.join(locked)}）で指定されているため、画面からは変更できません。"},
                    status_code=409,
                )
            from wscan.settings_schema import missing_confirmations
            from wscan.storage_ports import RetentionPolicy
            warnings = missing_confirmations(
                RetentionPolicy.from_mapping(merged).to_dict(), self.retention_policy(), body.get("confirm"))
            if body.get("check") is True:
                return JSONResponse({"warnings": warnings})
            applied = self.configure_retention(merged)
            try:
                self._update_settings(lambda settings: settings.__setitem__("retention", applied))
            except Exception as exc:
                return JSONResponse({"error": f"保存に失敗しました: {exc}"}, status_code=500)
            self._audit(
                "retention_update",
                self._client_ip(request),
                f"days={applied['retention_days']} scans={applied['retention_max_scans']} bytes={applied['retention_max_bytes']} ws_q={applied['ws_queue_limit']} hist={applied['event_history_limit']}",
            )
            return JSONResponse({"status": "ok", "retention": applied,
                                 **({"warnings": warnings} if warnings else {})})

        @app.get("/api/v1/settings/oob")
        async def api_get_oob_settings():
            """OOB メール受信設定を返す（パスワード生値は含めず、マスクヒントのみ）。"""
            cfg, source = self._effective_oob_config()
            return JSONResponse({
                "protocol": cfg.protocol,
                "host": cfg.host,
                "port": cfg.port,
                "username": cfg.username,
                "mailbox": cfg.mailbox,
                "domain": cfg.domain,
                "use_ssl": cfg.use_ssl,
                "ssl": cfg.use_ssl,
                "password_set": bool(cfg.password),
                "password_hint": self._mask_secret(cfg.password),
                "source": source,
            })

        @app.post("/api/v1/settings/oob")
        async def api_set_oob_settings(request: Request):
            """OOB メール受信設定を更新する（環境変数有効時は 409 で拒否）。"""
            if self._is_oob_env_active():
                return JSONResponse(
                    {"error": "環境変数 (WSCAN_OOB_*) で OOB 設定が定義されているため、ダッシュボードからは変更できません。"},
                    status_code=409,
                )
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            data = body.get("oob") if isinstance(body.get("oob"), dict) else body

            protocol = str(data.get("protocol") or "imap").strip().lower()
            if protocol not in ("imap", "pop3"):
                return JSONResponse({"error": "protocol は imap または pop3 を指定してください。"}, status_code=400)

            host_raw = str(data.get("host") or "")
            host = host_raw.strip()
            if not host:
                return JSONResponse({"error": "host は必須です。"}, status_code=400)

            try:
                port = int(data.get("port") if data.get("port") is not None else 0)
            except (TypeError, ValueError):
                return JSONResponse({"error": "port は整数で指定してください。"}, status_code=400)
            if not (0 <= port <= 65535):
                return JSONResponse({"error": "port は 0 から 65535 の範囲で指定してください。"}, status_code=400)

            username_raw = str(data.get("username") or "")
            username = username_raw.strip()
            use_ssl = bool(data.get("use_ssl", data.get("ssl", True)))
            mailbox_raw = str(data.get("mailbox") or "INBOX")
            mailbox = mailbox_raw.strip()
            domain = str(data.get("domain") or "").strip()

            from wscan.oob_email import OOBEmailConfig, OOBEmailValidationError, _validate_connection_fields

            # 空・未指定のパスワードは、送り先が変わらないときだけ既存値を維持する（読み〜書きを同一ロックで行う）。
            new_pw = data.get("password")
            pw_holder = [""]
            try:
                with self._settings_guard():
                    settings = self._load_settings()
                    existing = settings.get("oob") or {}
                    if new_pw is not None and str(new_pw) != "":
                        password = str(new_pw)
                    else:
                        password = existing.get("password", "")
                        requested = OOBEmailConfig(protocol=protocol, host=host, port=port,
                                                   username=username, use_ssl=use_ssl)
                        if password and requested.destination != OOBEmailConfig.from_dict(existing).destination:
                            return JSONResponse(
                                {"error": "接続先（ホスト・ポート・TLS・ユーザー）が変わるため、パスワードを入力し直してください。"},
                                status_code=400,
                            )
                    try:
                        _validate_connection_fields(OOBEmailConfig(
                            host=host_raw, username=username_raw,
                            password=str(new_pw) if new_pw is not None and str(new_pw) != "" else password,
                            mailbox=mailbox_raw,
                        ))
                    except OOBEmailValidationError as exc:
                        return JSONResponse({"error": str(exc)}, status_code=400)
                    settings["oob"] = {
                        "protocol": protocol,
                        "host": host,
                        "port": port,
                        "username": username,
                        "password": password,
                        "use_ssl": use_ssl,
                        "mailbox": mailbox,
                        "domain": domain,
                    }
                    self._save_settings(settings)
                    pw_holder[0] = password
            except Exception as exc:
                return JSONResponse({"error": f"保存に失敗しました: {exc}"}, status_code=500)

            self._audit(
                "oob_settings_update",
                self._client_ip(request),
                f"host={host} password_set={bool(pw_holder[0])}",
            )
            return JSONResponse({"status": "ok"})

        @app.delete("/api/v1/settings/oob")
        async def api_delete_oob_settings(request: Request):
            """保存された OOB メール設定を削除する（パスワード含む）。"""
            if self._is_oob_env_active():
                return JSONResponse(
                    {"error": "環境変数 (WSCAN_OOB_*) で OOB 設定が定義されているため、ダッシュボードからは削除できません。"},
                    status_code=409,
                )
            if "oob" in self._load_settings():
                try:
                    with self._settings_guard():
                        settings = self._load_settings()
                        if "oob" in settings:
                            del settings["oob"]
                            self._save_settings(settings)
                except Exception as exc:
                    return JSONResponse({"error": f"削除に失敗しました: {exc}"}, status_code=500)

            self._audit("oob_settings_delete", self._client_ip(request), "cleared=true")
            return JSONResponse({"status": "ok", "message": "OOB 設定を削除しました。"})

        @app.post("/api/v1/settings/oob/test")
        async def api_test_oob_settings(request: Request):
            """OOB メールサーバーへの接続テストを実行する（実効設定を使用、読み取り専用）。"""
            from wscan.oob_email import OOBEmailValidationError, test_oob_connection

            cfg, source = self._effective_oob_config()
            try:
                result = test_oob_connection(cfg, timeout=10.0)
            except OOBEmailValidationError:
                result = {
                    "ok": False, "stage": "config", "error_kind": "invalid_config",
                    "message": "OOB 設定に制御文字が含まれています。設定を確認してください。",
                }

            self._audit(
                "oob_settings_test",
                self._client_ip(request),
                f"host={cfg.host} ok={result['ok']}",
            )
            return JSONResponse(result)

        @app.get("/api/v1/settings/mfa-email")
        async def api_get_mail_settings():
            """保存した MFA メール（パスワードは有無だけ）と、保存値より優先される指定の出所。"""
            from wscan.mfa import MAIL_KEYS, mail_layers

            saved = self.saved_mail()
            configured, env = mail_layers(self.risk_baseline, os.environ)
            return JSONResponse({
                **{name: saved.get(name, "") for name in MAIL_KEYS},
                "ssl": saved.get("ssl", True),
                "password_set": bool(saved.get("password")),
                "saved": bool(saved),
                "overridden": {**{name: "env" for name in env}, **{name: "yaml" for name in configured}},
            })

        @app.post("/api/v1/settings/mfa-email")
        async def api_set_mail_settings(request: Request):
            from wscan.mfa import MAIL_KEYS, imap_destination, own_mailbox_problems

            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)
            text = {name: str(body.get(name) or "") for name in ("address", "host", "port", "user", "password")}
            if any(not c.isprintable() for value in text.values() for c in value):
                return JSONResponse({"error": "制御文字は使用できません。"}, status_code=400)
            values = {name: value if name == "password" else value.strip() for name, value in text.items()}
            values["ssl"] = body.get("ssl") is not False
            problems = own_mailbox_problems({MAIL_KEYS[name]: values[name] for name in ("address", "host", "port")})
            if "mfa_email_imap_port" in problems:
                return JSONResponse({"error": "port は 1 から 65535 の整数で指定してください。"}, status_code=400)
            if problems:
                return JSONResponse(
                    {"error": "host と address（name@example.com の形）は必須です。user は空ならアドレスを使います。"},
                    status_code=400)
            try:
                with self._settings_guard():
                    settings = self._load_settings()
                    saved = settings.get("mfa_email")
                    saved = saved if isinstance(saved, dict) else {}
                    if not values["password"] and saved.get("password"):
                        if imap_destination(values) != imap_destination(saved):
                            return JSONResponse(
                                {"error": "接続先（ホスト・ポート・TLS・ユーザー）が変わるため、パスワードを入力し直してください。"},
                                status_code=400,
                            )
                        values["password"] = saved["password"]
                    settings["mfa_email"] = {name: values[name] for name in (*MAIL_KEYS, "password")}
                    self._save_settings(settings)
            except Exception as exc:
                return JSONResponse({"error": f"保存に失敗しました: {exc}"}, status_code=500)
            self._audit("mfa_email_settings_update", self._client_ip(request),
                        f"password_set={bool(values['password'])}")
            return JSONResponse({"status": "ok"})

        @app.delete("/api/v1/settings/mfa-email")
        async def api_delete_mail_settings(request: Request):
            if "mfa_email" in self._load_settings():
                try:
                    with self._settings_guard():
                        settings = self._load_settings()
                        if settings.pop("mfa_email", None) is not None:
                            self._save_settings(settings)
                except Exception as exc:
                    return JSONResponse({"error": f"削除に失敗しました: {exc}"}, status_code=500)
            self._audit("mfa_email_settings_delete", self._client_ip(request), "cleared=true")
            return JSONResponse({"status": "ok"})

        @app.post("/api/v1/settings/mfa-email/test")
        async def api_test_mail_settings(request: Request):
            """実効値で受信サーバーへ接続する。要求本文の宛先は受け取らない。"""
            from wscan.mfa import mail_test_target
            from wscan.oob_email import OOBEmailConfig, OOBEmailValidationError, test_oob_connection

            values = mail_test_target(self.risk_baseline, os.environ, self.saved_mail())
            if not values.get("host"):
                return JSONResponse({"ok": False, "message":
                                     "IMAP ホストが未指定です。登録済みアカウント名だけの構成はここではテストできません。"})
            config = OOBEmailConfig.from_dict({
                "host": values["host"], "port": values.get("port"), "password": values["password"],
                "username": values.get("user") or values.get("address"),
                "use_ssl": str(values.get("ssl", True)).strip().lower() not in ("false", "0", "no", "off"),
            })
            try:
                # パスワードを送るので、受信サーバーの証明書を検証する。
                result = await asyncio.to_thread(
                    test_oob_connection, config, 10.0, ssl.create_default_context())
            except OOBEmailValidationError:
                result = {"ok": False, "message": "設定に制御文字が含まれています。"}
            self._audit("mfa_email_settings_test", self._client_ip(request), f"ok={result['ok']}")
            return JSONResponse(result)

        @app.get("/api/v1/schedules")
        async def api_get_schedules():
            """登録済みの定期スキャンを一覧で返す。"""
            return JSONResponse({"schedules": self.list_schedules()})

        @app.post("/api/v1/schedules")
        async def api_add_schedule(request: Request):
            """定期スキャンを登録する。Body: {url, checks?, depth?, interval_hours}"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            raw_url = body.get("url")
            if not isinstance(raw_url, str) or not raw_url.strip():
                return JSONResponse({"error": "url is required"}, status_code=400)
            url = raw_url.strip()
            for key in ("target_urls", "access_urls"):
                err = _url_list_error(key, body.get(key))
                if err:
                    return JSONResponse({"error": err, "field": key}, status_code=400)
            try:
                interval = float(body.get("interval_hours", 24) or 24)
            except (TypeError, ValueError):
                interval = 24
            if interval <= 0:
                return JSONResponse({"error": "interval_hours must be > 0"}, status_code=400)
            checks = body.get("checks") or []
            if isinstance(checks, str):
                checks = [c.strip() for c in checks.replace(",", " ").split() if c.strip()]
            if is_local_resource_url(url):
                return JSONResponse({"error": _LOCAL_URL_MESSAGE}, status_code=400)
            if _backslash_before_query(url):
                return JSONResponse({"error": _BACKSLASH_MESSAGE}, status_code=400)
            if body.get("llm_connection") not in (None, ""):
                return JSONResponse({"error": "定期スキャンでは llm_connection を指定できません。",
                                     "reason_code": "invalid_llm_connection"}, status_code=400)
            from wscan import phase_api
            if phase_api.requests_execution(body, body.get("config")):  # 定期実行は指定を落として従来の検査にしない
                payload, status = phase_api.public_start_denial()
                return JSONResponse(payload, status_code=status)
            sched = self.add_schedule(url, checks, int(body.get("depth", 2) or 2), interval)
            self._audit("schedule_add", self._client_ip(request), f"{url} ({interval}h)")
            return JSONResponse({"status": "ok", "schedule": sched})

        @app.post("/api/v1/schedules/{sched_id}/toggle")
        async def api_toggle_schedule(sched_id: str, request: Request):
            s = self.toggle_schedule(sched_id)
            if s is None:
                return JSONResponse({"error": "not found"}, status_code=404)
            self._audit("schedule_toggle", self._client_ip(request),
                        f"{s.get('url','')} enabled={s.get('enabled')}")
            return JSONResponse({"status": "ok", "schedule": s})

        @app.delete("/api/v1/schedules/{sched_id}")
        async def api_delete_schedule(sched_id: str, request: Request):
            if not self.delete_schedule(sched_id):
                return JSONResponse({"error": "not found"}, status_code=404)
            self._audit("schedule_delete", self._client_ip(request), sched_id)
            return JSONResponse({"status": "deleted", "id": sched_id})

        @app.get("/api/v1/audit")
        async def api_get_audit():
            """管理操作の監査ログ（末尾200件、新しい順）を返す。"""
            return JSONResponse({"audit": await asyncio.to_thread(self.read_audit, 200)})

        @app.get("/api/auth-status")
        async def api_auth_status():
            """Lets the dashboard know whether the logout control applies."""
            return {"auth_enabled": bool(self.auth_token)}

        @app.get("/api/config/defaults")
        async def api_config_defaults():
            """Return config/wscan.yaml-derived defaults for the dashboard form."""
            payload = dict(self.default_scan_cfg or {})
            if "llm_effective_roles" not in payload:
                from wscan.llm_profiles import build_config_snapshot
                llm_src = self.llm_cfg if isinstance(self.llm_cfg, dict) else {}
                snap = build_config_snapshot(
                    provider=payload.get("llm") or llm_src.get("provider") or "ollama",
                    ollama_url=payload.get("ollama_url") or llm_src.get("ollama_url") or "http://localhost:11434",
                    openai_base_url=payload.get("openai_base_url") or llm_src.get("openai_base_url") or "",
                    ollama_model=payload.get("ollama_model") or llm_src.get("ollama_model") or "llama3",
                    openai_model=payload.get("openai_model") or llm_src.get("openai_model") or "gpt-4o-mini",
                    gemini_model=payload.get("gemini_model") or llm_src.get("gemini_model") or "gemini-2.0-flash",
                    claude_model=payload.get("claude_model") or llm_src.get("claude_model") or "claude-haiku-4-5-20251001",
                    role_models=payload.get("role_models") or llm_src.get("role_models") or {},
                    connections=llm_src.get("connections"),
                    role_connections=llm_src.get("role_connections"),
                    fallback=llm_src.get("llm_fallback") or {},
                )
                from wscan import llm_privacy
                pub = snap.to_public_dict(policy=llm_privacy.build_policy(
                    payload.get("llm_send_policy") or llm_src.get("llm_send_policy"),
                    payload.get("allow_external_llm", llm_src.get("allow_external_llm")),
                    payload.get("allowed_llm_endpoints", llm_src.get("allowed_llm_endpoints")),
                ))
                payload["llm_effective_roles"] = pub["roles"]
                if pub["warnings"]:
                    payload["llm_profile_warnings"] = pub["warnings"]
            # 環境変数で固定されている項目は、実際に使う値と出所を示す。
            from wscan.engine import env_locked_settings
            locks = env_locked_settings()
            if locks:
                payload["env_locked"] = locks
                values = {key: lock["value"] for key, lock in locks.items()}
                payload.update(values)
                # 旧画面はスイッチを toggles で扱う。共有の既定値を壊さないようコピーへ反映する。
                payload["toggles"] = {**(payload.get("toggles") or {}),
                                      **{k: v for k, v in values.items() if isinstance(v, bool)}}
            # 入力欄は追加分だけ。設定ファイルの分は locked_exclusions で示す。
            payload.update({key: "" for key, lines in (payload.get("locked_exclusions") or {}).items() if lines})
            # default_scan_cfg はサーバー内で実値を使うため、応答でだけ URL の資格情報を伏せる。
            return JSONResponse(redact_config_urls(payload))

        @app.get("/api/crawler-providers")
        @app.get("/api/v1/crawler-providers")
        async def api_crawler_providers(sasori_crawl: Optional[bool] = None):
            """Return public availability and reason codes for crawler providers (no local paths)."""
            from wscan.crawler_provider import BuiltinCrawlerProvider
            from wscan.sasori_provider import check_sasori_availability, resolve_sasori_dir
            toggles = (self.default_scan_cfg.get("toggles") or {}) if isinstance(self.default_scan_cfg, dict) else {}
            effective_flag = bool(toggles.get("sasori_crawl", False)) if sasori_crawl is None else bool(sasori_crawl)
            resolved_dir = resolve_sasori_dir(getattr(self, "_sasori_operator_cfg", None))
            sasori_avail = check_sasori_availability(
                feature_enabled=effective_flag,
                sasori_dir=resolved_dir,
            )
            install_avail = check_sasori_availability(
                feature_enabled=True,
                sasori_dir=resolved_dir,
            )
            sasori_pub = sasori_avail.to_public_dict()
            sasori_pub["install_status"] = install_avail.status
            sasori_pub["install_reason"] = install_avail.reason
            return JSONResponse({
                "providers": {
                    "playwright_bfs": BuiltinCrawlerProvider().check_availability().to_public_dict(),
                    "sasori": sasori_pub,
                },
                "feature_flag": "features.sasori_crawl",
                "feature_enabled": effective_flag,
                "sasori_required": bool(toggles.get("sasori_required", False)),
            })

        @app.get("/api/v1/settings/schema")
        async def api_settings_schema(schema_version: Optional[str] = None):
            """既存設定 API と独立した読取専用の設定宣言。"""
            from wscan.settings_schema import SCHEMA_VERSION, build_settings_schema
            if schema_version is not None and schema_version != SCHEMA_VERSION:
                return JSONResponse({"error": "schema_version_mismatch",
                                     "schema_version": SCHEMA_VERSION}, status_code=409)
            from wscan import phase_api
            execution = phase_api.capability()
            return JSONResponse({**build_settings_schema(),
                                 **({"execution": execution} if execution else {})})

        @app.get("/api/v1/check-catalog")
        async def api_check_catalog(lang: str = "ja"):
            """検査項目の説明カタログを読み取り専用で返す。"""
            from wscan.check_catalog import catalog_version, get_check_category, get_check_references, list_checks
            language = "en" if lang.lower().split("-")[0].split("_")[0] == "en" else "ja"
            try:
                checks = {}
                for check_id, description in list_checks(language):
                    checks[check_id] = {
                        **description.__dict__,
                        "category": get_check_category(check_id),
                        "references": [ref.__dict__ for ref in get_check_references(check_id)],
                    }
                return JSONResponse({"catalog_version": catalog_version(), "lang": language, "checks": checks})
            except Exception:
                return JSONResponse({"catalog_version": None, "lang": language, "checks": {}})

        @app.get("/api/v1/settings/effective")
        async def api_settings_effective(
            mode: str = "normal", profile: Optional[str] = None,
            schema_version: Optional[str] = None,
        ):
            """フォーム初期値へ profile を適用し、秘密値を除いた差分を返す。"""
            from wscan.settings_schema import SCHEMA_VERSION, build_effective_config
            if schema_version is not None and schema_version != SCHEMA_VERSION:
                return JSONResponse({"error": "schema_version_mismatch",
                                     "schema_version": SCHEMA_VERSION}, status_code=409)
            try:
                result = build_effective_config(self.default_scan_cfg, mode=mode, profile=profile)
            except ValueError:
                return JSONResponse({"error": "invalid_mode_or_profile"}, status_code=400)
            return JSONResponse(result)

        @app.get("/api/capability-manifest")
        @app.get("/api/v1/capability-manifest")
        async def api_capability_manifest():
            """Return versioned scanner capability manifest derived from SCANNERS registry."""
            from wscan.capability_manifest import get_capability_manifest
            return JSONResponse(get_capability_manifest())

        @app.get("/api/permission-boundary")
        @app.get("/api/v1/permission-boundary")
        async def api_permission_boundary():
            """Return canonical execution profile permission matrix and denial reasons."""
            from wscan.permission_boundary import (
                DENIAL_REASON_MESSAGES,
                permission_matrix_summary,
            )
            return JSONResponse({
                "profiles": permission_matrix_summary(),
                "denial_reasons": {
                    reason.value: msg for reason, msg in DENIAL_REASON_MESSAGES.items()
                },
                "feature_flag": "features.exploration_only_profile",
                "feature_enabled": bool(
                    (self.default_scan_cfg.get("toggles") or {}).get("exploration_only_profile", False)
                ),
            })

        @app.get("/api/agent-skills")
        @app.get("/api/v1/agent-skills")
        async def api_agent_skills():
            """同梱 Agent skill の metadata と、直近の Agent 実行での選択結果（無ければ null）。"""
            from wscan.agent_skills import describe_registry, load_registry
            registry, errors = load_registry()
            return JSONResponse({
                "skills": describe_registry(registry),
                "load_errors": [{"name": e.name, "reason": e.reason} for e in errors],
                "last_selection": getattr(self, "agent_skill_selection", None),
            })

        @app.get("/api/ui/feature-viewer-registry")
        @app.get("/api/v1/ui/feature-viewer-registry")
        async def api_ui_feature_viewer_registry():
            """Return the read-only UI feature and evidence viewer projection."""
            from wscan.plugin_sdk import PluginRegistry
            from wscan.ui_registry import build_ui_capability_manifest
            registry = PluginRegistry()
            registry.register_builtin_scanners()
            registry.register_builtin_agent_tools()
            return JSONResponse(build_ui_capability_manifest(registry))

        @app.post("/api/auto-config")
        async def api_auto_config(request: Request):
            """自然言語の説明からスキャン設定を生成するHTTPエンドポイント。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            description = (body.get("description") or "").strip()
            if not description:
                return JSONResponse({"error": "description is required"}, status_code=400)

            cfg = dict(self.llm_cfg or {})
            body_cfg = body.get("llm_config") or {}
            # llm_cfg は検査の要求で書き換わる。送信ポリシーと送信先の基準は設定ファイルの値を使う。
            server = self.risk_baseline
            server_base = server.get("openai_base_url") or ""
            cfg["openai_base_url"] = server_base
            cfg["ollama_url"] = server.get("ollama_url") or "http://localhost:11434"
            for key in ("llm_send_policy", "allow_external_llm", "allowed_llm_endpoints"):
                cfg.pop(key, None)
                if key in server:
                    cfg[key] = server[key]
            masks: tuple = ()
            if isinstance(body_cfg, dict):
                resolved, url_err = self._resolve_config_urls(body_cfg)
                if url_err:
                    return JSONResponse({"error": url_err, "reason_code": "redacted_url"}, status_code=400)
                masks = restored_url_masks(body_cfg, resolved)
                # 本文で選べるのはモデルと送信先だけ。送信ポリシーと接続の定義（API キーの環境変数名を含む）は
                # サーバー設定から取る。
                cfg.update({k: v for k, v in resolved.items() if k in (
                    "provider", "ollama_model", "openai_model", "gemini_model", "claude_model",
                    "role_models", "llm_timeout_seconds", "ollama_url", "openai_base_url")})
            explicit = isinstance(body_cfg, dict) and any(
                body_cfg.get(k) for k in ("provider", "openai_base_url", "ollama_url"))
            saved = self.saved_llm(explicit_default=explicit)
            not_configured = {"error": "LLMが設定されていません。LLM設定タブでプロバイダーを選択してください。"}
            if not cfg or (cfg.get("provider", "none") == "none" and saved is None):
                return JSONResponse(not_configured, status_code=400)

            try:
                from wscan.payload_gen import build_payload_generator_from_cfg
                from wscan.auto_config import generate_from_description

                gen = build_payload_generator_from_cfg(cfg, allow_none_provider=True, saved_llm=saved)
                if getattr(gen.config_snapshot, "corrupt_blocked", False):
                    reason = (gen.config_snapshot.unusable_reasons or ("settings_corrupt",))[0]
                    return JSONResponse({"error": reason, "reason": "settings_corrupt"}, status_code=409)
                if cfg.get("provider", "none") == "none" and (
                        gen.provider == "none" or not gen.config_snapshot.default_chosen):
                    return JSONResponse(not_configured, status_code=400)
                # 環境変数の API キーは、設定ファイルが指す base URL にだけ付ける（接続テストと同じ）。
                from wscan import llm_endpoint
                provider = cfg.get("provider")
                base = llm_endpoint.resolve_instance_base(provider, cfg.get("openai_base_url"))
                if (gen.openai_api_key
                        and not llm_endpoint.key_destination_allowed(provider, base, server_base, os.environ)):
                    gen.openai_api_key = llm_endpoint.NO_API_KEY
                with gen.secret_scope():
                    try:
                        result = await generate_from_description(gen, description)
                        # 秘密の表がある間に、LLM が書き返した保存キーを伏せる。
                        result = apply_url_masks(result, output_masks.current_rules())
                    finally:
                        await gen.aclose()
                if result is None:
                    notes = sorted(getattr(gen, "_privacy_block_notes", ()) or ())
                    if notes:
                        from wscan.llm_privacy import describe_block_reason
                        return JSONResponse(
                            {"error": describe_block_reason(notes[0].rsplit(":", 1)[-1]),
                             "reason": "llm_policy_blocked"}, status_code=403)
                    return JSONResponse(
                        {"error": "LLMが応答しませんでした。APIキーとプロバイダー設定を確認してください。"},
                        status_code=500,
                    )
                return JSONResponse(apply_url_masks(result, masks))
            except Exception as exc:
                return JSONResponse({"error": apply_url_masks(str(exc), masks)}, status_code=500)

        # ── D: CI/CD REST API ─────────────────────────────────────────────────

        @app.post("/api/v1/scan/check")
        async def api_scan_check(request: Request):
            """検査を始めずに、確認が必要な危険な変更を返す（画面の確認ダイアログ用）。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            config = body.get("config") if isinstance(body, dict) else None
            if not isinstance(config, dict):
                return JSONResponse({"error": "config must be a JSON object"}, status_code=400)
            policy_err = self._llm_policy_error(config)
            if policy_err:
                return JSONResponse({"error": policy_err}, status_code=403)
            if conn_err := self._validate_scan_llm_connection(config):
                return conn_err
            notices = self.withheld_secrets(config)
            # 開始の時と同じ範囲の判定（設定の読み込みの時点で理由を見せる）。
            restored = restore_config_urls(config, self.default_scan_cfg)
            scope_err = self._config_scope_error(restored)
            from wscan import phase_api, phase_contract as pc, phase_settings
            execution = (phase_settings.normalize_execution(restored)
                         if phase_api.start_enabled() else None)
            reads = ({"read_targets": execution.read_targets(),
                      "read_approval": execution.read_approval()}
                     if isinstance(execution, phase_settings.Execution) and execution.read_plan else {})
            if isinstance(execution, pc.Rejection):  # 開始と同じ理由と、欄の名前だけ
                reads = {"execution_error": execution.reason_code,
                         "execution_field": execution.details.get("field", "")}
            return JSONResponse({**reads,
                                 "warnings": self.scan_warnings(config, ()),
                                 **({"notices": notices} if notices else {}),
                                 **({"scope_error": scope_err} if scope_err else {})})

        @app.post("/api/v1/scan")
        async def api_scan_start(request: Request):
            """
            スキャン開始エンドポイント。
            Body: {"config": {url, checks, depth, ...}}  (config キーはなくても可)
            Returns: {"status": "accepted", "scan_id": "<timestamp>"}
            """
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            # 入力型を開始前に検証する。body/config が dict でない（`[]` 等）、url が
            # 非文字列（数値等）だと、以前は `.get` の AttributeError で 500、または受理後に
            # 非同期例外になっていた。型不正は 4xx で明示的に拒否する。
            if not isinstance(body, dict):
                return JSONResponse(
                    {"error": "request body must be a JSON object"}, status_code=400
                )
            config = body.get("config", body)
            if not isinstance(config, dict):
                return JSONResponse(
                    {"error": "config must be a JSON object"}, status_code=400
                )
            from wscan import phase_api, phase_contract as pc
            intent = phase_api.typed_start(body)
            if intent is not None:
                try:
                    phase_api.decode(await request.body(), phase_api.MAX_START_BYTES)
                except (ValueError, RecursionError):
                    return JSONResponse({"reason_code": "invalid_start_intent"}, status_code=400)
                if isinstance(intent, pc.Rejection):
                    body, status = phase_api.start_refusal(intent)
                    return JSONResponse(body, status_code=status)
            url = config.get("url")
            if not isinstance(url, str) or not url.strip():
                return JSONResponse(
                    {"error": "url is required and must be a non-empty string"},
                    status_code=400,
                )

            resolved, url_err = self._resolve_config_urls(config)
            if url_err:
                return JSONResponse(
                    {"error": url_err, "reason_code": "redacted_url"}, status_code=400
                )
            if blocked := self.saved_settings_error():
                return JSONResponse(
                    {"error": blocked, "reason_code": "saved_settings_unreadable"}, status_code=403
                )
            scope_err = self._config_scope_error(resolved)
            if scope_err:
                return JSONResponse({"error": scope_err}, status_code=403)
            policy_err = self._llm_policy_error(resolved)
            if policy_err:
                return JSONResponse({"error": policy_err, "reason_code": "llm_policy_locked"}, status_code=403)
            if conn_err := self._validate_scan_llm_connection(resolved):
                return conn_err
            try:
                self.request_paths(config)
            except RequestPathError as exc:
                return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)
            if resume_err := self.resume_error(resolved, intent):
                return JSONResponse(
                    {"error": resume_err[1], "reason_code": scan_resume.rejection_code(resume_err[1])},
                    status_code=resume_err[0])
            if budget_err := self.budget_error(resolved):
                return JSONResponse({"error": budget_err, "reason_code": "invalid_llm_budget"}, status_code=400)
            if tv_err := self.test_values_error(resolved):
                return JSONResponse({"error": tv_err, "reason_code": "invalid_test_values"}, status_code=400)

            profile_denial = self._execution_profile_denial(resolved)
            if profile_denial is not None:
                status_code = (
                    400
                    if profile_denial.reason_code in (
                        "invalid_profile",
                        "unconfigured_profile",
                        "unconfigured_scope",
                    )
                    else 403
                )
                return JSONResponse(
                    {
                        "error": profile_denial.message,
                        "reason_code": profile_denial.reason_code,
                    },
                    status_code=status_code,
                )

            if phase_api.requests_execution(body, config):
                if phase_api.start_enabled():
                    payload, status = self.typed_scan_start(
                        intent, config, resolved, body.get("read_approval"), self._client_ip(request))
                else:
                    payload, status = phase_api.public_start_denial()
                return JSONResponse(payload, status_code=status)

            # Reject instead of silently dropping a scan submitted while another
            # one is already running in persistent serve mode.
            if self.scan_in_progress or self.scan_request_event.is_set():
                return JSONResponse(
                    {
                        "error": "スキャンが既に実行中です。完了後に再試行してください。",
                        "status": self.api_scan_status,
                        "scan_id": self.api_scan_id,
                    },
                    status_code=409,
                )

            warnings = self.scan_warnings(resolved, config.get("confirm", body.get("confirm")))
            warnings += self.withheld_secrets(resolved)
            config = _without_derived_keys(config)
            self.scan_request_data = config
            self.scan_request_event.set()
            self.reserve_scan_id(resolved)
            if isinstance(config.get("assessment_id"), str) and config.get("assessment_id").strip():
                if len(self._scan_assessments) >= 256:
                    self._scan_assessments.pop(next(iter(self._scan_assessments)), None)
                self._scan_assessments[self.api_scan_id] = config["assessment_id"].strip()
            self._begin_scan_snapshot()
            self.api_scan_status = "scanning"
            self.api_findings = []
            self.api_report_path = None
            self.api_target = redact_event_data(config.get("url", "") or "")
            self.api_phase = ""
            self.api_progress = {"current": 0, "total": 0, "percent": 0}
            self._audit("scan_start", self._client_ip(request), config.get("url", ""))
            from wscan.engine import env_overridden_settings
            overridden = env_overridden_settings(config)
            return JSONResponse({
                "status": "accepted",
                "scan_id": self.api_scan_id,
                "message": "スキャンを開始しました。/api/v1/scan/status でステータスを確認してください。",
                **({"overridden": overridden} if overridden else {}),
                **({"warnings": warnings} if warnings else {}),
            })

        @app.get("/api/v1/scan/status")
        async def api_scan_status():
            """スキャンステータスを返す（進捗・フェーズ・対象を含む）。"""
            from wscan.scanners.base import finding_dict_confirmed
            total = len(self.api_findings)
            confirmed = sum(1 for f in self.api_findings if finding_dict_confirmed(f))
            est = self.get_eta_estimate()
            return JSONResponse({
                "status": self.api_scan_status,
                "terminal_outcome": self._terminal_outcome(),
                "scan_id": self.api_scan_id,
                "findings_count": total,
                "total_findings_count": total,
                "confirmed_findings_count": confirmed,
                "hypothesis_count": total - confirmed,
                "scan_gap_count": len(self._scan_gaps),
                "scan_gaps": list(self._scan_gaps),
                "withheld_secrets": list(self.withheld),
                "target": self.api_target,
                "phase": self.api_phase,
                "progress": self.api_progress,
                "aborted": self.api_scan_status in ("aborted", "aborting"),
                "eta": est.to_dict(),
            })

        @app.get("/api/status")
        async def api_status_alias():
            """Canonical alias for /api/v1/scan/status with additive ETA information."""
            return await api_scan_status()

        @app.get("/api/v1/scan/findings")
        async def api_scan_findings():
            """検出結果を JSON で返す (スキャン中も随時取得可)。"""
            from wscan.scanners.base import finding_dict_confirmed
            from wscan.traffic_reader import attach_traffic_match_urls
            total = len(self.api_findings)
            confirmed = sum(1 for f in self.api_findings if finding_dict_confirmed(f))
            return JSONResponse({
                "scan_id": self.api_scan_id,
                "status": self.api_scan_status,
                "terminal_outcome": self._terminal_outcome(),
                "findings": attach_traffic_match_urls(self.api_findings),
                "findings_count": total,
                "total_findings_count": total,
                "confirmed_findings_count": confirmed,
                "hypothesis_count": total - confirmed,
                "scan_gap_count": len(self._scan_gaps),
                "aborted": self.api_scan_status in ("aborted", "aborting"),
            })

        @app.get("/api/v1/scan/report")
        async def api_scan_report():
            """生成済み HTML レポートをファイルとして返す。"""
            if not self.api_report_path or not Path(self.api_report_path).exists():
                return JSONResponse(
                    {"error": "レポートがまだ生成されていません。生成後に再試行してください。"},
                    status_code=404,
                )
            return FileResponse(
                self.api_report_path,
                media_type="text/html",
                filename="report.html",
            )

        @app.get("/api/v1/scan/results")
        async def api_scan_results():
            """findings + metadata をまとめて返す (CI/CD パイプライン用)。

            件数は confirmed(verified) のみを脆弱性として数える (レガシー findings_count)。
            明示的なメトリクスとして total_findings_count, confirmed_findings_count, hypothesis_count を提供する。
            findings 配列は未確証も含めて全件返し、verification_state で区別する。
            """
            from wscan.scanners.base import finding_dict_confirmed
            confirmed = [f for f in self.api_findings if finding_dict_confirmed(f)]
            total = len(self.api_findings)
            confirmed_count = len(confirmed)
            return JSONResponse({
                "scan_id": self.api_scan_id,
                "status": self.api_scan_status,
                "terminal_outcome": self._terminal_outcome(),
                "findings": self.api_findings,
                "findings_count": confirmed_count,
                "total_findings_count": total,
                "confirmed_findings_count": confirmed_count,
                "hypothesis_count": total - confirmed_count,
                "scan_gap_count": len(self._scan_gaps),
                "critical_count": sum(1 for f in confirmed if f.get("severity") == "critical"),
                "high_count": sum(1 for f in confirmed if f.get("severity") == "high"),
                "report_available": bool(self.api_report_path and Path(self.api_report_path).exists()),
                "aborted": self.api_scan_status in ("aborted", "aborting"),
            })

        @app.get("/api/v1/scan/crawl-graph")
        async def api_scan_crawl_graph(scan_id: Optional[str] = None):
            """Return read-only snapshot projection of the crawl graph for the active or requested scan."""
            from wscan.crawl_graph import project_crawl_graph

            target_id = (scan_id or "").strip()
            if target_id:
                if target_id == self.current_scan_id or target_id == self.api_scan_id:
                    data = copy.deepcopy(self._get_live_crawl_graph_data())
                    return await asyncio.to_thread(lambda: JSONResponse(project_crawl_graph(data)))
                d = self._scan_dir(target_id)
                if d is None or not d.is_dir():
                    return JSONResponse({"error": "not found"}, status_code=404)
                data = await asyncio.to_thread(self._load_crawl_graph_data_from_dir, d, target_id)
                return await asyncio.to_thread(lambda: JSONResponse(project_crawl_graph(data)))

            data = copy.deepcopy(self._get_live_crawl_graph_data())
            return await asyncio.to_thread(lambda: JSONResponse(project_crawl_graph(data)))

        @app.get("/api/v1/scan/knowledge-view")
        async def api_scan_knowledge_view(scan_id: Optional[str] = None):
            """Return read-only Knowledge View projection for the active or requested scan."""
            from wscan.knowledge_task_views import project_knowledge_view

            data, status = await self._resolve_observation_data_async(scan_id)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_knowledge_view(data)))

        @app.get("/api/v1/scan/task-view")
        async def api_scan_task_view(scan_id: Optional[str] = None):
            """Return read-only Task View projection for the active or requested scan."""
            from wscan.knowledge_task_views import project_task_view

            data, status = await self._resolve_observation_data_async(scan_id)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_task_view(data)))

        @app.get("/api/v1/scan/dual-graph")
        async def api_scan_dual_graph(scan_id: Optional[str] = None):
            """Return combined read-only Knowledge View and Task View projection."""
            from wscan.knowledge_task_views import project_dual_graph

            data, status = await self._resolve_observation_data_async(scan_id)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_dual_graph(data)))

        def _parse_traffic_query(
            offset: int, limit: int, method: Optional[str], status: Optional[str],
            source: Optional[str], input_type: Optional[str], q: Optional[str],
            url: Optional[str], url_match: Optional[str], entry_id: Optional[str],
            order: Optional[str],
        ) -> tuple[Optional[dict[str, Any]], Optional[JSONResponse]]:
            from wscan.traffic_reader import validate_traffic_query
            validated, err = validate_traffic_query(
                method=method, status=status, source=source, input_type=input_type,
                q=q, url_filter=url, url_match=url_match, entry_id=entry_id, order=order,
                offset=offset,
            )
            if err is not None:
                return None, JSONResponse({"available": False, "error": err, "reason": err}, status_code=400)
            return {"offset": offset, "limit": limit, **validated}, None

        @app.get("/api/v1/scan/traffic")
        async def api_scan_traffic(
            scan_id: Optional[str] = None, offset: int = 0, limit: int = 100,
            method: Optional[str] = None, status: Optional[str] = None,
            source: Optional[str] = None, type: Optional[str] = None,
            q: Optional[str] = None, url: Optional[str] = None,
            url_match: Optional[str] = None, entry_id: Optional[str] = None,
            order: Optional[str] = None,
        ):
            """Return read-only snapshot projection of HTTP traffic for the active or requested scan."""
            from wscan.traffic_reader import read_traffic_log

            read_kwargs, err_resp = _parse_traffic_query(
                offset, limit, method, status, source, type, q, url, url_match, entry_id, order
            )
            if err_resp is not None:
                return err_resp

            target_id = (scan_id or "").strip()
            if target_id:
                if (target_id == self.current_scan_id or target_id == self.api_scan_id or (self.output_dir and Path(self.output_dir).name == target_id)) and self.output_dir:
                    return JSONResponse(await asyncio.to_thread(read_traffic_log, self.output_dir, scan_id=target_id, **read_kwargs))
                d = self._scan_dir(target_id)
                if d is None or not d.is_dir():
                    res = read_traffic_log(Path("nonexistent_dir"), scan_id=target_id, **read_kwargs)
                    res["reason"] = f"スキャン '{target_id}' が見つかりません"
                    return JSONResponse(res, status_code=404)
                return JSONResponse(await asyncio.to_thread(read_traffic_log, d, scan_id=target_id, **read_kwargs))

            # Active scan fallback
            active_id = self.current_scan_id or self.api_scan_id or ""
            if self.output_dir and Path(self.output_dir).is_dir():
                return JSONResponse(await asyncio.to_thread(read_traffic_log, self.output_dir, scan_id=active_id, **read_kwargs))
            if active_id:
                d = self._scan_dir(active_id)
                if d is not None and d.is_dir():
                    return JSONResponse(await asyncio.to_thread(read_traffic_log, d, scan_id=active_id, **read_kwargs))

            res = read_traffic_log(Path("nonexistent_dir"), scan_id=active_id, **read_kwargs)
            res["reason"] = "アクティブなスキャンまたは対象スキャンが指定されていません"
            return JSONResponse(res, status_code=200)

        @app.get("/api/v1/observation/status")
        async def api_observation_status(request: Request):
            """常時受動観測パイプラインの設定・統計・知識サマリを返す（LLM 非依存）。"""
            return JSONResponse(self._select_observation_pipeline(dict(request.query_params)).status())

        @app.post("/api/v1/observation/marker-trace")
        async def api_observation_marker_trace(request: Request):
            """保持済み HTTP/DOM 観測にある指定 marker の位置だけを返す（通信なし）。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict) or not isinstance(body.get("marker"), str):
                return JSONResponse({"error": "marker string required"}, status_code=400)
            from wscan.passive_observation import MAX_MARKER_LENGTH
            if not body["marker"].strip() or len(body["marker"]) > MAX_MARKER_LENGTH:
                return JSONResponse({"error": "marker length out of range"}, status_code=400)
            scan_id = str(body.get("scan_id") or "").strip()
            if not scan_id and body.get("owner") != "manual":
                return JSONResponse({"error": "scan_id required"}, status_code=400)
            pipeline = self._select_observation_pipeline(body)
            session_id = self.manual_crawl_session.browser_session.session_id if body.get("owner") == "manual" else ""
            result = pipeline.trace_marker(body["marker"], scan_id=scan_id, session_id=session_id)
            result["authentication_status"] = "unconfirmed"
            return JSONResponse(result)

        @app.post("/api/v1/observation/config")
        async def api_observation_config(request: Request):
            """検査単位の受動観測設定（ON/OFF・停止・範囲・保持）を更新する。"""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)
            from wscan.passive_observation import ObservationConfig
            pipeline = self._select_observation_pipeline(body, configuring=True)
            # status が返す伏せた URL を送り返した場合は、今の設定の実値へ戻す。
            current = {k: list(getattr(pipeline.config, k))
                       for k in ("target_urls", "access_urls", "exclude_urls")}
            sent = restore_config_urls({k: body[k] for k in current if k in body}, current)
            keys = unrestored_config_url_keys(sent)
            if keys:
                return JSONResponse({
                    "error": f"URL に伏字 __redacted__ が残り、今の観測設定と一意に対応しません（{', '.join(keys)}）。",
                    "reason_code": "redacted_url",
                }, status_code=400)
            body = {**body, **sent}
            merged = pipeline.config.to_public_dict()
            # 既存スコープの元 URL を保持しつつ差分適用
            merged["target_urls"] = list(pipeline.config.target_urls)
            merged["access_urls"] = list(pipeline.config.access_urls)
            merged["exclude_urls"] = list(pipeline.config.exclude_urls)
            for k in (
                "enabled", "paused", "sources", "target_urls", "access_urls", "exclude_urls",
                "retention_max_events", "retention_ttl_seconds", "persist_to_audit_log",
                "capture_bodies", "max_body_preview_chars", "scan_id", "session_id",
            ):
                if k in body:
                    merged[k] = body[k]
            scope_err = self._config_scope_error(merged)
            if scope_err:
                return JSONResponse({"error": scope_err}, status_code=403)
            cfg = ObservationConfig.from_mapping(merged)
            pipeline.configure(cfg)
            if cfg.enabled and not cfg.paused:
                await pipeline.start()
            elif not cfg.enabled:
                await pipeline.stop()
            return JSONResponse(pipeline.status())

        @app.post("/api/v1/observation/purge")
        async def api_observation_purge(request: Request):
            """保持中の受動観測イベントを削除する。"""
            body = {}
            try:
                parsed = await request.json()
                if isinstance(parsed, dict):
                    body = parsed
            except Exception:
                pass
            scan_id = str(body.get("scan_id") or "").strip()
            older_than = body.get("older_than")
            try:
                older_val = float(older_than) if older_than is not None else None
            except (TypeError, ValueError):
                return JSONResponse({"error": "invalid older_than"}, status_code=400)
            pipeline = self._select_observation_pipeline(body)
            removed = pipeline.purge(scan_id=scan_id, older_than=older_val)
            return JSONResponse({"removed": removed, "status": pipeline.status()})

        @app.post("/api/v1/manual-crawl/start")
        async def api_manual_crawl_start(request: Request):
            """Start a visible manual crawl recorder."""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            url = (body.get("url") or "").strip()
            if not url:
                return JSONResponse({"error": "url is required"}, status_code=400)
            scope_err = self._scope_error(url)
            if scope_err:
                return JSONResponse({"error": scope_err}, status_code=403)
            try:
                output_path = self.request_path(
                    "output_path", body.get("output_path") or _DEFAULT_CRAWL_OUTPUT
                )
                totp_qr = self.request_path(
                    "totp_qr", body.get("totp_qr") or body.get("mfa_totp_qr")
                )
            except RequestPathError as exc:
                return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)
            headless = bool(body.get("headless", False))
            resolved, url_err = self._resolve_config_urls(body)
            if url_err:
                return JSONResponse({"error": url_err}, status_code=400)
            proxy = (resolved.get("proxy") or "").strip()
            # stream=True … サーバ上のヘッドレス Chromium を画面配信し、
            # ダッシュボードから座標入力で遠隔操作するモード。
            stream = bool(body.get("stream", False))

            try:
                from wscan.manual_crawl import ManualCrawlSession
                if self.manual_crawl_session and self.manual_crawl_session.running:
                    return JSONResponse(
                        {"error": "manual crawl is already running", "status": self._manual_status()},
                        status_code=409,
                    )
                self.manual_crawl_session = ManualCrawlSession()
                self._manual_crawl_masks = restored_url_masks(body, resolved)
                from dataclasses import replace
                from wscan.passive_observation import PassiveObservationPipeline
                manual_config = replace(self.observation_pipeline.config, scan_id="")
                self.manual_crawl_session.observation_pipeline = PassiveObservationPipeline(manual_config)
                status = await self.manual_crawl_session.start(
                    start_url=url,
                    output_path=output_path,
                    headless=headless,
                    proxy=proxy,
                    stream=stream,
                    frame_callback=self._emit_manual_crawl_frame if stream else None,
                    # 秘匿値は ManualCrawlSession のメモリ上だけに渡し、status/event へは含めない。
                    totp_uri=body.get("totp_uri") or body.get("mfa_totp_uri") or "",
                    totp_secret=body.get("totp_secret") or body.get("mfa_totp_secret") or "",
                    totp_qr=totp_qr,
                    totp_digits=body.get("totp_digits", body.get("mfa_totp_digits", 6)),
                    totp_period=body.get("totp_period", body.get("mfa_totp_period", 30)),
                    totp_algorithm=body.get(
                        "totp_algorithm", body.get("mfa_totp_algorithm", "SHA1")
                    ),
                )
                status = apply_url_masks(status, self._manual_crawl_masks)
                self._manual_crawl_watchdog.on_start(
                    self.manual_crawl_session, client_count=len(self.clients)
                )
                await self.emit("manual_crawl_status", status)
                return JSONResponse(status)
            except Exception as exc:
                # 応答を待たずに離れた画面にも、始まらなかったことを届ける。
                if self.manual_crawl_session:
                    await self.emit("manual_crawl_status", self._manual_status())
                return JSONResponse(
                    {"error": apply_url_masks(str(exc), restored_url_masks(body, resolved))},
                    status_code=500,
                )

        @app.post("/api/v1/manual-crawl/mfa-selector")
        async def api_manual_crawl_mfa_selector(request: Request):
            if not self.manual_crawl_session:
                return JSONResponse({"error": "遠隔ブラウザを起動してください"}, status_code=409)
            try:
                import math
                point = await request.json()
                nx, ny = float(point["nx"]), float(point["ny"])
                if not all(math.isfinite(v) and 0 <= v <= 1 for v in (nx, ny)):
                    raise ValueError
            except Exception:
                return JSONResponse({"error": "画面内の入力欄を指定してください"}, status_code=400)
            try:
                self._manual_crawl_watchdog.on_activity(self.manual_crawl_session)
                result = await self.manual_crawl_session.select_mfa_field(nx, ny)
                return JSONResponse(result)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            except Exception:
                return JSONResponse({"error": "入力欄を取得できませんでした。画面を確認してください"}, status_code=400)

        @app.post("/api/v1/manual-crawl/fill-totp")
        async def api_manual_crawl_fill_totp(request: Request):
            """選択済み、または指定された OTP 欄へ現在の TOTP を再入力する。"""
            if not self.manual_crawl_session:
                return JSONResponse({"error": "遠隔ブラウザを起動してください"}, status_code=409)
            try:
                body = await request.json()
                if not isinstance(body, dict):
                    raise ValueError
            except Exception:
                return JSONResponse({"error": "JSON オブジェクトを指定してください"}, status_code=400)
            selector = str(
                body.get("selector") or self.manual_crawl_session.last_mfa_selector or ""
            ).strip()
            if not selector:
                return JSONResponse(
                    {"error": "先に OTP 欄を指定するか selector を送信してください"},
                    status_code=400,
                )
            self._manual_crawl_watchdog.on_activity(self.manual_crawl_session)
            result = await self.manual_crawl_session.fill_totp(selector)
            if not result.get("ok"):
                return JSONResponse(result, status_code=400)
            return JSONResponse(result)

        @app.post("/api/v1/manual-crawl/stop")
        async def api_manual_crawl_stop():
            """Stop the active manual crawl recorder and save JSON."""
            if not self.manual_crawl_session:
                return JSONResponse({"error": "manual crawl is not running"}, status_code=404)
            try:
                await self._manual_crawl_watchdog.stop_session(
                    self.manual_crawl_session, reason="manual"
                )
                status = self._manual_status()
                await self.emit("manual_crawl_status", status)
                return JSONResponse(status)
            except Exception as exc:
                # 保存に失敗しても停止はしている。他の画面にも今の状態を届ける。
                await self.emit("manual_crawl_status", self._manual_status())
                return JSONResponse({"error": str(exc)}, status_code=500)

        @app.get("/api/v1/manual-crawl/status")
        async def api_manual_crawl_status():
            if not self.manual_crawl_session:
                return JSONResponse({"running": False})
            return JSONResponse(self._manual_status())

        @app.post("/api/v1/manual-crawl/import")
        async def api_manual_crawl_import(request: Request):
            """手入力の URL リストを巡回シード JSON として保存する。

            サーバ/ヘッドレス環境では可視ブラウザを利用者が操作できないため、
            手元で控えた URL を貼り付けてシード化する代替経路を提供する。
            """
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            from wscan.manual_crawl import (
                parse_url_list,
                build_seed_payload,
                save_seed_payload,
            )

            start_url = (body.get("url") or body.get("start_url") or "").strip()
            urls = parse_url_list(body.get("urls") or body.get("text") or "")
            if not urls:
                return JSONResponse(
                    {"error": "http(s) で始まる URL を1件以上入力してください"},
                    status_code=400,
                )
            # スコープ外 URL は弾く（start_url 指定時はそれも検査）。
            for candidate in ([start_url] if start_url else []) + urls:
                scope_err = self._scope_error(candidate)
                if scope_err:
                    return JSONResponse({"error": scope_err}, status_code=403)

            try:
                output_path = self.request_path(
                    "output_path", body.get("output_path") or _DEFAULT_CRAWL_OUTPUT
                )
            except RequestPathError as exc:
                return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)
            # 取込 URL はすべて _scope_error で検証済み。seed 正規化が start_url の
            # 同一オリジンだけに絞って許可ホストの URL を落とさないよう、許可スコープ
            # （未設定時は取込 URL のホスト集合）を渡す。
            seed_scopes = self.allowed_target_hosts or list(
                {h for h in (_host_of(u) for u in urls) if h}
            )
            try:
                payload = build_seed_payload(
                    start_url or urls[0], urls, allowed_scopes=seed_scopes
                )
                saved = save_seed_payload(output_path, payload)
            except Exception as exc:
                return JSONResponse({"error": str(exc)}, status_code=500)

            status = {
                "running": False,
                "imported": True,
                "output_path": str(saved),
                "url_count": len(payload.get("seed_urls", [])),
                "step_count": 0,
                "urls": payload.get("seed_urls", [])[-20:],
            }
            await self.emit("manual_crawl_status", status)
            return JSONResponse(status)

        # ── Scan management portal: history, reports, downloads ───────────────

        @app.post("/api/v1/scan/abort")
        async def api_scan_abort(request: Request):
            """Request an accepted scan to stop (saves a partial report)."""
            if not self.abort_is_accepted():
                return JSONResponse(
                    {"error": ABORT_IDLE_MESSAGE}, status_code=409
                )
            self.request_abort()
            self.api_scan_status = "aborting"
            self._audit("scan_abort", self._client_ip(request), self.current_scan_id)
            return JSONResponse({"status": "aborting"})

        @app.get("/api/v1/scans")
        async def api_scans(
            assessment_id: str = "",
            offset: Optional[str] = None,
            limit: Optional[str] = None,
        ):
            """List scans found under the output directory (optionally filtered and paginated)."""
            bounds, err = parse_scans_pagination(offset, limit)
            if err is not None:
                return JSONResponse({"error": err}, status_code=400)
            scans = await asyncio.to_thread(self._list_scans)
            if assessment_id:
                target_aid = assessment_id.strip()
                filtered = []
                for sc in scans:
                    sid = str(sc.get("id") or "").strip()
                    if not sid:
                        continue
                    d = self._scan_dir(sid)
                    aid = await asyncio.to_thread(self._read_scan_assessment_id, d, {})
                    if aid == target_aid:
                        filtered.append(sc)
                scans = filtered
            storage = await asyncio.to_thread(self.storage_summary, scans)
            total = len(scans)
            headers = {"X-Total-Count": str(total)}
            if bounds is None:
                return JSONResponse(
                    {"scans": scans, "storage": storage, "total": total},
                    headers=headers,
                )
            offset_i, limit_i = bounds
            page_scans, has_more = paginate_scans(scans, offset_i, limit_i)
            return JSONResponse(
                {
                    "scans": page_scans,
                    "storage": storage,
                    "total": total,
                    "offset": offset_i,
                    "limit": limit_i,
                    "has_more": has_more,
                },
                headers=headers,
            )

        @app.post("/api/v1/scans/prune")
        async def api_scans_prune(request: Request):
            """保持ポリシーを今すぐ適用して古いスキャンを削除する（手動整理）。"""
            pruned = await asyncio.to_thread(self.prune_old_scans)
            self._audit("scans_prune", self._client_ip(request), f"{len(pruned)} 件")
            return JSONResponse({
                "status": "ok",
                "pruned": pruned,
                "pruned_count": len(pruned),
                "storage": await asyncio.to_thread(self.storage_summary),
            })

        @app.get("/api/v1/scans/{scan_id}/download")
        async def api_scan_download(scan_id: str):
            """Download a scan's whole artifact folder as a zip archive.

            アーカイブはメモリ上ではなく一時ファイルに構築してからストリーミングし、
            送信後に削除する。スクリーンショット多数の大規模スキャンでも RAM を
            圧迫しない。zip 構築はスレッドへ逃がしてイベントループを塞がない。
            """
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found"}, status_code=404)

            def _build_zip() -> str:
                fd, tmp_path = tempfile.mkstemp(prefix=f"wscan-{scan_id}-", suffix=".zip")
                os.close(fd)
                with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
                    for path in sorted(d.rglob("*")):
                        if path.is_file() and not is_recording_lock_name(path.name):
                            zf.write(path, arcname=path.relative_to(d.parent))
                return tmp_path

            try:
                tmp_path = await asyncio.to_thread(_build_zip)
            except Exception as exc:
                return JSONResponse({"error": f"zip 生成に失敗しました: {exc}"}, status_code=500)

            def _cleanup() -> None:
                try:
                    os.unlink(tmp_path)
                except Exception:
                    pass

            return FileResponse(
                tmp_path,
                media_type="application/zip",
                filename=f"wscan-{scan_id}.zip",
                background=BackgroundTask(_cleanup),
            )

        @app.get("/api/v1/scans/{scan_id}/resume")
        async def api_scan_resume_info(scan_id: str, rerun: bool = False):
            """再開できるか・できない理由・対象・検査項目・元の設定（秘密と伏せ字を除く）。"""
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "検査が見つかりません。"}, status_code=404)
            view = await asyncio.to_thread(self._phase_operator_view, scan_id, d)
            info = await asyncio.to_thread(
                scan_resume.resume_info, d, running=self._scan_running(scan_id),
                execution_ready=bool(view and view["rerun_phases" if rerun else "resumable"]),
                rerun=rerun)
            if view and info.get("reason") == scan_resume.EXECUTION_REQUIRED:
                info["reason"] = _NO_RESUME_BOUNDARY
            return JSONResponse(self._masked(info), headers={"Cache-Control": "no-store"})

        @app.post("/api/v1/scans/{scan_id}/execution/commands")
        async def api_execution_command(scan_id: str, request: Request):
            from wscan import phase_api
            try:
                body = await phase_api.read_command(request)
            except (ValueError, RecursionError):
                return JSONResponse({"reason_code": "invalid_command"}, status_code=400)
            payload, status = await self.execution_command(
                scan_id, body, self._execution_principal(), self._client_ip(request))
            return JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})

        @app.get("/api/v1/scans/{scan_id}/execution")
        async def api_scan_execution(scan_id: str):
            """commit 済みのフェーズ記録を読む。再開や状態修復は行わない。"""
            directory = self._scan_dir(scan_id)
            if directory is None or not directory.is_dir():
                return JSONResponse({"error": "検査が見つかりません。"}, status_code=404)
            public_id = self.api_scan_id or self.current_scan_id
            if scan_id == public_id and self.scan_in_progress:
                projection = self.phase_execution_projection()
            else:
                from wscan.phase_runtime import stored_phase_projection
                projection = await asyncio.to_thread(stored_phase_projection, directory)
            from wscan import phase_api
            owner = getattr(self, "phase_owner", None)
            if (owner is not None and scan_id == getattr(self, "_phase_scan_id", "")
                    and owner.identity.scan_id == scan_id and not owner.recording_only):
                receipt_states = phase_api.receipts(owner.execution_state)
            else:
                receipt_states = await asyncio.to_thread(phase_api.stored_receipts, directory)
            # 記録専用・通常の検査は receipt が無く、応答を変えない。
            extra = {"receipts": receipt_states} if receipt_states else {}
            if view := await asyncio.to_thread(self._phase_operator_view, scan_id, directory):
                extra["operator"] = view
            return JSONResponse({"phase_execution": projection, **extra},
                                headers={"Cache-Control": "no-store"})

        @app.get("/api/v1/scans/{scan_id}/diff")
        async def api_scan_diff(scan_id: str):
            """同一対象の「前回スキャン」との差分（新規/修正済み/継続）を返す。"""
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found"}, status_code=404)
            from wscan.diff_scan import load_previous, diff as _diff

            scans = await asyncio.to_thread(self._list_scans)
            cur = next((s for s in scans if s["id"] == scan_id), None)
            target = (cur or {}).get("target", "")
            # 同一対象で、この scan より前(=id が小さい)・evidence ありの最新を探す。
            prev = None
            for s in sorted(scans, key=lambda x: x["id"], reverse=True):
                if s["id"] >= scan_id or not s.get("json_available"):
                    continue
                if target and s.get("target") != target:
                    continue
                prev = s
                break
            if prev is None:
                return JSONResponse(
                    {"error": "比較対象（同一対象の前回スキャン）が見つかりません。", "target": target},
                    status_code=404,
                )
            new = await asyncio.to_thread(load_previous, str(d))
            prev_dir = self._scan_dir(prev["id"])
            old = await asyncio.to_thread(load_previous, str(prev_dir)) if prev_dir else []
            result = _diff(old, new)
            return JSONResponse({
                "scan_id": scan_id,
                "previous_id": prev["id"],
                "target": target,
                **result.to_dict(),
            })

        @app.get("/api/v1/scans/{scan_id}/findings")
        async def api_scan_findings_by_id(scan_id: str):
            """特定の scan_id の検出結果 (findings) を返す。"""
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found", "scan_id": scan_id}, status_code=404)

            # 実行中の同一スキャンならメモリ上の最新スナップショットを返す
            if self.scan_in_progress and self.current_scan_id == scan_id:
                from wscan.scanners.base import finding_dict_confirmed
                from wscan.traffic_reader import attach_traffic_match_urls
                total = len(self.api_findings)
                confirmed = sum(1 for f in self.api_findings if finding_dict_confirmed(f))
                return JSONResponse({
                    "scan_id": scan_id,
                    "status": self.api_scan_status,
                    "terminal_outcome": self._terminal_outcome(),
                    "findings": attach_traffic_match_urls(self.api_findings),
                    "findings_count": total,
                    "total_findings_count": total,
                    "confirmed_findings_count": confirmed,
                    "hypothesis_count": total - confirmed,
                    "findings_available": True,
                })

            evidence_file = d / "evidence.json"
            if not evidence_file.is_file():
                return JSONResponse({
                    "scan_id": scan_id,
                    "status": "incomplete",
                    "terminal_outcome": self._terminal_outcome("incomplete"),
                    "findings": None,
                    "findings_available": False,
                    "error": "evidence.json not found",
                }, status_code=404)

            try:
                data = await asyncio.to_thread(lambda: json.loads(evidence_file.read_text(encoding="utf-8")))
            except Exception as exc:
                return JSONResponse({
                    "scan_id": scan_id,
                    "status": "error",
                    "terminal_outcome": self._terminal_outcome("error", str(exc)),
                    "findings": None,
                    "findings_available": False,
                    "error": f"failed to read evidence.json: {exc}",
                }, status_code=500)

            findings = data.get("findings")
            if not isinstance(findings, list):
                return JSONResponse({
                    "scan_id": scan_id,
                    "status": data.get("status", "incomplete"),
                    "terminal_outcome": self._terminal_outcome(
                        data.get("status", "incomplete"),
                        "; ".join(
                            str(reason) for reason in (
                                (data.get("observability") or {}).get("completion_reasons")
                                or (data.get("coverage") or {}).get("completion_reasons") or []
                            )
                        ),
                    ),
                    "findings": None,
                    "findings_available": False,
                    "error": "findings list not found in evidence",
                }, status_code=404)

            from wscan.scanners.base import finding_dict_confirmed
            from wscan.traffic_reader import attach_traffic_match_urls
            total = len(findings)
            confirmed = sum(1 for f in findings if isinstance(f, dict) and finding_dict_confirmed(f))
            return JSONResponse({
                "scan_id": scan_id,
                "status": data.get("status", "done"),
                "terminal_outcome": self._terminal_outcome(
                    data.get("status", "done"),
                    "; ".join(
                        str(reason) for reason in (
                            (data.get("observability") or {}).get("completion_reasons")
                            or (data.get("coverage") or {}).get("completion_reasons") or []
                        )
                    ),
                ),
                "findings": attach_traffic_match_urls(findings),
                "findings_count": total,
                "total_findings_count": total,
                "confirmed_findings_count": confirmed,
                "hypothesis_count": total - confirmed,
                "findings_available": True,
            })

        @app.get("/api/v1/scans/{scan_id}/preflight")
        async def api_scan_preflight(scan_id: str):
            """Return the saved read-only readiness result for a scan."""
            d = self._scan_dir(scan_id)
            path = d / "preflight.json" if d else None
            if path is None or not path.is_file():
                return JSONResponse({"error": "preflight result not found", "scan_id": scan_id}, status_code=404)
            try:
                return JSONResponse(await asyncio.to_thread(lambda: json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, json.JSONDecodeError):
                return JSONResponse({"error": "preflight result unavailable", "scan_id": scan_id}, status_code=500)

        @app.post("/api/v1/preflight")
        async def api_preflight(request: Request):
            """Run readiness checks on demand against current setup config."""
            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)

            if not isinstance(body, dict):
                return JSONResponse(
                    {"error": "request body must be a JSON object"}, status_code=400
                )
            config = body.get("config", body)
            if not isinstance(config, dict):
                return JSONResponse(
                    {"error": "config must be a JSON object"}, status_code=400
                )
            url = config.get("url")
            if not isinstance(url, str) or not url.strip():
                return JSONResponse(
                    {"error": "url is required and must be a non-empty string"},
                    status_code=400,
                )

            submitted = config
            config, url_err = self._resolve_config_urls(config)
            masks = restored_url_masks(submitted, config)
            if url_err:
                return JSONResponse({"error": url_err}, status_code=400)

            for key in ("target_urls", "access_urls"):
                err = _url_list_error(key, config.get(key))
                if err:
                    return JSONResponse({"error": err, "field": key}, status_code=400)
            target_urls = _url_list_values(config.get("target_urls"))
            access_urls = _url_list_values(config.get("access_urls"))

            login = config.get("login_url")
            if any(
                is_local_resource_url(str(u))
                for u in (url, login, *target_urls, *access_urls) if u
            ):
                return JSONResponse({"error": _LOCAL_URL_MESSAGE}, status_code=400)
            if any(_backslash_before_query(u) for u in (url, login, *target_urls, *access_urls) if u):
                return JSONResponse({"error": _BACKSLASH_MESSAGE}, status_code=400)
            try:
                paths = self.request_paths(config)
            except RequestPathError as exc:
                return JSONResponse({"error": str(exc), "field": exc.field}, status_code=400)
            config = {**config, **paths}

            raw_checks = config.get("checks")
            if isinstance(raw_checks, list):
                checks = [str(c) for c in raw_checks if isinstance(c, str)]
            else:
                checks = []

            auth_configured = bool(
                config.get("auth_configured")
                or config.get("cookie")
                or config.get("cookies")
                or config.get("bearer")
                or config.get("login_url")
                or config.get("auth_user")
                or config.get("headers")
                or config.get("header")
            )
            accounts_configured = bool(
                config.get("accounts_configured")
                or config.get("accounts")
                or config.get("accounts_file")
                or config.get("auto_register")
            )

            from wscan.oob_email import OOBEmailConfig
            from wscan.preflight import run_preflight

            oob_configured = OOBEmailConfig.from_env().configured
            agent_mode = bool(
                config.get("agent_mode")
                or config.get("mode") == "agent"
                or config.get("scan_mode") == "agent"
            )
            monitor_enabled = not bool(config.get("no_monitor", False))

            with tempfile.TemporaryDirectory(prefix="preflight_") as tmp_dir:
                try:
                    report = await run_preflight(
                        url.strip(),
                        proxy=str(config.get("proxy") or "").strip(),
                        verify_tls=bool(config.get("tls_verify", False)),
                        ca_cert=str(config.get("tls_ca_cert") or "").strip(),
                        output_dir=tmp_dir,
                        checks=checks,
                        api_spec=str(config.get("api_spec") or config.get("api_spec_path") or "").strip(),
                        auth_configured=auth_configured,
                        accounts_configured=accounts_configured,
                        oob_configured=oob_configured,
                        agent_mode=agent_mode,
                        login_url=str(config.get("login_url") or "").strip(),
                        auth_user=str(config.get("auth_user") or "").strip(),
                        auth_pass=str(config.get("auth_pass") or ""),
                        login_user_field=str(config.get("login_user_field") or "username").strip(),
                        login_pass_field=str(config.get("login_pass_field") or "password").strip(),
                        accounts=config.get("accounts"),
                        accounts_file=str(config.get("accounts_file") or "").strip(),
                        auto_register=bool(config.get("auto_register", False)),
                        cookie=str(config.get("cookie") or config.get("cookies") or "").strip(),
                        bearer=str(config.get("bearer") or "").strip(),
                        headers=config.get("header") or config.get("headers"),
                        target_urls=target_urls,
                        access_urls=access_urls,
                        monitor_enabled=monitor_enabled,
                    )
                except Exception as exc:
                    return JSONResponse(
                        {"error": apply_url_masks(f"preflight execution failed: {exc}", masks)},
                        status_code=500,
                    )

            return JSONResponse(apply_url_masks(report, masks))

        @app.get("/api/v1/scans/{scan_id}/crawl-graph")
        async def api_scans_crawl_graph(scan_id: str):
            """Return read-only snapshot projection of the crawl graph for a specific scan ID."""
            from wscan.crawl_graph import project_crawl_graph

            target_id = (scan_id or "").strip()
            if target_id and (target_id == self.current_scan_id or target_id == self.api_scan_id):
                data = copy.deepcopy(self._get_live_crawl_graph_data())
                return await asyncio.to_thread(lambda: JSONResponse(project_crawl_graph(data)))

            d = self._scan_dir(target_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found"}, status_code=404)
            data = await asyncio.to_thread(self._load_crawl_graph_data_from_dir, d, target_id)
            return await asyncio.to_thread(lambda: JSONResponse(project_crawl_graph(data)))

        @app.get("/api/v1/scans/{scan_id}/knowledge-view")
        async def api_scans_knowledge_view(scan_id: str):
            """Return read-only Knowledge View projection for a specific scan ID."""
            from wscan.knowledge_task_views import project_knowledge_view

            data, status = await self._resolve_observation_data_async(scan_id, require_found=True)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_knowledge_view(data)))

        @app.get("/api/v1/scans/{scan_id}/task-view")
        async def api_scans_task_view(scan_id: str):
            """Return read-only Task View projection for a specific scan ID."""
            from wscan.knowledge_task_views import project_task_view

            data, status = await self._resolve_observation_data_async(scan_id, require_found=True)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_task_view(data)))

        @app.get("/api/v1/scans/{scan_id}/dual-graph")
        async def api_scans_dual_graph(scan_id: str):
            """Return combined read-only Knowledge View and Task View projection for a scan ID."""
            from wscan.knowledge_task_views import project_dual_graph

            data, status = await self._resolve_observation_data_async(scan_id, require_found=True)
            if status == 404:
                return JSONResponse({"error": "not found"}, status_code=404)
            return await asyncio.to_thread(lambda: JSONResponse(project_dual_graph(data)))

        @app.get("/api/v1/scans/{scan_id}/traffic")
        async def api_scans_traffic(
            scan_id: str, offset: int = 0, limit: int = 100,
            method: Optional[str] = None, status: Optional[str] = None,
            source: Optional[str] = None, type: Optional[str] = None,
            q: Optional[str] = None, url: Optional[str] = None,
            url_match: Optional[str] = None, entry_id: Optional[str] = None,
            order: Optional[str] = None,
        ):
            """Return read-only snapshot projection of HTTP traffic for a specific scan ID."""
            from wscan.traffic_reader import read_traffic_log

            read_kwargs, err_resp = _parse_traffic_query(
                offset, limit, method, status, source, type, q, url, url_match, entry_id, order
            )
            if err_resp is not None:
                return err_resp

            target_id = (scan_id or "").strip()
            if target_id and (target_id == self.current_scan_id or target_id == self.api_scan_id or (self.output_dir and Path(self.output_dir).name == target_id)) and self.output_dir:
                return JSONResponse(await asyncio.to_thread(read_traffic_log, self.output_dir, scan_id=target_id, **read_kwargs))

            d = self._scan_dir(target_id)
            if d is None or not d.is_dir():
                res = read_traffic_log(Path("nonexistent_dir"), scan_id=target_id, **read_kwargs)
                res["reason"] = f"スキャン '{target_id}' が見つかりません"
                return JSONResponse(res, status_code=404)
            return JSONResponse(await asyncio.to_thread(read_traffic_log, d, scan_id=target_id, **read_kwargs))

        @app.delete("/api/v1/scans/{scan_id}")
        async def api_scan_delete(scan_id: str, request: Request):
            """Delete a scan's artifact folder."""
            if self.scan_in_progress and self._dir_name(scan_id) == self._dir_name(self.current_scan_id):
                return JSONResponse(
                    {"error": "実行中のスキャンは削除できません。"}, status_code=409
                )
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found"}, status_code=404)
            try:
                await asyncio.to_thread(shutil.rmtree, d)
            except Exception as exc:
                return JSONResponse({"error": str(exc)}, status_code=500)
            self._audit("scan_delete", self._client_ip(request), scan_id)
            return JSONResponse({"status": "deleted", "scan_id": scan_id})

        # ── Context Chat (Advisor 専用・読み取り専用・通信なし) ──────────

        @app.get("/api/v1/context-chat/status")
        async def api_context_chat_status():
            """Advisor 権限境界・LLM 利用可否・選択可能スコープ一覧を返す。"""
            from wscan.context_chat import compute_advisor_status

            runtime = self._get_context_chat_runtime()
            advisor = compute_advisor_status(getattr(runtime, "pg", None), runtime)
            return JSONResponse({
                "advisor": advisor,
                "runtime": runtime.snapshot(),
                "scopes": await asyncio.to_thread(self._list_context_chat_scopes),
            })

        @app.get("/api/v1/context-chat/catalog")
        async def api_context_chat_catalog(
            scan_id: str = "",
            assessment_id: str = "default",
            lang: str = "ja",
        ):
            """指定 Assessment / Scan 内で添付可能な読み取り専用資料一覧を返す。"""
            from wscan.context_chat import list_attachable_catalog, make_scope

            target_scan = (scan_id or "").strip() or self.current_scan_id or self.api_scan_id or ""
            scope = make_scope(assessment_id or "default", target_scan)
            if not scope.is_valid():
                return JSONResponse({"error": "有効な assessment_id と scan_id を指定してください。"}, status_code=400)
            scan_data, http_status, err_reason = await self._read_scan_snapshot("_load_context_chat_scan_data", scope.scan_id, scope.assessment_id)
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の資料は参照できません。", "reason": err_reason}, status_code=403)
            if http_status == 404:
                return JSONResponse({"error": "指定されたスキャンが見つかりません。", "reason": err_reason}, status_code=404)
            catalog = await asyncio.to_thread(list_attachable_catalog, scope, scan_data, now_ts=time.time(), lang=lang)
            if not catalog.get("allowed"):
                return JSONResponse({"error": "スコープ不一致のため参照できません。", "reason": catalog.get("reason", "cross_scope_denied")}, status_code=403)
            return JSONResponse(catalog)

        @app.post("/api/v1/context-chat/resolve")
        async def api_context_chat_resolve(request: Request):
            """選択アイテムを解決・最小化し、証跡 ID・鮮度・欠損・省略内訳を返す。"""
            from wscan.context_chat import make_scope, resolve_context

            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)

            scope = make_scope(body.get("assessment_id", "default"), body.get("scan_id", ""))
            if not scope.is_valid():
                return JSONResponse({"error": "有効な assessment_id と scan_id を指定してください。"}, status_code=400)
            scan_data, http_status, err_reason = await self._read_scan_snapshot("_load_context_chat_scan_data", scope.scan_id, scope.assessment_id)
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の資料は参照できません。", "reason": err_reason}, status_code=403)
            if http_status == 404:
                return JSONResponse({"error": "指定されたスキャンが見つかりません。", "reason": err_reason}, status_code=404)

            items = body.get("items") or body.get("attached_items") or []
            if not isinstance(items, list):
                return JSONResponse({"error": "items must be a list"}, status_code=400)
            resolved = resolve_context(
                scope,
                items,
                scan_data,
                max_items=int(body.get("max_items", 12) or 12),
                max_total_chars=int(body.get("max_total_chars", 10000) or 10000),
                now_ts=time.time(),
                lang=str(body.get("lang") or "ja"),
            )
            return JSONResponse(resolved.to_dict(include_summary=False))

        @app.get("/api/v1/context-chat/conversations")
        async def api_context_chat_list_conversations(
            assessment_id: str = "",
            scan_id: str = "",
        ):
            """指定スコープの会話一覧を返す（assessment_id と scan_id の両方を必須検証）。"""
            from wscan.context_chat import make_scope

            req_a = (assessment_id or "").strip()
            req_s = (scan_id or "").strip()
            scope = make_scope(req_a, req_s)
            if not scope.is_valid():
                return JSONResponse(
                    {"error": "有効な assessment_id と scan_id を両方指定してください。", "reason": "invalid_scope"},
                    status_code=400,
                )
            _scan_data, http_status, err_reason = await self._read_scan_snapshot("_load_context_chat_scan_data", scope.scan_id, scope.assessment_id)
            if http_status == 403:
                return JSONResponse(
                    {"error": "他の Assessment または Scan の会話一覧は参照できません。", "reason": err_reason},
                    status_code=403,
                )
            if http_status == 404:
                return JSONResponse(
                    {"error": "指定されたスキャンが見つかりません。", "reason": err_reason},
                    status_code=404,
                )
            store = self._get_context_chat_store()
            convs = await asyncio.to_thread(store.list_conversations,
                assessment_id=scope.assessment_id,
                scan_id=scope.scan_id,
            )
            return JSONResponse({"conversations": convs})

        @app.post("/api/v1/context-chat/conversations")
        async def api_context_chat_create_conversation(request: Request):
            """指定 Assessment / Scan に拘束された新しい会話を作成する。"""
            from wscan.context_chat import make_scope, resolve_context

            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)

            scope = make_scope(body.get("assessment_id", "default"), body.get("scan_id", ""))
            if not scope.is_valid():
                return JSONResponse({"error": "有効な assessment_id と scan_id を指定してください。"}, status_code=400)
            scan_data, http_status, err_reason = await self._read_scan_snapshot("_load_context_chat_scan_data", scope.scan_id, scope.assessment_id)
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の資料は参照できません。", "reason": err_reason}, status_code=403)
            if http_status == 404:
                return JSONResponse({"error": "指定されたスキャンが見つかりません。", "reason": err_reason}, status_code=404)

            attached = body.get("attached_items") or []
            if not isinstance(attached, list):
                return JSONResponse({"error": "attached_items must be a list"}, status_code=400)

            store = self._get_context_chat_store()
            try:
                conv = await asyncio.to_thread(store.create_conversation,
                    scope,
                    title=str(body.get("title") or ""),
                    attached_items=attached,
                )
            except PermissionError as exc:
                return JSONResponse({"error": "他の Assessment または Scan の項目は添付できません。", "reason": str(exc)}, status_code=403)
            except ValueError as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)

            resolved = resolve_context(scope, conv.get("attached_items") or [], scan_data, now_ts=time.time())
            self._audit("context_chat_create", self._client_ip(request), f"{conv['id']} scan={scope.scan_id}")
            return JSONResponse({
                "conversation": conv,
                "resolved_context": resolved.to_dict(include_summary=False),
            }, status_code=201)

        @app.get("/api/v1/context-chat/conversations/{conv_id}")
        async def api_context_chat_get_conversation(
            conv_id: str,
            assessment_id: str = "",
            scan_id: str = "",
        ):
            """会話詳細と添付コンテキストの最新解決結果を返す（スコープ隔離を強制）。"""
            from wscan.context_chat import compute_advisor_status, resolve_context

            store = self._get_context_chat_store()
            conv = await asyncio.to_thread(store.get_conversation,conv_id)
            if conv is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            scope, scan_data, http_status, err_reason = await self._read_scan_snapshot("_verify_context_chat_access",
                conv,
                req_assessment=assessment_id,
                req_scan=scan_id,
                require_scan_exists=False,
            )
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の会話は参照できません。", "reason": err_reason}, status_code=403)
            if http_status == 400 or scope is None:
                return JSONResponse({"error": "無効なスコープです。", "reason": err_reason}, status_code=400)

            resolved = resolve_context(
                scope,
                conv.get("attached_items") or [],
                scan_data,
                now_ts=time.time(),
            )
            runtime = self._get_context_chat_runtime()
            return JSONResponse({
                "conversation": conv,
                "resolved_context": resolved.to_dict(include_summary=False),
                "advisor": compute_advisor_status(getattr(runtime, "pg", None), runtime),
            })

        @app.put("/api/v1/context-chat/conversations/{conv_id}/context")
        async def api_context_chat_update_context(conv_id: str, request: Request):
            """会話の添付コンテキストを更新する（対象スキャン存在・スコープ・所有を先に検証してから保存）。"""
            from wscan.context_chat import resolve_context

            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)

            store = self._get_context_chat_store()
            existing = await asyncio.to_thread(store.get_conversation,conv_id)
            if existing is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            req_assessment = str(body.get("assessment_id") or "").strip()
            req_scan = str(body.get("scan_id") or "").strip()
            # 1. ストア変更前に対象スキャンの存在・Assessment 所有・会話スコープ一致を検証
            scope, scan_data, http_status, err_reason = await self._read_scan_snapshot("_verify_context_chat_access",
                existing,
                req_assessment=req_assessment,
                req_scan=req_scan,
                require_scan_exists=True,
            )
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の資料・会話は変更できません。", "reason": err_reason}, status_code=403)
            if http_status == 404:
                return JSONResponse({"error": "指定されたスキャンが見つかりません。", "reason": err_reason}, status_code=404)
            if http_status == 400 or scope is None:
                return JSONResponse({"error": "無効なスコープです。", "reason": err_reason}, status_code=400)

            # 2. 更新内容の型と項目単位スコープを検証（不正ならストアを変更しない）
            action = str(body.get("action") or "replace").strip().lower()
            cur_items = list(existing.get("attached_items") or [])
            if action == "attach":
                item = body.get("item")
                if not isinstance(item, dict):
                    return JSONResponse({"error": "item object required"}, status_code=400)
                next_items = [*cur_items, item]
            elif action == "detach":
                kind = str(body.get("kind") or (body.get("item") or {}).get("kind") or "").strip().lower()
                item_id = str(body.get("item_id") or (body.get("item") or {}).get("item_id") or "").strip()
                # 元の item_id または解決後の正規 item_id（dedup key → finding_<hash> 等）の両方で取り外せるようにする
                cur_resolved = resolve_context(scope, cur_items, scan_data, now_ts=time.time())
                canonical_aliases = {
                    (r.kind, r.item_id)
                    for r in cur_resolved.items
                    if r.kind == kind and r.item_id == item_id
                }
                next_items = []
                for it in cur_items:
                    it_kind = str(it.get("kind") or "").lower()
                    it_id = str(it.get("item_id") or "")
                    if it_kind == kind and it_id == item_id:
                        continue
                    if canonical_aliases and it_kind == kind:
                        single_res = resolve_context(scope, [it], scan_data, now_ts=time.time())
                        if single_res.items and (single_res.items[0].kind, single_res.items[0].item_id) in canonical_aliases:
                            continue
                    next_items.append(it)
            else:
                raw_items = body.get("attached_items")
                if not isinstance(raw_items, list):
                    return JSONResponse({"error": "attached_items list required"}, status_code=400)
                next_items = raw_items

            # 3. すべての検証が通った後でのみストアへ保存する
            try:
                updated = await asyncio.to_thread(store.update_attached_items,conv_id, scope, next_items)
            except PermissionError as exc:
                return JSONResponse({"error": "他の Assessment または Scan の資料は添付できません。", "reason": str(exc)}, status_code=403)
            if updated is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            resolved = resolve_context(
                scope,
                updated.get("attached_items") or [],
                scan_data,
                now_ts=time.time(),
            )
            return JSONResponse({
                "conversation": updated,
                "resolved_context": resolved.to_dict(include_summary=False),
            })

        @app.post("/api/v1/context-chat/conversations/{conv_id}/messages")
        async def api_context_chat_send_message(conv_id: str, request: Request):
            """添付済みコンテキストだけで Advisor 質問を 1 ターン実行して保存する。"""
            from wscan.context_chat import (
                _utc_now_iso,
                run_context_chat_turn,
            )

            try:
                body = await request.json()
            except Exception:
                return JSONResponse({"error": "Invalid JSON"}, status_code=400)
            if not isinstance(body, dict):
                return JSONResponse({"error": "JSON object required"}, status_code=400)

            question = str(body.get("question") or "").strip()
            if not question:
                return JSONResponse({"error": "質問内容を入力してください。"}, status_code=400)

            store = self._get_context_chat_store()
            existing = await asyncio.to_thread(store.get_conversation,conv_id)
            if existing is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            req_assessment = str(body.get("assessment_id") or "").strip()
            req_scan = str(body.get("scan_id") or "").strip()
            # 1. ストア変更前に対象スキャンの存在・Assessment 所有・会話スコープ一致を検証
            scope, scan_data, http_status, err_reason = await self._read_scan_snapshot("_verify_context_chat_access",
                existing,
                req_assessment=req_assessment,
                req_scan=req_scan,
                require_scan_exists=True,
            )
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の会話・資料は参照できません。", "reason": err_reason}, status_code=403)
            if http_status == 404:
                return JSONResponse({"error": "指定されたスキャンが見つかりません。", "reason": err_reason}, status_code=404)
            if http_status == 400 or scope is None:
                return JSONResponse({"error": "無効なスコープです。", "reason": err_reason}, status_code=400)

            # 2. スキャン存在・所有確認後にのみ添付コンテキストを更新する
            selected_items = body.get("attached_items")
            if selected_items is not None:
                if not isinstance(selected_items, list):
                    return JSONResponse({"error": "attached_items must be a list"}, status_code=400)
                try:
                    existing = await asyncio.to_thread(store.update_attached_items,conv_id, scope, selected_items) or existing
                except PermissionError as exc:
                    return JSONResponse({"error": "他の Assessment または Scan の項目は添付できません。", "reason": str(exc)}, status_code=403)
            items_to_use = list(existing.get("attached_items") or [])

            runtime = self._get_context_chat_runtime()
            turn_res = await run_context_chat_turn(
                runtime=runtime,
                scope=scope,
                question=question,
                selected_items=items_to_use,
                scan_data=scan_data,
                history=existing.get("messages") or [],
                conversation_id=conv_id,
                max_items=int(body.get("max_items", 12) or 12),
                max_total_chars=int(body.get("max_total_chars", 10000) or 10000),
                lang=str(body.get("lang") or "ja"),
            )

            now_iso = _utc_now_iso()
            user_msg = {
                "id": f"turn_{uuid.uuid4().hex[:12]}",
                "role": "user",
                "text": question,
                "attached_evidence_ids": (turn_res.get("resolved_context") or {}).get("valid_evidence_ids", []),
                "created_at": now_iso,
            }
            assistant_msg = {
                "id": f"turn_{uuid.uuid4().hex[:12]}",
                "role": "assistant",
                "status": turn_res.get("status", "failed"),
                "reason": turn_res.get("reason", ""),
                "error_message": turn_res.get("error_message", ""),
                "provider": turn_res.get("provider", ""),
                "model": turn_res.get("model", ""),
                "job_id": turn_res.get("job_id"),
                "result_id": turn_res.get("result_id"),
                "answer": turn_res.get("answer"),
                "omission_notice": (turn_res.get("resolved_context") or {}).get("omission_notice", ""),
                "created_at": now_iso,
            }
            updated = await asyncio.to_thread(store.append_turn,
                conv_id,
                scope,
                user_message=user_msg,
                assistant_message=assistant_msg,
                title_if_default=question,
            )
            if updated is None:
                # 保存できなかったターンを成功として返さない（会話が消えた/読めない）。
                return JSONResponse(
                    {"error": "会話が見つからないか保存できませんでした。ターンは保存されていません。"},
                    status_code=409,
                )
            self._audit(
                "context_chat_turn",
                self._client_ip(request),
                f"{conv_id} status={turn_res.get('status')} items={len(items_to_use)}",
            )
            return JSONResponse({
                "conversation": updated,
                "turn": turn_res,
                "resolved_context": turn_res.get("resolved_context"),
                "advisor": turn_res.get("advisor_status"),
            })

        @app.delete("/api/v1/context-chat/conversations/{conv_id}")
        async def api_context_chat_delete_conversation(
            conv_id: str,
            request: Request,
            assessment_id: str = "",
            scan_id: str = "",
        ):
            """会話を削除する（スコープ・所有を先に検証してから削除）。"""
            store = self._get_context_chat_store()
            existing = await asyncio.to_thread(store.get_conversation,conv_id)
            if existing is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            scope, _scan_data, http_status, err_reason = await self._read_scan_snapshot("_verify_context_chat_access",
                existing,
                req_assessment=assessment_id,
                req_scan=scan_id,
                require_scan_exists=False,
            )
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の会話は削除できません。", "reason": err_reason}, status_code=403)
            if http_status == 400 or scope is None:
                return JSONResponse({"error": "無効なスコープです。", "reason": err_reason}, status_code=400)

            deleted = await asyncio.to_thread(store.delete_conversation,conv_id, scope=scope)
            if not deleted:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)
            self._audit("context_chat_delete", self._client_ip(request), conv_id)
            return JSONResponse({"status": "deleted", "id": conv_id})

        @app.get("/api/v1/context-chat/conversations/{conv_id}/export")
        async def api_context_chat_export_conversation(
            conv_id: str,
            format: str = "json",
            assessment_id: str = "",
            scan_id: str = "",
        ):
            """マスキング済みの会話を JSON または Markdown でエクスポートする。"""
            from wscan.context_chat import (
                _sanitize_conversation_payload,
                export_conversation_markdown,
                resolve_context,
            )

            store = self._get_context_chat_store()
            conv = await asyncio.to_thread(store.get_conversation,conv_id)
            if conv is None:
                return JSONResponse({"error": "会話が見つかりません。"}, status_code=404)

            scope, scan_data, http_status, err_reason = await self._read_scan_snapshot("_verify_context_chat_access",
                conv,
                req_assessment=assessment_id,
                req_scan=scan_id,
                require_scan_exists=False,
            )
            if http_status == 403:
                return JSONResponse({"error": "他の Assessment または Scan の会話はエクスポートできません。", "reason": err_reason}, status_code=403)
            if http_status == 400 or scope is None:
                return JSONResponse({"error": "無効なスコープです。", "reason": err_reason}, status_code=400)

            resolved = resolve_context(
                scope,
                conv.get("attached_items") or [],
                scan_data,
                now_ts=time.time(),
            )
            export_doc = _sanitize_conversation_payload({
                **conv,
                "resolved_items": resolved.to_dict(include_summary=False)["items"],
                "omission_notice": resolved.omission_notice,
            })

            fmt = (format or "json").strip().lower()
            if fmt in ("md", "markdown"):
                md_text = export_conversation_markdown(export_doc)
                return Response(
                    content=md_text,
                    media_type="text/markdown; charset=utf-8",
                    headers={
                        "Content-Disposition": f'attachment; filename="{conv_id}.md"',
                    },
                )
            return JSONResponse(
                export_doc,
                headers={
                    "Content-Disposition": f'attachment; filename="{conv_id}.json"',
                },
            )

        @app.get("/reports/{scan_id}/{file_path:path}")
        async def serve_report(scan_id: str, file_path: str = ""):
            """Serve report.html and its sibling assets straight from a scan's
            output folder so they can be viewed in the browser."""
            d = self._scan_dir(scan_id)
            if d is None or not d.is_dir():
                return JSONResponse({"error": "not found"}, status_code=404)
            rel = file_path or "report.html"
            if is_recording_lock_name(Path(rel).name):
                return JSONResponse({"error": "not found"}, status_code=404)
            target = (d / rel).resolve()
            # Path-traversal guard: the resolved path must stay inside the folder.
            try:
                target.relative_to(d.resolve())
            except ValueError:
                return JSONResponse({"error": "forbidden"}, status_code=403)
            if not target.is_file():
                return JSONResponse({"error": "not found"}, status_code=404)
            return FileResponse(str(target))

        return app

    # ------------------------------------------------------------------
    # Scan artifact / history helpers
    # ------------------------------------------------------------------

    def _scan_dir(self, scan_id: str) -> Optional[Path]:
        """Resolve a scan id to its output folder, rejecting path traversal."""
        scan_id = self._dir_name(scan_id)
        if len(scan_id.encode("utf-8")) > 255 or not scan_id or "\0" in scan_id or "/" in scan_id or "\\" in scan_id or scan_id in (".", ".."):
            return None
        # OUTPUT_BASE 配下の非スキャン予約ディレクトリ（アップロード済み TLS 秘密鍵や
        # TOTP QR 等の秘匿入力）は scan_id として解決させない。一覧から隠すだけでは
        # /api/v1/scans/<id>/download や /reports/<id>/<file> 経由で取得/削除され得るため、
        # 唯一の解決口である本メソッドで拒否して全 artifact ルートを一括で塞ぐ。
        from wscan.request_paths import _SERVER_ENTRIES
        if scan_id.strip().lower() in _RESERVED_OUTPUT_NAMES or scan_id.strip().lower() in _SERVER_ENTRIES:
            return None
        try:
            candidate = OUTPUT_BASE / scan_id
            if candidate.is_symlink():
                return None
            d = candidate.resolve()
            d.relative_to(OUTPUT_BASE.resolve())
            return d
        except (OSError, ValueError):
            return None

    def _get_live_crawl_graph_data(self) -> dict[str, Any]:
        """Collect live scan state on the server into a crawl graph input dict."""
        return {
            "scan_id": self.api_scan_id or self.current_scan_id,
            "target_url": self.api_target,
            "status": self.api_scan_status,
            "terminal_outcome": self._terminal_outcome(),
            "phase": self.api_phase,
            "findings": list(self.api_findings),
            "scan_gaps": list(self._scan_gaps),
            "page_graph": dict(self._scan_page_graph),
            "pages": list(self._scan_crawl_review_pages),
        }

    def _load_crawl_graph_data_from_dir(self, d: Path, scan_id: str = "") -> dict[str, Any]:
        """Load crawl graph input data from a scan output directory."""
        data: dict[str, Any] = {
            "scan_id": scan_id or d.name,
            "status": "done",
            "findings": [],
            "visited_urls": [],
            "page_graph": {},
            "pages": [],
        }
        ev_file = d / "evidence.json"
        if ev_file.is_file():
            try:
                ev = json.loads(ev_file.read_text(encoding="utf-8"))
                if isinstance(ev, dict):
                    data["status"] = ev.get("status") or ("aborted" if ev.get("aborted") else "done")
                    reasons = (
                        (ev.get("observability") or {}).get("completion_reasons")
                        or (ev.get("coverage") or {}).get("completion_reasons") or []
                    )
                    data["terminal_outcome"] = self._terminal_outcome(
                        data["status"], "; ".join(str(reason) for reason in reasons)
                    )
                    data["target_url"] = ev.get("target") or ""
                    data["findings"] = ev.get("findings") if ev.get("findings") is not None else []
                    if "findings_available" in ev:
                        data["findings_available"] = ev["findings_available"]
                    data["visited_urls"] = ev.get("visited_urls") or []
                    data["attack_plans"] = ev.get("attack_plans") or []
                    data["pages"] = ev.get("pages") or ev.get("crawled_pages") or []
                    data["nodes"] = ev.get("nodes") or []
                    data["edges"] = ev.get("edges") or []
                    if "page_graph" in ev and isinstance(ev["page_graph"], dict):
                        data["page_graph"] = ev["page_graph"]
            except Exception:
                pass

        cp_file = d / "checkpoint.json"
        if cp_file.is_file():
            try:
                cp = json.loads(cp_file.read_text(encoding="utf-8"))
                if isinstance(cp, dict):
                    if not data.get("target_url"):
                        data["target_url"] = cp.get("target_url") or ""
                    if not data.get("findings") and cp.get("findings"):
                        data["findings"] = cp.get("findings")
                    if cp.get("reached_urls"):
                        data.setdefault("visited_urls", []).extend(cp["reached_urls"])
                    if cp.get("truncation_counts"):
                        data["truncation_counts"] = cp["truncation_counts"]
                    if cp.get("exhausted_truncations"):
                        data["exhausted_truncations"] = cp["exhausted_truncations"]
            except Exception:
                pass
        if "terminal_outcome" not in data:
            data["terminal_outcome"] = self._terminal_outcome(data["status"])
        return data

    def _select_observation_pipeline(self, selection, *, configuring=False):
        from fastapi import HTTPException
        owner = str(selection.get("owner") or "")
        scan_id = str(selection.get("scan_id") or "")
        if owner == "monitor":
            pipeline = self.observation_pipeline
        elif owner == "manual":
            session = getattr(self, "manual_crawl_session", None)
            pipeline = getattr(session, "observation_pipeline", None)
        elif owner == "scan" or (not owner and scan_id):
            pipeline = self.scan_observation_pipelines.get(scan_id)
            if pipeline is None and not owner and (configuring or scan_id == self.observation_pipeline.config.scan_id):
                pipeline = self.observation_pipeline
        elif not owner:
            pipeline = self.observation_pipeline
        else:
            pipeline = None
        if pipeline is None:
            raise HTTPException(status_code=404, detail="observation pipeline not found")
        return pipeline

    async def _read_scan_snapshot(self, method: str, *args, **kwargs):
        """Freeze live graph inputs on their owner loop before disk reads in a thread."""
        snapshot = copy.copy(self)
        for name in ("api_findings", "_scan_gaps", "_scan_page_graph", "_scan_crawl_review_pages"):
            setattr(snapshot, name, copy.deepcopy(getattr(self, name)))
        return await asyncio.to_thread(getattr(snapshot, method), *args, **kwargs)

    async def _resolve_observation_data_async(self, *args, **kwargs):
        return await self._read_scan_snapshot("_resolve_observation_data", *args, **kwargs)

    def _resolve_observation_data(
        self,
        scan_id: Optional[str] = None,
        *,
        require_found: bool = False,
    ) -> tuple[dict[str, Any], int]:
        """Resolve read-only observation data for live or persisted scan (zero network calls)."""
        from wscan.knowledge_task_views import load_scan_observation_data

        target_id = (scan_id or "").strip()
        active_ids = {x for x in (self.current_scan_id, self.api_scan_id) if x}
        if self.output_dir:
            active_ids.add(Path(self.output_dir).name)

        def _merge_live(persisted: dict[str, Any], live: dict[str, Any]) -> dict[str, Any]:
            for k, v in live.items():
                if not v:
                    continue
                if k == "status" and v == "idle" and persisted.get("status") not in (None, "", "unknown", "idle"):
                    continue
                persisted[k] = v
            # 実行中の Findings API はメモリ上の一覧だけを返す。
            if self.scan_in_progress and persisted.get("scan_id") == self.current_scan_id:
                persisted["findings_openable"] = bool(self.api_findings)
            return persisted

        if target_id:
            if target_id in active_ids:
                live = self._get_live_crawl_graph_data()
                if self.output_dir and Path(self.output_dir).is_dir():
                    persisted = load_scan_observation_data(Path(self.output_dir), scan_id=target_id)
                    return _merge_live(persisted, live), 200
                return live, 200
            d = self._scan_dir(target_id)
            if d is None or not d.is_dir():
                return {}, 404
            data = load_scan_observation_data(d, scan_id=target_id)
            if "terminal_outcome" not in data:
                data["terminal_outcome"] = self._terminal_outcome(data.get("status", "done"))
            exp_mgr = getattr(self, "_workspace_exploration_manager", None)
            if exp_mgr is not None:
                aid = self._read_scan_assessment_id(d, data)
                exp_obs = exp_mgr.get_observations(aid, target_id)
                if exp_obs:
                    data["traffic_entries"] = list(data.get("traffic_entries") or []) + exp_obs
            return data, 200

        if require_found:
            return {}, 404

        live = self._get_live_crawl_graph_data()
        active_id = self.api_scan_id or self.current_scan_id or ""
        if self.output_dir and Path(self.output_dir).is_dir():
            persisted = load_scan_observation_data(Path(self.output_dir), scan_id=active_id)
            merged = _merge_live(persisted, live)
            exp_mgr = getattr(self, "_workspace_exploration_manager", None)
            if exp_mgr is not None:
                exp_obs = exp_mgr.get_observations("default", active_id)
                if exp_obs:
                    merged["traffic_entries"] = list(merged.get("traffic_entries") or []) + exp_obs
            return merged, 200
        exp_mgr = getattr(self, "_workspace_exploration_manager", None)
        if exp_mgr is not None:
            exp_obs = exp_mgr.get_observations("default", active_id)
            if exp_obs:
                live = dict(live)
                live["traffic_entries"] = list(live.get("traffic_entries") or []) + exp_obs
        return live, 200

    # ── Context Chat (Advisor) ヘルパー ─────────────────────────────────

    def _get_context_chat_store(self):
        from wscan.context_chat import ContextChatStore

        if self._context_chat_store is not None:
            return self._context_chat_store
        base = Path(OUTPUT_BASE / "context_chat")
        with self._context_chat_stores_lock:
            store = self._context_chat_stores.get(base)
            if store is None:
                store = self._context_chat_stores[base] = ContextChatStore(base)
            return store

    def saved_llm(self, *, explicit_default: bool = False):
        """保存接続の状態。保存が無ければ None（解決は従来と同じになる）。"""
        path = self._settings_path()
        raw = self._load_settings().get("llm") if path.exists() else None
        # 読み込みが壊れたファイルを退避するので、退避の有無は読んだ後に見る。
        corrupt = path.with_suffix(".json.corrupt").exists()
        if raw is None and not corrupt:
            return None
        from wscan.llm_profiles import SavedLLM

        yaml_cfg = self.llm_yaml_cfg if self.llm_yaml_cfg is not None else self.llm_cfg
        return SavedLLM(raw, corrupt, yaml_cfg, explicit_default or self.llm_provider_explicit)

    def _build_context_chat_pg(self):
        """既存の llm_cfg / default_scan_cfg と保存接続から Advisor 用の PayloadGenerator を構築する。"""
        cfg: dict[str, Any] = {}
        if isinstance(self.default_scan_cfg, dict):
            cfg.update(self.default_scan_cfg)
        if isinstance(self.llm_cfg, dict):
            cfg.update(self.llm_cfg)
        from wscan.payload_gen import build_payload_generator_from_cfg

        return build_payload_generator_from_cfg(cfg, allow_none_provider=False, saved_llm=self.saved_llm())

    def _get_context_chat_runtime(self):
        """既存の LLMAnalysisRuntime を返す（テスト注入があればそのまま再利用）。"""
        if self.context_chat_runtime is not None:
            return self.context_chat_runtime
        from wscan.llm_runtime import LLMAnalysisRuntime, runtime_config_from_mapping

        pg = self._build_context_chat_pg()
        rt_cfg = runtime_config_from_mapping(
            self.llm_cfg if isinstance(self.llm_cfg, dict) else self.default_scan_cfg
        )
        if self._context_chat_runtime_auto is None:
            self._context_chat_runtime_auto = LLMAnalysisRuntime(pg=pg, config=rt_cfg)
        else:
            self._context_chat_runtime_auto.reconfigure(pg=pg, config=rt_cfg)
        return self._context_chat_runtime_auto

    def _read_scan_assessment_id(self, d: Optional[Path], scan_data: dict[str, Any]) -> str:
        """スキャン成果物から明示的な assessment_id / inspection_id を読み取る（無ければ 'default'）。"""
        for key in ("assessment_id", "inspection_id"):
            val = str(scan_data.get(key) or "").strip()
            if val:
                return val
        if d is not None and d.is_dir():
            for fname in ("run_metadata.json", "evidence.json", "scan_config.json"):
                f = d / fname
                if not f.is_file():
                    continue
                try:
                    if f.stat().st_size > self._PARTIAL_MAX_BYTES:
                        continue
                    raw = json.loads(f.read_text(encoding="utf-8"))
                    if not isinstance(raw, dict):
                        continue
                    for container in (raw, raw.get("context") if isinstance(raw.get("context"), dict) else {}, raw.get("config") if isinstance(raw.get("config"), dict) else {}):
                        for key in ("assessment_id", "inspection_id"):
                            val = str(container.get(key) or "").strip()
                            if val:
                                return val
                except Exception:
                    continue
        return "default"

    def _load_context_chat_scan_data(
        self,
        scan_id: str,
        assessment_id: str,
    ) -> tuple[dict[str, Any], int, str]:
        """Advisor 用の読み取り専用 scan_data を解決し、Assessment 隔離を強制する。"""
        target_id = (scan_id or "").strip()
        req_assessment = (assessment_id or "default").strip() or "default"
        data, status = self._resolve_observation_data(target_id, require_found=True)
        if status == 404:
            return {}, 404, "scan_not_found"

        active_ids = {x for x in (self.current_scan_id, self.api_scan_id) if x}
        if self.output_dir:
            active_ids.add(Path(self.output_dir).name)
        scan_dir = Path(self.output_dir) if (target_id in active_ids and self.output_dir) else self._scan_dir(target_id)

        actual_assessment = self._read_scan_assessment_id(scan_dir, data)
        if actual_assessment != req_assessment:
            return {}, 403, "cross_assessment_denied"

        data["assessment_id"] = actual_assessment
        data["scan_id"] = target_id

        # 受動アラートファイルがあれば読み取り専用で補完する
        if scan_dir is not None and scan_dir.is_dir() and not data.get("alerts"):
            alerts_file = scan_dir / "passive_alerts.json"
            if alerts_file.is_file():
                try:
                    if alerts_file.stat().st_size <= self._PARTIAL_MAX_BYTES:
                        loaded = json.loads(alerts_file.read_text(encoding="utf-8"))
                        if isinstance(loaded, dict) and isinstance(loaded.get("alerts"), list):
                            data["alerts"] = loaded["alerts"]
                        elif isinstance(loaded, list):
                            data["alerts"] = loaded
                except Exception:
                    pass
        return data, 200, "ok"

    def _verify_context_chat_access(
        self,
        conv: dict[str, Any],
        *,
        req_assessment: str = "",
        req_scan: str = "",
        require_scan_exists: bool = False,
    ) -> tuple[Any, dict[str, Any], int, str]:
        """会話のスコープ一致と対象スキャンの存在・Assessment 所有をストア変更前に検証する。"""
        from wscan.context_chat import make_scope

        ex_scope = conv.get("scope") if isinstance(conv.get("scope"), dict) else {}
        conv_assessment = str(ex_scope.get("assessment_id") or "").strip()
        conv_scan = str(ex_scope.get("scan_id") or "").strip()
        req_a = (req_assessment or "").strip()
        req_s = (req_scan or "").strip()

        if req_a and req_a != conv_assessment:
            return None, {}, 403, "cross_assessment_denied"
        if req_s and req_s != conv_scan:
            return None, {}, 403, "cross_scan_denied"

        scope = make_scope(conv_assessment, conv_scan)
        if not scope.is_valid():
            return None, {}, 400, "invalid_scope"

        scan_data, http_status, err_reason = self._load_context_chat_scan_data(scope.scan_id, scope.assessment_id)
        if http_status == 403:
            return None, {}, 403, err_reason
        if http_status == 404 and require_scan_exists:
            return None, {}, 404, err_reason
        return scope, (scan_data if http_status == 200 else {}), 200, "ok"

    def _list_context_chat_scopes(self) -> list[dict[str, Any]]:
        """UI の対象切替用に、選択可能な (assessment_id, scan_id) スコープ一覧を返す。"""
        scopes: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        active_id = (self.reserved_scan_id or self.current_scan_id or self.api_scan_id or "").strip()
        if active_id:
            active_dir = Path(self.output_dir) if self.output_dir else self._scan_dir(active_id)
            a_id = self._read_scan_assessment_id(active_dir, {})
            seen.add((a_id, active_id))
            scopes.append({
                "assessment_id": a_id,
                "scan_id": active_id,
                "target": self.api_target or "",
                "status": self.api_scan_status or "idle",
                "active": True,
            })
        for sc in self._list_scans():
            sid = str(sc.get("id") or "").strip()
            if not sid:
                continue
            d = self._scan_dir(sid)
            a_id = self._read_scan_assessment_id(d, {})
            if (a_id, sid) in seen:
                continue
            seen.add((a_id, sid))
            scopes.append({
                "assessment_id": a_id,
                "scan_id": sid,
                "target": sc.get("target") or "",
                "status": sc.get("status") or "unknown",
                "active": False,
            })
        return scopes

    # checkpoint.json の途中経過を読む上限（超えたら件数不明のまま＝履歴一覧を重くしない）。
    _PARTIAL_MAX_BYTES = 8 * 1024 * 1024

    def _partial_counts(self, d: Path) -> Optional[dict]:
        """evidence.json が無い履歴の件数を補完する（未確証の途中経過）。

        - batch_summary.json（batch_*）: total_findings を採用。完了済みバッチ扱い。
        - checkpoint.json: これまでに記録した findings 数。partial=True で
          「完了」と誤認させない（UI は「件（途中）」表示）。
        どちらも無い／読めない場合は None（件数不明のまま）。
        """
        def _load(name: str) -> Optional[dict]:
            f = d / name
            try:
                if not f.is_file() or f.stat().st_size > self._PARTIAL_MAX_BYTES:
                    return None
                data = json.loads(f.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else None
            except Exception:
                return None

        summary = _load("batch_summary.json") if d.name.startswith("batch_") else None
        if summary is not None:
            total = summary.get("total_findings")
            if isinstance(total, int) and not isinstance(total, bool):
                return {
                    "findings_count": total,
                    "status": "done",
                    "batch": True,
                    "severity": {
                        "critical": int(summary.get("total_critical") or 0),
                        "high": int(summary.get("total_high") or 0),
                        "medium": 0, "low": 0, "info": 0,
                    },
                }
        cp = _load("checkpoint.json")
        findings = cp.get("findings") if cp else None
        if isinstance(findings, list):
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            for f in findings:
                if isinstance(f, dict):
                    k = str(f.get("severity") or "info").lower()
                    if k in sev:
                        sev[k] += 1
            return {"findings_count": len(findings), "severity": sev, "partial": True}
        return None

    def _list_scans(self) -> list[dict]:
        """Index the output directory into a list of scan summaries."""
        scans: list[dict] = []
        if not OUTPUT_BASE.is_dir():
            return scans
        ids = {name: scan_id for scan_id, name in self._id_dirs.items()}
        for d in OUTPUT_BASE.iterdir():
            if not d.is_dir():
                continue
            # UI入力ファイル・コンテキストチャット保存領域はスキャン履歴・保持期限の対象にしない。
            if d.name.lower() in _RESERVED_OUTPUT_NAMES:
                continue
            info: dict[str, Any] = {
                "id": ids.get(d.name, d.name),
                "target": "",
                "started_at": "",
                # None = 件数を確証できない（欠落/破損/読取不能）。UI は 0 と混同しない。
                "findings_count": None,
                "severity": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                "report_available": (d / "report.html").is_file(),
                "sarif_available": (d / "report.sarif").is_file(),
                "json_available": (d / "evidence.json").is_file(),
                "status": "incomplete",
                # True = 途中経過（checkpoint）の件数。確定値ではない。
                "partial": False,
                "batch": False,
                "size_bytes": 0,
            }
            # Prefer evidence.json (authoritative result), fall back to config.
            evidence = d / "evidence.json"
            cfg = d / "scan_config.json"
            evidence_data: Optional[dict] = None
            if evidence.is_file():
                try:
                    loaded = json.loads(evidence.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        evidence_data = loaded
                except Exception:
                    evidence_data = None

            if evidence_data is not None:
                info["target"] = evidence_data.get("target", "") or ""
                info["started_at"] = evidence_data.get("scan_date", "") or ""
                status_val = evidence_data.get("status")
                findings = evidence_data.get("findings")
                findings_valid = isinstance(findings, list)
                if findings_valid:
                    info["findings_count"] = len(findings)
                    for f in findings:
                        if not isinstance(f, dict):
                            continue
                        sev = (f.get("severity") or "info").lower()
                        if sev in info["severity"]:
                            info["severity"][sev] += 1
                aborted = status_val == "aborted" or evidence_data.get("aborted") is True
                if aborted:
                    info["status"] = "aborted"
                elif status_val:
                    info["status"] = str(status_val)
                elif findings_valid:
                    # 旧 evidence（status なし）でも findings 配列があれば完了扱い。
                    info["status"] = "done"
                # findings 配列の無い evidence は完了を主張できない。
                if info["status"] == "done" and not findings_valid:
                    info["status"] = "incomplete"
            elif evidence.is_file():
                # 壊れた/読めない evidence を「完了・0件」と誤表示しない。
                info["status"] = "error"
            else:
                # evidence が無い場合は対象/日時だけ config から補完し、完了や0件は主張しない。
                partial = self._partial_counts(d)
                if partial is not None:
                    info.update(partial)
                try:
                    if cfg.is_file():
                        cfg_data = json.loads(cfg.read_text(encoding="utf-8"))
                        if isinstance(cfg_data, dict):
                            info["target"] = (cfg_data.get("config", {}) or {}).get("url", "") or ""
                            info["started_at"] = cfg_data.get("submitted_at", "") or ""
                except Exception:
                    pass
                if info["status"] == "incomplete" and info.get("partial"):
                    info["status"] = "interrupted"
            if not info["started_at"]:
                try:
                    info["started_at"] = datetime.datetime.fromtimestamp(
                        d.stat().st_mtime
                    ).isoformat(timespec="seconds")
                except Exception:
                    info["started_at"] = ""
            # Running scan: no evidence yet but it is the active output folder.
            if self.scan_in_progress and info["id"] == self.current_scan_id:
                info["status"] = "scanning"
            from wscan.terminal_outcome import terminal_outcome
            completion_reasons = []
            if evidence_data is not None:
                completion_reasons = (
                    (evidence_data.get("observability") or {}).get("completion_reasons")
                    or (evidence_data.get("coverage") or {}).get("completion_reasons") or []
                )
            info["terminal_outcome"] = terminal_outcome(
                info["status"], "; ".join(str(reason) for reason in completion_reasons)
            )
            try:
                info["size_bytes"] = sum(
                    p.stat().st_size for p in d.rglob("*") if p.is_file()
                )
            except Exception:
                pass
            # 一覧では checkpoint の中身を読まない（有無だけ。壊れていれば再開の確認で分かる）。
            snapshot = scan_resume.read_snapshot(d)
            blocked = scan_resume.blocked_reason(d, info["terminal_outcome"]["status"], snapshot)
            info["resume_blocked"] = blocked[1] if blocked else ""
            if isinstance(snapshot.get("resume_scan_id"), str):
                info["resumed_from"] = snapshot["resume_scan_id"]
            scans.append(info)
        # Newest first (timestamps sort lexicographically; fall back to mtime).
        scans.sort(key=lambda s: s["id"], reverse=True)
        return scans

    def retention_policy(self) -> dict:
        """現在の保持ポリシーと配信バッファ設定を辞書で返す。"""
        from wscan.storage_ports import RetentionPolicy
        return RetentionPolicy.from_mapping({
            "retention_days": self.retention_days,
            "retention_max_scans": self.retention_max_scans,
            "retention_max_bytes": self.retention_max_bytes,
            "ws_queue_limit": self._ws_queue_limit,
            "event_history_limit": self._event_history_limit,
            "ws_send_timeout_seconds": self._ws_send_timeout,
        }).to_dict()

    def _retention_env(self) -> list[str]:
        """保持設定を指定している環境変数名（起動時に保存値より優先するもの）。"""
        from wscan.settings_schema import SOURCES

        return [name for key in self.retention_policy()
                for name in SOURCES.get(key, ((), (), ()))[1] if os.environ.get(name, "").strip()]

    def configure_retention(self, raw: Mapping[str, Any]) -> dict:
        """保持ポリシーと配信バッファ上限を検証して適用する。"""
        from wscan.storage_ports import RetentionPolicy
        policy = RetentionPolicy.from_mapping(raw)
        self.retention_days = policy.retention_days
        self.retention_max_scans = policy.retention_max_scans
        self.retention_max_bytes = policy.retention_max_bytes
        self._ws_queue_limit = policy.ws_queue_limit
        self._ws_send_timeout = policy.ws_send_timeout_seconds
        if policy.event_history_limit != self._event_history_limit:
            self._event_history_limit = policy.event_history_limit
            old_len = len(self.event_history)
            self.event_history = collections.deque(self.event_history, maxlen=self._event_history_limit)
            if old_len > len(self.event_history):
                self._event_history_evicted += old_len - len(self.event_history)
        self._storage_bundle_cache = None
        return policy.to_dict()

    def storage_bundle(self):
        """state_paths に統合された StorageBundle を遅延構築して返す。"""
        if self._storage_bundle_cache is None:
            from wscan.storage_ports import StorageBundle
            max_bytes = self.retention_max_bytes if self.retention_max_bytes > 0 else None
            self._storage_bundle_cache = StorageBundle.from_state_paths(max_total_bytes=max_bytes)
        return self._storage_bundle_cache

    def storage_summary(self, scans: Optional[list] = None) -> dict:
        """output/ の合計サイズ・件数・保持ポリシーを返す（ポータル表示用）。"""
        if scans is None:
            scans = self._list_scans()
        total = sum(int(s.get("size_bytes") or 0) for s in scans)
        return {
            "total_bytes": total,
            "scan_count": len(scans),
            "retention_days": self.retention_days,
            "retention_max_scans": self.retention_max_scans,
            "retention_max_bytes": self.retention_max_bytes,
            "ws_queue_limit": self._ws_queue_limit,
            "event_history_limit": self._event_history_limit,
        }

    def prune_old_scans(self) -> list:
        """保持ポリシーに従い古いスキャンの成果物フォルダを削除し、削除した id を返す。

        ポリシー未設定（いずれも 0）なら何もしない。実行中スキャンは保護する。
        """
        if not (self.retention_days or self.retention_max_scans or self.retention_max_bytes):
            return []
        protected = set()
        if self.scan_in_progress and self.current_scan_id:
            protected.add(self.current_scan_id)
        ids = select_scans_to_prune(
            self._list_scans(),
            max_age_days=self.retention_days,
            max_scans=self.retention_max_scans,
            max_total_bytes=self.retention_max_bytes,
            protected_ids=protected,
        )
        pruned: list = []
        for sid in ids:
            d = self._scan_dir(sid)
            if d is None or not d.is_dir():
                continue
            # to_thread 実行中に始まったスキャンは protected 算出後なので再確認する。
            if self.scan_in_progress and sid == self.current_scan_id:
                continue
            try:
                shutil.rmtree(d)
                pruned.append(sid)
            except Exception:
                pass
        # state_paths 配下の永続ストアが存在する場合も保持上限を適用する。
        try:
            from wscan.state_paths import storage_root_dir
            from wscan.storage_ports import RetentionPolicy
            if storage_root_dir().exists():
                self.storage_bundle().enforce_retention(RetentionPolicy.from_mapping(self.retention_policy()))
        except Exception:
            pass
        return pruned

    # ------------------------------------------------------------------
    # Server settings (notifications) — persisted as a FILE under output/ so it
    # survives restarts (output is the mounted volume) and is never listed as a
    # scan (._list_scans only iterates directories).
    # ------------------------------------------------------------------

    def _settings_path(self) -> Path:
        return OUTPUT_BASE / "wscan_settings.json"

    # ------------------------------------------------------------------
    # Management audit log (who did what, from where) — JSONL file under
    # output/. 共有サーバーで start/abort/delete/設定変更 等の操作を追跡する。
    # ------------------------------------------------------------------

    def _audit_path(self) -> Path:
        return OUTPUT_BASE / "management_audit.jsonl"

    def _audit(self, action: str, ip: str = "", detail: str = "") -> None:
        """管理操作を 1 行 JSONL で追記する（失敗しても本処理は止めない）。"""
        try:
            OUTPUT_BASE.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts": datetime.datetime.now().isoformat(timespec="seconds"),
                "ip": ip or "",
                "action": action,
                # 範囲の外（スキャン開始前の受付等）でも呼ばれるので、URL の資格情報はここでも落とす。
                "detail": redact_audit_detail_for_write(action, str(detail), mask_fn=self._masked)[:300],
            }
            with open(self._audit_path(), "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except Exception as exc:
            # 監査はセキュリティ機能なので失敗を黙殺しない（最初の失敗を一度警告）。
            if not self._audit_warned:
                self._audit_warned = True
                print(f"[wscan] 監査ログの書き込みに失敗しています: {exc}")

    def read_audit(self, limit: int = 200) -> list:
        """監査ログの末尾 limit 件を新しい順で返す（読み出し時に再伏字＋許可リスト整形）。"""
        p = self._audit_path()
        if not p.is_file():
            return []
        try:
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return []
        out = []
        for ln in lines[-limit:]:
            ln = ln.strip()
            if not ln:
                continue
            try:
                loaded = json.loads(ln)
            except Exception:
                continue
            if not isinstance(loaded, dict):
                continue
            out.append(sanitize_audit_entry(loaded, mask_fn=self._masked))
        out.reverse()
        return out

    def _acquire_os_lock(self, fd: int) -> None:
        """OS ファイルロックを短い上限時間内で取得する。時間切れは秘密を含まない TimeoutError。"""
        deadline = time.monotonic() + max(0.0, float(self._settings_lock_timeout))
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return
                if msvcrt is not None:  # pragma: no cover - Windows
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    return
                return
            except (BlockingIOError, OSError) as exc:
                # 権限・I/O 等の非競合エラーはそのまま送出する。
                if fcntl is not None and not isinstance(exc, BlockingIOError) and exc.errno not in (11, 35):
                    raise
                if time.monotonic() >= deadline:
                    raise TimeoutError("設定ファイルのロック取得が時間切れになりました。少し待ってからやり直してください。") from None
                time.sleep(0.02)

    @contextmanager
    def _settings_guard(self, *, create: bool = True):
        """設定ファイル書き込み時のプロセス内・プロセス間ロック（起動側の単一 serve 保証が無いため保存部で排他する）。"""
        with self._settings_lock:
            fd = None
            depth = getattr(self._settings_lock_local, "depth", 0)
            target = self._settings_path()
            lock_path = target.with_name(".wscan_settings.lock")
            if depth == 0:
                if create:
                    OUTPUT_BASE.mkdir(parents=True, exist_ok=True)
                flags = os.O_RDWR | os.O_CREAT
                fd = os.open(lock_path, flags, 0o600) if os.name == "posix" else os.open(lock_path, flags)
                try:
                    if os.name == "posix":
                        try:
                            os.chmod(lock_path, 0o600)
                        except OSError:
                            pass
                    self._acquire_os_lock(fd)
                except BaseException:
                    os.close(fd)
                    raise
            self._settings_lock_local.depth = depth + 1
            try:
                yield
            finally:
                self._settings_lock_local.depth = depth
                if fd is not None:
                    try:
                        if fcntl is not None:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        elif msvcrt is not None:  # pragma: no cover - Windows
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    finally:
                        os.close(fd)

    @staticmethod
    def _parse_settings_file(p: Path) -> dict:
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("settings must be a JSON object")
        return data

    def _load_settings(self) -> dict:
        # 読むだけのときは lock ファイルを作らない（os.replace 置換のため完全な旧/新を読める）。
        with self._settings_lock:
            p = self._settings_path()
            if not p.is_file():
                return {}
            try:
                return self._parse_settings_file(p)
            except Exception:
                # 破損ファイルの退避は書き込みなので lock 取得後に再読込し、依然壊れているときだけ退避する。
                try:
                    with self._settings_guard(create=False):
                        if not p.is_file():
                            return {}
                        try:
                            return self._parse_settings_file(p)
                        except Exception:
                            backup = p.with_suffix(".json.corrupt")
                            p.replace(backup)
                            print(f"[wscan] 設定ファイルが壊れていたため {backup.name} へ退避しました。")
                except Exception:
                    pass
                return {}

    def _save_settings(self, data: dict) -> None:
        """設定を atomic に書き出す（一時ファイル→fsync→os.replace）。

        直書きだと書き込み途中のクラッシュでファイルが壊れ、通知設定や
        スケジュールが丸ごと失われる。同一ディレクトリの一時ファイルへ書いて
        fsync 後に置換することで、常に「旧 or 新」のどちらか完全な状態を保つ。
        POSIX 環境では所有者のみ読み書き可能 (0600) なパーミッションを保証する。
        """
        with self._settings_guard(create=True):
            OUTPUT_BASE.mkdir(parents=True, exist_ok=True)
            target = self._settings_path()
            tmp = target.with_suffix(".json.tmp")
            payload = json.dumps(data, ensure_ascii=False, indent=2)
            try:
                if os.name == "posix":
                    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                    fd = os.open(tmp, flags, 0o600)
                    with open(fd, "w", encoding="utf-8") as f:
                        f.write(payload)
                        f.flush()
                        os.fsync(f.fileno())
                    try:
                        os.chmod(tmp, 0o600)
                    except OSError:
                        pass
                else:
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.write(payload)
                        f.flush()
                        os.fsync(f.fileno())

                os.replace(tmp, target)
            except BaseException:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass
                raise
            if os.name == "posix":
                try:
                    os.chmod(target, 0o600)
                except OSError:
                    pass

    def _update_settings(self, mutator):
        """``wscan_settings.json`` をロック内で「読む→変える→書く」まで原子的に実行する。"""
        with self._settings_guard(create=True):
            settings = self._load_settings()
            result = mutator(settings)
            self._save_settings(settings)
            return result

    def _is_oob_env_active(self) -> bool:
        from wscan.oob_email import is_oob_env_set
        return is_oob_env_set()

    def _llm_connection_error(self, config: dict) -> Optional[tuple[str, str, int]]:
        """検査要求の ``llm_connection`` を共有 resolver で事前検証し、不正なら ``(msg, reason_code, status)``。"""
        if config.get("llm_connection") in (None, ""):
            return None
        from wscan.llm_profiles import RequestConnectionError, resolve_request_connection

        mode = "agent" if config.get("agent_mode") else ("hybrid" if config.get("hybrid_mode") else "scan")
        yaml_cfg = self.llm_yaml_cfg if self.llm_yaml_cfg is not None else self.llm_cfg
        saved_raw = self._load_settings().get("llm")
        corrupt = self._settings_path().with_suffix(".json.corrupt").exists()
        try:
            resolve_request_connection(
                config, yaml_cfg=yaml_cfg, default_scan_cfg=self.default_scan_cfg,
                saved_raw=saved_raw, corrupt_backup=corrupt, mode=mode, scan_request=True,
            )
        except RequestConnectionError as exc:
            return exc.message, exc.reason_code, exc.status
        return None

    def _validate_scan_llm_connection(self, config: dict):
        """検査要求の ``llm_connection`` を共有 resolver で事前検証する。"""
        err = self._llm_connection_error(config)
        if err is None:
            return None
        msg, reason_code, status = err
        return JSONResponse({"error": msg, "reason_code": reason_code}, status_code=status)

    def _llm_probe_context(self, body: dict) -> dict:
        """接続テスト/モデル取得の判定コンテキスト（``resolve_request_connection`` の薄いアダプタ）。"""
        from wscan.llm_profiles import resolve_request_connection

        yaml_cfg = self.llm_yaml_cfg if self.llm_yaml_cfg is not None else self.llm_cfg
        saved_raw = self._load_settings().get("llm") if self._settings_path().exists() else None
        corrupt = self._settings_path().with_suffix(".json.corrupt").exists()
        return resolve_request_connection(
            body, yaml_cfg=yaml_cfg, default_scan_cfg=self.default_scan_cfg,
            saved_raw=saved_raw, corrupt_backup=corrupt, mode="probe",
        ).to_probe_dict()

    @staticmethod
    def _llm_probe_key(ctx: dict) -> Optional[str]:
        """保存でない接続の probe に付けるキー。``llm_connection`` で選んだ接続は自身のキーだけ。"""
        from wscan import llm_endpoint

        if ctx.get("selected_key") is not None:
            return ctx["selected_key"] or None
        return llm_endpoint.resolve_api_key(ctx["provider"]) if ctx["key_bound"] else None

    @asynccontextmanager
    async def _llm_probe_client(self, ctx: dict, canon: str):
        """接続テスト/モデル取得の 1 回分を送信境界へ bind する（保存接続は秘密スコープで包む）。"""
        from wscan import llm_endpoint, llm_gate

        saved_conn = ctx.get("saved_connection")
        store = ctx.get("secret_store")
        op = "GET /api/tags" if canon == "ollama" else ("GET /v1/models" if canon == "claude" else "GET /models")
        if saved_conn is not None and store is not None:
            spec = llm_gate.spec_for_saved(saved_conn, store)
            to = min(8.0, float(spec.timeout)) if spec.timeout is not None else 8.0
            with store, llm_gate.bind_spec(spec, purpose="settings_probe", policy=ctx["policy"], operation=op):
                async with llm_gate.async_client(timeout=to, verify=spec.tls_verify) as client:
                    yield client, spec
            return
        api_key = self._llm_probe_key(ctx)
        spec = llm_gate.spec_for(
            canon, openai_base_url=ctx["base_url"], ollama_url=ctx["ollama_url"], api_key=api_key)
        with llm_gate.bind_spec(spec, purpose="settings_probe", policy=ctx["policy"], operation=op):
            async with llm_gate.async_client(timeout=8.0) as client:
                yield client, spec

    def _effective_oob_config(self):
        from wscan.oob_email import resolve_oob_config
        return resolve_oob_config(settings_path=self._settings_path())

    def stored_server(self) -> dict:
        """保存ファイルの ``server``（未検査の値。NVD キーを含むので応答には入れない）。"""
        from wscan.server_settings import RESTRICTIONS

        raw = self._load_settings().get("server", {})
        # object でなければ、どの制限が失われたか分からないので全部を読めない値にする。
        return raw if isinstance(raw, dict) else dict.fromkeys(RESTRICTIONS)

    def saved_server(self) -> dict:
        """保存値のうち使える値。"""
        from wscan.server_settings import load

        return load(self.stored_server())

    def saved_settings_error(self) -> str:
        """保存した制限を読めず、新しい検査を始められないときの理由。"""
        from wscan.server_settings import block_reason

        return block_reason(self.stored_server())

    def apply_server_settings(self) -> None:
        """環境変数・設定ファイル・保存値を解決して、すぐ効く項目を差し替える。"""
        from wscan.server_settings import values

        current = values(self.server_configured, os.environ, self.saved_server())
        self.allowed_target_hosts = current["allowed_target_hosts"]
        self.denied_target_hosts = current["denied_target_hosts"]
        self.allowed_ws_origins = [str(v).strip() for v in current["allowed_ws_origins"]]
        self.trust_proxy = current["trust_proxy"]
        self.scan_max_seconds = current["scan_timeout_minutes"] * 60
        self.assessment_memory_config = {**self.assessment_memory_config,
                                         "share_generalized": current["assessment_memory"]}

    def saved_mail(self) -> dict:
        """画面で保存した MFA メール（パスワードを含む。応答には入れない）。"""
        saved = self._load_settings().get("mfa_email")
        return saved if isinstance(saved, dict) else {}

    def _saved_oob_dict(self) -> dict:
        return self._load_settings().get("oob") or {}

    def _notify_settings(self) -> dict:
        n = (self._load_settings().get("notifications") or {})
        saved_url = str(n.get("webhook_url", "") or "")
        config_url = str(self.notify_defaults.get("webhook_url", "") or "")
        return {
            "webhook_url": saved_url or config_url,
            "webhook_from_config": bool(config_url and not saved_url),
            "min_severity": str(
                n.get("min_severity") or self.notify_defaults.get("min_severity") or "high"
            ),
            "notify_complete": bool(n.get("notify_complete", True)),
            "enabled": bool(n.get("enabled", True)),
        }

    @staticmethod
    def _mask_secret(s: str) -> str:
        """秘密値は長さも中身も返さず、設定の有無だけを固定の伏字で示す。"""
        return "••••••••" if s else ""

    @classmethod
    def _mask_webhook_url(cls, url: str) -> str:
        """Webhook URL は scheme と host だけ示す（userinfo・path・query はトークンになり得る）。"""
        parts = split_config_url(url or "")
        if not parts or "://" not in parts[0] or not parts[1]:
            return cls._mask_secret(url)
        return f"{parts[0]}{parts[1]}/…"

    async def send_scan_complete_notification(self) -> None:
        """ポータルで設定された Webhook へ終端状態通知を送る（serve モード）。"""
        cfg = self._notify_settings()
        if not (cfg["enabled"] and cfg["webhook_url"]):
            return
        try:
            from wscan.notification import NotificationManager
            mgr = NotificationManager(
                webhook_url=cfg["webhook_url"],
                min_severity=cfg["min_severity"],
                notify_complete=cfg["notify_complete"],
            )
            # 完了サマリーは confirmed(verified) のみを脆弱性として数える。
            from wscan.scanners.base import finding_dict_confirmed
            confirmed = [f for f in self.api_findings if finding_dict_confirmed(f)]
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
            for f in confirmed:
                sv = (f.get("severity") or "").lower()
                if sv in sev:
                    sev[sv] += 1
            summary = {
                "total": len(confirmed),
                **sev,
                "hypothesis": len(self.api_findings) - len(confirmed),
            }
            await mgr.notify_scan_complete(
                summary,
                target_url=self.api_target,
                report_path=self.api_report_path or "",
                status=self.api_scan_status,
                status_reason=self._scan_status_reason or "; ".join(
                    str(reason) for reason in (
                        self._scan_complete_data.get("completion_reasons")
                        or self._scan_complete_data.get("coverage_gaps") or []
                    )
                ) or ("Coverage did not complete" if self.api_scan_status == "incomplete" else ""),
            )
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Scheduled (recurring) scans
    # ------------------------------------------------------------------

    def has_operator(self) -> bool:
        """操作者の判断を待てるか。認証済みの操作画面が接続していて、定期実行でない。"""
        return not self.unattended_scan and bool(self.clients)

    def request_scan(self, config: dict) -> bool:
        """スキャンを serve ループへ投入する。実行中/投入済みなら False。

        ダッシュボード/API の開始処理と同じ状態セットを行うため、スケジューラ
        からも一貫した形でスキャンを起動できる。
        """
        if self.scan_in_progress or self.scan_request_event.is_set() or self.saved_settings_error():
            return False  # 定期実行は next_run を進めないので、直せば次の tick で始まる
        self.scan_request_data = _without_derived_keys(config)
        self.reserve_scan_id(self.scan_request_data)
        self._begin_scan_snapshot()
        self.api_scan_status = "scanning"
        self.api_findings = []
        self.api_report_path = None
        self.api_target = redact_event_data((config or {}).get("url", "") or "")
        self.api_phase = ""
        self.api_progress = {"current": 0, "total": 0, "percent": 0}
        self.scan_request_event.set()
        return True

    def list_schedules(self) -> list:
        return list(self._load_settings().get("schedules") or [])

    def _write_schedules(self, schedules: list) -> None:
        self._update_settings(lambda settings: settings.__setitem__("schedules", schedules))

    def add_schedule(self, url: str, checks: list, depth: int, interval_hours: float) -> dict:
        now = time.time()
        sched = {
            "id": str(int(now * 1000)),  # ミリ秒で一意化
            "url": url,
            "checks": checks or [],
            "depth": int(depth or 2),
            "interval_hours": float(interval_hours or 24),
            "enabled": True,
            "created_at": now,
            "last_run": 0,
            "next_run": now,  # 次のスケジューラ tick で実行
        }
        with self._settings_guard():
            schedules = self.list_schedules()
            schedules.append(sched)
            self._write_schedules(schedules)
        return sched

    def delete_schedule(self, sched_id: str) -> bool:
        if not any(str(s.get("id")) == str(sched_id) for s in self.list_schedules()):
            return False
        with self._settings_guard():
            schedules = self.list_schedules()
            kept = [s for s in schedules if str(s.get("id")) != str(sched_id)]
            if len(kept) == len(schedules):
                return False
            self._write_schedules(kept)
            return True

    def toggle_schedule(self, sched_id: str) -> Optional[dict]:
        if not any(str(s.get("id")) == str(sched_id) for s in self.list_schedules()):
            return None
        with self._settings_guard():
            schedules = self.list_schedules()
            found = None
            for s in schedules:
                if str(s.get("id")) == str(sched_id):
                    s["enabled"] = not s.get("enabled", True)
                    found = s
                    break
            if found is None:
                return None
            self._write_schedules(schedules)
            return found

    def trigger_due_schedules(self) -> Optional[str]:
        """期限到来のスケジュールが1件あればスキャンを起動し、その id を返す。

        serve は同時1スキャンのため、起動するのは1件のみ（残りは次 tick）。
        起動できなければ（実行中/期限未到来）None。
        """
        # 保存した制限を読めない間は、読める要素だけのスコープ判定で next_run を進めない。
        if self.scan_in_progress or self.scan_request_event.is_set() or self.saved_settings_error():
            return None
        # 期限到来の予約が無いときは lock を取らずに終える（読取専用ディレクトリや空状態でもファイルを作らない）。
        if not due_schedule_ids(self.list_schedules(), time.time()):
            return None
        with self._settings_guard():
            schedules = self.list_schedules()
            now = time.time()
            due = due_schedule_ids(schedules, now)
            if not due:
                return None
            target_id = due[0]
            for s in schedules:
                if str(s.get("id")) == target_id:
                    cfg = {
                        "url": s.get("url", ""),
                        "depth": int(s.get("depth", 2)),
                    }
                    # checks 未保存/空は「既定」（portal 表示と一致）。キーごと省き、
                    # serve の「明示 0 件」拒否ゲートに掛けない。
                    if s.get("checks"):
                        cfg["checks"] = s["checks"]
                    # スコープ外になった対象は起動せず、次回まで送る（無限ループ防止に
                    # next_run は前進させる）。
                    if self._config_scope_error(cfg):
                        s["last_run"] = now
                        s["next_run"] = now + float(s.get("interval_hours", 24) or 24) * 3600
                        self._write_schedules(schedules)
                        return None
                    if not self.request_scan(cfg):
                        return None
                    self.unattended_scan = True
                    s["last_run"] = now
                    s["next_run"] = now + float(s.get("interval_hours", 24) or 24) * 3600
                    self._write_schedules(schedules)
                    return target_id
            return None

    # ------------------------------------------------------------------
    # Login page
    # ------------------------------------------------------------------

    def _login_html(self, error: bool = False, locked: bool = False) -> str:
        """Render the standalone token-login page."""
        if locked:
            err_block = (
                '<p class="err">試行回数が多すぎます。しばらく待ってから'
                'もう一度お試しください。</p>'
            )
        elif error:
            err_block = (
                '<p class="err">トークンが正しくありません。もう一度入力してください。</p>'
            )
        else:
            err_block = ""
        return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<!-- proxy が no-referrer を付けてもログインの POST が同一オリジンと分かるようにする。 -->
<meta name="referrer" content="same-origin">
<title>Vulix — ログイン</title>
<link rel="icon" type="image/png" href="/ui/favicon.png">
<link rel="apple-touch-icon" href="/ui/apple-touch-icon.png">
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; display: flex; align-items: center;
    justify-content: center; font-family: "Segoe UI", "Hiragino Sans", system-ui, sans-serif;
    background: radial-gradient(circle at 30% 20%, #1b2a4a 0%, #0b1220 60%, #070b14 100%);
    color: #e6edf6;
  }}
  .card {{
    width: min(380px, 92vw); padding: 36px 32px; border-radius: 16px;
    background: rgba(20, 30, 50, 0.85); border: 1px solid rgba(120, 160, 220, 0.25);
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45); backdrop-filter: blur(6px);
  }}
  .brand {{ display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }}
  .brand .dot {{ width: 12px; height: 12px; border-radius: 50%;
    background: #4fd1c5; box-shadow: 0 0 12px #4fd1c5; }}
  h1 {{ font-size: 1.4rem; margin: 0; letter-spacing: 0.5px; }}
  p.sub {{ margin: 4px 0 24px; color: #93a4bd; font-size: 0.86rem; }}
  label {{ display: block; font-size: 0.8rem; color: #b9c6da; margin-bottom: 8px; }}
  input[type=password] {{
    width: 100%; padding: 12px 14px; border-radius: 10px; font-size: 1rem;
    border: 1px solid rgba(120, 160, 220, 0.3); background: #0d1626; color: #e6edf6;
    outline: none; transition: border-color 0.15s, box-shadow 0.15s;
  }}
  input[type=password]:focus {{ border-color: #4fd1c5; box-shadow: 0 0 0 3px rgba(79, 209, 197, 0.2); }}
  button {{
    margin-top: 20px; width: 100%; padding: 12px; border: 0; border-radius: 10px;
    font-size: 1rem; font-weight: 600; cursor: pointer; color: #052018;
    background: linear-gradient(135deg, #4fd1c5, #3aa6e0);
  }}
  button:hover {{ filter: brightness(1.08); }}
  .err {{ color: #ff9b9b; font-size: 0.84rem; margin: 14px 0 0; }}
  .foot {{ margin-top: 22px; font-size: 0.72rem; color: #6f7f97; text-align: center; }}
</style>
</head>
<body>
  <form class="card" method="post" action="/login">
    <div class="brand"><img src="/ui/vulix-logo-mark.png" alt="Vulix" style="width:28px;height:28px;object-fit:contain;border-radius:6px;flex-shrink:0"><h1>Vulix</h1></div>
    <p class="sub">Web Security Scanner — イントラネット版</p>
    <label for="token">アクセストークン</label>
    <input id="token" name="token" type="password" autofocus autocomplete="current-password"
           placeholder="共有トークンを入力">
    {err_block}
    <button type="submit">ログイン</button>
    <div class="foot">権限のある担当者のみ利用してください。</div>
  </form>
</body>
</html>"""

    # ------------------------------------------------------------------
    # Client message handler (called from WebSocket coroutine)
    # ------------------------------------------------------------------

    def _handle_client_message(self, raw: str, client_ip: str = "ws") -> Optional[str]:
        """Parse and dispatch a JSON message sent from the browser."""
        try:
            msg = json.loads(raw)
        except Exception:
            return

        action = msg.get("action", "")

        if action == "intervention":
            # e.g. {"action": "intervention", "command": "pause"}
            cmd = msg.get("command", "")
            if cmd:
                if str(cmd).lower().strip() in ("abort", "q"):
                    if not self.abort_is_accepted():
                        return ABORT_IDLE_MESSAGE
                    self.request_abort()
                elif refused := self._typed_command_required(str(cmd).lower().strip()):
                    return refused
                else:
                    self.command_queue.put_nowait(cmd)

        elif action == "plan_confirm":
            from wscan import phase_gate
            if phase_gate.authority(self.phase_owner):
                return (
                    "この実行は型付きの実行操作契約が必要です。"
                    "旧画面の plan_confirm メッセージは拒否されました。"
                )
            # e.g. {"action": "plan_confirm", "edits": { url: {field: {risk, checks}} }}
            self.confirmed_plan_edits = msg.get("edits", {})
            # 解決済み＝再接続時にプランモーダルを再表示しない。
            self._clear_pending_interactive("plan_review")
            self.plan_confirm_event.set()

        elif action == "manual_payload":
            # U-3: {"action": "manual_payload", "url": ..., "field": ..., "payload": ..., "check_type": ...}
            if refused := self._typed_command_required(action):
                return refused
            self.manual_payload_queue.put_nowait(msg)

        elif action == "manual_crawl_input":
            # 遠隔ブラウザ操作: {"action":"manual_crawl_input","event":{type,nx,ny,...}}
            # 入力の検証・正規化はセッション側（coerce_input_event）に委譲する。
            session = self.manual_crawl_session
            if session is not None and getattr(session, "streaming", False):
                from wscan.manual_crawl import coerce_input_event
                ev = msg.get("event") or {}
                # refresh は画面の自動要求なので、無操作の時間は延ばさない。
                if (coerce_input_event(ev) or {}).get("type") not in (None, "refresh"):
                    self._manual_crawl_watchdog.on_activity(session)
                try:
                    asyncio.get_running_loop().create_task(session.input_event(ev))
                except RuntimeError:
                    pass

        elif action == "start_scan":
            # Serve mode: dashboard submits full scan config. Ignore the request
            # if a scan is already running so it is not silently dropped when the
            # persistent loop next clears the event.
            cfg = msg.get("config", {}) or {}
            from wscan import phase_api, phase_contract as pc
            intent = phase_api.typed_start(msg)
            if intent is not None:
                try:
                    phase_api.decode(raw, phase_api.MAX_START_BYTES)
                    invalid = isinstance(intent, pc.Rejection)
                except (ValueError, RecursionError):
                    invalid = True
                if invalid:
                    body, status = phase_api.start_refusal(intent)
                    asyncio.get_running_loop().create_task(self.emit("scan_rejected", {
                        "message": "開始要求の形式が不正です。", **body, "status_code": status}))
                    return
            wants_execution = phase_api.requests_execution(msg, cfg)
            client_nonce = cfg.get("_client_nonce")

            def rejection_data(message: str, reason_code: str = "") -> dict:
                # nonce だけを echo し、ブラウザが自分の拒否を識別できるようにする。
                # config の認証情報などは拒否イベントへ載せない。
                data = {"message": message}
                if reason_code and reason_code.replace("_", "").isalnum():
                    data["reason_code"] = reason_code
                if isinstance(client_nonce, str):
                    data["_client_nonce"] = client_nonce
                return data

            if not wants_execution and (self.scan_in_progress or self.scan_request_event.is_set()):
                # Notify the client without disturbing the in-progress scan's status.
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit(
                            "scan_rejected",
                            rejection_data(
                                "スキャンが既に実行中です。完了後に再試行してください。",
                                "scan_already_running",
                            ),
                        )
                    )
                except RuntimeError:
                    pass
                return
            # HTTP API と同様に対象スコープを検査（WS 経由でのスコープ回避を防ぐ）。
            resolved, url_err = self._resolve_config_urls(cfg)
            if url_err:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(url_err, "redacted_url"))
                    )
                except RuntimeError:
                    pass
                return
            blocked = self.saved_settings_error()
            scope_err = blocked or self._config_scope_error(resolved)
            if scope_err:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(
                            scope_err, "saved_settings_unreadable" if blocked else "scope_rejected"))
                    )
                except RuntimeError:
                    pass
                return
            policy_err = self._llm_policy_error(resolved)
            if policy_err:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(policy_err, "llm_policy_locked"))
                    )
                except RuntimeError:
                    pass
                return
            try:
                self.request_paths(resolved)
            except RequestPathError as exc:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(str(exc), "path_rejected"))
                    )
                except RuntimeError:
                    pass
                return
            if resume_err := self.resume_error(resolved, intent):
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(
                            resume_err[1], scan_resume.rejection_code(resume_err[1]))))
                except RuntimeError:
                    pass
                return
            if budget_err := self.budget_error(resolved):
                asyncio.get_running_loop().create_task(
                    self.emit("scan_rejected", rejection_data(budget_err, "invalid_llm_budget")))
                return
            if tv_err := self.test_values_error(resolved):
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(tv_err, "invalid_test_values")))
                except RuntimeError:
                    pass
                return
            profile_denial = self._execution_profile_denial(resolved)
            if profile_denial is not None:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit(
                            "scan_rejected",
                            rejection_data(
                                profile_denial.message,
                                profile_denial.reason_code,
                            ),
                        )
                    )
                except RuntimeError:
                    pass
                return
            conn_err = self._llm_connection_error(resolved)
            if conn_err is not None:
                try:
                    asyncio.get_running_loop().create_task(
                        self.emit("scan_rejected", rejection_data(conn_err[0], conn_err[1]))
                    )
                except RuntimeError:
                    pass
                return
            warnings = self.scan_warnings(resolved) + self.withheld_secrets(resolved)
            if wants_execution:
                if phase_api.start_enabled():
                    payload, status = self.typed_scan_start(
                        intent, cfg, resolved, msg.get("read_approval"), client_ip)
                    message = "実行操作の開始を受け付けられませんでした。"
                else:
                    payload, status = phase_api.public_start_denial()
                    message = "実行操作はまだ利用できません。"
                asyncio.get_running_loop().create_task(self.emit(
                    "scan_start_accepted" if status == 200 else "scan_rejected",
                    {**rejection_data("" if status == 200 else message),
                     **payload, "status_code": status}))
                return
            if warnings:
                try:
                    asyncio.get_running_loop().create_task(self.emit(
                        "scan_warnings", {**rejection_data("確認の無い危険な設定で開始します。"),
                                          "warnings": warnings}))
                except RuntimeError:
                    pass
            self.scan_request_data = _without_derived_keys(cfg)
            self.reserve_scan_id(resolved)
            self._begin_scan_snapshot()
            self.api_scan_status = "scanning"
            self.api_findings = []
            self.api_report_path = None
            self.api_target = redact_event_data(cfg.get("url", "") or "")
            self.api_phase = ""
            self.api_progress = {"current": 0, "total": 0, "percent": 0}
            self._audit("scan_start", client_ip, cfg.get("url", ""))
            self.scan_request_event.set()

        elif action == "crawl_review":
            from wscan import phase_gate
            if phase_gate.authority(self.phase_owner):
                return (
                    "この実行は型付きの実行操作契約が必要です。"
                    "旧画面の crawl_review メッセージは拒否されました。"
                )
            # User reviewed crawl results. command: continue|recrawl|cancel
            # Optional extra_urls (list[str]) and manual_crawl_file (str) are
            # consumed by the engine on resume.
            rejections: list[str] = []
            extra_raw = msg.get("extra_urls")
            extra_err = _url_list_error("extra_urls", extra_raw)
            extra_urls: list = []
            if extra_err:
                rejections.append(extra_err)
            else:
                for u in _url_list_values(extra_raw):
                    if u.lower().startswith(("http://", "https://")):
                        extra_urls.append(u)
                    else:
                        msg_local = f"extra_urls: {_LOCAL_URL_MESSAGE}"
                        if msg_local not in rejections:
                            rejections.append(msg_local)

            flows: list = []
            raw_flows = msg.get("flows")
            if raw_flows is not None and not isinstance(raw_flows, (list, tuple)):
                rejections.append("flows は配列で指定してください。")
            else:
                for f in (raw_flows or []):
                    flow_err = _flow_validation_error([f])
                    if flow_err:
                        if flow_err not in rejections:
                            rejections.append(flow_err)
                        continue
                    if any(is_local_resource_url(u) for u in self._flow_nav_urls([f])):
                        msg_local = f"flows: {_LOCAL_URL_MESSAGE}"
                        if msg_local not in rejections:
                            rejections.append(msg_local)
                        continue
                    flows.append(f)

            try:
                manual_file = self.request_path("manual_crawl_file", msg.get("manual_crawl_file"))
            except RequestPathError as exc:
                manual_file = ""
                rejections.append(str(exc))
            # レビュー時に追加される URL / フローもスコープ検査し、範囲外は除外する
            # （スキャン本体と同じ allow/deny を後段の navigate にも効かせる）。
            kept_extra = []
            for u in extra_urls:
                scope_err = self._target_error(str(u))
                if scope_err:
                    if scope_err not in rejections:
                        rejections.append(scope_err)
                else:
                    kept_extra.append(u)
            extra_urls = kept_extra
            kept_flows = []
            for f in flows:
                flow_scope_err = None
                for u in self._flow_nav_urls([f]):
                    flow_scope_err = self._target_error(u)
                    if flow_scope_err:
                        break
                if flow_scope_err:
                    if flow_scope_err not in rejections:
                        rejections.append(flow_scope_err)
                else:
                    kept_flows.append(f)
            flows = kept_flows
            rejection = "\n".join(rejections) if rejections else None
            self.crawl_review_action = {
                "command": msg.get("command", "continue"),
                "extra_urls": extra_urls,
                "manual_crawl_file": manual_file,
                # Manual attack scenarios built in the dashboard scenario editor.
                "flows": flows,
            }
            # 解決済み＝再接続時に巡回レビューを再表示しない。
            self._clear_pending_interactive("crawl_review")
            self.crawl_review_event.set()
            return rejection

    # ------------------------------------------------------------------
    # Pending interactive (operator-awaited modal) state
    # ------------------------------------------------------------------

    def _mark_pending_interactive(self, event_type: str, data: Any = None) -> None:
        """未解決の一過性モーダルを1件だけ記録（再接続時にこれだけ再送する）。"""
        self.pending_interactive = {
            "type": event_type,
            "timestamp": time.time(),
            "data": self._masked(data or {}),
        }

    def _clear_pending_interactive(self, *types: str) -> None:
        """未解決モーダルを解消。types 指定時はその型に一致する場合のみ消す。"""
        if self.pending_interactive is None:
            return
        if types and self.pending_interactive.get("type") not in types:
            return
        self.pending_interactive = None

    def reserve_scan_id(self, config: dict) -> None:
        """受け付けた検査の ID を決める。ID は出力ディレクトリ名と同じで、ここだけで決める。

        検査の途中で ID が変わると、画面は以後のイベントを別の検査のものとして捨てる。
        Agent は出力先の指定を使わないので、指定があっても新しい名前にする。
        """
        config = config or {}
        agent = bool(config.get("agent_mode"))
        name = folder = ""
        if not agent and config.get("output_dir"):
            try:
                out = Path(self.request_path("output_dir", config["output_dir"])).resolve()
                # 保存済みの検査として引けるのは OUTPUT_BASE の直下だけ。
                if out.parent == OUTPUT_BASE.resolve():
                    folder, name = out.name, screen_scan_id(out.name)
                    if name in self._id_dirs:  # 別のフォルダの ID に使った名前
                        name = ""
            except (RequestPathError, OSError):
                pass  # 受け付けない指定は下で作る名前（要求そのものは受付側が拒否する）
        if not name:
            stem = ("agent_" if agent else "") + datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            name, number = stem, 1
            while name in self._reserved_ids or name == self.api_scan_id or (OUTPUT_BASE / name).exists():
                number += 1
                name = f"{stem}_{number}"
            if folder:  # 名前を ID にできないフォルダ。作った ID からこのフォルダを引く。
                self._id_dirs[name] = folder
        self._reserved_ids.add(name)
        self.reserved_scan_id = self.api_scan_id = name

    def reserved_output_dir(self) -> Optional[str]:
        """受け付けた検査の出力先。受付を通らない起動では None（engine の既定）。"""
        return str(OUTPUT_BASE / self.reserved_scan_id) if self.reserved_scan_id else None

    def _execution_principal(self) -> str:
        """既存認証に通った要求・接続だけから作る。資格情報自体は保存しない。"""
        from wscan.workspace_model import principal_digest
        return principal_digest(self.auth_token) if self.auth_token else "local-operator"

    async def execution_command(self, scan_id: str, body: dict, principal: str, client_ip: str):
        from wscan import phase_api
        directory = self._scan_dir(scan_id)
        if directory is None or not await asyncio.to_thread(directory.is_dir):
            return phase_api.error("scan_not_found", 404)
        owner = getattr(self, "phase_owner", None)
        if (scan_id != getattr(self, "_phase_scan_id", "")
                or scan_id != (self.api_scan_id or self.current_scan_id)):
            owner = None
        if owner is None:
            return await asyncio.to_thread(phase_api.execute_stored, directory, scan_id, body)
        payload, status = await asyncio.to_thread(phase_api.execute, owner, scan_id, body, principal)
        if status == 200:  # 200 なら kind は検証済み。ID は receipt の値を使う
            self._audit("execution_command", client_ip,
                        f"{scan_id} {body['kind']} {payload['receipt']['command_id']}")
        return payload, status

    async def _execution_ws_message(self, ws, raw: str, principal: str, client_ip: str) -> bool:
        from wscan import phase_api
        try:
            envelope = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        if not isinstance(envelope, dict) or envelope.get("action") != "execution_command":
            return False
        try:
            envelope = phase_api.decode(raw)
            if (set(envelope) != {"action", "scan_id", "command"}
                    or not isinstance(envelope["scan_id"], str)):
                raise ValueError("invalid envelope")
            payload, status = await self.execution_command(
                envelope["scan_id"], envelope["command"], principal, client_ip)
        except (ValueError, RecursionError):
            payload, status = phase_api.error("invalid_command", 400)
        self._enqueue_ws(ws, json.dumps({"type": "execution_receipt", "data": payload,
                                        "status_code": status}))
        return True

    phase_owner = None
    _phase_disconnect_event: Optional[asyncio.Event] = None
    _disconnect_grace_seconds: float = 10.0
    _disconnect_grace_task: Optional[asyncio.Task] = None

    def cancel_disconnect_grace(self) -> None:
        """切断猶予タイマを取り消す（再接続・確認終了・検査終了・サーバ停止で必ず呼ぶ）。"""
        task = getattr(self, "_disconnect_grace_task", None)
        self._disconnect_grace_task = None
        self._disconnect_grace_confirmation_id = None
        if task is not None and not task.done():
            task.cancel()

    def notify_operator_connected(self) -> None:
        """操作者の再接続で切断猶予タイマを取り消す。"""
        self.cancel_disconnect_grace()

    def notify_operator_disconnected(self) -> None:
        """操作者接続 0 時に猶予（最大 10 秒・確認残 TTL 上限）後に保留中確認を失効させる。"""
        from wscan import phase_contract as pc, phase_gate
        owner = getattr(self, "phase_owner", None)
        if not phase_gate.authority(owner):
            return
        pending = owner.execution_state.pending_confirmation
        if pending is None or pending.decision != pc.ConfirmationDecision.PENDING:
            return
        rem = max(0.0, pending.expires_at_utc - time.time())
        if pending.monotonic_deadline is not None:
            rem = min(rem, max(0.0, pending.monotonic_deadline - time.monotonic()))
        grace = min(max(0.0, float(getattr(self, "_disconnect_grace_seconds", 10.0))), rem)

        def _expire_now(expected_cid: str) -> None:
            cur_owner = getattr(self, "phase_owner", None)
            if not phase_gate.authority(cur_owner):
                return
            cur_pending = cur_owner.execution_state.pending_confirmation
            if (cur_pending is not None
                    and cur_pending.confirmation_id == expected_cid
                    and cur_pending.decision == pc.ConfirmationDecision.PENDING):
                ev = getattr(self, "_phase_disconnect_event", None)
                if ev is not None:
                    ev.set()
                cur_owner.expire_pending_confirmation(reason_code="approval_expired", disconnected=True)

        if grace <= 0.0:
            self.cancel_disconnect_grace()
            _expire_now(pending.confirmation_id)
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            _expire_now(pending.confirmation_id)
            return
        existing = getattr(self, "_disconnect_grace_task", None)
        if existing is not None and not existing.done():
            if getattr(self, "_disconnect_grace_confirmation_id", None) == pending.confirmation_id:
                return
            self.cancel_disconnect_grace()
        cid = pending.confirmation_id
        self._disconnect_grace_confirmation_id = cid

        async def _grace_wait() -> None:
            try:
                await asyncio.sleep(grace)
                if self.clients:
                    return
                _expire_now(cid)
            except asyncio.CancelledError:
                return
            finally:
                if getattr(self, "_disconnect_grace_task", None) is asyncio.current_task():
                    self._disconnect_grace_task = None

        self._disconnect_grace_task = loop.create_task(_grace_wait())

    def _phase_operator_view(self, scan_id: str, directory: Path) -> Optional[dict]:
        """権限付きの検査の読取り投影。開始の入口が閉じている間と、他の検査では None。"""
        from wscan import phase_api, phase_runtime
        if not phase_api.start_enabled():
            return None
        owner = getattr(self, "phase_owner", None)
        try:
            if (owner is not None and not owner.recording_only
                    and scan_id == getattr(self, "_phase_scan_id", "") == owner.identity.scan_id):
                pages = (len(self._scan_crawl_review_pages) or None
                         if scan_id == (self.api_scan_id or self.current_scan_id) else None)
                return phase_api.operator_view(owner.execution_state, owner, pages)
            state = phase_api.stored_state(directory)
            return phase_api.operator_view(state) if state else None
        except (OSError, ValueError, TypeError, RecursionError, phase_runtime.PhaseRuntimeError):
            return None

    def bind_phase_owner(self, owner, *, unavailable_reason: Optional[str] = None) -> None:
        """Bind a canonical PhaseRunOwner for read-only committed state projection."""
        self.cancel_disconnect_grace()
        self.phase_owner = owner
        self._phase_unavailable_reason = unavailable_reason
        self._phase_scan_id = self.api_scan_id or self.current_scan_id

    def phase_execution_projection(self) -> Optional[dict]:
        """Return a sanitized read-only projection of committed phase execution state."""
        owner = getattr(self, "phase_owner", None)
        from wscan.phase_runtime import unavailable_phase_projection
        if (getattr(self, "_phase_scan_id", "")
                != (self.api_scan_id or self.current_scan_id)):
            return unavailable_phase_projection("phase_recording_not_started")
        reason = getattr(self, "_phase_unavailable_reason", None)
        if reason:
            return unavailable_phase_projection(reason)
        if owner is None or not callable(getattr(owner, "read_only_projection", None)):
            return unavailable_phase_projection("phase_recording_not_started")
        return owner.read_only_projection()

    def bind_scan_dir(self, name: str) -> None:
        """engine が開いた出力ディレクトリを記録する。受付で決めた ID は変えない。"""
        unbound_phase = (not (self.api_scan_id or self.current_scan_id)
                         and getattr(self, "_phase_scan_id", "") == ""
                         and bool(getattr(self, "_phase_unavailable_reason", None)))
        if name and name == self._id_dirs.get(self.reserved_scan_id):
            name = self.reserved_scan_id
        self.current_scan_id = name
        self.api_scan_id = self.reserved_scan_id or name
        if unbound_phase:
            self._phase_scan_id = self.api_scan_id


    def _dir_name(self, scan_id: str) -> str:
        """ID が指すフォルダ名（ふつうは ID のまま）。"""
        return self._id_dirs.get(scan_id, scan_id)

    def request_abort(self) -> None:
        """Latch an abort for this scan and enqueue it for legacy consumers."""
        self.scan_abort_event.set()
        self.command_queue.put_nowait("abort")
        from wscan import phase_gate
        if phase_gate.authority(self.phase_owner):
            self.phase_owner.cancel_for_abort(self._execution_principal())

    def _typed_command_required(self, command: str) -> Optional[str]:
        """権限付きの検査では、旧画面の操作を controller へ流さない。"""
        from wscan import phase_gate
        owner = self.phase_owner
        if not phase_gate.authority(owner):
            return None
        controller = getattr(owner, "_controller", None)
        # プログラム側の一時停止（LLM の候補切れ等）を解除する型付きの操作は無いので通す。
        if command in ("pause", "p", "resume") and controller is not None and controller.system_paused():
            return None
        return "typed_command_required: この実行では中止以外の旧画面の操作は使えません。"

    def abort_is_accepted(self) -> bool:
        """Whether a scan is active or accepted and waiting to start."""
        return self.scan_in_progress or self.scan_request_event.is_set()

    def _begin_scan_snapshot(self) -> None:
        """Start a new live-state generation without changing the public scan ID."""
        self.cancel_disconnect_grace()
        self.phase_owner = None
        self._phase_unavailable_reason = None
        self._phase_scan_id = ""
        self.unattended_scan = False
        # 前回 run の未処理コマンドを新しいスキャンへ持ち越さない。
        while True:
            try:
                command = self.command_queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            self.discarded_scan_commands.append({
                "run_id": self._scan_run_id,
                "command": str(command)[:64],
                "reason": "new_scan_started",
                "timestamp": time.time(),
            })
        self.scan_abort_event.clear()
        # 各 scan lifecycle の終了値は最初の確定後に固定する。新しい snapshot の開始だけが
        # 次の lifecycle への移行を許可する。
        self._final_scan_status = None
        self._terminal_status_event_emitted = False
        self._scan_complete_event_emitted = False
        self._terminal_status_conflicts = []
        self._api_scan_status = "scanning"
        self._clear_pending_interactive()
        # 前スキャンのプラン確認状態を持ち越さない（古い編集の誤適用・即時通過の防止）。
        self.confirmed_plan_edits = {}
        self.plan_confirm_event.clear()
        self._scan_run_id = uuid.uuid4().hex
        self._scan_sequence = 0
        self._scan_page_count = 0
        self._scan_check_counts = {}
        self._scan_url_order = []
        self._scan_url_statuses = {}
        self._scan_config = {}
        self._scan_started_config = {}
        self._scan_complete_data = {}
        self._scan_status_message = ""
        self._scan_status_reason = ""
        self._scan_paused = False
        self._scan_gaps = []
        self._scan_page_graph = {}
        self._scan_crawl_review_pages = []
        self.event_history.clear()
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            self.eta_estimator.reset()

    @property
    def api_scan_status(self) -> str:
        return self._api_scan_status

    @api_scan_status.setter
    def api_scan_status(self, status: str) -> None:
        self._transition_scan_status(status)

    def _transition_scan_status(self, status: str, reason: str = "") -> bool:
        """Apply the canonical status once; terminal values are immutable per scan."""
        from wscan.request_logger import redact_text
        from wscan.terminal_outcome import terminal_outcome

        # Status messages can contain arbitrary URLs/query strings. Use the existing
        # request redactor so key-based and configured-value redaction both apply.
        safe_reason = redact_text(str(reason or ""))
        outcome = terminal_outcome(status, safe_reason)
        canonical = outcome["status"]
        requested = str(status or "unknown").strip().lower()
        # Keep the active abort-request phase distinct, but never expose the
        # internal `error` alias; terminal_outcome owns its public mapping.
        display_status = requested if requested == "aborting" else canonical
        terminal = canonical in {"done", "incomplete", "failed", "aborted"}
        if terminal:
            self.cancel_disconnect_grace()
        if self._final_scan_status:
            if canonical == self._final_scan_status:
                return True
            conflict = {
                "kept": self._final_scan_status,
                "rejected": canonical,
                "reason_code": "terminal_status_already_finalized",
                "reason": outcome["reason"],
            }
            self._terminal_status_conflicts.append(conflict)
            _logger.warning(
                "Rejected terminal scan status change %s -> %s (%s)",
                conflict["kept"], conflict["rejected"], conflict["reason_code"],
            )
            return False
        if terminal:
            self._final_scan_status = canonical
        self._api_scan_status = display_status
        return True

    def _scan_snapshot_event(self) -> dict:
        """Return the canonical UI state at the latest per-scan event cursor."""
        from wscan.scanners.base import finding_dict_confirmed
        from wscan.capability_manifest import SCHEMA_VERSION
        total = len(self.api_findings)
        confirmed = sum(1 for f in self.api_findings if finding_dict_confirmed(f))
        return {
            "type": "scan_snapshot",
            "server_id": self._server_instance_id,
            "run_id": self._scan_run_id,
            "scan_id": self.api_scan_id or self.current_scan_id,
            "sequence": self._scan_sequence,
            "timestamp": time.time(),
            "backend_version": SCHEMA_VERSION,
            "data": {
                "status": self.api_scan_status,
                "terminal_outcome": self._terminal_outcome(),
                "status_message": self._scan_status_message,
                "paused": self._scan_paused,
                "aborted": self.api_scan_status in ("aborted", "aborting"),
                "target": self.api_target,
                "phase": self.api_phase,
                "phase_execution": self.phase_execution_projection(),
                "progress": copy.deepcopy(self.api_progress),
                "eta": self.get_eta_estimate().to_dict(),
                "findings": copy.deepcopy(self.api_findings),
                "findings_count": total,
                "total_findings_count": total,
                "confirmed_findings_count": confirmed,
                "hypothesis_count": total - confirmed,
                "scan_gap_count": len(self._scan_gaps),
                "scan_gaps": copy.deepcopy(self._scan_gaps),
                "page_count": self._scan_page_count,
                "check_counts": dict(self._scan_check_counts),
                "url_order": list(self._scan_url_order),
                "url_statuses": dict(self._scan_url_statuses),
                "scan_config": copy.deepcopy(self._scan_config),
                "started_config": copy.deepcopy(self._scan_started_config),
                "complete": copy.deepcopy(self._scan_complete_data),
                "pending_interactive": copy.deepcopy(self.pending_interactive),
            },
        }

    # ------------------------------------------------------------------
    # Broadcast helpers
    # ------------------------------------------------------------------

    def _terminal_outcome(self, status: Optional[str] = None, reason: Optional[str] = None) -> dict:
        """Build the shared user-facing interpretation of a scan status."""
        from wscan.terminal_outcome import terminal_outcome
        if reason is None:
            reason = self._scan_status_reason or "; ".join(
                str(item) for item in (
                    self._scan_complete_data.get("completion_reasons")
                    or self._scan_complete_data.get("coverage_gaps") or []
                )
            )
        return terminal_outcome(status or self.api_scan_status, reason)

    def _resolve_scan_assessment_id_strict(self, scan_id: str) -> Optional[str]:
        """scan_id の開始時または保存済み設定から元 Assessment を厳密解決する。

        未記録・解決不能な場合は 'default' へ倒さず None を返す（他 Assessment への誤格納防止）。
        """
        sid = str(scan_id or "").strip()
        if not sid:
            return None
        recorded = self._scan_assessments.get(sid)
        if isinstance(recorded, str) and recorded.strip():
            return recorded.strip()
        d = self._scan_dir(sid)
        if not d or not d.is_dir():
            return None
        for filename in ("assessment_meta.json", "scan_config.json", "evidence.json"):
            path = d / filename
            if not path.is_file():
                continue
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(raw, dict):
                continue
            candidate = raw.get("assessment_id")
            if not candidate and isinstance(raw.get("config"), dict):
                candidate = raw["config"].get("assessment_id")
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return None

    def _is_late_scan_event(self, ev_scan_id: str, ev_run_id: str) -> tuple[bool, str]:
        """Determine whether an event clearly belongs to a different scan than the active one.

        Compares against ``current_scan_id`` and ``api_scan_id`` consistently; an empty
        ``current_scan_id`` or a provisional scan id counts as the same scan.
        """
        current_sid = str(self.current_scan_id or "").strip()
        api_sid = str(self.api_scan_id or "").strip()
        active_sid = current_sid or api_sid

        if ev_run_id and self._scan_run_id:
            if ev_run_id == self._scan_run_id:
                return False, active_sid
            return bool(ev_scan_id), active_sid

        if not ev_scan_id or not current_sid or current_sid.isdigit() or ev_scan_id.isdigit():
            return False, active_sid

        known_current_ids = {sid for sid in (current_sid, api_sid) if sid}
        if ev_scan_id in known_current_ids:
            return False, active_sid

        return True, current_sid

    async def emit(self, event_type: str, data: Any = None):
        """Send an event to all connected monitoring clients."""
        # 全イベントの単一の入口。履歴・WS 配信・派生状態（scan_gaps 等）に入る前に、設定済み資格情報の
        # 値を伏せる（ディスク出力と同じ値ベース redaction。画像は素通し）。
        event_data = self._masked(data or {})
        # 明確に別スキャン/別実行に属する遅着イベントは、サーバー側スキャン記録から元 Assessment を解決して
        # 隔離記録し、実行中スキャンの状態・履歴・WS 配信を変更しない（解決不能時は unbound として保持する）。
        # 空の current_scan_id や暫定 ID 等の曖昧なイベントは通常経路へそのまま流す。
        if event_type in ("finding", "scan_complete") and isinstance(event_data, dict):
            ev_scan_id = str(event_data.get("scan_id") or "").strip()
            ev_run_id = str(event_data.get("run_id") or "").strip()
            is_late, active_scan_id = self._is_late_scan_event(ev_scan_id, ev_run_id)
            if is_late:
                from wscan.workspace_api import _store_for
                from wscan.workspace_model import principal_digest
                p_id = principal_digest(self.auth_token)
                active_run_id = self._scan_run_id
                ev_aid = await asyncio.to_thread(self._resolve_scan_assessment_id_strict, ev_scan_id)
                active_aid = await asyncio.to_thread(self._resolve_scan_assessment_id_strict, active_scan_id) or "default"
                _store_for(self).record_late_result(
                    result_scan_id=ev_scan_id,
                    result_run_id=ev_run_id,
                    result_assessment_id=ev_aid,
                    result_principal=p_id,
                    active_scan_id=active_scan_id,
                    active_run_id=active_run_id,
                    active_assessment_id=active_aid,
                    active_principal=p_id,
                    payload={"event_type": event_type, **event_data},
                )
                return
        # スキャンが完了したら未解決のレビュー待ちは無効化する。
        # （非serve単発や異常終了で pending が残ったまま再接続→亡霊表示を防ぐ）
        if event_type == "scan_complete":
            status = event_data.get("status")
            if not status:
                if event_data.get("aborted") or self.api_scan_status == "aborted":
                    status = "aborted"
                else:
                    status = "done"
            status_reason = "; ".join(
                str(reason) for reason in (
                    event_data.get("completion_reasons")
                    or event_data.get("coverage_gaps") or []
                )
            )
            terminal = self._terminal_outcome(status, status_reason)
            status = terminal["status"]
            event_data["status"] = status
            if not self._transition_scan_status(status, status_reason):
                return
            if self._scan_complete_event_emitted:
                return
            # scan_complete は全 producer に共通する lifecycle finalizer。
            # status producer が無い正常 ScanEngine 経路でも、terminal status を
            # completion より先に一度だけ公開する。await 前に seal して、並行する
            # completion producer が status→completion の順序を割り込まないようにする。
            self._scan_complete_event_emitted = True
            if not self._terminal_status_event_emitted:
                await self.emit_status(_completion_status_message(status), status)
            self._clear_pending_interactive()
            self._scan_status_reason = status_reason
            event_data["terminal_outcome"] = terminal
            if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
                self.eta_estimator.record_terminal(status="completed" if status == "done" else "aborted")
            # 終端では最後の phase 文言を残さない（Done なのに "OS injection testing" が
            # snapshot/再接続後も見える回帰を防ぐ）。ここが完了を確定する唯一の場所。
            # failed は直前の具体的な失敗理由を優先し、無い場合のみ既定文言にする。
            if status != "failed" or not self._scan_status_message:
                self._scan_status_message = _completion_status_message(status)
            if status == "done":
                if self.api_progress.get("total", 0) > 0:
                    self.api_progress["current"] = self.api_progress["total"]
                    self.api_progress["percent"] = 100
                else:
                    self.api_progress["percent"] = 100
            keys_to_copy = ["total_findings", "report_path", "scan_id"]
            for optional_key in (
                "status", "aborted", "total_findings_count",
                "confirmed_findings_count", "hypothesis_count",
                "evidence_completion", "authentication", "coverage_gaps",
                "completion_reasons",
                "terminal_outcome",
            ):
                if optional_key in event_data:
                    keys_to_copy.append(optional_key)
            self._scan_complete_data = {
                key: copy.deepcopy(event_data[key])
                for key in keys_to_copy
                if key in event_data
            }
            if status == "aborted":
                self._scan_complete_data.setdefault("status", "aborted")
                self._scan_complete_data.setdefault("aborted", True)
        elif event_type == "page_start":
            self._scan_page_count += 1
        elif event_type == "payload_test":
            check_type = event_data.get("check_type") if isinstance(event_data, dict) else None
            if check_type:
                self._scan_check_counts[check_type] = self._scan_check_counts.get(check_type, 0) + 1
        elif event_type == "url_start":
            url = event_data.get("url")
            if url is not None:
                if not self._scan_url_statuses.get(url):
                    self._scan_url_order.append(url)
                    self._scan_url_statuses[url] = "pending"
                for known_url, status in self._scan_url_statuses.items():
                    if status == "scanning":
                        self._scan_url_statuses[known_url] = "done"
                self._scan_url_statuses[url] = "scanning"
        elif event_type == "url_complete":
            url = event_data.get("url")
            if self._scan_url_statuses.get(url) == "scanning":
                self._scan_url_statuses[url] = "done"
        elif event_type == "scan_gap":
            url = event_data.get("url") or ""
            if url:
                if not self._scan_url_statuses.get(url):
                    self._scan_url_order.append(url)
                self._scan_url_statuses[url] = "error"
            self._scan_gaps.append(dict(event_data))
        elif event_type == "page_graph_update":
            if isinstance(event_data, dict):
                url = event_data.get("url")
                if url:
                    self._scan_page_graph[url] = dict(event_data)
        elif event_type == "crawl_review":
            if isinstance(event_data, dict) and "pages" in event_data:
                self._scan_crawl_review_pages = list(event_data.get("pages") or [])
        elif event_type == "finding":
            url = event_data.get("url")
            if url and url in self._scan_url_statuses:
                self._scan_url_statuses[url] = "vuln"
        elif event_type == "scan_config":
            self._scan_config = copy.deepcopy(event_data)
        elif event_type == "scan_started":
            self._scan_started_config = copy.deepcopy(event_data)
        elif event_type == "status" and isinstance(event_data, dict):
            self._scan_status_message = event_data.get("message", "")
            if event_data.get("terminal_outcome"):
                self._scan_status_reason = event_data["terminal_outcome"].get("reason", "")

        self._scan_sequence += 1
        event = {
            "type": event_type,
            "server_id": self._server_instance_id,
            "run_id": self._scan_run_id,
            "scan_id": self.api_scan_id or self.current_scan_id,
            "sequence": self._scan_sequence,
            "timestamp": time.time(),
            "backend_version": self._capability_schema_version(),
            "data": event_data,
        }
        if self.event_history.maxlen and len(self.event_history) >= self.event_history.maxlen:
            self._event_history_evicted += 1
        self.event_history.append(event)
        if event_type == "scan_complete":
            self._scan_complete_event_emitted = True
        self._last_emitted_at = event["timestamp"]
        await self._publish_ws(json.dumps(event))

    def monitor_metrics(self) -> dict:
        obs_pipeline = self.observation_pipeline
        folder = self._dir_name(self.current_scan_id)
        if folder and folder in self.scan_observation_pipelines:
            obs_pipeline = self.scan_observation_pipelines[folder]
        obs_pending = 0
        obs_dropped = 0
        obs_received = 0
        obs_processed = 0
        obs_retained = 0
        obs_enabled = False
        obs_running = False
        if obs_pipeline is not None:
            q = getattr(obs_pipeline, "_queue", None)
            obs_pending = q.qsize() if q is not None else 0
            obs_dropped = int(getattr(obs_pipeline, "dropped_queue_full_count", 0))
            obs_received = int(getattr(obs_pipeline, "received_count", 0))
            obs_processed = int(getattr(obs_pipeline, "processed_count", 0))
            obs_retained = len(getattr(obs_pipeline, "_envelopes", ()))
            obs_enabled = bool(obs_pipeline.config.enabled)
            wt = getattr(obs_pipeline, "_worker_task", None)
            obs_running = bool(wt is not None and not wt.done())

        runtime = self.context_chat_runtime or self._context_chat_runtime_auto
        if runtime is not None:
            snap = runtime.snapshot()
            q_snap = snap.get("queue") or {}
            counts = q_snap.get("counts") or {}
            llm_queued = int(counts.get("queued", 0))
            llm_running = int(counts.get("running", 0))
            llm_deferred = int(counts.get("deferred", 0))
            llm_omitted = int(counts.get("omitted", 0))
            llm_failed = int(counts.get("failed", 0))
            llm_unanalyzed = llm_queued + llm_deferred + llm_omitted + llm_failed
            llm_info = {
                "active": True,
                "queued": llm_queued,
                "running": llm_running,
                "deferred": llm_deferred,
                "omitted": llm_omitted,
                "failed": llm_failed,
                "active_jobs": int(q_snap.get("active_count", llm_queued + llm_running + llm_deferred)),
                "unanalyzed_count": llm_unanalyzed,
            }
            unanalyzed_known = True
            unanalyzed_total = obs_pending + obs_dropped + llm_unanalyzed
        else:
            llm_info = {
                "active": False,
                "queued": 0,
                "running": 0,
                "deferred": 0,
                "omitted": 0,
                "failed": 0,
                "active_jobs": 0,
                "unanalyzed_count": None,
            }
            unanalyzed_known = False
            unanalyzed_total = obs_pending + obs_dropped

        pending_deliveries = sum(q.qsize() for q in self._ws_sync_buffers.values())
        return {
            "dropped_deliveries": self._ws_dropped,
            "dropped_total": self._ws_dropped + obs_dropped,
            "slow_disconnects": self._ws_slow_disconnects,
            "ws_send_timeouts": self._ws_send_timeouts,
            "pending_deliveries": pending_deliveries,
            "pending_total": pending_deliveries + obs_pending + int(llm_info["active_jobs"]),
            "queue_peak": self._ws_queue_peak,
            "queue_limit_per_client": self._ws_queue_limit,
            "history_events": len(self.event_history),
            "history_limit": self._event_history_limit,
            "history_evicted": self._event_history_evicted,
            "last_event_at": self._last_emitted_at,
            "max_delivery_delay_ms": self._ws_max_delivery_delay_ms,
            "resync_delta_count": self._ws_delta_resyncs,
            "resync_snapshot_count": self._ws_snapshot_resyncs,
            "unanalyzed_count": unanalyzed_total,
            "unanalyzed_known": unanalyzed_known,
            "observation": {
                "enabled": obs_enabled,
                "worker_running": obs_running,
                "received": obs_received,
                "processed": obs_processed,
                "retained": obs_retained,
                "pending": obs_pending,
                "dropped_queue_full": obs_dropped,
            },
            "llm_analysis": llm_info,
            "retention": self.retention_policy(),
        }

    def _enqueue_ws(self, client, payload: str):
        queue = self._ws_sync_buffers.get(client)
        if queue is None or client not in self.clients:
            return
        if queue.full():
            # UI キャッシュだけを破棄。再接続時は差分または最新 snapshot で再同期する。
            self._ws_dropped += queue.qsize() + 1
            self._ws_slow_disconnects += 1
            self.clients.discard(client)
            self._manual_crawl_watchdog.on_clients_changed(len(self.clients))
            if not self.clients:
                self.notify_operator_disconnected()
            while not queue.empty():
                queue.get_nowait()
            queue.put_nowait(None)
            return
        queue.put_nowait((time.monotonic(), payload))
        self._ws_queue_peak = max(self._ws_queue_peak, queue.qsize())

    async def _publish_ws(self, payload: str):
        for client in list(self.clients):
            if client in self._ws_sync_buffers:
                self._enqueue_ws(client, payload)
                continue
            # 埋め込み利用の互換経路にも送信期限を設ける。
            try:
                await asyncio.wait_for(client.send_text(payload), self._ws_send_timeout)
            except Exception:
                self.clients.discard(client)
                self._manual_crawl_watchdog.on_clients_changed(len(self.clients))
                if not self.clients:
                    self.notify_operator_disconnected()

    @staticmethod
    def _capability_schema_version() -> str:
        from wscan.capability_manifest import SCHEMA_VERSION
        return SCHEMA_VERSION

    async def broadcast_ephemeral(self, event_type: str, data: Any = None):
        """履歴に残さず接続中クライアントへ送る（高頻度・大容量イベント用）。

        スクリーンキャストのフレームのように毎秒大量に流れるイベントは
        ``event_history`` に積まず、不要なメモリ増加を防ぐ。
        """
        # backend_version が無いと画面側は接続が古いと判定し、以後の全イベントを捨てる。
        event = {"type": event_type, "timestamp": time.time(), "data": data or {},
                 "backend_version": self._capability_schema_version()}
        payload = json.dumps(event)
        await self._publish_ws(payload)

    async def _emit_manual_crawl_frame(self, frame: dict):
        """遠隔操作セッションの画面フレームをダッシュボードへ配信する。"""
        await self.broadcast_ephemeral("manual_crawl_frame", frame)

    async def emit_status(self, message: str, state: str = "running"):
        # D: CI/CD API — ステータス自動更新
        outcome = None
        if state in {"done", "aborted", "error", "failed", "incomplete"}:
            from wscan.terminal_outcome import terminal_outcome
            outcome = terminal_outcome(state, message)
            canonical = outcome["status"]
            if (
                self._terminal_status_event_emitted
                and canonical == self._final_scan_status
            ):
                return
            if not self._transition_scan_status(state, message):
                return
            # Set before the first await so concurrent terminal callers cannot
            # publish the same outcome twice into event_history / WebSocket.
            self._terminal_status_event_emitted = True
            state = canonical
        elif state == "running" and self.api_scan_status == "idle":
            self._transition_scan_status("scanning")
        event = {"message": message, "state": state}
        if outcome is not None:
            event["terminal_outcome"] = outcome
        await self.emit("status", event)

    @staticmethod
    def _finding_snapshot_key(f: dict) -> tuple:
        """蓄積 snapshot の安定キー（verification 変化に不変）。canonical な finding_dedup_key_for
        と同じく json_body は method+pointer を含める。これを落とすと、同一 URL/leaf/evidence/payload で
        pointer だけ違う 2 つの json_body finding が衝突し、2件目の検証更新が 1件目の snapshot を
        差し替えてしまう（dedup は両者を別 finding として残すため identity を揃える必要がある）。"""
        base = (
            f.get("url", ""), f.get("field_name", ""), f.get("check_type", ""),
            f.get("evidence_type", ""), f.get("payload", ""),
        )
        if f.get("injection_location") == "json_body":
            return base + (f.get("injection_method", ""), f.get("injection_pointer", ""))
        return base

    async def emit_finding(self, finding: dict):
        # D: CI/CD API — findings を自動蓄積（API 応答にも載るため emit と同じく伏せてから保持する）
        finding = self._masked(finding)
        self.api_findings.append(finding)
        await self.emit("finding", finding)

    async def emit_finding_update(self, finding: dict):
        """検証フェーズ等で finding の状態（verified/verification_state 等）が変わった際に、
        蓄積済み snapshot を差し替え、ライブに update を配信する。

        emit_finding は生成時点の detached snapshot を api_findings に積むため、_phase_verify の
        in-place 更新が /api/v1/scan/findings とダッシュボードに反映されず、Phase 4.5 の間ずっと
        初期 assumed のまま見えてしまう。安定キー（verification を含まない）で既存 snapshot を
        差し替え、finding_update を broadcast して最終 scan_complete を待たずに正す。
        """
        finding = self._masked(finding)
        key = self._finding_snapshot_key(finding)
        for i, existing in enumerate(self.api_findings):
            if self._finding_snapshot_key(existing) == key:
                self.api_findings[i] = finding
                break
        else:
            # 未蓄積（emit_finding を経ていない）なら通常追加＝取りこぼし防止。
            self.api_findings.append(finding)
        await self.emit("finding_update", finding)

    async def emit_screenshot(self, screenshot_b64: str, label: str = ""):
        await self.emit("screenshot", {"image": screenshot_b64, "label": label})

    async def emit_request(self, req: dict):
        await self.emit("request", req)

    async def emit_response(self, resp: dict):
        await self.emit("response", resp)

    async def emit_scan_config(
        self,
        url: str,
        checks: list,
        depth: int,
        concurrency: int,
        timeout: int,
        fast_mode: bool = False,
    ):
        """Send scan configuration to the dashboard so it can render dynamic badges."""
        self.api_target = self.shown_url(url) or self.api_target
        await self.emit("scan_config", {
            "url": url,
            "checks": checks,
            "depth": depth,
            "concurrency": concurrency,
            "timeout": timeout,
            "fast_mode": fast_mode,
        })

    async def emit_awaiting_config(self):
        """Tell the dashboard to show the scan configuration form (serve mode)."""
        # アイドル状態＝設定フォーム待ち。これを未解決モーダルとして記録し、
        # 再接続時に（過去スキャンの crawl_review ではなく）設定フォームを出す。
        self._mark_pending_interactive("awaiting_config", {})
        await self.emit("awaiting_config", {})

    async def emit_scan_started(self, config: dict):
        """Tell the dashboard the scan has started with the given config."""
        if not self._scan_run_id:
            # 同じ検査への bind が開始通知より先に来ても消さない。
            binding = (self.phase_owner, getattr(self, "_phase_unavailable_reason", None))
            bound_id = getattr(self, "_phase_scan_id", "")
            self._begin_scan_snapshot()
            if bound_id and bound_id == (self.api_scan_id or self.current_scan_id):
                self.bind_phase_owner(binding[0], unavailable_reason=binding[1])
        await self.emit("scan_started", config)

    async def emit_page_start(self, url: str):
        await self.emit("page_start", {"url": url})

    async def emit_page_graph_update(
        self,
        url: str,
        parent: str = "",
        depth: int = 0,
        forms: int = 0,
        inputs: int = 0,
        params: int = 0,
        status: str = "done",
        via: dict = None,
        screenshot_b64: str = "",
    ):
        """Emit a crawl graph node for the live screen-transition map.

        ``via`` describes the element on the parent page that led here
        ({text, selector, rect, viewport}); ``screenshot_b64`` is the page
        thumbnail. Both power the click-location / screenshot views.
        """
        await self.emit("page_graph_update", {
            "url": url,
            "parent": parent,
            "depth": depth,
            "forms": forms,
            "inputs": inputs,
            "params": params,
            "status": status,
            "via": via,
            "screenshot_b64": screenshot_b64,
        })

    async def emit_payload_test(self, field: str, payload: str, check_type: str, url: str = "") -> None:
        # NOTE: payload file-logging lives in BaseScanner.log_payload_test (so it
        # works without a monitor and is not duplicated here). This only pushes
        # the live dashboard event.
        await self.emit("payload_test", {
            "field": field,
            "payload": payload,
            "check_type": check_type,
            "url": url,
        })

    async def emit_progress(
        self, current: int, total: int, message: str = "", *,
        phase: str = "", unit: str = "", total_known: bool | None = None,
        eta_current: int | None = None, eta_total: int | None = None,
        dynamic_units_added: float = 0.0, retry_or_timeout_events: int = 0,
    ):
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            self.eta_estimator.record_progress(
                current=current,
                total=total,
                phase=phase or self.api_phase,
                dynamic_units_added=dynamic_units_added,
                retry_or_timeout_events=retry_or_timeout_events,
            )
            est = self.eta_estimator.estimate()
        else:
            est = None

        self.api_progress = {
            "current": current,
            "total": total,
            "percent": int(current / total * 100) if total > 0 else 0,
            "phase": phase,
            "unit": unit,
            "total_known": total > 0 if total_known is None else total_known,
        }
        if est is not None:
            self.api_progress["eta_seconds"] = est.eta_seconds
            self.api_progress["eta_confidence"] = est.confidence
            self.api_progress["eta_status"] = est.status_label
            self.api_progress["progress_percent"] = est.progress_percent

        if eta_current is not None and eta_total is not None:
            self.api_progress["eta_current"] = eta_current
            self.api_progress["eta_total"] = eta_total
        event_payload = {**self.api_progress, "message": message}
        if est is not None:
            event_payload["eta"] = est.to_dict()
        await self.emit("progress", event_payload)

    async def emit_phase(self, phase: str) -> None:
        """Emit current scan phase: 'crawl' | 'plan' | 'attack' | 'report'"""
        self.api_phase = phase
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            self.eta_estimator.record_phase(phase)
        await self.emit("phase", {"phase": phase})

    async def emit_url_start(self, url: str, total_urls: int = 0) -> None:
        """Emit when a URL begins being attacked."""
        await self.emit("url_start", {"url": url, "total_urls": total_urls})

    async def emit_url_complete(self, url: str) -> None:
        """Emit when a URL has finished being attacked."""
        await self.emit("url_complete", {"url": url})

    async def emit_scan_gap(
        self,
        url: str,
        field_name: str = "(page)",
        check: str = "access",
        location: str = "navigation",
        note: str = "",
    ) -> None:
        """Emit a target/input that could not be tested."""
        await self.emit("scan_gap", {
            "url": url,
            "field_name": field_name,
            "check": check,
            "location": location,
            "note": note,
        })

    async def emit_plan_review(self, plans_data: list, stage: str = "initial"):
        """
        Send plan data to the dashboard for operator review/edit.
        The dashboard will show the plan modal and wait for the operator
        to click 'Start Attack'.

        ``stage`` は ``"initial"``（最初の計画）か ``"post_auth"``（ログイン突破後の再巡回で
        見つかったページの追加計画）。攻撃フェーズ中に 2 回目の確認が出る理由を画面で示すのに使う。
        """
        self.plan_confirm_event.clear()
        data = {"plans": plans_data, "stage": stage}
        self._mark_pending_interactive("plan_review", data)
        await self.emit("plan_review", data)

    async def emit_crawl_review(self, pages_data: list):
        """
        Send the list of pages discovered by the crawl phase to the dashboard
        so the operator can confirm coverage, request a re-crawl, or merge a
        manual-crawl JSON before the attack phase begins.
        """
        self.crawl_review_event.clear()
        self.crawl_review_action = {}
        self._mark_pending_interactive("crawl_review", {"pages": pages_data})
        await self.emit("crawl_review", {"pages": pages_data})

    async def _wait_authority_confirmation(
        self, owner, conf, *, timeout: float, interactive_kind: str
    ) -> tuple[bool, str, str]:
        """権限付き実行の確認待ちを fail-closed（timeout/切断=不承認）で待機する。"""
        from wscan import phase_contract as pc
        if isinstance(conf, pc.Rejection):
            self._clear_pending_interactive(interactive_kind)
            await self.emit_status(f"[warn] Confirmation blocked ({conf.reason_code}).", "warning")
            return False, conf.reason_code, ""
        disconnect_ev = asyncio.Event()
        self._phase_disconnect_event = disconnect_ev
        try:
            eff_timeout = min(float(timeout), float(pc.DEFAULT_CONFIRMATION_TIMEOUT_SECONDS))
            decision, reason = await owner.wait_for_confirmation(
                conf.confirmation_id, timeout=eff_timeout, disconnect_event=disconnect_ev,
            )
        finally:
            self.cancel_disconnect_grace()
            if self._phase_disconnect_event is disconnect_ev:
                self._phase_disconnect_event = None
            self._clear_pending_interactive(interactive_kind)
        if decision == pc.ConfirmationDecision.APPROVED:
            return True, reason, conf.confirmation_id
        await self.emit_status(f"[warn] Confirmation not approved ({reason}) — stopping.", "warning")
        return False, reason, conf.confirmation_id

    async def wait_for_crawl_review(self, timeout: float = 1800.0) -> dict:
        """Block until the operator clicks a button in the crawl review modal."""
        from wscan import phase_contract as pc, phase_gate
        owner = getattr(self, "phase_owner", None)
        if phase_gate.authority(owner):
            await phase_gate.wait_resume(owner)
            ok, reason, cid = await self._wait_authority_confirmation(
                owner, owner.open_boundary_confirmation(pc.Phase.EXPLORE),
                timeout=timeout, interactive_kind="crawl_review",
            )
            return ({"command": "continue", "approved": True, "confirmation_id": cid}
                    if ok else {"command": "cancel", "approved": False, "reason_code": reason})
        try:
            await asyncio.wait_for(self.crawl_review_event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            await self.emit_status(
                f"[warn] Crawl review timed out after {timeout:.0f}s — "
                "continuing with current crawl results.",
                "warning",
            )
            return {"command": "continue"}
        return dict(self.crawl_review_action)

    async def emit_intervention_state(self, paused: bool):
        """Tell the dashboard whether the scan is paused."""
        self._scan_paused = bool(paused)
        if hasattr(self, "eta_estimator") and self.eta_estimator is not None:
            self.eta_estimator.set_paused(self._scan_paused)
        await self.emit("intervention_state", {"paused": paused})

    # ------------------------------------------------------------------
    # Blocking wait helpers (called from engine coroutine)
    # ------------------------------------------------------------------

    async def wait_for_plan_confirm(self, timeout: float = 600.0) -> Optional[dict]:
        """
        Block until the operator clicks 'Start Attack' in the web UI.
        If *timeout* elapses without confirmation, a warning is emitted and
        the method returns the (unedited) plan so the scan continues with it;
        the pending review is cleared so a reconnecting client does not
        re-open a stale modal.
        Returns the edits dict (empty if no changes were made or if the
        operator did not confirm within the timeout).
        """
        from wscan import phase_gate
        owner = getattr(self, "phase_owner", None)
        if phase_gate.authority(owner):
            await phase_gate.wait_resume(owner)
            ok, _reason, _cid = await self._wait_authority_confirmation(
                owner, owner.open_plan_confirmation(),
                timeout=timeout, interactive_kind="plan_review",
            )
            return {} if ok else None
        confirm = asyncio.ensure_future(self.plan_confirm_event.wait())
        # 確認待ちの間も停止を受け付ける。停止が来たら待ちを抜け、
        # 攻撃側の checkpoint が AbortScan で検査を終わらせる。
        abort = asyncio.ensure_future(self.scan_abort_event.wait())
        try:
            done, _ = await asyncio.wait({confirm, abort}, timeout=timeout,
                                         return_when=asyncio.FIRST_COMPLETED)
        finally:
            for fut in (confirm, abort):
                if not fut.done():
                    fut.cancel()
        if not done:
            await self.emit_status(
                f"[warn] Plan confirm timed out after {timeout:.0f}s — "
                "continuing the scan with the generated plan (no edits applied).",
                "warning",
            )
            self._clear_pending_interactive("plan_review")
            return {}
        if not self.plan_confirm_event.is_set():
            # 停止で抜けた。古いプラン確認を再接続時に出し直さない。
            self._clear_pending_interactive("plan_review")
            return {}
        return self.confirmed_plan_edits
