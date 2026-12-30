"""
WScan Browser Manager
Playwright-based browser automation with evidence collection.
"""
import asyncio
import base64
import collections
import contextlib
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import tempfile
import time
from email import policy
from email.parser import BytesParser
from functools import wraps
import urllib.request
from contextlib import asynccontextmanager
from collections.abc import Mapping
from urllib.parse import parse_qs, unquote, urlparse as _urlparse
from typing import Optional, Callable, Any
from urllib.parse import urljoin, urlparse, urlsplit

from playwright.async_api import async_playwright, Browser, BrowserContext, Page, Request, Response, Error as PlaywrightError
from rich.console import Console

from . import output_masks, phase_gate, session_guard
from .intervention import AbortScan
from .form_validation import (
    is_blocked_by_constraint_validation,
    should_retry_with_validation_bypass,
)
from .header_scope import headers_allowed_for_url
from .proxy_relay import SocksGate, start_proxy_relay
from .tls_config import TLSConfig
from .token_lifecycle import is_token_field_name
from .url_normalize import normalize_proxy_server, split_proxy_credentials
from .url_scope import is_sensitive_query_key, origin_string


_ERROR_PAGE_WAIT_SECONDS = 0.5


async def _goto_with_error_page(page, *args, **kwargs):
    """失敗した goto のエラー画面が、次の遷移を中断しないよう短く待つ。"""
    loaded = asyncio.get_running_loop().create_future()

    def finished():
        if not loaded.done():
            loaded.set_result(None)

    def error_loaded():
        if (page.url or "").startswith("chrome-error://"):
            finished()

    listeners = (("load", error_loaded), ("close", finished))
    observing = False
    try:
        try:
            # goto が例外を返す前に load が届くこともある。前文書の load state は使わない。
            for event, callback in listeners:
                page.on(event, callback)
            observing = True
        except Exception:
            pass
        try:
            return await page.goto(*args, **kwargs)
        except PlaywrightError as exc:
            code = re.match(r"(?:Page|Frame)\.goto: net::(ERR_[A-Z0-9_]+)\b", str(exc))
            if observing and code and code[1] not in {"ERR_ABORTED", "ERR_BLOCKED_BY_CLIENT"}:
                # 応答・要求を取り直さず、Chromium が遅れて表示する内部文書だけを待つ。
                # timeout/待機失敗は元の goto の例外を保つ。cancel/AbortScan は伝播する。
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(loaded, _ERROR_PAGE_WAIT_SECONDS)
            raise
    finally:
        loaded.cancel()
        for event, callback in listeners:
            with contextlib.suppress(Exception):
                page.remove_listener(event, callback)


def _playwright_proxy_options(proxy: str) -> dict[str, str] | None:
    if not proxy:
        return None
    server, username, password = split_proxy_credentials(proxy)
    options = {"server": server}
    if username is not None or password is not None:
        options.update(username=username or "", password=password or "")
    return options


def form_submit_wait_seconds(*, fast: bool, navigated: bool, observed: bool,
                             default_prevented: Optional[bool] = None) -> float:
    """既定送信と文書置換を確認できた fast だけ待機を省く。"""
    return 0.0 if fast and observed and navigated and default_prevented is False else 0.2


def _request_carries_form_value(pair: dict, field: str, payload: str, *, submission=None, since=None) -> bool:
    request = (pair or {}).get("request") or {}
    if submission is not None:
        action = submission.get("action") or ""
        if (since is None or request.get("_capture_sequence", 0) <= since
                or str(request.get("method") or "GET").upper() != submission.get("method", "GET")
                or urlsplit(request.get("url") or "")._replace(query="", fragment="") != urlsplit(action)._replace(query="", fragment="")):
            return False
    method = str(request.get("method") or "GET").upper()
    values = parse_qs(urlparse(request.get("url") or "").query, keep_blank_values=True).get(field, []) if method == "GET" else []
    body = request.get("post_data") or ""
    content_type = next((str(value) for name, value in (request.get("headers") or {}).items()
                         if str(name).lower() == "content-type"), "")
    if body and method != "GET":
        if "application/json" in content_type.lower():
            try:
                data = json.loads(body)
                value = data.get(field) if isinstance(data, dict) else None
                values.extend(value if isinstance(value, list) else [value] if value is not None else [])
            except (TypeError, ValueError):
                pass
        elif "multipart/form-data" in content_type.lower():
            message = BytesParser(policy=policy.default).parsebytes(
                ("Content-Type: " + content_type + "\r\nMIME-Version: 1.0\r\n\r\n").encode() + body.encode("utf-8"))
            for part in message.iter_parts():
                if part.get_param("name", header="content-disposition") == field:
                    values.append((part.get_payload(decode=True) or b"").decode("utf-8", errors="replace"))
        else:
            values.extend(parse_qs(body, keep_blank_values=True).get(field, []))
    normalize = lambda value: re.sub(r"\r\n|\r|\n", "\r\n", value) if isinstance(value, str) else value
    return normalize(payload) in [normalize(value) for value in values]

from .url_extraction import (
    is_plausible_route_candidate,
    truncated_regex_literal,
    regex_literal_end,
    is_regex_literal_extraction,
    preceding_is_regex_context,
    advance_string_state,
    extend_query_bracket_tail,
    strip_trailing_noise,
)


console = Console()


def _bind_probe_capture(send):
    @wraps(send)
    async def bound(self, *args, **kwargs):
        from .request_logger import current_probe
        capture = self.network
        previous = getattr(capture, "probe_context", None)
        previous_pending = getattr(capture, "pending_probe_context", None)
        context = current_probe(getattr(capture, "logger", None))
        previous_frame = getattr(capture, "probe_frame", None)
        capture.pending_probe_context = context
        capture.probe_context = context if send.__name__ == "test_url_param" else None
        capture.probe_frame = getattr(getattr(self, "page", None), "main_frame", None)
        try:
            return await send(self, *args, **kwargs)
        finally:
            if context is not None and send.__name__ == "fill_and_submit_form":
                context["form_delivery"] = self.last_probe_delivered
                context["form_delivery_reason"] = self.last_probe_delivery_reason
            capture.probe_context = previous
            capture.pending_probe_context = previous_pending
            capture.probe_frame = previous_frame
    return bound


_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}

# page.content() は稀に無限ハングする（開いた JS ダイアログ・停止したナビゲーション等）。
# try/except は例外しか捕まえられずハングを防げないため、待機を有界にする。
# realistic_site 通し E2E が SQLi 再検証の page.content() 待ちで 900 秒 timeout していた。
_PAGE_CONTENT_TIMEOUT = 30.0
# dialog.dismiss() は native timeout を持たないため asyncio.wait_for で有界化する上限。
_DIALOG_DISMISS_TIMEOUT = 3.0
# playwright.stop() は close() 時に稀にハングする（TargetClosedError 起因で内部 wait が
# timeout=None のまま閉じたループ上に残る）。close は best-effort なので有界化して抜ける。
_PLAYWRIGHT_STOP_TIMEOUT = 10.0
# 権限付きの検査の一時 profile に書く設定 (2 = 先読みしない)。
_PREFETCH_OFF_PREFERENCES = {"net": {"network_prediction_options": 2}}


async def _bounded_page_content(page) -> str:
    """page.content() を有界化して HTML を返す。取得不能・timeout 時は "" を返す。

    page.content() は native な timeout 引数を持たないため asyncio.wait_for で有界化する。
    wait_for は timeout / 呼び出し側 cancel のいずれでも内側 task を cancel し、その cleanup
    完了まで待って（drain して）から例外を伝播する（Python 3.12 で実測確認）。そのため
    shield や手動 drain は不要で、orphan な Playwright 操作を残さない。CancelledError は
    BaseException なので下の except Exception に捕まらず、呼び出し側 cancel は伝播する。
    """
    try:
        return await asyncio.wait_for(page.content(), timeout=_PAGE_CONTENT_TIMEOUT)
    except asyncio.CancelledError:
        raise  # scan 全体の cancel 等。握りつぶさず伝播（wait_for が内側を drain 済み）。
    except Exception:
        return ""  # 自前 timeout / その他失敗は「取得不能=空」へ合流。


# セッションを終了させるリンク（ログアウト等）。SPA クリック探索がこれを踏むと、
# 認証セッションが失効し go_back() でも復元できず、以降の認証ページが軒並みログインへ
# リダイレクトして攻撃面を失う（自動有効化で既定化するため特に危険）。
# href: logout 変種を「完全なトークン」に限定する。log[\W_]*out のように区切りを
# 貪欲に許すと /catalog/output や /blog/outdoors が session 終了リンク扱いされ、正当な
# SPA ルートをクリックしなくなる。区切りは単一の -_. のみ許し、前後は
# 英数字でない（トークン境界）ことを要求する。
_SESSION_ENDING_HREF_RE = re.compile(
    r"(?<![a-z0-9])(?:log[-_.]?out|sign[-_.]?out|log[-_.]?off|sign[-_.]?off|deauth)"
    r"(?![a-z0-9])",
    flags=re.I,
)
# text: 単語境界に限定する（"Catalog Output" 等の誤検出回避）。CJK は境界不要。
_SESSION_ENDING_TEXT_RE = re.compile(
    r"\b(?:log\s*out|sign\s*out|log\s*off|sign\s*off)\b"
    r"|ログアウト|サインアウト|ログオフ|サインオフ",
    flags=re.I,
)


def _hidden_digest(pairs) -> str:
    """フォームを見分けるための hidden 欄の要約。

    token 欄の値は読み込みごとに変わり、秘密らしい名前の値は要約から当てられるので、どちらも使わない。
    """
    content = json.dumps([
        [name, "" if is_token_field_name(name) or is_sensitive_query_key(name) else value]
        for name, value in pairs])
    return hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def looks_like_url_ref(value: str) -> bool:
    """値が URL/パスらしいか（純粋関数）。

    data-page="2" のような不透明な pagination token や data-route="dashboard" の
    識別子はスコープを変える遷移先ではなく同一ページ操作なので、遷移先として解決しない。
    パス区切り ``/`` を含むか scheme を持つ値だけを URL/パスとみなす。
    外部先（``//outside`` / ``https://…``）は必ず ``/`` を含むのでスコープ判定へ回る。
    """
    v = (value or "").strip()
    if not v:
        return False
    if "/" in v:
        return True
    return bool(re.match(r"[a-z][\w+.-]*:", v, flags=re.I))


def click_target_in_scope(
    base_url: str, href: str, is_in_scope: Optional[Callable[[str], bool]] = None
) -> bool:
    """クリック先 href を絶対 URL へ解決し、認可スコープ内か判定する（純粋関数）。

    href をそのまま prefix 比較すると、プロトコル相対 ``//outside.example`` や
    lookalike absolute ``https://target.example.evil`` を内部扱いしてスコープ外へ
    リクエストしてしまう。``urljoin`` で絶対化してから判定する。
    href 空（button 等・URL を持たない要素）は同一ページ操作として許可する。
    """
    if not href:
        return True
    resolved = urljoin(base_url, href)
    if is_in_scope is not None:
        return bool(is_in_scope(resolved))
    return urlparse(resolved).netloc == urlparse(base_url).netloc


def is_session_ending_link(href: str, text: str) -> bool:
    """href またはリンク文言がログアウト/サインアウト系か（純粋関数）。

    クリックするとサーバセッションを失効させるリンクを SPA クリック探索から除外する
    ために使う。保守的に logout/signout/logoff 系だけを対象にする（過剰除外で正当な
    ルート発見を殺さない）。
    """
    if href and _SESSION_ENDING_HREF_RE.search(href):
        return True
    if text and _SESSION_ENDING_TEXT_RE.search(text):
        return True
    return False


def is_signout_url(url: str) -> bool:
    """URL の path がサインアウト系エンドポイントか（純粋関数）。

    path をデコード（二重エンコード含む）し大小無視で、logout/signout/signoff 系を
    トークン境界つきで判定する（"/blogout-news" のような長い語は対象外）。
    query / host は見ない。
    """
    if not url:
        return False
    path = unquote(urlsplit(url).path)
    if "%" in path:
        path = unquote(path)
    return bool(_SESSION_ENDING_HREF_RE.search(path))


def canonical_host(url_or_netloc) -> str:
    """Return a case-insensitive ``host[:port]`` key without leading ``www.``.

    既定ポート（http=80/https=443）と暗黙ポートは省き http↔https / bare↔www を
    同一視するが、明示された非既定ポート（例 :3000 と :8080）は保持して別 origin と
    区別する。
    """
    try:
        value = str(url_or_netloc).strip()
        parsed = urlsplit(value)
        if parsed.hostname is None and "://" not in value:
            parsed = urlsplit(f"//{value}")
        host = (parsed.hostname or "").casefold()
        if host.startswith("www."):
            host = host[4:]
        try:
            port = parsed.port
        except ValueError:
            port = None
        default = _DEFAULT_PORTS.get((parsed.scheme or "").casefold())
        if port is not None and port != default:
            return f"{host}:{port}"
        return host
    except Exception:
        return ""


def bucketize_status_counts(counts: Mapping) -> dict:
    """HTTP status の生カウンタをカバレッジ用バケットへ集計する（純粋関数）。"""
    return {
        "total": sum(counts.values()),
        "blocked": counts.get(403, 0) + counts.get(429, 0),
        "client_error": sum(
            count for status, count in counts.items()
            if isinstance(status, int) and 400 <= status < 500
        ),
        "server_error": sum(
            count for status, count in counts.items()
            if isinstance(status, int) and 500 <= status < 600
        ),
    }


class _BrowserCDPConnection:
    """flatten CDP の子 session へ直接送信する最小限の接続。"""

    def __init__(self):
        self._websocket = None
        self._receive_task: Optional[asyncio.Task] = None
        self._next_id = 0
        self._pending: dict[int, asyncio.Future] = {}
        self._event_handler = None

    async def connect(self, websocket_url: str, event_handler) -> None:
        from websockets import connect

        self._event_handler = event_handler
        self._websocket = await connect(
            websocket_url,
            open_timeout=3,
            close_timeout=1,
            max_size=None,
        )
        self._receive_task = asyncio.create_task(self._receive())

    async def _receive(self) -> None:
        try:
            async for raw_message in self._websocket:
                message = json.loads(raw_message)
                command_id = message.get("id")
                if command_id is not None:
                    future = self._pending.pop(command_id, None)
                    if future is not None and not future.done():
                        future.set_result(message)
                    continue
                if self._event_handler is not None:
                    try:
                        self._event_handler(
                            message.get("method") or "",
                            message.get("params") or {},
                            message.get("sessionId") or "",
                        )
                    except Exception:
                        pass
        except Exception:
            pass
        finally:
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(RuntimeError("CDP connection closed"))
            self._pending.clear()

    async def send(
        self,
        method: str,
        params: Optional[dict] = None,
        *,
        session_id: str = "",
    ) -> dict:
        if self._websocket is None:
            raise RuntimeError("CDP connection is unavailable")
        self._next_id += 1
        command_id = self._next_id
        future = asyncio.get_running_loop().create_future()
        self._pending[command_id] = future
        message = {
            "id": command_id,
            "method": method,
            "params": params or {},
        }
        if session_id:
            message["sessionId"] = session_id
        try:
            await self._websocket.send(json.dumps(message))
            response = await asyncio.wait_for(future, timeout=3.0)
        except Exception:
            self._pending.pop(command_id, None)
            raise
        if response.get("error"):
            # CDP のエラー本文にリクエスト情報が含まれる可能性があるため露出しない。
            raise RuntimeError("CDP command failed")
        return response.get("result") or {}

    async def close(self) -> None:
        websocket = self._websocket
        self._websocket = None
        if websocket is not None:
            try:
                await websocket.close()
            except Exception:
                pass
        if self._receive_task is not None:
            try:
                await self._receive_task
            except Exception:
                pass
            self._receive_task = None


def _header_fetch_enable_params(relay, authority: bool = False) -> dict:
    """ヘッダ付与用 Fetch.enable の引数。中継があるときだけ認証要求も受ける。

    受けないと、傍受している要求への proxy の認証要求に誰も答えず 407 になる。
    権限付きの検査では常に受ける（傍受している要求の認証要求は判定口へ来ない）。
    """
    params: dict = {"patterns": [{"urlPattern": "*"}]}
    if authority or (relay is not None and relay.authenticates):
        params["handleAuthRequests"] = True
    return params


def _fetch_auth_response(source: str, relay, answered: set, key, owner=None) -> dict:
    """Fetch.authRequired への答え。中継の乱数を返すのは proxy の認証要求だけ。

    1 要求につき 1 回まで（2 回目は打ち切り、407 の答え直しを繰り返さない）。
    対象の認証要求は Default にして、ブラウザの既定の扱いに任せる。
    ``owner`` があるのは権限付きの検査。対象の認証要求は打ち切り（401 が応答になり、枠が戻る）、
    停止後は proxy にも資格情報を返さない（返すと要求が対象へ進む）。
    """
    if relay is None or source != "Proxy":
        return {"response": "Default" if owner is None else "CancelAuth"}
    if owner is not None and (owner.pause_pending() or owner.sends_halted()):
        if owner.pause_pending():
            phase_gate.note_pause(owner)  # 407 を結果と読まず、再開後にやり直す。
        return {"response": "CancelAuth"}
    if key in answered:
        answered.discard(key)  # 打ち切った要求には次が来ないので、記録を残さない。
        return {"response": "CancelAuth"}
    answered.add(key)
    return {
        "response": "ProvideCredentials",
        "username": relay.username,
        "password": relay.password,
    }


class _RoutedCDPSession:
    """Browser CDP 接続上の子 session を通常の send API として扱う。"""

    def __init__(self, connection: _BrowserCDPConnection, session_id: str):
        self._connection = connection
        self._session_id = session_id

    async def send(self, method: str, params: Optional[dict] = None) -> dict:
        return await self._connection.send(
            method,
            params,
            session_id=self._session_id,
        )


class NetworkCapture:
    """Captures HTTP request/response pairs."""

    # 認証ヘッダ退避スロットの origin 数上限（メモリ内のみ・scan 中ずっと保持）。
    _AUTH_HEADER_ORIGIN_LIMIT = 32

    def __init__(self, logger=None, observation_pipeline=None, browser_session=None):
        self.pairs: list[dict] = []
        self.status_counts = collections.Counter()
        # None preserves the historical behaviour of counting every origin.
        # ScanEngine sets this to the configured target/access canonical hosts so
        # third-party script/XHR failures do not inflate coverage warnings.
        self.allowed_hosts: Optional[set] = None
        # Use (url, id(request_object)) as key to avoid collisions when the same URL
        # is requested multiple times concurrently (race condition fix).
        self._pending: dict[tuple, dict] = {}
        # clear() 以降に *送信* された（on_request が発火した）リクエスト数。応答ではなく送信を
        # 数えるので、clear() で捨てた in-flight リクエストの後着応答（unmatched で pairs に入る）で
        # 水増しされず、応答が来ない中断リクエストも送信済みとして計上できる。
        self._requests_since_clear = 0
        # Optional RequestLogger: persists every request/response pair to a
        # JSONL audit log. clear() wipes the in-memory list per page, so the
        # log is the only place a complete request history survives.
        self.logger = logger
        self.observation_pipeline = observation_pipeline
        self.browser_session = browser_session
        self.authentication_active = False
        self._probe_pending = {}
        # ログインフロー中は pairs の request を丸ごと伏せる（url/headers/post_data）。
        # ただし橋渡し用に「認識済みの認証ヘッダ」だけは伏せる前に origin 単位の最新値として
        # この private スロットへ退避する。ここはイミュータブルな監査対象ではなく、シリアライズ
        # 経路（request log / payloads.jsonl / probe ledger / HAR / evidence）からは参照しない。
        self._observed_auth_headers: dict[str, dict] = {}

    def _remember_auth_header(self, request: Request) -> None:
        """認識済みの認証ヘッダだけを origin 単位の最新値としてメモリへ退避する。

        ``authentication_active`` 中は pairs の request を url/headers/post_data ごと伏せる。
        そのためログインフローのトークンはこのスロットからしか橋渡しできない。値は
        ``session_guard`` の正規化を通ったもの（Bearer/Token と既知 API-key）だけを保持し、
        JSONL / probe ledger / HAR / evidence など永続化経路からは参照しない。
        """
        origin = origin_string(getattr(request, "url", "") or "")
        if not origin:
            return
        for name, value in (getattr(request, "headers", None) or {}).items():
            normalized = session_guard._normalize_auth_header(str(name), str(value))
            if not normalized:
                continue
            # 更新時は末尾へ移し、上限超過は最も古い origin から落とす（LRU・無限増加を防ぐ）。
            self._observed_auth_headers.pop(origin, None)
            if len(self._observed_auth_headers) >= self._AUTH_HEADER_ORIGIN_LIMIT:
                self._observed_auth_headers.pop(next(iter(self._observed_auth_headers)), None)
            self._observed_auth_headers[origin] = {
                "method": getattr(request, "method", ""),
                "url": str(request.url),
                "headers": {normalized[0]: normalized[1]},
            }
            return

    def on_request(self, request: Request):
        key = (request.url, id(request))
        if getattr(request, "_vulix_probe_capture", None) is self:
            return
        if key in self._pending:
            return
        self._pending[key] = {
            "url": request.url,
            "method": request.method,
            "resource_type": getattr(request, "resource_type", ""),
            "headers": dict(request.headers),
            "post_data": request.post_data,
            "timestamp": time.time(),
            "_req_id": id(request),
            "_capture_sequence": self._requests_since_clear + 1,
            "_session_id": getattr(self.browser_session, "session_id", ""),
            "_actor": getattr(self.browser_session, "actor", "browser"),
            "_action_id": getattr(self.browser_session, "active_action_id", ""),
            "_redirected_from_req_id": (
                id(request.redirected_from)
                if getattr(request, "redirected_from", None) is not None else None
            ),
        }
        # 認証ヘッダは redaction より前に、非永続のメモリ内スロットへ退避する。
        # ログインフロー中でも橋渡しできる唯一の経路（pairs は伏字のまま）。
        self._remember_auth_header(request)
        if self.authentication_active:
            # 認証欄の名前に依存せず、秘密値を捕捉・永続化しない。
            self._pending[key].update(url="[authentication]", headers={}, post_data="[REDACTED]",
                                      _authentication=True)
        elif (getattr(self, "probe_context", None) is not None
              and getattr(request, "resource_type", "") == "document"
              and getattr(request, "redirected_from", None) is None
              and getattr(request, "frame", None) is getattr(self, "probe_frame", None)):
            # Only navigation requests have an authoritative common browser send boundary.
            self._pending[key]["_probe_context"] = self.probe_context
        if "_probe_context" in self._pending[key]:
            self._pending[key]["_probe_request_object"] = request
            self._probe_pending[key] = self._pending[key]
            request._vulix_probe_capture = self
        self._requests_since_clear += 1
        record = getattr(self.logger, "log_browser_submission", None)
        if callable(record):
            try:
                self._pending[key]["_probe_attempt_id"] = record(self._pending[key])
            except Exception as exc:
                logging.getLogger(__name__).warning("probe_submission_error:%s", type(exc).__name__)

    def on_response(self, response: Response) -> Optional[dict]:
        """応答を対応する要求と組にして記録し、その組を返す（記録済みの重複は ``None``）。"""
        # Match by (url, id(response.request)) so concurrent requests to the same URL
        # are kept separate and don't overwrite each other.
        req_id = id(response.request) if response.request else None
        if getattr(response.request, "_vulix_probe_response_capture", None) is self:
            return
        key = (response.url, req_id)
        bound = self._probe_pending.pop(key, None)
        req = self._pending.pop(key, None) or bound
        if bound is not None and bound.get("_probe_request_object") is response.request:
            response.request._vulix_probe_response_capture = self
        if req is None:
            # Fallback: try matching by URL alone (older Playwright versions)
            for k in list(self._pending):
                if k[0] == response.url and "_probe_context" not in self._pending[k]:
                    req = self._pending.pop(k)
                    break
        if req is None:
            req = {"url": response.url}
        pair = {
            "request": req,
            "response": {
                "_req_id": req_id,
                "url": response.url,
                "status": response.status,
                "headers": dict(response.headers),
                "timestamp": time.time(),
            },
        }
        pair["session_id"] = req.get("_session_id", "")
        pair["actor"] = req.get("_actor", "browser")
        pair["action_id"] = req.get("_action_id", "")
        if req.get("_authentication") or self.authentication_active:
            pair["request"]["_authentication"] = True
            pair["response"].update(url="[authentication]", headers={})
        self.pairs.append(pair)
        try:
            try:
                rtype = response.request.resource_type if response.request else ""
            except Exception:
                # Unknown request types are counted conservatively so a real
                # block is not hidden by an incomplete response object.
                rtype = ""
            in_allowed_host = True
            if self.allowed_hosts:
                in_allowed_host = canonical_host(response.url) in self.allowed_hosts
            if (
                rtype not in ("image", "font", "stylesheet", "media")
                and in_allowed_host
            ):
                self.status_counts[response.status] += 1
        except Exception:
            pass
        if self.logger is not None:
            self.logger.log_http(pair)
        if self.observation_pipeline is not None:
            try:
                from .passive_observation import from_network_capture_pair
                session = self.browser_session
                raw_obs = from_network_capture_pair(
                    pair, source="browser", actor=getattr(session, "actor", "browser"),
                    session_id=getattr(session, "session_id", ""),
                )
                if self.logger is not None and getattr(self.logger, "enabled", False):
                    raw_obs["_already_logged_to_audit"] = True
                self.observation_pipeline.ingest(raw_obs)
            except Exception as exc:
                import logging
                logging.getLogger(__name__).debug("network capture observation ingest failed: %s", type(exc).__name__)
        return pair

    async def enrich_response(self, response: Response):
        """Asynchronously get response body text.

        Playwright's ``response.text()`` does a strict UTF-8 decode of the raw
        body and raises ``UnicodeDecodeError`` on non-UTF-8 / binary content,
        which would silently drop the body. Fall back to a resilient decode of
        the raw bytes so we still capture (and can scan) such responses.
        """
        try:
            if self.authentication_active or any(
                p["request"].get("_authentication")
                and p["response"].get("_req_id") == id(response.request) for p in self.pairs
            ):
                return
            try:
                body = await response.text()
            except UnicodeDecodeError:
                from .textio import safe_decode
                # 本文は 50KB でキャップする。limit を渡すことで、gzip 応答でも
                # 展開量を 50KB に抑える（gzip bomb 対策）。
                body = safe_decode(await response.body(), limit=50000)
            for pair in reversed(self.pairs):
                if (response.request is not None
                        and pair["response"].get("_req_id") == id(response.request)
                        and pair["response"]["url"] == response.url):
                    pair["response"]["body"] = body[:50000]  # cap at 50KB
                    if self.observation_pipeline is not None:
                        try:
                            from .passive_observation import from_network_capture_pair
                            session = self.browser_session
                            raw_obs = from_network_capture_pair(
                                pair, source="browser", actor=getattr(session, "actor", "browser"),
                                session_id=getattr(session, "session_id", ""),
                            )
                            raw_obs["_already_logged_to_audit"] = True
                            self.observation_pipeline.ingest(raw_obs)
                        except Exception as exc:
                            import logging
                            logging.getLogger(__name__).debug("network capture enrich observation failed: %s", type(exc).__name__)
                    context = pair["request"].get("_probe_context")
                    if context and context.get("check") in {"browser_flow", "browser_recovery"} and self.logger:
                        from .probe_ledger import Transport
                        self.logger.observe_request(context, pair["request"].get("_probe_attempt_id"), pair, Transport.PLAYWRIGHT)
                    break
        except Exception:
            pass

    def latest(self) -> Optional[dict]:
        return self.pairs[-1] if self.pairs else None

    def latest_for_url(self, url: str, *, match_query: bool = True) -> Optional[dict]:
        """Return the newest captured pair for a specific URL, ignoring assets loaded later."""
        target = (url or "").split("#", 1)[0]
        target_parsed = urlparse(target)
        for pair in reversed(self.pairs):
            req_url = (pair.get("request", {}).get("url") or "").split("#", 1)[0]
            resp_url = (pair.get("response", {}).get("url") or "").split("#", 1)[0]
            if match_query and (req_url == target or resp_url == target):
                return pair
            if not match_query:
                for candidate in (req_url, resp_url):
                    parsed = urlparse(candidate)
                    target_path = target_parsed.path or "/"
                    candidate_path = parsed.path or "/"
                    if (
                        parsed.scheme == target_parsed.scheme
                        and parsed.netloc == target_parsed.netloc
                        and candidate_path == target_path
                    ):
                        return pair
        return None

    def best_pair_for_page(self, url: str) -> Optional[dict]:
        """検査対象ページを最もよく表す request/response ペアを選ぶ。

        フォーム送信 / URL パラメータ注入の後、ページはアナリティクスや
        トラッキングのビーコン（多くは別オリジンの ``POST``）や、あとから
        読まれるサブリソース（css/js/画像）も送信しうる。そのため単純に
        ``latest()`` を採ると、レポートの「リクエスト/レスポンス」が検査対象
        ではない別 URL（例: analytics）になってしまう。

        優先順位: (1) 対象 URL の完全一致（パス一致・クエリ無視） →
        (2) 同一オリジンで ``Content-Type`` が HTML の最新レスポンス（＝文書本体）
        → (3) 同一オリジンの最新レスポンス。いずれも無ければ ``None``。
        呼び出し側で最後の手段として ``latest()`` にフォールバックできる。
        """
        exact = self.latest_for_url(url, match_query=False)
        if exact:
            return exact
        target = urlparse((url or "").split("#", 1)[0])
        same_origin: Optional[dict] = None
        same_origin_html: Optional[dict] = None
        for pair in reversed(self.pairs):
            resp = pair.get("response", {}) or {}
            req = pair.get("request", {}) or {}
            cand = urlparse((resp.get("url") or req.get("url") or "").split("#", 1)[0])
            if cand.scheme != target.scheme or cand.netloc != target.netloc:
                continue  # 別オリジン（アナリティクス等）は除外
            if same_origin is None:
                same_origin = pair  # reversed なので最新の同一オリジン
            ctype = ""
            for k, v in (resp.get("headers") or {}).items():
                if str(k).lower() == "content-type":
                    ctype = str(v).lower()
                    break
            if "html" in ctype:
                same_origin_html = pair  # 文書本体（最新）
                break
        return same_origin_html or same_origin

    def clear(self):
        self.pairs.clear()
        self._pending.clear()
        self._requests_since_clear = 0
        # _observed_auth_headers はページ遷移をまたいで保持する（ログインフローの
        # トークンを後続ページの httpx 検査へ橋渡しするため）。永続化はしない。

    def probe_window_requests(self) -> list:
        """clear() 以降に捕捉した request dict のスナップショット（純粋参照）。

        完了 pair の request と in-flight の pending（応答未着で pairs に載っていない
        request）を束ねて返す。JS 制御フォーム（fetch JSON 送信）の検出は probe 直後に行
        われるため、応答未着の fetch request も根拠に含める必要がある（応答は probe 返却後
        に着信することが実測されている）。赤字化済み（``authentication_active`` 中）の
        request もそのまま含む（parse で除外される）。
        """
        snapshot = [
            p.get("request") for p in (self.pairs or []) if isinstance(p, dict)
        ]
        snapshot.extend(
            v for v in getattr(self, "_pending", {}).values() if isinstance(v, dict)
        )
        return [r for r in snapshot if isinstance(r, dict)]

    def request_count(self) -> int:
        """clear() 以降に *送信* されたリクエスト数（on_request 発火回数）。
        応答ではなく送信を数えるのが要点:
        - clear() で捨てた in-flight リクエストの後着応答は on_request を発火させないので
          水増ししない（`pairs` を数えると unmatched 応答で誤増加する）。
        - 応答が来ない中断リクエスト（navigation interrupt）も on_request 済みなので計上できる。

        submit 直前と直後の差分を見ることで、fill script の validation XHR や背景 polling では
        なく *submit 自体* が送ったリクエストだけを送達証拠にできる。
        """
        return self._requests_since_clear

    def status_summary(self) -> dict:
        """スキャン全体で捕捉した HTTP status を集計する。"""
        return bucketize_status_counts(self.status_counts)


def build_browser_context_options(
    *,
    target_url: str = "",
    tls_config: Any = None,
    proxy: str = "",
    user_agent: str = "",
    extra_headers: Optional[dict[str, Any]] = None,
    header_scope_origins: Optional[list[str]] = None,
    header_scope_enforce: bool = True,
    expect_late_headers: bool = False,
    viewport: Optional[dict[str, int]] = None,
) -> dict[str, Any]:
    """BrowserContext 生成用オプション dict を構築する純粋関数。"""
    use_scoped_headers = bool(extra_headers and header_scope_origins)
    scoped_headers_possible = bool(
        header_scope_enforce
        and header_scope_origins
        and (extra_headers or expect_late_headers)
    )
    block_service_workers = scoped_headers_possible

    ctx_kwargs: dict[str, Any] = {
        "viewport": viewport or {"width": 1280, "height": 800},
        "user_agent": user_agent or BrowserManager.DEFAULT_USER_AGENT,
    }
    if tls_config is not None and hasattr(tls_config, "playwright_context_options"):
        ctx_kwargs.update(tls_config.playwright_context_options(target_url))
    if proxy:
        ctx_kwargs["proxy"] = _playwright_proxy_options(proxy)
    if extra_headers and not use_scoped_headers:
        # Keep header names case-preserving but de-dupe case-insensitive collisions
        # so Playwright doesn't reject duplicates.
        seen: dict[str, str] = {}
        for k, v in extra_headers.items():
            seen[k.lower()] = str(v)
            ctx_kwargs.setdefault("extra_http_headers", {})[k] = str(v)
    if block_service_workers:
        ctx_kwargs["service_workers"] = "block"
    return ctx_kwargs


def prepare_cloned_cookies(cookies: Optional[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """既存 BrowserContext の Cookie 一覧を新 context へ安全に複製するための純粋関数。"""
    if not cookies:
        return []
    cloned: list[dict[str, Any]] = []
    for c in cookies:
        if not isinstance(c, dict):
            continue
        name = c.get("name")
        value = c.get("value")
        if not name or value is None:
            continue
        item: dict[str, Any] = {
            "name": str(name),
            "value": str(value),
        }
        if "url" in c and c["url"]:
            item["url"] = str(c["url"])
        else:
            item["domain"] = str(c.get("domain") or "")
            item["path"] = str(c.get("path") or "/")
        for opt in ("expires", "httpOnly", "secure", "sameSite"):
            if opt in c and c[opt] is not None:
                item[opt] = c[opt]
        cloned.append(item)
    return cloned


def prepare_cloned_storage_state(
    state: Optional[dict[str, Any]],
) -> Optional[dict[str, Any]]:
    """Playwright ``storage_state`` を新 context へ渡す前に正規化する純粋関数。

    Cookie は ``prepare_cloned_cookies`` で不正値を除去し、origins（localStorage）は
    形の整った項目だけ残す。Cookie だけ複製すると SPA の JWT 等が worker で失われ
    黙った偽陰性になるため、storage_state ごと渡す経路の前処理として使う。
    """
    if not isinstance(state, dict):
        return None
    cookies = prepare_cloned_cookies(state.get("cookies"))
    origins: list[dict[str, Any]] = []
    raw_origins = state.get("origins")
    if isinstance(raw_origins, list):
        for entry in raw_origins:
            if not isinstance(entry, dict):
                continue
            origin = entry.get("origin")
            if not origin:
                continue
            local_storage: list[dict[str, str]] = []
            for item in entry.get("localStorage") or []:
                if not isinstance(item, dict):
                    continue
                name = item.get("name")
                if name is None or name == "":
                    continue
                local_storage.append({
                    "name": str(name),
                    "value": str(item.get("value") if item.get("value") is not None else ""),
                })
            origins.append({
                "origin": str(origin),
                "localStorage": local_storage,
            })
    return {"cookies": cookies, "origins": origins}


_TEST_VALUE_META_JS = """(form) => {
    const controls = Array.from(form.querySelectorAll('input, textarea, select')).map((el, index) => ({
        index, name: el.name || '', id: el.id || '', tag: el.tagName,
        type: (el.type || 'text').toLowerCase(), placeholder: el.placeholder || '',
        value: el.value, checked: !!el.checked, valid: !el.validity || el.validity.valid,
        disabled: !!el.disabled,
        options: el.options ? Array.from(el.options).map(o => o.value) : [],
        constraints: Object.fromEntries(['min','max','step','maxlength','minlength','pattern','required']
            .map(k => [k, el.getAttribute(k)]))
    }));
    const action = form.action || window.location.href;
    const method = (form.method || 'GET').toUpperCase();
    const fingerprint = JSON.stringify([action, method, form.enctype,
        controls.map(c => [c.index,c.name,c.id,c.tag,c.type,c.disabled,c.constraints,c.options,
            ['checkbox','radio'].includes(c.type) ? c.value : null])]);
    return {action, method, fingerprint, controls};
}"""

_TEST_VALUE_FILL_JS = """
    const currentMeta = (%s)(form);
    if (!form.isConnected || currentMeta.fingerprint !== expectedFingerprint)
        return {success:false, error:'form changed'};
    const controlsForValues = Array.from(form.querySelectorAll('input, textarea, select'));
    const valuePlans = new Map(controlsForValues.map((el,i) => [el, plans[i]]));
    const invalidIds = [];
    let unsatisfied = false;
    function applyChoiceState() {
        // radio の自動排他より先に全 false を適用し、グループを一括で復元する。
        [false, true].forEach(checked => controlsForValues.forEach(el => {
            if (valuePlans.get(el)?.checked === checked) el.checked = checked;
        }));
    }
    function fillSafeControl(el) {
        const plan = valuePlans.get(el);
        if (!plan || plan.keep) return;
        const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value')?.set;
        const put = value => { if (setter) setter.call(el, value); else el.value = value; dispatchEvents(el); };
        put(plan.value);
        if (plan.configured && ((el.validity && !el.validity.valid) || el.value !== String(plan.value))) {
            invalidIds.push(plan.rule_id);
            put(plan.builtin);
        }
        if (el.validity && !el.validity.valid) unsatisfied = true;
    }
""" % _TEST_VALUE_META_JS


class BrowserManager:
    """Manages Playwright browser and provides helper methods."""

    # Chromium context の User-Agent。page 観測系スキャナの直接 GET（BaseScanner._get）も
    # 同じ UA を送り、UA/Accept で document を出し分ける origin/CDN で bot 変種を掴まないようにする。
    DEFAULT_USER_AGENT = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    )

    def __init__(
        self,
        headless: bool = False,
        timeout: int = 30,
        monitor=None,
        auth_user: str = "",
        auth_pass: str = "",
        proxy: str = "",
        sleep_factor: float = 1.0,
        extra_headers: Optional[dict] = None,
        tls_config: Optional[TLSConfig] = None,
        target_url: str = "",
        header_scope_origins: Optional[set] = None,
        header_scope_enforce: bool = True,
        expect_late_headers: bool = False,
        popup_header_intercept: bool = False,
        request_logger=None,
        mfa_solver=None,
    ):
        from .browser_session import BrowserSession
        self.browser_session = BrowserSession(actor="scanner", mode="scan")
        self.browser_session.set_scope({"target_url": target_url})
        from .runtime_scope_guard import ScopePolicy
        self.browser_session.scope_policy = ScopePolicy(
            target_urls=(target_url,) if target_url else (),
        )
        self.headless = headless
        self.timeout = timeout * 1000  # ms
        self.monitor = monitor
        self.auth_user = auth_user
        self.auth_pass = auth_pass
        self.session_cookie_names: set[str] = set()
        # MFA（2FA）ソルバ。設定時はログイン後のワンタイムコード入力を自動化。
        # None なら従来どおり MFA 段は何もしない。
        self.mfa_solver = mfa_solver
        # 空白のみ/scheme 欠落/不正値を正規化（不正なら実行前に明示エラー）。
        # そのまま launch に渡すと Playwright が "Invalid URL" で落ちるため。
        self.proxy = normalize_proxy_server(proxy)  # e.g. "http://127.0.0.1:8080"
        # 認証付き proxy のとき init で起動する手元の中継（ブラウザへは資格情報を渡さない）。
        self._proxy_relay = None
        self.on_proxy_error = None
        self.sleep_factor = sleep_factor
        self.tls_config = tls_config or TLSConfig()
        self.target_url = target_url
        # Custom HTTP headers (Authorization, X-API-Key, …). When explicit
        # origins are known they are added per request; otherwise the legacy
        # context-wide behavior is preserved.
        self.extra_headers: dict[str, str] = dict(extra_headers or {})
        # create_worker が作った WorkerBrowser。header/cookie refresh を全 context へ配る。
        self._active_workers: list = []
        self.header_scope_enforce = bool(header_scope_enforce)
        self.expect_late_headers = bool(expect_late_headers)
        self.popup_header_intercept = bool(popup_header_intercept)
        self.header_scope_origins = (
            set(header_scope_origins or ())
            if self.header_scope_enforce
            else set()
        )
        self._header_intercept_mode: str = "none"
        self._header_route_active: bool = False
        self._header_cdp_fallback_warned: bool = False
        self._header_route_fallback_warned: bool = False
        self._header_request_fallback_warned: bool = False
        self._header_scope_disabled_warned: bool = False
        self._popup_header_intercept_warned: bool = False
        self._context_wide_headers_active: bool = False
        self._service_worker_block_fallback_warned: bool = False
        # page ごとの記録の鍵は page の object。id() は閉じた page のものが新しい page に
        # 使い回され、「設定済み」と誤判定してヘッダが付かなくなる。
        self._header_attached_pages: set = set()
        self._header_explicit_target_ids: set[str] = set()
        self._header_attach_tasks: dict[Any, asyncio.Task] = {}
        self._header_cdp_sessions: dict[Any, Any] = {}
        self._header_browser_cdp: Optional[_BrowserCDPConnection] = None
        self._header_browser_session_id: str = ""
        self._header_auto_target_sessions: dict[str, str] = {}
        self._header_auto_attach_active: bool = False
        self._header_debug_port: Optional[int] = None
        self._header_target_tasks: set[asyncio.Task] = set()
        self._header_page_tasks: set[asyncio.Task] = set()
        self._header_pause_tasks: set[asyncio.Task] = set()
        # 答えた認証要求の記録（session ごと）。鍵は session の object か session id の文字列。
        # object を鍵が持つので、記録が残る間は別の session と取り違えない。
        self._header_auth_answered: dict = {}
        self._header_interception_closing: bool = False
        self._playwright = None
        self._browser: Optional[Browser] = None
        self._context: Optional[BrowserContext] = None
        # 権限付きの検査だけ phase_gate.prepare_launch が立てる。先読みオフの一時 profile で起動する。
        self.require_prefetch_off = False
        self.on_profile_leak = None
        self._profile_dir = ""
        self._profile_context: Optional[BrowserContext] = None
        self.page: Optional[Page] = None
        self.request_logger = request_logger
        self.network = NetworkCapture(logger=request_logger, browser_session=self.browser_session)
        self._runtime_scope_route = None
        self.dialog_fired: bool = False
        # 累積ダイアログ発火数（reset_dialog では戻さない）。stored-XSS flood の検知に使い、
        # 1 ページの attack で閾値超え発火したら recreate_page で wedge をクリアする。
        self.dialog_total: int = 0
        # dismiss 失敗（未解消で wedge した可能性）の直接フラグ（recreate 判定に使用）。
        self.dialog_dismiss_failed: bool = False
        # navigate 成功時に best-effort で控える origin 別 sessionStorage。
        # recreate_page が wedge した old page 読取に依存せずこれを init script で seed する。
        self._last_session_storage: dict[str, str] = {}
        self.dialog_message: str = ""
        self.dialog_screenshot_b64: str = ""  # Screenshot taken right when alert fires
        # 初回セットアップの scoped-header 方針（_wire_current_page が参照）。
        self._use_scoped_headers: bool = False
        self.last_login_url: str = ""
        self.last_login_success: bool = False
        self.last_navigation_error: str = ""
        self.last_navigation_status: Optional[int] = None
        # 直近の probe 送達が成功したか。fill_and_submit_form/test_url_param が毎回設定する。
        # 送達失敗（form 送信の沈黙 swallow・navigate 失敗）を observability へ表面化させる観測用
        # フラグで、判定には関与しない（scanner が _apply_ip 後に読んで transport_error を記録）。
        self.last_probe_delivered: bool = True
        self.last_probe_delivery_reason: str = "not_submitted"

    @property
    def _active_proxy_relay(self):
        """使用中の中継（無ければ None。worker は親のものを使う）。"""
        return getattr(getattr(self, "_real", self), "_proxy_relay", None)

    @property
    def _browser_proxy(self) -> str:
        """Playwright へ渡す proxy URL。中継があれば中継。"""
        relay = self._active_proxy_relay
        return relay.url if relay else getattr(self, "proxy", "")

    def _context_options(self) -> dict[str, Any]:
        """BrowserContext 生成用のオプション dict を構築する。"""
        return build_browser_context_options(
            target_url=getattr(self, "target_url", ""),
            tls_config=getattr(self, "tls_config", None),
            proxy=self._browser_proxy,
            user_agent=getattr(self, "DEFAULT_USER_AGENT", ""),
            extra_headers=getattr(self, "extra_headers", None),
            header_scope_origins=getattr(self, "header_scope_origins", None),
            header_scope_enforce=getattr(self, "header_scope_enforce", True),
            expect_late_headers=getattr(self, "expect_late_headers", False),
        )

    async def init(self):
        """Launch browser and create page."""
        try:
            await self._init()
        except BaseException:
            # 起動の失敗や中止で、一時 profile と中継の待ち受けを残さない。
            try:
                await self._discard_profile()
            finally:
                relay = getattr(self, "_proxy_relay", None)
                if relay:
                    self._proxy_relay = None
                    await relay.close()
            raise

    async def _init(self):
        if self.extra_headers and not self.header_scope_enforce:
            await self._warn_header_scope_disabled()
        self._playwright = await async_playwright().start()
        use_scoped_headers = bool(self.extra_headers and self.header_scope_origins)
        scoped_headers_possible = bool(
            self.header_scope_enforce
            and self.header_scope_origins
            and (self.extra_headers or self.expect_late_headers)
        )
        block_service_workers = scoped_headers_possible
        authority = getattr(self, "require_prefetch_off", False)
        # 権限付きでは --disable-features を渡さない。渡すと Playwright の既定の無効化一覧が丸ごと
        # 上書きされ、browser 自身の通信をする機能が有効に戻る (site isolation は別の引数で切る)。
        # 名前解決は中継の側で行い、browser には loopback の中継以外を解決させない。
        launch_args = ["--disable-web-security",
                       "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1" if authority
                       else "--disable-features=IsolateOrigins",
                       *getattr(self, "extra_launch_args", ())]
        if scoped_headers_possible and self.popup_header_intercept:
            # Playwright の CDPSession.send() は flatten された子 session_id を
            # 指定できない。loopback の一時 endpoint から browser CDP へ接続し、
            # popup target を停止中の同一 session で設定・再開できるようにする。
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                    probe.bind(("127.0.0.1", 0))
                    self._header_debug_port = probe.getsockname()[1]
                await self._warn_popup_header_intercept()
                launch_args.extend([
                    "--remote-debugging-address=127.0.0.1",
                    f"--remote-debugging-port={self._header_debug_port}",
                ])
            except Exception:
                self._header_debug_port = None
        launch_kwargs: dict = {"headless": self.headless, "args": launch_args}
        if getattr(self, "_proxy_relay", None):
            await self._proxy_relay.close()
        self._proxy_relay = await start_proxy_relay(
            self.proxy, ca_cert=getattr(getattr(self, "tls_config", None), "ca_cert", ""),
            on_error=getattr(self, "on_proxy_error", None), allow_unauthenticated=True)
        if authority:
            # browser 自身の通信は判定口を通らないので、中継で承認した宛先だけに限る。
            if self._proxy_relay is None:
                if self.proxy:
                    raise phase_gate.PhaseUnsupported(["authority_proxy_unsupported"])
                self._proxy_relay = SocksGate()
                await self._proxy_relay.start()
            self._proxy_relay.approved = set()  # 判定口が張られるまでは何も通さない。
        if self._browser_proxy:
            launch_kwargs["proxy"] = _playwright_proxy_options(self._browser_proxy)
        if authority:
            self._browser = await self._launch_prefetch_off(launch_kwargs)
        else:
            self._browser = await self._playwright.chromium.launch(**launch_kwargs)
        self.browser_session.engine = getattr(getattr(self._browser, "browser_type", None), "name", "chromium")
        capabilities = {"navigate", "click", "fill", "observe", "pause", "handoff", "resume"}
        if self.browser_session.engine == "chromium":
            capabilities.update({"cdp", "target_attach", "screencast"})
        self.browser_session.engine_capabilities = frozenset(capabilities)
        self.browser_session.activate()
        ctx_kwargs = self._context_options()
        try:
            self._context = await self._browser.new_context(**ctx_kwargs)
        except TypeError:
            if not block_service_workers or "service_workers" not in ctx_kwargs:
                raise
            # 古い Playwright は service_workers を受け付けない。この場合も scan を
            # 中断せず、該当オプションだけ外してリクエスト単位の傍受を試す。
            ctx_kwargs.pop("service_workers", None)
            await self._warn_service_worker_block_fallback()
            self._context = await self._browser.new_context(**ctx_kwargs)
        self._context_wide_headers_active = bool(
            self.extra_headers and not use_scoped_headers
        )
        self._header_intercept_mode = (
            "context" if self._context_wide_headers_active else "none"
        )
        if self.header_scope_origins:
            try:
                self._context.on("page", self._on_header_context_page)
            except Exception:
                # main/worker page は明示 attach するため、イベント購読に失敗しても
                # スキャンを止めない。popup はヘッダなしのフェイルクローズになる。
                pass
        self._use_scoped_headers = use_scoped_headers
        self.page = await self._context.new_page()
        await self._wire_current_page()

    async def _launch_prefetch_off(self, launch_kwargs: dict) -> Browser:
        """先読みを切った一時 profile で full の Chromium を起動する。確かめられなければ例外。

        先読み (Speculation Rules) の要求は CDP Fetch に出ないので、ブラウザに出させない。
        headless shell は profile の設定を読まないので使わず、通常の起動へも戻さない。
        """
        try:
            self._profile_dir = tempfile.mkdtemp(prefix="wscan-profile-")  # 本人だけが読める (0700)。
            os.mkdir(os.path.join(self._profile_dir, "Default"))
            with open(os.path.join(self._profile_dir, "Default", "Preferences"), "w", encoding="utf-8") as fh:
                json.dump(_PREFETCH_OFF_PREFERENCES, fh)
            self._profile_context = await self._playwright.chromium.launch_persistent_context(
                self._profile_dir, channel="chromium", **launch_kwargs)
            # ブラウザが読んだ値を確かめる。この画面は通信せず、headless shell には無い。
            page = await self._profile_context.new_page()
            await page.goto("chrome://prefs-internals", timeout=10_000)
            loaded = json.loads(await page.evaluate("document.body.innerText"))
            await page.close()
            if loaded["net"]["network_prediction_options"]["value"] != 2 or not self._profile_context.browser:
                raise RuntimeError("prefetch preference was not applied")
        except Exception as exc:
            raise phase_gate.PhaseUnsupported(["prefetch_off_browser_unavailable"]) from exc
        return self._profile_context.browser

    async def _discard_profile(self) -> None:
        """一時 profile の browser を閉じてから消す。中止されても最後まで行う。"""
        path = getattr(self, "_profile_dir", "")
        if not path:
            return
        context, self._profile_context, self._profile_dir = self._profile_context, None, ""

        async def discard() -> None:
            with contextlib.suppress(Exception):
                if context is not None:
                    await asyncio.wait_for(context.close(), _PLAYWRIGHT_STOP_TIMEOUT)
            with contextlib.suppress(Exception):  # 閉じられなかった browser は driver ごと止める。
                await asyncio.wait_for(self._playwright.stop(), _PLAYWRIGHT_STOP_TIMEOUT)
            shutil.rmtree(path, ignore_errors=True)
            if os.path.exists(path):  # Cookie 等が残り得るので黙らない。
                console.print(f"[yellow]一時 profile を消せませんでした。手で削除してください: {path}[/yellow]")
                if self.on_profile_leak:
                    self.on_profile_leak("phase_browser_profile_not_removed")

        cleanup, cancelled = asyncio.ensure_future(discard()), False
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                cancelled = True
        cleanup.result()
        if cancelled:
            raise asyncio.CancelledError

    async def _wire_current_page(self) -> None:
        """self.page に既定 timeout・ネットワーク傍受・dialog ハンドラを配線する（初回セットアップ）。

        recreate_page から WorkerBrowser（BrowserManager.__init__ を経ず _use_scoped_headers
        等を持たない並行ワーカー）でも呼ばれるため、__init__ 専用フィールドは getattr 既定で参照し
        AttributeError で配線が丸ごと失敗（新 page が timeout/network/dialog 未配線のまま残る）のを防ぐ。
        """
        if getattr(self, "_use_scoped_headers", False):
            # 最初のナビゲーションより前に Fetch.enable の完了を保証する。
            await self._activate_scoped_header_interception(self.page)
            if getattr(self, "_header_intercept_mode", "none") == "cdp":
                # 失敗時は context の page イベントによる現行方式を維持する。
                await self._activate_header_target_auto_attach()
        self.page.set_default_timeout(self.timeout)

        # Set up network interception
        self.page.on("request", self.network.on_request)
        self.page.on("response", self._on_response)

        # Set up dialog handler (for XSS detection)
        self.page.on("dialog", lambda dialog, page=self.page: self._capture_dialog(dialog, page))

    # 受動的な静的資産（CDN の script/CSS/画像等）。allow_passive_assets 時だけ scope 外 GET を通す。
    _PASSIVE_RESOURCE_TYPES = frozenset({"stylesheet", "image", "media", "font", "script", "texttrack", "manifest"})

    async def install_runtime_scope_guard(self, policy, *, on_block=None, target_only: bool = True,
                                          allow_passive_assets: bool = False) -> bool:
        """Playwright の全リクエストと redirect hop を送信前に scope 判定する（context route）。

        判定は httpx と共通の ``runtime_scope_decision``。popup・iframe・form submit も同じ
        context を通るため捕捉する。parallel worker の context にも ``create_worker`` が張る。
        ``_runtime_scope_paused_contexts`` にある context（ログイン中）は判定せず通す。
        限界: Playwright の route は redirect chain の最初の URL でしか呼ばれないため、
        ブラウザが内部で追う 30x の転送先はここでは判定できない（httpx は hop ごとに判定）。
        判定は ``_runtime_scope_check`` としても保持し、chain を終端するヘッダ route も先に呼ぶ。
        """
        if self._context is None:
            return False
        from wscan.runtime_scope_guard import runtime_scope_decision
        from wscan.request_logger import redact_url

        manager = self

        def _allowed(request) -> bool:
            """許可なら True。拒否は on_block に記録する。判定例外は拒否（fail-closed）。"""
            try:
                paused = getattr(manager, "_runtime_scope_paused_contexts", None)
                if paused:
                    # ログイン中の context だけ止める。context が特定できなければ判定する。
                    try:
                        if request.frame.page.context in paused:
                            return True
                    except Exception:
                        pass
                url = str(request.url)
                resource_type = str(getattr(request, "resource_type", "") or "")
                passive = (
                    allow_passive_assets
                    and resource_type in BrowserManager._PASSIVE_RESOURCE_TYPES
                    and str(getattr(request, "method", "GET")).upper() in ("GET", "HEAD")
                )
                if getattr(request, "redirected_from", None) is not None:
                    source_action = "redirect"
                elif callable(getattr(request, "is_navigation_request", None)) and request.is_navigation_request():
                    source_action = "navigation"
                else:
                    source_action = resource_type or "fetch"
                decision = runtime_scope_decision(
                    url, policy, target_only=target_only,
                    source_action=source_action, actor="playwright",
                )
            except Exception:
                return False
            if passive and decision.reason == "out_of_scope_destination":
                # 受動的な静的資産は scope 外でも読む。除外・正規化失敗は止めたまま。
                return True
            if not decision.allowed and on_block is not None:
                try:
                    on_block(redact_url(url), decision.reason, source_action)
                except TypeError:
                    # 旧来の 2 引数 callback 互換。
                    try:
                        on_block(redact_url(url), decision.reason)
                    except Exception:
                        pass
                except Exception:
                    pass
            return decision.allowed

        async def _scope_route(route):
            try:
                if not _allowed(route.request):
                    await route.abort()
                    return
                fallback = getattr(route, "fallback", None)
                if callable(fallback):
                    await fallback()
                else:
                    await route.continue_()
            except Exception:
                try:
                    await route.abort()
                except Exception:
                    pass

        try:
            # 権限付きの検査は route を張らない（認証要求が判定口へ来なくなる）。判定口が同じ判定を呼ぶ。
            if not getattr(self, "require_prefetch_off", False):
                await self._context.route("**/*", _scope_route)
            self._runtime_scope_route = (self._context, _scope_route)
            self._runtime_scope_check = _allowed
            return True
        except Exception:
            self._runtime_scope_route = None
            return False

    async def clear_runtime_scope_guard(self) -> None:
        runtime_scope_route = getattr(self, "_runtime_scope_route", None)
        if not runtime_scope_route:
            return
        context, handler = runtime_scope_route
        self._runtime_scope_route = None
        self._runtime_scope_check = None
        try:
            await context.unroute("**/*", handler)
        except Exception:
            pass

    async def _on_response(self, response: Response):
        # 本文の取得を待つ間に別の応答が届くので、latest() ではなくこの応答の組を配る。
        pair = self.network.on_response(response)
        if not phase_gate.body_read_would_send(self, response):
            await self.network.enrich_response(response)
        if self.monitor and pair:
            from .request_logger import screen_exchange
            request, reply = screen_exchange(pair)
            await self.monitor.emit_request(request)
            await self.monitor.emit_response(reply)

    async def _emit_header_notice(self, message: str) -> None:
        """ヘッダ関連の重要通知を monitor または CLI へ出す。"""
        if self.monitor:
            try:
                await self.monitor.emit_status(message, "running")
                return
            except Exception:
                # 通知障害でスキャンを中断せず、CLI へ表示して見落としを防ぐ。
                pass
        console.print(f"[yellow]{message}[/yellow]")

    async def _warn_header_cdp_fallback(self) -> None:
        """CDP から従来 route 方式への切替を、値を含めず一度だけ通知する。"""
        if self._header_cdp_fallback_warned:
            return
        self._header_cdp_fallback_warned = True
        await self._emit_header_notice(
            "CDP による傍受を有効化できないため従来方式で継続します。"
            "ストリーミング応答（SSE 等）が途中で切れる可能性があります"
        )

    async def _warn_header_route_fallback(self) -> None:
        """ルート登録失敗の通知を、ヘッダ値を含めず一度だけ出す。"""
        if self._header_route_fallback_warned:
            return
        self._header_route_fallback_warned = True
        await self._emit_header_notice(
            "リクエスト単位のヘッダ付与を有効化できず、"
            "コンテキスト全体へ適用します"
            "（第三者サブリソースにも送信され得ます）"
        )

    async def _warn_header_scope_disabled(self) -> None:
        """明示的なスコープ制御無効化を、ヘッダ値なしで一度だけ通知する。"""
        if self._header_scope_disabled_warned:
            return
        self._header_scope_disabled_warned = True
        await self._emit_header_notice(
            "認証ヘッダのスコープ制御が無効です。"
            "コンテキスト全体へ適用するため、第三者サブリソースにも"
            "認証ヘッダが送信されます"
        )

    async def _warn_popup_header_intercept(self) -> None:
        """DevTools ポートを開く明示 opt-in を、値なしで一度だけ通知する。"""
        if self._popup_header_intercept_warned:
            return
        self._popup_header_intercept_warned = True
        await self._emit_header_notice(
            "popup 傍受のためローカル DevTools ポートを開きます。"
            "同一ホストの他プロセスからブラウザを操作され得るため、"
            "共有ホストでは使用しないでください"
        )

    async def _warn_service_worker_block_fallback(self) -> None:
        """Service Worker 無効化不可の通知を、値を含めず一度だけ出す。"""
        if self._service_worker_block_fallback_warned:
            return
        self._service_worker_block_fallback_warned = True
        await self._emit_header_notice(
            "Service Worker を無効化できないため、一部のリクエストでは"
            "リクエスト単位のヘッダ付与が適用されない可能性があります"
        )

    async def _warn_header_request_fallback(self) -> None:
        """リクエスト単位の付与失敗を、ヘッダ値を含めず一度だけ通知する。"""
        if self._header_request_fallback_warned:
            return
        self._header_request_fallback_warned = True
        await self._emit_header_notice(
            "リクエスト単位のヘッダ付与に失敗したため、"
            "該当リクエストは認証ヘッダなしで実行しました"
        )

    async def _find_debugger_websocket_url(self) -> str:
        """loopback の DevTools endpoint が起動するまで短時間だけ待つ。"""
        if not self._header_debug_port:
            return ""
        endpoint = (
            f"http://127.0.0.1:{self._header_debug_port}/json/version"
        )
        deadline = asyncio.get_running_loop().time() + 0.5
        while asyncio.get_running_loop().time() < deadline:
            try:
                def _read_version():
                    with urllib.request.urlopen(endpoint, timeout=0.3) as response:
                        return json.loads(response.read())

                version = await asyncio.to_thread(_read_version)
                websocket_url = str(version.get("webSocketDebuggerUrl") or "")
                if websocket_url:
                    return websocket_url
            except Exception:
                await asyncio.sleep(0.05)
        return ""

    def _on_header_browser_cdp_event(
        self,
        method: str,
        params: dict,
        session_id: str,
    ) -> None:
        """browser CDP の同期通知を、停止を残さない非同期処理へ渡す。"""
        if self._header_interception_closing:
            return
        if method == "Target.attachedToTarget":
            if session_id != self._header_browser_session_id:
                return
            try:
                task = asyncio.create_task(
                    self._enable_fetch_for_attached_header_target(params)
                )
            except Exception:
                return
            self._header_target_tasks.add(task)
            task.add_done_callback(self._header_target_tasks.discard)
            return
        if method == "Target.detachedFromTarget":
            detached_session_id = str(params.get("sessionId") or "")
            for target_id, current_session_id in tuple(
                self._header_auto_target_sessions.items()
            ):
                if current_session_id == detached_session_id:
                    self._header_auto_target_sessions.pop(target_id, None)
            self._header_auth_answered.pop(detached_session_id, None)
            return
        if method in {"Fetch.requestPaused", "Fetch.authRequired"} and session_id:
            cdp = self._header_browser_cdp
            if cdp is not None:
                dispatch = (
                    self._dispatch_fetch_request_paused
                    if method == "Fetch.requestPaused"
                    else self._dispatch_fetch_auth_required
                )
                dispatch(_RoutedCDPSession(cdp, session_id), params)

    async def _enable_fetch_for_attached_header_target(
        self,
        event: dict,
    ) -> None:
        """停止中の page target へ Fetch を設定し、必ず再開する。"""
        target_info = event.get("targetInfo") or {}
        target_id = str(target_info.get("targetId") or "")
        target_type = str(target_info.get("type") or "")
        cdp_session_id = str(event.get("sessionId") or "")
        cdp = self._header_browser_cdp
        try:
            if (
                cdp is not None
                and target_type in {"page", "tab"}
                and target_id
                and cdp_session_id
                and target_id not in self._header_explicit_target_ids
                and self._header_auto_target_sessions.get(target_id)
                != cdp_session_id
            ):
                # responseStage は指定せず、応答ストリームを止めない。
                await cdp.send(
                    "Fetch.enable",
                    _header_fetch_enable_params(self._active_proxy_relay, getattr(self, "require_prefetch_off", False)),
                    session_id=cdp_session_id,
                )
                self._header_auto_target_sessions[target_id] = cdp_session_id
        except Exception:
            # この target はヘッダなしで継続し、他の page の傍受は維持する。
            try:
                await self._warn_header_request_fallback()
            except Exception:
                pass
        finally:
            if cdp is not None and cdp_session_id:
                try:
                    # waitForDebuggerOnStart で停止した target は、種別や Fetch の
                    # 成否にかかわらず同一 session で必ず再開する。
                    await cdp.send(
                        "Runtime.runIfWaitingForDebugger",
                        session_id=cdp_session_id,
                    )
                except Exception:
                    pass

    async def _activate_header_target_auto_attach(self) -> bool:
        """新 page を初回ナビゲーション前に停止して Fetch を有効化する。"""
        if self._header_auto_attach_active:
            return True
        websocket_url = await self._find_debugger_websocket_url()
        if not websocket_url:
            return False
        cdp = _BrowserCDPConnection()
        try:
            await cdp.connect(
                websocket_url,
                self._on_header_browser_cdp_event,
            )
            browser_session = await cdp.send("Target.attachToBrowserTarget")
            browser_session_id = str(browser_session.get("sessionId") or "")
            if not browser_session_id:
                raise RuntimeError("browser CDP session is unavailable")
            self._header_browser_cdp = cdp
            self._header_browser_session_id = browser_session_id
            await cdp.send(
                "Target.setAutoAttach",
                {
                    "autoAttach": True,
                    "waitForDebuggerOnStart": True,
                    "flatten": True,
                },
                session_id=browser_session_id,
            )
        except Exception:
            self._header_browser_cdp = None
            self._header_browser_session_id = ""
            try:
                await cdp.close()
            except Exception:
                pass
            return False
        self._header_auto_attach_active = True
        return True

    async def _deactivate_header_target_auto_attach(self) -> None:
        """auto-attach の購読と子 session を best-effort で解放する。"""
        cdp = self._header_browser_cdp
        browser_session_id = self._header_browser_session_id
        self._header_auto_attach_active = False
        if cdp is None:
            return
        if browser_session_id:
            try:
                await cdp.send(
                    "Target.setAutoAttach",
                    {
                        "autoAttach": False,
                        "waitForDebuggerOnStart": False,
                        "flatten": True,
                    },
                    session_id=browser_session_id,
                )
            except Exception:
                pass
        if self._header_target_tasks:
            await asyncio.gather(
                *list(self._header_target_tasks),
                return_exceptions=True,
            )
        for cdp_session_id in set(
            self._header_auto_target_sessions.values()
        ):
            try:
                await cdp.send(
                    "Fetch.disable",
                    session_id=cdp_session_id,
                )
            except Exception:
                pass
        if browser_session_id:
            try:
                await cdp.send(
                    "Target.detachFromTarget",
                    {"sessionId": browser_session_id},
                )
            except Exception:
                pass
        await cdp.close()
        self._header_browser_cdp = None
        self._header_browser_session_id = ""
        self._header_auto_target_sessions.clear()

    def _dispatch_fetch_request_paused(self, cdp, event: dict) -> None:
        """CDP の同期イベントから、必ず解放する非同期ハンドラを起動する。"""
        try:
            task = asyncio.create_task(
                self._on_fetch_request_paused(cdp, event)
            )
        except Exception:
            return
        self._header_pause_tasks.add(task)
        task.add_done_callback(self._header_pause_tasks.discard)

    def _dispatch_fetch_auth_required(self, cdp, event: dict) -> None:
        """認証要求への応答タスクを起動する（close() は停止中要求と一緒に待つ）。"""
        try:
            task = asyncio.create_task(self._on_fetch_auth_required(cdp, event))
        except Exception:
            return
        self._header_pause_tasks.add(task)
        task.add_done_callback(self._header_pause_tasks.discard)

    async def _on_fetch_auth_required(self, cdp, event: dict) -> None:
        try:
            request_id = event["requestId"]
            source = str((event.get("authChallenge") or {}).get("source") or "")
        except Exception:
            return
        answer = _fetch_auth_response(
            source,
            self._active_proxy_relay,
            self._header_auth_answered.setdefault(getattr(cdp, "_session_id", cdp), set()),
            request_id,
            getattr(getattr(self, "_browser", None), "_vulix_phase_owner", None),
        )
        try:
            await cdp.send(
                "Fetch.continueWithAuth",
                {"requestId": request_id, "authChallengeResponse": answer},
            )
        except Exception:
            # page/context 終了でセッションが消滅した場合はスキャンへ伝播させない。
            pass

    async def _on_fetch_request_paused(self, cdp, event: dict) -> None:
        """許可オリジンだけヘッダを上書きし、停止中リクエストを解放する。"""
        try:
            request_id = event["requestId"]
        except Exception:
            # requestId が無ければ CDP へ返せる識別子がないため、何もしない。
            return

        params = {"requestId": request_id}
        try:
            request = event["request"]
            url = request["url"]
            if headers_allowed_for_url(url, self.header_scope_origins):
                headers = {
                    str(name): str(value)
                    for name, value in (request.get("headers") or {}).items()
                }
                for name, value in self.extra_headers.items():
                    lowered = str(name).lower()
                    headers = {
                        current_name: current_value
                        for current_name, current_value in headers.items()
                        if current_name.lower() != lowered
                    }
                    headers[str(name)] = str(value)
                params["headers"] = [
                    {"name": name, "value": value}
                    for name, value in headers.items()
                ]
        except Exception:
            # 判定やヘッダ合成に失敗した場合も、値を付けずに必ず解放する。
            try:
                await self._warn_header_request_fallback()
            except Exception:
                pass
            params = {"requestId": request_id}

        try:
            await cdp.send("Fetch.continueRequest", params)
        except Exception:
            # page/context 終了でセッションが消滅した場合はスキャンへ伝播させない。
            pass

    async def _attach_header_interception(self, page) -> None:
        """同じ page へ二重登録せず、request stage の CDP Fetch を有効化する。"""
        if page in self._header_attached_pages:
            return
        if self._header_auto_attach_active:
            # auto-attach が新 page の停止中に設定済み。別 session で重ねない。
            return
        existing = self._header_attach_tasks.get(page)
        if existing is not None:
            await existing
            return

        async def _attach() -> None:
            ctx = getattr(page, "context", None) or self._context
            if ctx is None:
                raise RuntimeError("browser context is unavailable")
            cdp = None
            try:
                cdp = await ctx.new_cdp_session(page)
                cdp.on(
                    "Fetch.requestPaused",
                    lambda event: self._dispatch_fetch_request_paused(cdp, event),
                )
                relay = self._active_proxy_relay
                if relay is not None:
                    cdp.on(
                        "Fetch.authRequired",
                        lambda event: self._dispatch_fetch_auth_required(cdp, event),
                    )
                # responseStage は指定しない。応答本文を待たずストリームを維持する。
                await cdp.send("Fetch.enable", _header_fetch_enable_params(relay, getattr(self, "require_prefetch_off", False)))
                try:
                    target = await cdp.send("Target.getTargetInfo")
                    target_id = str(
                        (target or {}).get("targetInfo", {}).get("targetId") or ""
                    )
                    if target_id:
                        self._header_explicit_target_ids.add(target_id)
                except Exception:
                    # target ID の取得不可は Fetch 自体の成功を取り消さない。
                    pass
            except Exception:
                if cdp is not None:
                    try:
                        await cdp.send("Fetch.disable")
                    except Exception:
                        pass
                    try:
                        await cdp.detach()
                    except Exception:
                        pass
                raise
            self._header_cdp_sessions[page] = cdp
            self._header_attached_pages.add(page)
            try:
                page.once("close", self._drop_header_page)
            except Exception:
                # 購読できなくても傍受は続ける。鍵が object なので、記録が残っても誤判定しない。
                pass

        task = asyncio.create_task(_attach())
        self._header_attach_tasks[page] = task
        try:
            await task
        except Exception:
            if self._header_attach_tasks.get(page) is task:
                self._header_attach_tasks.pop(page, None)
            self._header_attached_pages.discard(page)
            raise

    def _on_header_context_page(self, page) -> None:
        """popup 等の追加 page へ CDP Fetch を冪等に設定する。"""
        if (
            self._header_intercept_mode != "cdp"
            or self._header_interception_closing
        ):
            return
        try:
            task = asyncio.create_task(
                self._attach_additional_header_page(page)
            )
        except Exception:
            return
        self._header_page_tasks.add(task)
        task.add_done_callback(self._header_page_tasks.discard)

    async def _attach_additional_header_page(self, page) -> None:
        try:
            await self._attach_header_interception(page)
        except Exception:
            # 一部 page の attach 失敗後に route を併用すると CDP Fetch と競合する。
            # その page はヘッダなしで継続し、既存 session のスキャンを維持する。
            await self._warn_header_request_fallback()

    async def _activate_scoped_header_interception(self, page) -> None:
        """CDP -> route -> context の順でスコープ付きヘッダを有効化する。"""
        if self._context is None:
            return
        if self._header_intercept_mode in {"cdp", "route"}:
            return
        if self._header_route_active:
            self._header_intercept_mode = "route"
            return

        if self._context_wide_headers_active:
            try:
                await self._context.set_extra_http_headers({})
            except Exception:
                # context-wide 設定を解除できないまま CDP/route を重ねると、
                # スコープ外にもヘッダが残る。従来 mode のまま継続する。
                self._header_intercept_mode = "context"
                await self._warn_header_route_fallback()
                try:
                    await self._context.set_extra_http_headers(
                        {k: str(v) for k, v in self.extra_headers.items()}
                    )
                except Exception:
                    pass
                return
            self._context_wide_headers_active = False
            self._header_intercept_mode = "none"

        try:
            await self._attach_header_interception(page)
        except Exception:
            await self._warn_header_cdp_fallback()
        else:
            self._header_intercept_mode = "cdp"
            self._header_route_active = False
            return

        try:
            await self._context.route("**/*", self._auth_header_route)
        except Exception:
            self._header_route_active = False
            await self._warn_header_route_fallback()
        else:
            self._header_intercept_mode = "route"
            self._header_route_active = True
            return

        try:
            await self._context.set_extra_http_headers(
                {k: str(v) for k, v in self.extra_headers.items()}
            )
        except Exception:
            self._header_intercept_mode = "none"
        else:
            self._context_wide_headers_active = bool(self.extra_headers)
            self._header_intercept_mode = (
                "context" if self._context_wide_headers_active else "none"
            )

    async def _auth_header_route(self, route, request):
        """許可オリジンのリクエストにだけ認証ヘッダを付けて継続する。

        許可オリジンでは max_redirects=0 で自前取得し fulfill する。ブラウザに 30x を
        そのまま返すことで、リダイレクト先は新規リクエストとして再度この判定を通り、
        スコープ外オリジンへ認証ヘッダが引き継がれない（Chromium はリダイレクトを内部で
        追うため、continue_ で注入したヘッダがそのまま外部へ送られてしまう）。
        """
        headers = None
        attempted_fetch = False
        # route の登録順に依存せず、chain を終端する前に scope 判定を通す。
        scope_check = getattr(self, "_runtime_scope_check", None)
        if scope_check is not None and not scope_check(route.request):
            try:
                await route.abort()
            except Exception:
                pass
            return
        try:
            if not headers_allowed_for_url(request.url, self.header_scope_origins):
                await route.continue_()
                return

            headers = dict(request.headers)
            headers.update(
                {key.lower(): str(value) for key, value in self.extra_headers.items()}
            )
            attempted_fetch = True
            # route.fetch は browser 全体の送信判定を通らないので、権限付きの検査ではここで判定する。
            owner = getattr(getattr(self, "_browser", None), "_vulix_phase_owner", None)
            goto = None
            if owner is not None:
                with contextlib.suppress(Exception):
                    if request.is_navigation_request():
                        goto = self._browser._vulix_active_goto(request.frame)
            on_timeout = getattr(getattr(self, "_browser", None), "_vulix_concurrency_wait_timeout", None)
            should_abort = lambda: bool(
                getattr(self, "_header_interception_closing", False)
                or (goto is not None and goto["cancelled"])
            )
            async with (contextlib.nullcontext() if owner is None
                        else phase_gate.async_send_guard(
                            owner, request.url, request.method,
                            on_timeout=on_timeout, should_abort=should_abort)):
                response = await route.fetch(headers=headers, max_redirects=0)
            fulfill = {"response": response}
            if owner is not None and "speculation-rules" in response.headers:
                # fulfill した応答は phase_gate の応答段階を通らないので、ここで外す。
                fulfill["headers"] = {k: v for k, v in response.headers.items() if k != "speculation-rules"}
            if owner is not None and request.resource_type == "document" and not 300 <= response.status < 400:
                judge = phase_gate.document_headers_judgeable(
                    [{"name": k, "value": v} for k, v in response.headers.items()])
                if judge is not False:
                    try:
                        body = await asyncio.wait_for(
                            response.body(), phase_gate._DOCUMENT_BODY_WAIT) if judge else b""
                    except Exception:
                        # 本文を判定できない Document はその文書だけ拒否し、終端も incomplete にする。
                        self._browser._vulix_document_refused()
                        await route.abort()
                        return
                    if not judge or not phase_gate.document_body_judgeable(body):
                        self._browser._vulix_document_refused()
                        await route.abort()
                        return
            if goto is not None and goto["cancelled"]:  # 本文を読んだ後に確かめる。
                await route.abort()  # この経路は応答段階を通らないので、ここで捨てる。
                return
            await route.fulfill(**fulfill)
            return
        except (AbortScan, phase_gate.PhaseFenceBlocked):
            with contextlib.suppress(Exception):
                await route.abort()
            return
        except Exception:
            await self._warn_header_request_fallback()

        if attempted_fetch:
            try:
                # fetch はリクエスト送信後にも失敗し得る。成功可否ではなく試行した
                # 事実で判定し、continue_ による再送を避けて abort で解放する。
                await route.abort()
            except Exception:
                # ページやコンテキストが既に閉じている場合は abort も失敗し得る。
                pass
            return

        try:
            # continue_ に headers を渡すと Chromium がリダイレクト先にも
            # 引き継ぎ、外部オリジンへ漏洩し得るため、失敗時は必ずヘッダ無しで
            # 継続する（認証よりフェイルクローズを優先）。
            await route.continue_()
        except Exception:
            try:
                # 継続自体の一時的な失敗でもハングさせないよう、素通しを再試行する。
                await route.continue_()
            except Exception:
                # A route that was already continued, closed, or failed again
                # still must not propagate an exception into Playwright.
                pass

    def _capture_dialog(self, dialog, page):
        # Capture synchronously at emission, before Playwright schedules the coroutine.
        context = getattr(self, "_evidence_operation", None)
        if context is not None and (context["page"] is not page or self.page is not page
                                    or getattr(dialog, "page", None) is not page):
            context = None
        return self._on_dialog(dialog, context)

    async def _on_dialog(self, dialog, evidence_context=None):
        """Capture alert dialogs (XSS indicator)."""
        if evidence_context is not None:
            from .browser_evidence import emit
            dialogs = evidence_context["dialogs"]
            if dialog not in dialogs:
                dialogs[dialog] = dialog.message
                eid = emit(self, "dialog", context=evidence_context,
                           parent_id=evidence_context["operation_id"],
                           check=evidence_context["check"], role=evidence_context["role"],
                           input_hash=__import__("hashlib").sha256(dialog.message.encode()).hexdigest(),
                           input_length=len(dialog.message.encode()), complete=True)
                # Recovery uses the originating event, even after the operation scope closes.
                if evidence_context["page"] is self.page:
                    self._evidence_dialog_trigger = eid or ""
        # A queued callback may belong to a page replaced before it starts.
        # Legacy dialog doubles without a page attribute use the current page.
        page = getattr(dialog, "page", self.page)
        generation = getattr(self, "_dialog_generation", 0)
        current = page is self.page
        capture = False
        if current:
            self.dialog_fired = True
            self.dialog_total = getattr(self, "dialog_total", 0) + 1
            self.dialog_message = dialog.message
            # Reserve before awaiting so a flood takes at most one screenshot.
            capture = not getattr(self, "_dialog_screenshot_attempted", False)
            self._dialog_screenshot_attempted = True
        try:
            # dismiss() は native timeout を持たないコマンドで、CDP 応答が返らないと await が
            # 永久に完了しない。ダイアログ未解消の間は同ページの goto/content/フォーム操作が全て
            # ブロックされるため、alert() を撒く payload が1つでも wedge すると以降の全操作が
            # 連鎖停止し外側の scan timeout まで到達する。asyncio.wait_for で有界化する
            # （3.12 は timeout 時に内側 coroutine を cancel+drain するので orphan future を残さない）。
            await asyncio.wait_for(dialog.dismiss(), timeout=_DIALOG_DISMISS_TIMEOUT)
        except Exception:
            # timeout（未応答）や、並行 worker がページを navigate/close 済みのケースを含む。
            # dialog 発火の signal 自体は evidence として有効なので握りつぶして続行する。
            # dismiss 失敗＝dialog が未解消で page が wedge した可能性。直接フラグに残し、
            # _attack_one_page の recreate 判定が「_fired>3」到達を待たずに復旧できるようにする
            # （初回 alert の dismiss が wedge すると以降 dialog が開けず _fired が増えないため）。
            if self.page is page:
                self.dialog_dismiss_failed = True
            return
        # 開いた dialog 上での撮影は dismiss を妨げる。先に閉じ、native timeout で撮影する。
        # 旧 page の callback は再生成後の page の signal/evidence を汚さない。
        if (capture and self.page is page
                and getattr(self, "_dialog_generation", 0) == generation):
            try:
                shot = await page.screenshot(
                    full_page=False, type="jpeg", quality=80, timeout=3000
                )
                if (self.page is page
                        and getattr(self, "_dialog_generation", 0) == generation):
                    self.dialog_screenshot_b64 = base64.b64encode(shot).decode()
            except Exception:
                pass

    async def update_extra_headers(self, headers: dict) -> None:
        """Replace extra HTTP headers used by the refresh task."""
        self.extra_headers = dict(headers or {})
        if self.extra_headers and not self.header_scope_enforce:
            await self._warn_header_scope_disabled()
        if self._context is None:
            if not isinstance(self, WorkerBrowser):
                await self._fanout_headers_to_workers(headers)
            return
        if self._header_route_active:
            self._header_intercept_mode = "route"
            if not isinstance(self, WorkerBrowser):
                await self._fanout_headers_to_workers(headers)
            return
        if self._header_intercept_mode in {"cdp", "route"}:
            if not isinstance(self, WorkerBrowser):
                await self._fanout_headers_to_workers(headers)
            return
        if self.extra_headers and self.header_scope_origins:
            # Service Worker の block はコンテキスト生成時にしか設定できない。
            # 遅延有効化でも CDP -> route -> context の順序は維持する。
            await self._activate_scoped_header_interception(self.page)
            if not isinstance(self, WorkerBrowser):
                await self._fanout_headers_to_workers(headers)
            return
        try:
            await self._context.set_extra_http_headers(self.extra_headers)
        except Exception:
            # Older Playwright builds or already-closed contexts — swallow so a
            # rotating-token failure never aborts an in-progress scan.
            pass
        else:
            self._context_wide_headers_active = bool(self.extra_headers)
            self._header_intercept_mode = (
                "context" if self._context_wide_headers_active else "none"
            )
        if not isinstance(self, WorkerBrowser):
            await self._fanout_headers_to_workers(headers)

    async def _fanout_headers_to_workers(self, headers: dict) -> None:
        """Refresh で回転したヘッダを全 worker context へ配布する。

        CDP/route モードは main の handler が main.extra_headers を読むので Cookie ほど
        致命的ではないが、context-wide モードと worker 側の参照コピーを最新化する。
        WorkerBrowser 自身からの再配布はしない（isinstance ガードは呼び出し側）。
        """
        payload = dict(headers or {})
        context_wide = (
            getattr(self, "_header_intercept_mode", "none") == "context"
            or getattr(self, "_context_wide_headers_active", False)
        )
        for worker in list(getattr(self, "_active_workers", ()) or ()):
            try:
                worker.extra_headers = dict(payload)
                if not context_wide:
                    continue
                ctx = getattr(worker, "_context", None)
                if ctx is None:
                    continue
                await ctx.set_extra_http_headers(payload)
            except Exception:
                pass

    def reset_dialog(self):
        self._dialog_generation = getattr(self, "_dialog_generation", 0) + 1
        self.dialog_fired = False
        self._dialog_screenshot_attempted = False
        # dialog_dismiss_failed は wedge signal。XSS 等の scanner が payload 毎に
        # reset_dialog() を呼ぶため、ここでクリアすると初回 dismiss 失敗の wedge が
        # _recover_if_dialog_flood の検査前に消え、以降 dialog が開けず dialog_total も
        # 伸びないまま page が再生成されない。実際に復旧した recreate_page() でのみクリアする。
        self.dialog_message = ""
        self.dialog_screenshot_b64 = ""

    async def _snapshot_session_storage(self) -> None:
        """健全な page から sessionStorage を best-effort で控える。

        recreate_page が wedge した old page を読めない前提の設計。非空スナップショットだけを
        保持し、login redirect 等で一時的に空になったページで上書きしない（復元は init script が
        未設定キーのみ seed するため stale でも安全側）。有界化し例外は握りつぶす（加算的・観測用）。
        """
        page = self.page
        if page is None:
            return
        try:
            # origin と storage を 1 回の evaluate で原子的に取る（遷移を跨いで別 origin をラベルしない）。
            res = await asyncio.wait_for(
                page.evaluate(
                    "() => [location.origin, JSON.stringify(sessionStorage)]"
                ),
                timeout=1.0,
            )
            origin, snap = res
            if origin and snap and snap not in ("{}", "null"):
                self._last_session_storage[origin] = snap
        except Exception:
            pass

    async def recreate_page(self) -> bool:
        from .browser_evidence import emit
        parent = getattr(self, "_evidence_dialog_trigger", "")
        begin = emit(self, "recovery", parent_id=parent, role="cleanup")
        try:
            result = await self._recreate_page()
        except BaseException:
            emit(self, "lifecycle", parent_id=begin, role="cleanup", outcome="verification_error")
            raise
        self._evidence_recovery_parent = emit(self, "lifecycle", parent_id=begin, role="cleanup",
                                              outcome="no_match" if result else "unexecutable",
                                              complete=bool(result)) or ""
        return result

    async def _recreate_page(self) -> bool:
        """現在の page を捨てて context から新しい page を張り直す。

        stored-XSS の alert flood は未解消ダイアログで page を wedge させ、以降の
        goto/content/フォーム操作が全て ~上限まで張り付く（実測: flood 後の各ページが
        3s→26s に劣化し、後続フィールドの injection が無言失敗＝recall 崩壊）。page は
        ``is_closed()``=False のまま劣化するため閉塞検知では復旧できない。dialog を撒いた
        ページの直後にこれで page を作り直すと、wedge/pending dialog を確実に捨てて次ページを
        健全な状態から攻撃できる。context 生存前提（cookie は context 側に残り再適用不要）。
        復旧不能（context/browser 死亡）なら False を返し、呼び出し側は従来経路（安全側）。
        """
        try:
            if self._context is None:
                return False
            old = self.page
            self.page = await self._context.new_page()
            # concurrency>1 の worker は共有 context の CDP scoped header interception を
            # 持つ（create_worker が _attach_header_interception を await して張る）。置換 page は
            # _wire_current_page の _use_scoped_headers 経路を通らない（worker では未初期化）ため、
            # ここで create_worker と同じ経路を同期的に再 attach し、次 navigation が interception 未設定
            # のまま先行する race（認証ヘッダ欠落）を防ぐ。
            _real = getattr(self, "_real", None)
            if _real is not None and getattr(_real, "_header_intercept_mode", "none") == "cdp":
                # 失敗を握りつぶすと Authorization 無しの page を成功扱いで受理し、401/ログイン応答を
                # 「完了スキャン」にしてしまう（偽陰性）。失敗は置換 page を
                # 捨てて old を戻し False を返す＝呼び出し側は従来経路。
                try:
                    await _real._attach_header_interception(self.page)
                except Exception:
                    bad, self.page = self.page, old
                    try:
                        await bad.close()
                    except Exception:
                        pass
                    try:
                        await _real._forget_header_page(bad)
                    except Exception:
                        pass
                    return False
            await self._wire_current_page()
            self.reset_dialog()
            # wedge signal は「実際に復旧した」ここでのみクリアする。
            self.dialog_dismiss_failed = False
            # sessionStorage は document script 実行前に seed する必要がある。
            # navigate 後の復元では、認証SPA が bootstrap 中に sessionStorage を読む前に未認証
            # リクエスト/login redirect を出した後になり遅い。init script は各遷移で page 自前の
            # script より前に走るので、該当 origin かつ未設定キーのときだけ復元する（app が
            # 再ログイン後に書いた新値は上書きしない）。
            # wedge した old page からの読取に依存せず、navigate 成功時に控えた
            # 最新スナップショットを使う。
            # init script は置換 page の以後の全 document で走る。無条件に
            # getItem(k)===null を復元すると、app が logout/期限切れ/正常完了で消した auth/one-time
            # key が次 navigation で stale 値に蘇る。sentinel key で「一度 seed 済み」を記録し、
            # 以後は復元しない（該当 origin での二重 seed を防ぐ・復元済みフラグ方式）。
            # ponytail: app が sessionStorage.clear() すると sentinel も消え 1 度だけ再 seed しうる
            # （個別 removeItem では蘇らない）。全消し logout での再 seed が問題化するなら CDP の
            # removeScriptToEvaluateOnNewDocument で init script 自体を外す方式へ上げる。
            _snapshots = getattr(self, "_last_session_storage", {})
            if isinstance(_snapshots, tuple):  # 旧 in-memory 利用者との互換
                _snapshots = {_snapshots[0]: _snapshots[1]}
            if _snapshots:
                try:
                    await self.page.add_init_script(
                        "(() => { try {"
                        ' const S = "__wscan_seeded__";'
                        " if (sessionStorage.getItem(S) !== null) return;"
                        f" const snapshots = {json.dumps(_snapshots)};"
                        " const raw = snapshots[location.origin];"
                        " if (!raw) return;"
                        " const d = JSON.parse(raw);"
                        " for (const k in d) { try {"
                        " if (sessionStorage.getItem(k) === null)"
                        " sessionStorage.setItem(k, d[k]);"
                        " } catch (e) {} }"
                        " try { sessionStorage.setItem(S, '1'); } catch (e) {}"
                        " } catch (e) {} })()"
                    )
                except Exception:
                    bad, self.page = self.page, old
                    try:
                        await bad.close()
                    except Exception:
                        pass
                    try:
                        await (_real or self)._forget_header_page(bad)
                    except Exception:
                        pass
                    return False
            if old is not None:
                try:
                    await old.close()
                except Exception:
                    pass
                # close 例外でも scoped-header 状態は掃除する（id(page) は再利用されうるため、残すと
                # 新 page が「attach 済み」と誤判定される）。
                try:
                    await (_real or self)._forget_header_page(old)
                except Exception:
                    pass
            return True
        except Exception:
            return False

    def _drop_header_page(self, page):
        """page の scoped-header の記録を消し、その CDP session を返す（無ければ None）。

        page の close イベントからも呼ぶ。鍵が object なので、遅れて届いても
        ほかの page の記録は消えない。
        """
        self._header_attached_pages.discard(page)
        self._header_attach_tasks.pop(page, None)
        cdp = self._header_cdp_sessions.pop(page, None)
        self._header_auth_answered.pop(cdp, None)
        return cdp

    async def _forget_header_page(self, page) -> None:
        """記録を消したうえで、残っている CDP session を切り離す。"""
        cdp = self._drop_header_page(page)
        if cdp is not None:
            try:
                await cdp.detach()
            except Exception:
                pass

    _DIALOG_HANDLER_JS = r"""
        (() => {
            const DIALOG = /(?:alert|confirm|prompt)\s*\(/i;
            const out = [];
            for (const el of document.querySelectorAll('*')) {
                for (const attr of (el.attributes || [])) {
                    const n = attr.name.toLowerCase();
                    if (n.startsWith('on') && DIALOG.test(attr.value || '')) {
                        out.push(attr.value);
                    }
                }
                let urlAttr = '';
                try { urlAttr = el.getAttribute('href') || el.getAttribute('src') || ''; }
                catch (e) { urlAttr = ''; }
                if (/^\s*javascript:/i.test(urlAttr) && DIALOG.test(urlAttr)) {
                    out.push(urlAttr);
                }
            }
            return out;
        })()
    """

    async def snapshot_dialog_handlers(self) -> list:
        """現在の DOM に存在する「ダイアログを呼ぶハンドラ値／javascript: URL」を返す。

        ``trigger_injected_handlers`` の baseline 比較用。payload 投入前（clean な
        ページ）に撮っておき、投入後に **新規に増えた**ハンドラだけを発火対象にする
        ことで、ページ本来の ``onclick="alert(1)"`` 等を誤って撃たないようにする。
        失敗時は空 list（比較なし＝従来の payload 包含フィルタのみ）。
        """
        page = self.page
        if page is None:
            return []
        try:
            return await page.evaluate(self._DIALOG_HANDLER_JS)
        except Exception:
            return []

    async def trigger_injected_handlers(
        self, payload: str = "", baseline_handlers: list | None = None
    ) -> int:
        """注入した payload 由来のイベントハンドラ／``javascript:`` URL を発火させる。

        ``onmouseover`` / ``onclick`` / ``onfocus`` などインタラクション必須の
        ハンドラや ``<a href="javascript:...">`` は、反射しても自動では発火しない。
        そのため本物の XSS でも ``dialog`` が立たず ``confirmed`` に昇格できず、
        ``_reflection_executable`` の保守的判定で取りこぼす（false negative）。

        ここで DOM を走査し、その属性が待ち受けるイベントを dispatch する（focus 系は
        ``el.focus()`` も）。``javascript:`` URL は ``el.click()`` で既定遷移を起こす。
        捕捉は既存の dialog ハンドラに委ねる。

        **誤検知抑制のため対象を三重に絞る**:
        1. on* ハンドラは「属性の構造（``name=value``）」が ``payload`` に含まれること
           （値の一致だけでは、サニタイズ後の値エコーを自前 UI の正規ハンドラに埋めた
           ページで誤発火する）。``javascript:`` URL はスキーム込みの値が payload に含まれること。
        2. ``baseline_handlers``（payload 投入前 DOM のダイアログハンドラ）に対して
           **新規に増えた**ぶんだけ（多重集合の差分）。
        3. 呼び出し側で着地パス一致・一意トークンによるダイアログ帰属も併用する。

        これにより、入力を安全にエスケープしていても本来 ``onclick="alert(1)"`` 等の
        正規ハンドラを持つページで、通常の XSS payload（``alert(1)`` を含む）が
        既存 UI を誤発火させて ``xss_dialog`` の誤検知を出す事故を防ぐ。``payload`` が
        空なら何も撃たない。戻り値は発火を試みた要素数。失敗時は 0。
        """
        page = self.page
        if page is None or not payload:
            return 0
        try:
            return await page.evaluate(
                r"""
                ({payload, baseline}) => {
                    if (!payload) return 0;
                    const DIALOG = /(?:alert|confirm|prompt)\s*\(/i;
                    const MOUSE = new Set(['click','dblclick','mousedown','mouseup',
                        'mouseover','mouseout','mouseenter','mouseleave','mousemove',
                        'contextmenu']);
                    const MAX = 60;
                    // ハンドラ値が payload に由来するか（空白差を吸収して包含比較）。
                    const norm = (s) => (s || '').replace(/\s+/g, '');
                    const injected = norm(payload);
                    const fromPayload = (val) => {
                        const v = norm(val);
                        return v.length > 0 && injected.indexOf(v) !== -1;
                    };
                    // on* ハンドラは「属性の構造そのもの」が payload に含まれることを要求する
                    // （値の一致だけでは不十分）。例えば payload が
                    // `" onmouseover=alert(<token>) x="` のとき、`onmouseover=alert(<token>)`
                    // が payload に在ることを確認する。これにより、入力を数字だけに
                    // サニタイズして自前 UI の `onclick="alert(<token>)"` に埋め込むような
                    // ページで、トークン値のエコーを注入ハンドラと誤認して発火するのを防ぐ
                    // （属性名 onclick は payload に無い＝構造は注入されていない）。
                    const structurallyInjected = (name, val) => {
                        const v = norm(val);
                        if (!v.length) return false;
                        return injected.indexOf(norm(name) + '=' + v) !== -1
                            || injected.indexOf(norm(name) + "='" + v) !== -1
                            || injected.indexOf(norm(name) + '="' + v) !== -1;
                    };
                    // baseline に存在したハンドラ値の多重集合。同値のハンドラは baseline
                    // 個数ぶんを「既存」として消費し、それを超えた出現だけを新規と見なす。
                    const baseCount = {};
                    for (const b of (baseline || [])) {
                        const k = norm(b);
                        baseCount[k] = (baseCount[k] || 0) + 1;
                    }
                    const isNew = (val) => {
                        const k = norm(val);
                        if (baseCount[k] > 0) { baseCount[k]--; return false; }
                        return true;
                    };
                    let triggered = 0;
                    const nodes = document.querySelectorAll('*');
                    for (const el of nodes) {
                        if (triggered >= MAX) break;
                        const events = [];
                        for (const attr of (el.attributes || [])) {
                            const n = attr.name.toLowerCase();
                            if (n.startsWith('on') && DIALOG.test(attr.value || '')
                                    && structurallyInjected(n, attr.value)
                                    && isNew(attr.value)) {
                                events.push(n.slice(2));
                            }
                        }
                        let urlAttr = '';
                        try { urlAttr = el.getAttribute('href') || el.getAttribute('src') || ''; }
                        catch (e) { urlAttr = ''; }
                        const jsUrl = /^\s*javascript:/i.test(urlAttr)
                            && DIALOG.test(urlAttr) && fromPayload(urlAttr) && isNew(urlAttr);
                        if (!events.length && !jsUrl) continue;
                        triggered++;
                        for (const type of events) {
                            try {
                                if (type === 'focus' || type === 'focusin') {
                                    try { el.focus(); } catch (e) {}
                                }
                                let ev;
                                if (MOUSE.has(type)) {
                                    ev = new MouseEvent(type, {bubbles: true, cancelable: true});
                                } else if (type.startsWith('pointer') && window.PointerEvent) {
                                    ev = new PointerEvent(type, {bubbles: true, cancelable: true});
                                } else if (type.startsWith('key') && window.KeyboardEvent) {
                                    ev = new KeyboardEvent(type, {bubbles: true, cancelable: true});
                                } else {
                                    ev = new Event(type, {bubbles: true, cancelable: true});
                                }
                                el.dispatchEvent(ev);
                            } catch (e) {}
                        }
                        if (jsUrl) {
                            try { el.click(); } catch (e) {}
                        }
                    }
                    return triggered;
                }
                """,
                {"payload": payload, "baseline": list(baseline_handlers or [])},
            )
        except Exception:
            # ページ遷移・クローズ・evaluate 失敗。発火層は加算的なので黙って 0。
            return 0

    phase_fence_check = None

    def _check_phase_fence(self, action_label: str, url: str = "") -> None:
        check = getattr(self, "phase_fence_check", None)
        if callable(check):
            check(action_label, url)

    async def navigate(
        self,
        url: str,
        wait_until: str = "domcontentloaded",
        retries: int = 2,
        retry_delay: float = 0.75,
    ) -> bool:
        """Navigate to URL and return success."""
        self.last_navigation_error = ""
        self.last_navigation_status = None
        attempts = max(1, int(retries) + 1)
        from .browser_session import begin_action, end_action
        session = getattr(self, "browser_session", None)
        if session is not None:
            begin_action(session, "navigate", url)
        try:
            try:
                self.network.clear()
            except Exception:
                pass
            for attempt in range(attempts):
                self._check_phase_fence(f"navigate:attempt_{attempt}", url)
                try:
                    response = await _goto_with_error_page(self.page, url, wait_until=wait_until, timeout=self.timeout)
                    self.last_navigation_status = response.status if response else None
                    if (
                        response is not None
                        and (response.status == 429 or response.status >= 500)
                        and attempt + 1 < attempts
                    ):
                        self.last_navigation_error = f"HTTP {response.status}"
                        await asyncio.sleep(retry_delay * (attempt + 1))
                        continue
                    if response is not None and response.status >= 400:
                        self.last_navigation_error = f"HTTP {response.status}"
                        return False
                    self.last_navigation_error = ""
                    # SPA モードでは navigate 成功後に描画確定を待つ。crawl だけでなく
                    # attack フェーズ（_attack_one_page・各スキャナの fill_and_submit_form
                    # 前 navigate）でも待つことで、非同期描画フォームが「発見済みだが未検査」に
                    # ならないようにする。非SPA(spa_settle=False)では従来挙動のまま。
                    if getattr(self, "spa_settle", False):
                        try:
                            await self.settle_spa()
                        except Exception:
                            pass
                    # sessionStorage の復元は recreate_page が仕掛けた init script が
                    # 遷移前に seed する（navigate 後の evaluate 復元は SPA bootstrap に間に合わない）。
                    # 健全な navigate 成功時に sessionStorage を控えておく。recreate_page は
                    # wedge した old page（本復旧の主因＝dialog 未解消で evaluate が返らない）から読むと
                    # 空になり認証SPA が未認証化するため、この最新スナップショットを init script で seed する。
                    await self._snapshot_session_storage()
                    return True
                except Exception as e:
                    context = getattr(self.network, "probe_context", None)
                    if context is not None:
                        context["failure"] = "timeout" if type(e).__name__ == "TimeoutError" else "transport_error"
                    self.last_navigation_error = f"{type(e).__name__}: {e}"
                    if attempt + 1 >= attempts:
                        return False
                    await asyncio.sleep(retry_delay * (attempt + 1))
            return False
        finally:
            if session is not None:
                end_action(session)

    async def settle_spa(self, *, timeout_ms: int = 8000) -> None:
        """SPA 描画の確定を待つ。失敗時は例外を外へ出さない。"""
        try:
            timeout = max(0, int(timeout_ms))
            try:
                await self.page.wait_for_load_state("networkidle", timeout=timeout)
            except Exception:
                pass
            try:
                await self.page.wait_for_function(
                    """
                    () => {
                        // detect_spa が認識する全マウントを対象にする。#app/#__next/
                        // #__nuxt の空シェルで body へフォールバックすると、body の
                        // 子要素が既に非0のため hydration を待たず返ってしまう。
                        const root = document.querySelector(
                            'app-root, #root, #app, #__next, #__nuxt'
                        ) || document.body;
                        if (!root) return false;
                        return root.childElementCount > 0
                            || (root.innerText || '').trim().length > 0;
                    }
                    """,
                    timeout=timeout,
                    polling=200,
                )
            except Exception:
                pass
        except Exception:
            pass

    async def screenshot_b64(self, label: str = "") -> str:
        """Take screenshot and return as base64 string."""
        try:
            data = await self.page.screenshot(full_page=False, type="jpeg", quality=80)
            b64 = base64.b64encode(data).decode()
            if self.monitor:
                await self.monitor.emit_screenshot(b64, label)
            return b64
        except Exception:
            return ""

    async def get_page_source(self) -> str:
        """Get current page HTML source.

        page.content() の待機を有界にする。無限ハング時は "" を返して呼び出し側の
        「取得不能＝空」経路に合流させ、通し E2E 全体の停止を防ぐ。
        """
        return await _bounded_page_content(self.page)

    async def find_forms(self, *, raise_on_error: bool = False) -> list[dict]:
        """Find all forms and their inputs on the current page.

        既定は失敗時 ``[]``（従来挙動）。``raise_on_error=True`` のとき評価失敗を再送出し、
        呼び出し側が「成功して空」と「抽出失敗」を区別できるようにする（flow 後の refresh が
        transient 失敗で crawl form を消さないため）。
        """
        try:
            forms = await self.page.evaluate("""
                () => {
                    const results = [];
                    document.querySelectorAll('form').forEach((form, fi) => {
                        const inputs = [];
                        const els = form.querySelectorAll(
                            'input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=checkbox]):not([type=radio]), textarea'
                        );
                        els.forEach((el, ii) => {
                            inputs.push({
                                index: ii,
                                name: el.name || el.id || `input_${ii}`,
                                type: el.type || 'text',
                                id: el.id,
                                placeholder: el.placeholder,
                                value: el.value,
                            });
                        });
                        if (inputs.length > 0) {
                            const hidden = Array.from(form.querySelectorAll('input[type=hidden]'))
                                .map(el => [el.name || el.id || '', el.value]);
                            const submit = form.querySelector('[type=submit], button');
                            const submitAction = submit ? submit.getAttribute('formaction') : '';
                            const submitMethod = submit ? submit.getAttribute('formmethod') : '';
                            const labels = Array.from(form.querySelectorAll(
                                'button, input[type=submit], input[type=image]'
                            )).flatMap(el => [
                                el.innerText, el.value, el.getAttribute('aria-label'),
                                el.name, el.id, el.getAttribute('formaction')
                            ]).filter(Boolean).join(' ');
                            results.push({
                                index: fi,
                                action: submitAction
                                    ? new URL(submitAction, window.location.href).href
                                    : (form.action || window.location.href),
                                method: (submitMethod || form.method || 'GET').toUpperCase(),
                                labels,
                                inputs: inputs,
                                hidden,
                            });
                        }
                    });
                    return results;
                }
            """)
            for form in forms:
                # hidden の生の値はここで捨て、要約だけを持つ
                form["hidden_digest"] = _hidden_digest(form.pop("hidden", []))
            runtime = getattr(self, "_test_values", None)
            if runtime is not None and runtime.recording:
                for form in forms:
                    handle = await self.page.evaluate_handle(
                        "i => document.querySelectorAll('form')[i]", form["index"])
                    try:
                        meta = await handle.evaluate(_TEST_VALUE_META_JS)
                        meta["index"] = form["index"]
                        runtime.capture(self.page.url, meta, auth_user=self.auth_user)
                    finally:
                        await handle.dispose()
            return forms
        except Exception:
            if raise_on_error:
                raise
            return []

    async def get_url_params(self) -> list[str]:
        """Get query parameter names from current URL."""
        try:
            params = await self.page.evaluate("""
                () => {
                    const params = new URLSearchParams(window.location.search);
                    return [...params.keys()];
                }
            """)
            return params
        except Exception:
            return []

    async def has_form_field(self, form_index: int, field_name: str) -> bool:
        """Return whether the recovered document still exposes the target form field."""
        try:
            return await asyncio.wait_for(
                self.page.evaluate(
                    """([formIndex, fieldName]) => {
                        const form = document.querySelectorAll('form')[formIndex];
                        if (!form) return false;
                        return Array.from(form.querySelectorAll(
                            'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), textarea, select'
                        )).some(el => (el.name || el.id) === fieldName);
                    }""",
                    [form_index, field_name],
                ),
                timeout=1.0,
            )
        except Exception:
            return False

    @asynccontextmanager
    async def _form_submit_wait(self, result: dict, form_index: int, *, direct_submit: bool = False):
        """既定送信と文書置換の両方を観測できた fast 送信だけ待機を省く。"""
        fast = self.sleep_factor == 0
        result["default_prevented"] = None
        page = self.page
        marker = observers = key = None
        marked = False
        cleanup = ("const state = document[key]; if (state) { clearTimeout(state.timer); "
                   "if (state.listener) document.removeEventListener('submit', state.listener); } "
                   "delete document[key];")
        if fast:
            marker = key = f"__vulix_form_{time.monotonic_ns()}"
            try:
                if not direct_submit:
                    observers = getattr(page, "_vulix_submit_observers", None)
                    if observers is None:
                        observers = {}
                        def record(source, key, prevented):
                            if (not isinstance(key, str) or not isinstance(prevented, bool)
                                    or source.get("frame") is not page.main_frame):
                                return
                            target = observers.get(key)
                            if target is not None and target["default_prevented"] is not True:
                                target["default_prevented"] = prevented
                        await page.expose_binding("__vulix_form_submit", record)
                        page._vulix_submit_observers = observers
                    observers[marker] = result
                marked = await page.evaluate(
                    """([key, index, direct]) => {
                        const form = document.querySelectorAll('form')[index];
                        if (!form) return false;
                        const state = {};
                        Object.defineProperty(document, key, {value: state, configurable: true});
                        if (!direct) {
                            state.listener = event => {
                                if (event.target !== form) return;
                                // キャンセルは取り消せない。false は dispatch 終了後に確認する。
                                if (event.defaultPrevented) window.__vulix_form_submit(key, true);
                                else state.timer = setTimeout(() =>
                                    window.__vulix_form_submit(key, event.defaultPrevented), 0);
                            };
                            document.addEventListener('submit', state.listener);
                        }
                        return true;
                    }""", [marker, form_index, direct_submit])
            except Exception:
                pass
        try:
            # 権限付きの検査は、送信の操作が失敗を返したら未送信の遷移を残さない (phase_gate)。
            async with vars(page).get("_vulix_drop_on_failure", contextlib.nullcontext)():
                yield
            observed = navigated = False
            if marker and marked is True:
                try:
                    present = await page.evaluate(
                        "(key) => { const present = Object.prototype.hasOwnProperty.call(document, key); "
                        + cleanup + " return present; }", marker)
                    marker = None
                    observed = isinstance(present, bool)
                    navigated = observed and not present
                except Exception:
                    pass
            delay = form_submit_wait_seconds(
                fast=fast, navigated=navigated, observed=observed,
                default_prevented=result["default_prevented"])
            if delay:
                await asyncio.sleep(delay)
        finally:
            if observers is not None:
                observers.pop(key, None)
            if marker:
                try:
                    await page.evaluate("(key) => { " + cleanup + " }", marker)
                except Exception:
                    pass

    async def _evaluate_value_form(self, script, form_index, arguments, *, flavor, safe_values=None, tail=(), targets=None):
        """同じ DOM 要素の抽出→解決→適用。取り直しは送信前に一度だけ。"""
        from wscan.test_values import reveal
        from wscan.test_values_runtime import ChoiceStateChanged, ValueRuntime
        runtime = getattr(self, "_test_values", None)
        if runtime is None:
            runtime = self._test_values = ValueRuntime()
        if targets is None:
            targets = (tuple(arguments[0]) if flavor == "multi" else (arguments[0],)) if arguments else ()
        choice_error = ""
        for _ in range(2):
            handle = await self.page.evaluate_handle(
                "i => document.querySelectorAll('form')[i] || null", form_index)
            try:
                if handle.as_element() is None:
                    return {"success": False, "error": "form not found"}
                meta = await handle.evaluate(_TEST_VALUE_META_JS)
                meta["index"] = form_index
                try:
                    plans = runtime.form_values(self.page.url, meta, auth_user=self.auth_user,
                                                auth_pass=self.auth_pass, flavor=flavor, safe_values=safe_values,
                                                targets=targets)
                except ChoiceStateChanged as exc:
                    choice_error = str(exc)
                    runtime.note(choice_error)
                    continue
                result = await self.page.evaluate(script, [handle, *arguments, reveal(plans),
                                                          meta["fingerprint"], *tail])
                if result and result.get("error") == "form changed":
                    continue
                if result:
                    for rid in result.get("invalidIds", []):
                        runtime.note("test_value_invalid:" + rid)
                    if result.get("unsatisfied"):
                        runtime.note("test_value_unsatisfied")
                return result
            finally:
                await handle.dispose()
        return {"success": False, "error": "form changed" if choice_error else "form not found", "reason": choice_error}

    async def _fill_and_submit_form_once(
        self,
        form_index: int,
        field_name: str,
        payload: str,
        safe_values: Optional[dict] = None,
        bypass_validation: bool = False,
    ) -> tuple[str, dict, dict]:
        """Fill a form field with payload and submit once. Returns (page_source, network_pair, submission_meta)."""
        self._check_phase_fence(
            "submit_bypass" if bypass_validation else "submit",
            getattr(getattr(self, "page", None), "url", "") or "",
        )
        self.reset_dialog()
        # submit 直前の送信済みリクエスト数。None は submit 前の失敗を表す。
        self.last_probe_delivery_reason = "not_submitted"
        net_before_submit = None
        result = None
        try:
            result = await self._evaluate_value_form(
                """
                async ([form, fieldName, payload, plans, expectedFingerprint, bypassValidation]) => {
                    if (!form) return {success: false, error: 'form not found'};

                    if (bypassValidation) {
                        form.noValidate = true;
                    }

                    // Infer a safe, type-valid value for a field so HTML5 validation passes.
                    {value_fill_js}

                    function dispatchEvents(el) {
                        ['input', 'change', 'blur'].forEach(evt =>
                            el.dispatchEvent(new Event(evt, {bubbles: true}))
                        );
                    }

                    const allInputs = form.querySelectorAll(
                        'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), textarea, select'
                    );

                    // Fill all inputs with safe / auth values first
                    allInputs.forEach(el => {
                        if (el.type === 'checkbox' || el.type === 'radio' || el.type === 'hidden') return;
                        fillSafeControl(el);
                    });
                    applyChoiceState();

                    if (!form.isConnected || ({value_meta_js})(form).fingerprint !== expectedFingerprint)
                        return {success:false, error:'form changed'};

                    // Target control (form controls including file input for detection)
                    const formControls = form.querySelectorAll('input, textarea, select');
                    const target = Array.from(formControls).find(
                        el => (el.name || el.id) === fieldName
                    );

                    if (!target) return {success: false, error: 'target not found'};
                    const initialType = (target.type || '').toLowerCase();
                    const isFileInput = initialType === 'file';
                    if (isFileInput) return {success: false, error: 'target is file', isFileInput: true, targetType: 'file'};

                    const hasMaxLength = target.maxLength >= 0 && target.maxLength < 524288;
                    const hasPattern = !!target.pattern;
                    const isRequired = !!target.required;

                    if (bypassValidation) {
                        // Neutralise per-field blockers: type coercion, length and constraint attributes
                        if (target.tagName === 'INPUT' && target.type !== 'text') {
                            try { target.type = 'text'; } catch (_) {}
                        }
                        try {
                            target.removeAttribute('maxlength');
                            target.removeAttribute('minlength');
                            target.removeAttribute('pattern');
                            target.removeAttribute('required');
                            target.removeAttribute('min');
                            target.removeAttribute('max');
                            target.removeAttribute('step');
                            if (target.maxLength) target.maxLength = 524288;
                        } catch (_) {}
                    }

                    // Fill target field with payload
                    const setter = Object.getOwnPropertyDescriptor(
                        Object.getPrototypeOf(target), 'value'
                    )?.set;
                    if (setter) setter.call(target, payload);
                    else target.value = payload;
                    dispatchEvents(target);

                    const targetValidity = target.validity ? {
                        valid: target.validity.valid,
                        typeMismatch: target.validity.typeMismatch,
                        patternMismatch: target.validity.patternMismatch,
                        valueMissing: target.validity.valueMissing,
                        tooLong: target.validity.tooLong,
                        tooShort: target.validity.tooShort,
                        rangeUnderflow: target.validity.rangeUnderflow,
                        rangeOverflow: target.validity.rangeOverflow,
                        stepMismatch: target.validity.stepMismatch,
                        badInput: target.validity.badInput,
                        customError: target.validity.customError,
                    } : null;
                    const formValid = typeof form.checkValidity === 'function' ? form.checkValidity() : true;
                    const valueMatches = (target.value === payload);

                    // Let controlled inputs apply synchronous/microtask state updates before
                    // checking the successful-control serialization used by native submission.
                    await new Promise(resolve => setTimeout(resolve, 0));
                    const formValues = new FormData(form).getAll(target.name);
                    const targetValueSuccessful = Boolean(
                        target.name && !target.disabled && target.value === payload && formValues.includes(payload)
                    );

                    return {
                        success: targetValueSuccessful, invalidIds, unsatisfied,
                        error: targetValueSuccessful ? null : 'target value not successful',
                        fieldName: target.name,
                        action: form.action || window.location.href,
                        method: (form.method || 'GET').toUpperCase(),
                        isFileInput: isFileInput,
                        targetType: initialType,
                        hasMaxLength: hasMaxLength,
                        hasPattern: hasPattern,
                        isRequired: isRequired,
                        targetValid: targetValidity ? targetValidity.valid : true,
                        targetValidity: targetValidity,
                        formValid: formValid,
                        valueMatches: valueMatches,
                    };
                }
                """.replace("{value_fill_js}", _TEST_VALUE_FILL_JS).replace("{value_meta_js}", _TEST_VALUE_META_JS),
                form_index, [field_name, payload], flavor='single', safe_values=safe_values,
                tail=[bypass_validation],
            )

            # Never submit an unrelated safe-filled form when the selected field is absent
            # or is not a successful control carrying the requested value.
            if not result or not result.get("success"):
                self.last_probe_delivered = False
                error = result.get("error") if result else ""
                self.last_probe_delivery_reason = {
                    "form not found": "form_not_found",
                    "target not found": "target_not_found",
                    "target is file": "target_is_file",
                    "form changed": "form_changed",
                    "target value not successful": "target_value_not_successful",
                }.get(error, "delivery_unknown")
                source = await self.get_page_source()
                return source, {}, (result or {}), 0

            # Submit the form
            submit_btn = await self.page.query_selector(
                f"form:nth-of-type({form_index + 1}) [type=submit], "
                f"form:nth-of-type({form_index + 1}) button"
            )
            # submit 直前の送信済みリクエスト数を記録し、送達判定は「submit 後に増えたか」の差分で
            # 見る。fill script の validation XHR や背景 polling を submit のリクエストと取り違えない。
            net_before_submit = self.network.request_count()
            self.network.probe_context = getattr(self.network, "pending_probe_context", None)
            async with self._form_submit_wait(result, form_index):
                if submit_btn and await submit_btn.is_visible():
                    if bypass_validation:
                        await self.page.evaluate(
                            f"""() => {{
                                const form = document.querySelectorAll('form')[{form_index}];
                                if (form) {{
                                    const btn = form.querySelector('[type=submit], button');
                                    if (btn) btn.formNoValidate = true;
                                }}
                            }}"""
                        )
                    await submit_btn.click()
                else:
                    await self.page.evaluate(
                        f"document.querySelectorAll('form')[{form_index}].requestSubmit()"
                    )
                await self.page.wait_for_load_state("domcontentloaded", timeout=self.timeout)

            source = await self.get_page_source()
            action_url = result.get("action") or self.page.url
            field = result.get("fieldName") or field_name
            # A redirect GET must not replace the submitted carrier and its own response.
            pair = next((captured for captured in reversed(self.network.pairs)
                         if _request_carries_form_value(
                             captured, field, payload, submission=result, since=net_before_submit)), None)
            requests_sent_after_submit = max(0, self.network.request_count() - net_before_submit)
            if requests_sent_after_submit > 0 and pair is None:
                pair = self.network.best_pair_for_page(action_url) or self.network.latest() or {}
            elif pair is None:
                pair = {}
            self.last_probe_delivered = _request_carries_form_value(
                pair, field, payload, submission=result, since=net_before_submit)
            if self.last_probe_delivered:
                self.last_probe_delivery_reason = "delivered"
            elif requests_sent_after_submit > 0:
                self.last_probe_delivery_reason = "request_value_unverified"
            else:
                self.last_probe_delivery_reason = "submit_not_dispatched"
            return source, pair, result, requests_sent_after_submit
        except Exception as e:
            context = getattr(self.network, "probe_context", None)
            if context is not None:
                context["failure"] = "timeout" if isinstance(e, (asyncio.TimeoutError,)) or type(e).__name__ == "TimeoutError" else "transport_error"
            # 例外を握りつぶして空 pair を返すが、送達は相関済みrequest本文でのみ確定する。
            pair = self.network.latest() or {}
            self.last_probe_delivered = bool(result and _request_carries_form_value(
                pair, result.get("fieldName") or field_name, payload,
                submission=result, since=net_before_submit))
            requests_sent = max(0, self.network.request_count() - net_before_submit) if net_before_submit is not None else 0
            if self.last_probe_delivered:
                self.last_probe_delivery_reason = "delivered"
            elif requests_sent > 0:
                self.last_probe_delivery_reason = "request_value_unverified"
            else:
                if isinstance(e, asyncio.TimeoutError) or type(e).__name__ == "TimeoutError":
                    self.last_probe_delivery_reason = "timeout"
                else:
                    self.last_probe_delivery_reason = "submit_exception"
            if not self.last_probe_delivered:
                pair = {}
            meta_res = dict(result or {})
            meta_res["exception"] = type(e).__name__
            meta_res["error"] = str(e) or type(e).__name__
            source = await self.get_page_source()
            return source, pair, meta_res, requests_sent

    @_bind_probe_capture
    async def fill_and_submit_form(
        self,
        form_index: int,
        field_name: str,
        payload: str,
        safe_values: Optional[dict] = None,
    ) -> tuple[str, dict]:
        """Fill a form field with payload and submit. Returns (page_source, network_pair)."""
        from .browser_session import begin_action, end_action
        session = getattr(self, "browser_session", None)
        if session is not None:
            begin_action(session, "submit", field_name)
        try:
            self.reset_dialog()
            self.network.clear()
            source, pair, meta, reqs_sent = await self._fill_and_submit_form_once(
                form_index, field_name, payload, safe_values, bypass_validation=False
            )
            if not self.last_probe_delivered and should_retry_with_validation_bypass(
                reqs_sent, meta, self.last_probe_delivery_reason
            ):
                # Evidence isolation: clear network captures and reset dialog between attempts
                # so attempt 1 state never leaks into attempt 2 evidence.
                self.reset_dialog()
                self.network.clear()
                self.network.probe_context = None
                bypass_source, bypass_pair, _, _ = await self._fill_and_submit_form_once(
                    form_index, field_name, payload, safe_values, bypass_validation=True
                )
                return bypass_source, bypass_pair
            return source, pair
        finally:
            if session is not None:
                end_action(session)

    async def fill_and_submit_form_multi(
        self,
        form_index: int,
        field_payloads: dict,
    ) -> tuple[str, dict]:
        """
        Fill *multiple* form fields with their respective payloads and submit.

        field_payloads: {field_name: payload_string, ...}
        All non-specified fields receive safe/auth values (same as fill_and_submit_form).
        Returns (page_source, network_pair).

        送達の真偽は単一フィールド経路と同じ（``last_probe_delivered`` / ``_request_carries_form_value``）
        で判定する: 結合送信で送られたリクエストが全フィールドの payload を運んでいるときだけ
        delivered=True。呼び出し側は False のとき判定を行わない。
        """
        self._check_phase_fence(
            "submit_multi",
            getattr(getattr(self, "page", None), "url", "") or "",
        )
        self.reset_dialog()
        self.network.clear()
        self.last_probe_delivered = False
        self.last_probe_delivery_reason = "not_submitted"
        net_before_submit = None
        try:
            result = await self._evaluate_value_form(
                """
                async ([form, fieldPayloads, plans, expectedFingerprint]) => {
                    if (!form) return {success: false, error: 'form not found'};

                    {value_fill_js}

                    function dispatchEvents(el) {
                        ['input', 'change', 'blur'].forEach(evt =>
                            el.dispatchEvent(new Event(evt, {bubbles: true}))
                        );
                    }

                    const allInputs = form.querySelectorAll(
                        'input:not([type=submit]):not([type=button]):not([type=reset]):not([type=image]):not([type=file]), textarea, select'
                    );

                    // Fill non-targeted fields with safe / auth values first
                    allInputs.forEach(el => {
                        if (el.type === 'checkbox' || el.type === 'radio' || el.type === 'hidden') return;
                        fillSafeControl(el);
                    });
                    applyChoiceState();

                    if (!form.isConnected || ({value_meta_js})(form).fingerprint !== expectedFingerprint)
                        return {success:false, error:'form changed'};

                    // Override targeted fields with their attack payloads
                    for (const [fieldName, payload] of Object.entries(fieldPayloads)) {
                        const target = Array.from(allInputs).find(
                            el => (el.name || el.id) === fieldName
                        );
                        if (target) { target.value = payload; dispatchEvents(target); }
                    }
                    return {
                        success: true, invalidIds, unsatisfied,
                        action: form.action || window.location.href,
                        method: (form.method || 'GET').toUpperCase()
                    };
                }
                """.replace("{value_fill_js}", _TEST_VALUE_FILL_JS).replace("{value_meta_js}", _TEST_VALUE_META_JS),
                form_index, [field_payloads], flavor='multi',
            )

            if not result or not result.get("success"):
                error = result.get("error") if result else ""
                self.last_probe_delivery_reason = {
                    "form not found": "form_not_found",
                    "form changed": "form_changed",
                    "target value not successful": "target_value_not_successful",
                }.get(error, "delivery_unknown")
                source = await self.get_page_source()
                return source, {}

            submit_btn = await self.page.query_selector(
                f"form:nth-of-type({form_index + 1}) [type=submit], "
                f"form:nth-of-type({form_index + 1}) button"
            )
            # submit 直前の送信数。送達は「submit 後に送られたリクエストが payload を運んだか」で
            # 判定する（fill script の XHR や背景 polling を結合送信と取り違えない）。
            net_before_submit = self.network.request_count()
            async with self._form_submit_wait(
                result, form_index, direct_submit=submit_btn is None
            ):
                if submit_btn:
                    await submit_btn.click()
                else:
                    await self.page.evaluate(
                        f"document.querySelectorAll('form')[{form_index}].submit()"
                    )

                await self.page.wait_for_load_state("domcontentloaded", timeout=self.timeout)

            source = await self.get_page_source()
            action_url = result.get("action") or self.page.url
            # 結合送信の全 payload を運んだリクエストを送達証拠として選ぶ。1 リクエストに
            # 全フィールドが載っていない（JS が別 API へ送る等）場合は未達として扱い、
            # 「ページの内容」だけを根拠に判定させない。
            pair = next((captured for captured in reversed(self.network.pairs)
                         if all(_request_carries_form_value(
                             captured, fname, payload, submission=result,
                             since=net_before_submit)
                             for fname, payload in field_payloads.items())), None)
            requests_sent_after_submit = max(
                0, self.network.request_count() - net_before_submit
            )
            if pair is not None:
                self.last_probe_delivered = True
                self.last_probe_delivery_reason = "delivered"
            else:
                self.last_probe_delivered = False
                self.last_probe_delivery_reason = (
                    "request_value_unverified" if requests_sent_after_submit > 0
                    else "submit_not_dispatched"
                )
                # 証跡用のペアは従来どおり対象ページを最もよく表すものを残す。
                pair = self.network.best_pair_for_page(action_url) or self.network.latest() or {}
            return source, pair
        except Exception:
            self.last_probe_delivered = False
            self.last_probe_delivery_reason = "submit_exception"
            source = await self.get_page_source()
            return source, {}

    @_bind_probe_capture
    async def test_url_param(self, base_url: str, param: str, payload: str) -> tuple[str, dict]:
        """Test a URL parameter with a payload."""
        self.reset_dialog()
        self.network.clear()
        from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

        parsed = urlparse(base_url)
        params = parse_qs(parsed.query, keep_blank_values=True)
        params[param] = [payload]
        new_query = urlencode({k: v[0] for k, v in params.items()})
        test_url = urlunparse(parsed._replace(query=new_query))

        # 送達フラグは form 経路（fill_and_submit_form）の *沈黙 swallow* 観測専用。
        # URL param 経路はここで True にリセットするだけで navigate 結果から未送達を導かない。理由:
        # ssti/open_redirect 等は payload 次第で goto が正常に例外/応答なしになる（不正 URL・非HTTP
        # redirect 先など payload 単位の通常挙動）。これを未送達として transport_error に刻むと、
        # check 粒度の _degraded_checks が当該 check の tested を全除外し、無関係な url_param safe twin
        # まで NOT_REACHED 化して benchmark を壊す（実測で確認）。リセットで直前 form probe の False が
        # url probe に漏れる stale も防ぐ。URL param の送達観測は payload 粒度が要る別課題。
        self.last_probe_delivered = True
        await self.navigate(test_url)
        _nav_wait = 0.1 * self.sleep_factor
        if _nav_wait > 0:
            await asyncio.sleep(_nav_wait)
        source = await self.get_page_source()
        # 完全一致（クエリ込み）を最優先し、無ければ同一オリジンの文書本体を選ぶ。
        # 別オリジンのアナリティクス POST を誤って掴まないため。
        pair = (
            self.network.latest_for_url(test_url)
            or self.network.best_pair_for_page(test_url)
            or self.network.latest()
            or {}
        )
        return source, pair

    async def collect_links(self, base_url: str, same_domain: bool = True, include_scripts: bool = True) -> list[str]:
        """Collect navigable URLs from links, forms, script resources, data attributes, and inline JS."""
        try:
            links = await self.page.evaluate("""
                ({baseUrl, includeScripts}) => {
                    const parsed = new URL(baseUrl);
                    const links = new Set();
                    const ignoredExt = /\\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|map|pdf|zip)(?:[?#].*)?$/i;

                    function addCandidate(raw, resolutionBase = baseUrl) {
                        if (!raw || typeof raw !== 'string') return;
                        let candidate = raw.trim();
                        if (!candidate || candidate === '#' || candidate.startsWith('javascript:') || candidate.startsWith('mailto:') || candidate.startsWith('tel:')) return;
                        candidate = candidate.replace(/[\\s"'`<>)}\\],;]+$/g, '');
                        try {
                            const url = new URL(candidate, resolutionBase);
                            if (url.protocol === 'http:' || url.protocol === 'https:') {
                                if (ignoredExt.test(url.pathname)) return;
                                links.add(url.href.split('#')[0]);
                            }
                        } catch(e) {}
                    }

                    document.querySelectorAll('a[href], area[href], form[action], iframe[src], frame[src]').forEach(el => {
                        addCandidate(el.getAttribute('href') || el.getAttribute('action') || el.getAttribute('src') || '');
                    });

                    // JS resources are scan targets even though they are not navigation controls.
                    // Resolve through document.baseURI so <base href> matches browser loading.
                    if (includeScripts) {
                        document.querySelectorAll('script[src]').forEach(script => {
                            const type = (script.getAttribute('type') || '').trim().toLowerCase().split(';', 1)[0];
                            if (!type || type === 'module' || /^(?:application|text)\\/(?:x-)?(?:java|ecma)script$/.test(type)) {
                                addCandidate(script.getAttribute('src'), document.baseURI);
                            }
                        });
                    }

                    document.querySelectorAll('[data-href], [data-url], [data-route], [data-path], [data-api], [data-endpoint]').forEach(el => {
                        ['data-href', 'data-url', 'data-route', 'data-path', 'data-api', 'data-endpoint'].forEach(attr => {
                            addCandidate(el.getAttribute(attr) || '');
                        });
                    });

                    const urlRe = /(?:https?:\\/\\/[^\\s"'`<>\\)\\]}]+|(?:\\.\\.\\/|\\.\\/|\\/)[A-Za-z0-9_~!$&()*+,;=:@.%\\/?-]+)/g;
                    document.querySelectorAll('script:not([src])').forEach(script => {
                        const text = script.textContent || '';
                        for (const match of text.matchAll(urlRe)) {
                            addCandidate(match[0]);
                        }
                    });

                    return [...links];
                }
            """, {"baseUrl": base_url, "includeScripts": include_scripts})
            links.extend(self._collect_urls_from_loaded_assets(base_url))
            if not include_scripts:
                from .url_extraction import is_script_subresource_url
                links = [l for l in links if not is_script_subresource_url(l)]
            if same_domain:
                base = urlparse(base_url)
                links = [l for l in links if urlparse(l).netloc == base.netloc]
            return list(dict.fromkeys(links))
        except Exception:
            return []

    async def collect_links_rich(self, base_url: str, same_domain: bool = True, include_scripts: bool = False) -> list[dict]:
        """Collect navigable links together with the element that produces them.

        Returns a list of ``{url, text, selector, rect, viewport}`` entries so the
        transition diagram can show *which* link/button leads to each page and
        *where* on the page it sits. ``rect`` is in viewport pixels (matching the
        viewport-only screenshot), ``viewport`` is the page viewport size.
        """
        try:
            entries = await self.page.evaluate("""
                (baseUrl) => {
                    const parsed = new URL(baseUrl);
                    const ignoredExt = /\\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|map|pdf|zip)(?:[?#].*)?$/i;
                    const out = [];
                    const seen = new Set();

                    function selectorFor(el) {
                        if (el.id) return '#' + el.id;
                        const tag = el.tagName.toLowerCase();
                        const name = el.getAttribute('name');
                        if (name) return tag + '[name="' + name + '"]';
                        const cls = (el.className && typeof el.className === 'string')
                            ? '.' + el.className.trim().split(/\\s+/).slice(0, 2).join('.') : '';
                        return tag + cls;
                    }

                    function consider(el, raw) {
                        if (!raw || typeof raw !== 'string') return;
                        let candidate = raw.trim();
                        if (!candidate || candidate === '#' || candidate.startsWith('javascript:')
                            || candidate.startsWith('mailto:') || candidate.startsWith('tel:')) return;
                        candidate = candidate.replace(/[\\s"'`<>)}\\],;]+$/g, '');
                        let url;
                        try {
                            url = new URL(candidate, baseUrl);
                        } catch (e) { return; }
                        if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
                        if (ignoredExt.test(url.pathname)) return;
                        const clean = url.href.split('#')[0];
                        if (seen.has(clean)) return;   // first element wins
                        seen.add(clean);
                        const r = el.getBoundingClientRect();
                        const text = (el.innerText || el.textContent || el.value
                            || el.getAttribute('aria-label') || el.getAttribute('title') || '').trim();
                        out.push({
                            url: clean,
                            text: text.slice(0, 4000),
                            raw: (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 4000),
                            selector: selectorFor(el),
                            rect: { x: Math.round(r.left), y: Math.round(r.top),
                                    w: Math.round(r.width), h: Math.round(r.height) },
                            viewport: { w: window.innerWidth, h: window.innerHeight }
                        });
                    }

                    document.querySelectorAll('a[href], area[href], form[action], iframe[src], frame[src]').forEach(el => {
                        consider(el, el.getAttribute('href') || el.getAttribute('action') || el.getAttribute('src') || '');
                    });
                    document.querySelectorAll('[data-href], [data-url], [data-route], [data-path]').forEach(el => {
                        ['data-href', 'data-url', 'data-route', 'data-path'].forEach(attr => {
                            consider(el, el.getAttribute(attr) || '');
                        });
                    });
                    return out;
                }
            """, base_url)
            # 表示文字列はここで伏せてから切る（JS 側で先に切ると秘密の断片が残る）。
            # innerText は CSS が大小を変えた後の文字で、秘密の規則が当たらないことがある。
            # 元の文字（textContent）に秘密があるリンクだけ、そちらを使う。
            for entry in entries:
                raw = entry.pop("raw", "")
                if output_masks.mask(raw) != raw:
                    entry["text"] = raw
                entry["text"] = output_masks.clip(entry.get("text", ""), 120)
            if same_domain:
                base = urlparse(base_url)
                entries = [e for e in entries if urlparse(e["url"]).netloc == base.netloc]
            # Preserve the full discovery surface of collect_links() (inline-script URLs,
            # data-api/data-endpoint, loaded JS/JSON assets). Any URL without an associated
            # DOM element is added with a null ``via`` so crawl coverage is not reduced.
            seen = {e["url"] for e in entries}
            try:
                for url in await self.collect_links(base_url, same_domain=same_domain, include_scripts=include_scripts):
                    if not include_scripts:
                        from .url_extraction import is_script_subresource_url
                        if is_script_subresource_url(url):
                            continue
                    if url not in seen:
                        seen.add(url)
                        entries.append({"url": url, "text": "", "selector": "",
                                        "rect": None, "viewport": None})
            except Exception:
                pass
            return entries
        except Exception:
            return []

    def _collect_urls_from_loaded_assets(self, base_url: str) -> list[str]:
        """Extract same-site route/API candidates from loaded JS/JSON assets."""
        discovered: list[str] = []
        ignored_ext = re.compile(
            r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|map|pdf|zip)(?:[?#].*)?$",
            re.IGNORECASE,
        )
        url_re = re.compile(
            r"(?:https?://[^\s\"'`<>\)\]\}]+|(?:\.\./|\./|/)[A-Za-z0-9_~!$&()*+,;=:@.%/?-]+)"
        )
        for pair in list(self.network.pairs):
            resp = pair.get("response", {}) if isinstance(pair, dict) else {}
            req = pair.get("request", {}) if isinstance(pair, dict) else {}
            source_url = resp.get("url") or req.get("url") or ""
            headers = resp.get("headers", {}) or {}
            content_type = str(headers.get("content-type", "")).lower()
            body = resp.get("body") or ""
            if not body:
                continue
            is_text_asset = (
                "javascript" in content_type
                or "json" in content_type
                or source_url.split("?", 1)[0].endswith((".js", ".mjs", ".json"))
            )
            if not is_text_asset:
                continue
            scan_body = body[:200000]
            skip_until = 0
            # JS 文字列/テンプレートの開閉状態を本文先頭から漸進的に持ち越す（窓では字句状態を
            # 復元できないため）。url_re の match は引用符を含まないので、状態変化は match 間の
            # gap のみ＝全体で O(n)。これで「match が文字列/テンプレート内か」を正確に判定する。
            string_quote = None
            state_pos = 0
            for m in url_re.finditer(scan_body):
                string_quote = advance_string_state(
                    scan_body, state_pos, m.start(), string_quote
                )
                state_pos = m.end()
                in_string = string_quote is not None
                match_text = m.group(0)
                # コメント（`//`・`/* */`）は url_re の match として現れる。文字列外の
                # コメントは終端まで読み飛ばし、内部の引用符/バッククォートが文字列状態を
                # 汚染して後続の実ルートを隠すのを防ぐ。
                if not in_string and match_text[:2] in ("//", "/*"):
                    if match_text[:2] == "//":
                        j = scan_body.find("\n", m.end())
                    else:
                        j = scan_body.find("*/", m.end())
                        j = j + 2 if j >= 0 else -1
                    comment_end = len(scan_body) if j < 0 else j
                    state_pos = comment_end
                    skip_until = max(skip_until, comment_end)
                    continue
                # 直前に切り詰めた regex リテラルの内部（escaped slash 後の再抽出片など）は飛ばす。
                if m.start() < skip_until:
                    continue
                preceding = scan_body[max(0, m.start() - 64):m.start()]
                # url_re は regex メタ文字（| [ ] \ ^ { }）の手前で match を
                # 打ち切るため、`/foo|bar/`→`/foo` のように切り詰めた regex 片が一見正常な
                # path に見えて通過する。match 直後の1文字が regex 継続文字なら切り詰めとして
                # 現候補を捨てる。さらに **regex 文脈が確定したときだけ** リテラルの閉じ `/` まで
                # 読み飛ばして escaped slash 後の後半片（`/subpat/`）の再抽出を防ぐ。除算式
                # （`a/b[c]`）を regex と誤認して後続の実ルートを飛ばさないよう、skip は文脈で gate する。
                if truncated_regex_literal(scan_body[m.end():m.end() + 1]):
                    if preceding_is_regex_context(preceding, in_string):
                        # regex 文脈のみ「切り詰めた regex 片」として捨て、リテラルの残りも飛ばす。
                        skip_until = regex_literal_end(scan_body, m.end())
                        continue
                    # 非 regex（文字列）文脈では継続文字 `[` 等は array/object query 構文
                    # （`/search?filters[]=x`）。捨てずに `[]` を含むクエリ末尾を取り戻して
                    # 完全なルートを残す（route も injectable な query param も失わない）。
                    match_text = match_text + extend_query_bracket_tail(
                        scan_body, m.end()
                    )
                # 末尾ノイズだけ剥がす（均衡した OData/関数の閉じ括弧は残す）。url_re は `;`
                # 等も取り込むため、regex 形判定の前に剥がしておく（`/re/g;`→`/re/g`）。
                candidate = strip_trailing_noise(match_text)
                # 切り詰められない完全な regex リテラル（`/foo.bar/`・`return /re/`・`/re/.test(x)`）は
                # content で実ルートと区別できないため、直前の文脈（regex を導く演算子/式キーワード）
                # ＋`/…/flags`（もしくはメンバ呼び出し）の形で判定して弾く。文字列リテラル由来の
                # 実ルートは残る。直前の式キーワード検出のため 1 文字でなくテキスト窓を渡す。
                if is_regex_literal_extraction(preceding, candidate, in_string):
                    continue
                try:
                    resolved = urljoin(base_url, candidate)
                    parsed = urlparse(resolved)
                    if parsed.scheme not in {"http", "https"}:
                        continue
                    if ignored_ext.search(parsed.path):
                        continue
                    cleaned = resolved.split("#")[0]
                    # 切り詰め後の候補も、regex リテラル/式片の誤抽出を純粋関数で除去する
                    # （無駄クロール＋planner LLM 浪費＋実ルート到達阻害を防ぐ）。判定は
                    # 保守的で実ルートは落とさない。
                    if not is_plausible_route_candidate(cleaned):
                        continue
                    discovered.append(cleaned)
                except Exception:
                    continue
        return discovered

    async def set_cookies(self, cookies_str: str, url: str):
        """Set cookies from a 'name=value; name2=value2' string."""
        if not cookies_str or not self._context:
            return
        domain = _urlparse(url).hostname or ""
        cookies = []
        for part in cookies_str.split(";"):
            part = part.strip()
            if "=" in part:
                name, _, value = part.partition("=")
                cookies.append({
                    "name": name.strip(),
                    "value": value.strip(),
                    "domain": domain,
                    "path": "/",
                })
        if cookies:
            await self._context.add_cookies(cookies)
            # Header refresh 等で main が Cookie を回転したとき、隔離された worker
            # context にも同じセッションを届ける（未認証攻撃＝黙った偽陰性を防ぐ）。
            if not isinstance(self, WorkerBrowser):
                await self._fanout_cookies_to_workers(cookies_str, url)

    async def set_cookies_from_list(self, cookie_list: list, url: str):
        """Set cookies from a list of dicts (browser JSON export format).

        Each dict should have at least 'name' and 'value'.  Optional keys:
        'domain', 'path', 'secure', 'httpOnly', 'sameSite'.
        """
        if not cookie_list or not self._context:
            return
        default_domain = _urlparse(url).hostname or ""
        normalized = []
        for c in cookie_list:
            if not c.get("name") or c.get("value") is None:
                continue
            normalized.append({
                "name": c["name"],
                "value": str(c["value"]),
                "domain": c.get("domain") or default_domain,
                "path": c.get("path") or "/",
            })
        if normalized:
            await self._context.add_cookies(normalized)
            if not isinstance(self, WorkerBrowser):
                await self._fanout_cookie_list_to_workers(cookie_list, url)

    async def _fanout_cookies_to_workers(self, cookies_str: str, url: str) -> None:
        """Main context に入れた Cookie 文字列を全 active worker へ複製する。"""
        for worker in list(getattr(self, "_active_workers", ()) or ()):
            try:
                await worker.set_cookies(cookies_str, url)
            except Exception:
                pass

    async def _fanout_cookie_list_to_workers(self, cookie_list: list, url: str) -> None:
        for worker in list(getattr(self, "_active_workers", ()) or ()):
            try:
                await worker.set_cookies_from_list(cookie_list, url)
            except Exception:
                pass

    def _register_worker(self, worker: "WorkerBrowser") -> None:
        workers = getattr(self, "_active_workers", None)
        if workers is None:
            self._active_workers = []
            workers = self._active_workers
        if worker not in workers:
            workers.append(worker)

    def _unregister_worker(self, worker: "WorkerBrowser") -> None:
        workers = getattr(self, "_active_workers", None)
        if not workers:
            return
        try:
            workers.remove(worker)
        except ValueError:
            pass

    async def _editable_auth_selector(self, selector: str) -> str:
        """実 DOM 上で一意・可視・編集可能な input だけを認証入力先にする。"""
        if not selector:
            return ""
        try:
            locator = self.page.locator(selector)
            if await locator.count() != 1:
                return ""
            if not await locator.is_visible() or not await locator.is_editable(timeout=500):
                return ""
            if not await locator.evaluate(
                "el => el.tagName === 'INPUT' && ['text','email','tel','number','password'].includes(el.type)",
                timeout=500,
            ):
                return ""
            return selector
        except Exception:
            return ""

    async def _visible_mfa_context(self) -> bool:
        from html import escape
        from .mfa import looks_like_mfa_page
        try:
            text = await self.page.locator("body").inner_text(timeout=500)
            return looks_like_mfa_page(escape(text))
        except Exception:
            return False

    async def _mfa_input_selector(self, body: str) -> str:
        from .auth_fields import find_otp_field, name_or_id_selector
        solver = getattr(self, "mfa_solver", None)
        if solver is None:
            return ""
        explicit = getattr(solver.config, "selector", "")
        if explicit:
            # 明示指定が不正・曖昧な場合、別の欄へ OTP を投入しない。
            return await self._editable_auth_selector(explicit)
        configured = await self._editable_auth_selector(name_or_id_selector(solver.field or "otp"))
        return configured or await self._editable_auth_selector(
            find_otp_field(body, mfa_context=await self._visible_mfa_context()) or "")

    def _register_login_cookies(self, before, cookies, login_url: str) -> bool:
        """ログイン応答で新規作成・値変更された Cookie をセッション Cookie として採用する。

        採用した名前を以後の jar 同期で使い、この時点の値も redaction に登録する。
        戻り値は採用した Cookie があったか（従来の Cookie 差分検知と同じ意味）。
        """
        from .login_surface import snapshot_cookie_state
        from .url_scope import register_secret_values
        after = snapshot_cookie_state(cookies, target_url=login_url)
        changed = {key[0] for key, value in after.items() if before.get(key) != value}
        self.session_cookie_names.update(changed)
        register_secret_values(("cookie", c.get("value")) for c in cookies
                               if c.get("name") in changed)
        return bool(changed)

    async def auto_login(
        self,
        login_url: str,
        user_field: str = "username",
        pass_field: str = "password",
        success_indicator: str = "",
        logged_in_marker: str = "",
        protected_access_check=None,
    ) -> bool:
        """明示欄を優先し、form 単位の計画と独立証拠で自動ログインする。"""
        from . import login_surface as ls
        from .auth_fields import name_or_id_selector

        self.last_login_url = ""
        self.last_login_success = False
        self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["credentials_missing"])
        if not self.auth_user or not self.auth_pass:
            return False
        observation = {"status": None, "token": None, "error": "", "submitted": False}

        def is_api_login(request):
            try:
                data = json.loads(request.post_data or "{}")
                return isinstance(data, dict) and ls.locate_api_login(request.url, request.method, data.keys()) is not None
            except (ValueError, TypeError):
                return False

        def observe_request(request):
            if (request.method in ("POST", "PUT", "PATCH") or is_api_login(request)
                    or (request.resource_type == "document" and request.frame == self.page.main_frame
                        and request.url != login_url)):
                observation["submitted"] = True

        async def observe_response(response):
            request = response.request
            is_api = is_api_login(request)
            if (request.resource_type == "document" and request.frame == self.page.main_frame) or is_api:
                observation["status"] = response.status
            if is_api and 200 <= response.status < 300:
                try:
                    data = await response.json()
                    if isinstance(data, dict):
                        from .url_scope import register_secret_values
                        register_secret_values(("auth_token", data.get(k))
                                               for k in ("token", "access_token", "session"))
                    observation["token"] = isinstance(data, dict) and any(
                        data.get(k) for k in ("token", "access_token", "session"))
                except Exception:
                    pass

        def observe_failure(request):
            if (request.resource_type == "document" and request.frame == self.page.main_frame) or is_api_login(request):
                observation["error"] = "ConnectionError"

        self.page.on("request", observe_request)
        self.page.on("response", observe_response)
        self.page.on("requestfailed", observe_failure)
        self.network.authentication_active = True
        before_cookie_snapshot: Optional[dict] = None
        try:
            if not await self.navigate(login_url):
                self.last_login_assessment = ls.assess_login_state(ls.LoginObservation(
                    status=self.last_navigation_status,
                    transport_error="" if self.last_navigation_status else "ConnectionError"))
                self.last_navigation_error = "authentication_navigation_failed"
                return False
            for _ in range(2):
                body = await self.get_page_source()
                surface = ls.classify_surface(body)
                if (user_field == "username" and pass_field == "password"
                        and surface.kind != ls.LOGIN
                        and not any(form.kind == ls.LOGIN for form in surface.forms)):
                    # 既定欄名の一致を明示設定とみなして登録・設定画面へ入力しない。
                    self.last_login_assessment = ls.LoginAssessment(
                        ls.INCOMPLETE, reasons=["non_login_surface:" + surface.kind])
                    return False
                # 設定欄が実在・編集可能なときだけ優先し、その他は純粋検出へ委譲する。
                user = password = ""
                if user_field != "username":
                    user = (await self._editable_auth_selector(user_field) or
                            await self._editable_auth_selector(name_or_id_selector(user_field)))
                if pass_field != "password":
                    password = (await self._editable_auth_selector(pass_field) or
                                await self._editable_auth_selector(name_or_id_selector(pass_field)))
                plan = ls.locate_auth_fields(body, user_selector=user, pass_selector=password)
                if plan.requires_reveal:
                    opener = self.page.get_by_role("button", name=re.compile("^(?:" + "|".join(map(re.escape, ls._LOGIN_WORDS)) + ")$", re.I))
                    visible = [opener.nth(i) for i in range(await opener.count())
                               if await opener.nth(i).is_visible()]
                    if len(visible) == 1:
                        await visible[0].click(timeout=3000)
                        plan = ls.locate_auth_fields(await self.get_page_source(),
                                                     user_selector=user, pass_selector=password)
                if plan.incomplete_reason or plan.step not in {"single", "username_first", "password_only"}:
                    self.last_login_assessment = ls.LoginAssessment(
                        ls.INCOMPLETE, reasons=[plan.incomplete_reason or "unsupported_login_step"])
                    return False
                selectors = [x for x in (plan.user_selector, plan.pass_selector) if x]
                if not all([await self._editable_auth_selector(x) for x in selectors]):
                    self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["field_not_editable"])
                    return False
                if plan.user_selector and plan.pass_selector and not await self.page.locator(plan.user_selector).evaluate(
                    "(el, pw) => pw && el !== pw && el.form === pw.form && el.type !== 'password'",
                    await self.page.locator(plan.pass_selector).element_handle(),
                ):
                    self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["fields_in_different_forms"])
                    return False
                if plan.user_selector:
                    await self.page.fill(plan.user_selector, self.auth_user, timeout=5000)
                if plan.pass_selector:
                    await self.page.fill(plan.pass_selector, self.auth_pass, timeout=5000)
                    solver = getattr(self, "mfa_solver", None)
                    if solver is not None and solver.enabled:
                        await solver.prime()
                # 送信直前にブラウザコンテキストの Cookie をスナップショット（値自体は保持しない）
                if before_cookie_snapshot is None:
                    ctx = getattr(self.page, "context", None) or self._context
                    if ctx is not None:
                        try:
                            before_cookie_snapshot = ls.snapshot_cookie_state(
                                await ctx.cookies(), target_url=login_url
                            )
                        except Exception:
                            before_cookie_snapshot = {}
                if plan.submit:
                    await self.page.locator(plan.submit).click(timeout=5000, no_wait_after=True)
                else:
                    await self.page.locator(selectors[-1]).press("Enter", timeout=5000)
                if plan.step != "username_first":
                    break
                # username 段が残っている間は再送しない。最大 5 秒、次の password 段を待つ。
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    next_plan = ls.locate_auth_fields(await self.get_page_source())
                    if next_plan.step in {"password_only", "single"}:
                        break
                    await asyncio.sleep(.1)
                else:
                    self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["password_step_missing"])
                    return False

            solver = getattr(self, "mfa_solver", None)
            self._submitted_mfa_input = None
            mfa_status = "not_present"
            if solver is not None and solver.enabled:
                mfa_status = await self._handle_mfa_challenge(success_indicator)
                if mfa_status == "failed":
                    self.last_login_assessment = ls.LoginAssessment(ls.CHALLENGE, reasons=["mfa_unsolved"])
                    return False
            if before_cookie_snapshot is None:
                ctx = getattr(self.page, "context", None) or self._context
                if ctx is not None:
                    try:
                        before_cookie_snapshot = ls.snapshot_cookie_state(
                            await ctx.cookies(), target_url=login_url
                        )
                    except Exception:
                        before_cookie_snapshot = {}
            auth_cookie_observed = False
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                body = await self.get_page_source()
                if not auth_cookie_observed and before_cookie_snapshot is not None:
                    ctx = getattr(self.page, "context", None) or self._context
                    if ctx is not None:
                        try:
                            curr_cookies = await ctx.cookies()
                            if self._register_login_cookies(before_cookie_snapshot, curr_cookies, login_url):
                                auth_cookie_observed = True
                        except Exception:
                            pass
                obs = ls.LoginObservation(
                    post_url=self.page.url, login_url=login_url, body=body,
                    success_indicator=success_indicator, logged_in_marker=logged_in_marker,
                    status=observation["status"], api_token_issued=observation["token"],
                    transport_error=observation["error"] or ("ReadError" if not body else ""),
                    auth_cookie_set=True if auth_cookie_observed else (False if observation["submitted"] else None),
                    protected_access="unknown" if protected_access_check is not None else None,
                    protected_access_reason="protected_access_unknown" if protected_access_check is not None else "",
                    submitted=observation["submitted"],
                )
                surface = ls.classify_surface(body, visible_only=True)
                form_present = any(f.kind == ls.LOGIN for f in surface.forms)
                preliminary = ls.assess_login_state(obs)
                if (protected_access_check is not None and not form_present
                        and preliminary.state not in {ls.FAILURE, ls.CHALLENGE}
                        and (obs.status is None or obs.status < 400) and not obs.transport_error):
                    obs.protected_access, obs.protected_access_reason = await protected_access_check(
                        api_token_issued=observation["token"])
                self.last_login_assessment = ls.assess_login_state(obs)
                if form_present and self.last_login_assessment.authenticated:
                    # A configured marker inside the login script may precede the actual transition.
                    self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["login_form_still_present"])
                elif (not observation["submitted"] and not ("left_login_page" in self.last_login_assessment.evidence)
                        and self.last_login_assessment.authenticated and obs.protected_access != "verified"):
                    self.last_login_assessment = ls.LoginAssessment(ls.INCOMPLETE, reasons=["unsubmitted_login"])
                # 解決した OTP の実要素が残っている場合は明示 marker よりも challenge を優先。
                if mfa_status == "solved" and self._submitted_mfa_input is not None:
                    try:
                        if await self._submitted_mfa_input.evaluate("el => el.isConnected && !!el.getClientRects().length"):
                            self.last_login_assessment = ls.LoginAssessment(ls.CHALLENGE, reasons=["mfa_still_present"])
                    except Exception:
                        pass
                self.last_login_url = self.page.url
                if self.last_login_assessment.authenticated:
                    self.last_login_success = True
                    return True
                if self.last_login_assessment.state == ls.FAILURE:
                    return False
                await asyncio.sleep(.25)
            return False
        except Exception as exc:
            self.last_login_assessment = ls.assess_login_state(ls.LoginObservation(transport_error=type(exc).__name__))
            return False
        finally:
            self.network.authentication_active = False
            self.page.remove_listener("request", observe_request)
            self.page.remove_listener("response", observe_response)
            self.page.remove_listener("requestfailed", observe_failure)

    async def _handle_mfa_challenge(self, success_indicator: str = "") -> str:
        """パスワード送信後に MFA コード入力画面が出たら自動で突破する。

        最大 10 秒 MFA 画面の出現を待ち（強いシグナル or 設定されたコード入力欄の
        存在で検出）、出たらネイティブ TOTP / 外部 MCP からコードを取得して送信する。

        戻り値:
        - ``"not_present"`` … MFA 画面は現れなかった／既にログイン済み（従来挙動）。
        - ``"solved"``      … コードを取得し入力欄へ投入・送信した。
        - ``"failed"``      … MFA 画面は検出したが、コード取得や投入に失敗した。
        """
        from . import mfa as _mfa

        field = self.mfa_solver.field or "otp"

        # 検出フェーズ: ここでの例外は「MFA 無し」とみなし従来挙動へ委ねる。
        try:
            deadline = time.monotonic() + 10.0
            detected = False
            while time.monotonic() < deadline:
                try:
                    await self.page.wait_for_load_state("domcontentloaded", timeout=1000)
                except Exception:
                    pass
                body = await self.get_page_source()
                # 既に成功条件を満たしていれば MFA 不要。
                if success_indicator and (
                    success_indicator in self.page.url or success_indicator in body
                ):
                    return "not_present"
                used = await self._mfa_input_selector(body)
                if used or (await self._visible_mfa_context() or _mfa.mfa_field_present(body, field)):
                    detected = True
                    break
                await asyncio.sleep(0.3)
            if not detected:
                return "not_present"
        except Exception:
            return "not_present"

        # 解決フェーズ: 検出後の失敗は "failed"（未認証のまま成功扱いにしない）。
        try:
            used = await self._mfa_input_selector(await self.get_page_source())
            if not used:
                return "failed"
            code = await self.mfa_solver.solve()
            if not code:
                return "failed"
            # solve() が待機した間の画面遷移・DOM 変化も再検証する。
            if not await self._editable_auth_selector(used):
                return "failed"
            await self.page.fill(used, code, timeout=3000)
            self._submitted_mfa_input = await self.page.locator(used).element_handle()

            # 送信（同フォームの submit ボタン → 失敗時は Enter）。
            try:
                submit_btn = self.page.locator(used).locator(
                    "xpath=ancestor::form"
                ).locator(
                    'button[type="submit"],input[type="submit"],[type="submit"],'
                    'button:not([type="button"])'
                ).first
                await submit_btn.click(timeout=5000, no_wait_after=True)
            except Exception:
                try:
                    await self.page.keyboard.press("Enter")
                except Exception:
                    pass
            return "solved"
        except Exception:
            return "failed"

    def is_on_login_page(self, login_url: str) -> bool:
        """
        Return True when the browser appears to have been redirected back to the
        login page (session expired or unauthenticated access).

        Checks:
        1. Current URL matches the configured login URL.
        2. Current URL contains common login path segments when login_url is empty.
        """
        if not self.page:
            return False
        current = self.page.url.rstrip("/").lower()
        if login_url:
            if current == login_url.rstrip("/").lower():
                return True
            # Also catch redirects like /login?next=... or /login#...
            from urllib.parse import urlparse
            cur_path = urlparse(current).path
            login_path = urlparse(login_url.lower()).path
            if login_path and cur_path == login_path:
                return True
        else:
            # Heuristic: URL contains login/signin/auth keywords（engine._is_login_target_url
            # と同一判定を共有し、「login ページか」と「意図的訪問か」を対称化する）。
            from wscan import auth_detect
            return auth_detect.url_looks_like_login(current)
        return False

    async def create_worker(self) -> "WorkerBrowser":
        """
        Create an additional browser worker for concurrent scanning.
        Each worker has its own isolated BrowserContext and cookie jar,
        pre-seeded with a snapshot of the current baseline storage_state
        (cookies + localStorage) so SPA JWT 等の認証が worker でも維持される。
        """
        browser = self._browser
        worker_ctx = None
        if browser is not None:
            ctx_kwargs = self._context_options()
            # Cookie だけだと localStorage の認証トークンが落ちる。storage_state で
            # まとめて複製し、prepare_cloned_storage_state で不正 Cookie を除去する。
            if self._context is not None and hasattr(self._context, "storage_state"):
                try:
                    raw_state = await self._context.storage_state()
                    cloned_state = prepare_cloned_storage_state(raw_state)
                    if cloned_state is not None:
                        ctx_kwargs["storage_state"] = cloned_state
                except Exception:
                    pass
            try:
                worker_ctx = await browser.new_context(**ctx_kwargs)
            except TypeError:
                if "service_workers" in ctx_kwargs:
                    ctx_kwargs.pop("service_workers", None)
                    worker_ctx = await browser.new_context(**ctx_kwargs)
                else:
                    raise

            if self.header_scope_origins:
                try:
                    worker_ctx.on("page", self._on_header_context_page)
                except Exception:
                    pass

            if getattr(self, "_header_intercept_mode", "none") == "route":
                try:
                    await worker_ctx.route("**/*", self._auth_header_route)
                except Exception:
                    pass
            scope_guard = getattr(self, "_runtime_scope_route", None)
            if scope_guard and not getattr(self, "require_prefetch_off", False):
                # ヘッダ付与 route の後に張り、先に scope 判定させる（fail-closed）。
                try:
                    await worker_ctx.route("**/*", scope_guard[1])
                except Exception:
                    await worker_ctx.close()
                    raise

            page = await worker_ctx.new_page()
            worker = WorkerBrowser(self, page, context=worker_ctx)
        else:
            page = await self._context.new_page()
            worker = WorkerBrowser(self, page, context=self._context)

        if self._header_intercept_mode == "cdp":
            # context の page イベントと競合しても attach 側の task ガードで
            # Fetch.enable は一度だけになる。worker の初回遷移前を明示保証する。
            await self._attach_header_interception(page)
        page.set_default_timeout(self.timeout)
        page.on("request", worker.network.on_request)
        page.on("response", worker._on_response)
        page.on("dialog", lambda dialog, page=page: worker._capture_dialog(dialog, page))
        self._register_worker(worker)
        return worker

    # ------------------------------------------------------------------
    # ① SPA/Dynamic content crawl exploration
    # ------------------------------------------------------------------

    async def clear_scope_route(self) -> None:
        """explore_spa_interactions が張った context スコープ route を剥がす。

        探索中に張ったスコープ外リクエスト遮断 route を、呼び出し側（engine）が
        settle/harvest 後に剥がすために使う（遅延リクエストを settle 中も遮断するため
        探索直後には剥がさない）。
        """
        self._spa_scope_check = None
        handle = getattr(self, "_spa_scope_route", None)
        if not handle:
            return
        ctx, route = handle
        try:
            await ctx.unroute("**/*", route)
        except Exception:
            pass
        self._spa_scope_route = None

    async def explore_spa_interactions(
        self,
        page,
        base_url: str,
        max_clicks: int = 30,
        is_in_scope: Optional[Callable[[str], bool]] = None,
    ) -> list[str]:
        """
        Explore client-side navigation by:
          1. Hooking history.pushState / history.replaceState to record URL changes.
          2. Clicking interactive elements (buttons, role=tab, role=link, nav links).
          3. Returning the list of newly discovered virtual routes.

        Returns a de-duplicated list of URLs discovered via SPA routing.
        """
        discovered: list[str] = []

        # Inject pushState hook before interacting
        hook_script = """
        (() => {
            if (window.__wscan_spa_hooked) return;
            window.__wscan_spa_hooked = true;
            window.__wscan_spa_urls = [];
            const _push = history.pushState.bind(history);
            const _replace = history.replaceState.bind(history);
            history.pushState = function(state, title, url) {
                if (url) window.__wscan_spa_urls.push(String(url));
                return _push(state, title, url);
            };
            history.replaceState = function(state, title, url) {
                if (url) window.__wscan_spa_urls.push(String(url));
                return _replace(state, title, url);
            };
            window.addEventListener('popstate', () => {
                window.__wscan_spa_urls.push(window.location.href);
            });
        })();
        """
        try:
            await page.evaluate(hook_script)
        except Exception:
            pass

        # 相対 href/routing 属性の解決基準はドキュメントの effective base URI。
        # <base href> があるとブラウザはそれ基準で解決するので、渡された base_url
        # （landed_url）ではなく document.baseURI を使う。取得失敗時は base_url へ
        # フォールバックする。
        try:
            effective_base = await page.evaluate("() => document.baseURI") or base_url
        except Exception:
            effective_base = base_url

        # スコープ外リクエストの遮断（ネットワーク層）。destination-less な JS-only
        # コントロールが onclick で fetch('//outside/…') や window.open('//outside/…')
        # する等、page.url を変えずにスコープ外へリクエストするケースは navigation ベースの
        # ガードでは捕らえられない。探索中だけスコープ外の http(s) リクエストを abort する。
        # popup（window.open）も捕捉するため page ではなく context 単位で route を張る。
        _scope_route = None
        _scope_ctx = None
        if is_in_scope is not None:
            async def _scope_route(route):
                try:
                    req_url = route.request.url
                    if req_url.startswith(("http://", "https://")) and not is_in_scope(req_url):
                        await route.abort()
                        return
                except Exception:
                    pass
                # 許可リクエストは route.fallback() で次の一致ハンドラ（既存の
                # 認証ヘッダ付与 route 等）へ委譲する。continue_() だとチェーンを終端し、
                # in-scope XHR が Authorization/カスタムヘッダを失い 401 になる。
                try:
                    await route.fallback()
                except Exception:
                    try:
                        await route.continue_()
                    except Exception:
                        pass
            try:
                _scope_ctx = page.context
                if getattr(self, "require_prefetch_off", False):
                    self._spa_scope_check = (_scope_ctx, is_in_scope)  # route の代わりに判定口が見る。
                else:
                    await _scope_ctx.route("**/*", _scope_route)
            except Exception:
                _scope_route = None
                _scope_ctx = None
        # route はここで剥がさず self に保持し、呼び出し側（engine）が settle/harvest 後に
        # clear_scope_route() する。setTimeout(()=>fetch('//outside'),5000) のような遅延
        # リクエストが、探索直後の settle 中（guard 消失後）に飛ぶのを防ぐ。
        self._spa_scope_route = (
            (_scope_ctx, _scope_route)
            if (_scope_route is not None and _scope_ctx is not None)
            else None
        )

        # Collect interactive elements to click
        selectors = [
            "a[data-href]",
            "[role='tab']",
            "[role='link']",
            "nav a",
            "header a",
            ".menu a",
            ".nav a",
            ".sidebar a",
            "button[data-route]",
            "button[data-path]",
            "[data-page]",
        ]

        clicked = 0
        seen_urls: set[str] = set()
        current_url_before = page.url
        aborted = False  # スコープ外へ出て復帰できないとき探索全体を中断する

        for sel in selectors:
            if aborted or clicked >= max_clicks:
                break
            try:
                elements = await page.query_selector_all(sel)
            except Exception:
                continue

            for el in elements[:10]:  # Cap per selector
                if clicked >= max_clicks:
                    break
                try:
                    # クリック先を絶対 URL へ解決してスコープ判定する。
                    # href が無い要素（button[data-route] 等）はルーティング data 属性が
                    # 遷移先を持つので、それも解決してスコープ検証する。data-route="//outside"
                    # のような外部先を検証前にクリックしない。
                    href = await el.get_attribute("href") or ""
                    route_ref = href
                    if not route_ref:
                        for _attr in ("data-href", "data-route", "data-path", "data-page"):
                            _v = await el.get_attribute(_attr)
                            if _v:
                                # opaque な pagination token / 識別子（data-page="2" 等）は
                                # 遷移先として解決せず同一ページ操作とみなす。URL/パスらしい
                                # 値だけスコープ判定へ回す。
                                if looks_like_url_ref(_v):
                                    route_ref = _v
                                break
                    if not click_target_in_scope(effective_base, route_ref, is_in_scope):
                        continue

                    # セッションを終了させるリンク（logout/signout 等）はクリックしない。
                    # 認証セッションを失効させ、以降の認証ページを軒並み失う。
                    # アイコンのみのコントロール（inner_text 空）向けに aria-label/title の
                    # アクセシブル名も判定に含める。
                    try:
                        _text = await el.inner_text()
                    except Exception:
                        _text = ""
                    try:
                        _aria = await el.get_attribute("aria-label") or ""
                    except Exception:
                        _aria = ""
                    try:
                        _title = await el.get_attribute("title") or ""
                    except Exception:
                        _title = ""
                    _label = " ".join(t for t in (_text, _aria, _title) if t)
                    if is_session_ending_link(route_ref, _label):
                        continue

                    await el.click(timeout=3000)
                    await page.wait_for_load_state("domcontentloaded", timeout=5000)
                    clicked += 1

                    new_url = page.url
                    navigated = new_url != current_url_before
                    # href/routing 属性を持たない JS-only コントロール（onclick で
                    # location=… する tab/button 等）は遷移先を静的に検証できない。
                    # クリック後に out-of-scope へ遷移していたら記録せず即戻り、
                    # スコープ漏れを1ナビゲーションに抑える。
                    if navigated and is_in_scope is not None and not is_in_scope(new_url):
                        recovered = False
                        try:
                            await page.go_back(timeout=5000)
                            await page.wait_for_load_state("domcontentloaded", timeout=5000)
                            await page.evaluate(hook_script)
                            recovered = is_in_scope(page.url)
                        except Exception:
                            recovered = False
                        if not recovered:
                            # go_back 失敗（location.replace 等）or 復帰先が依然スコープ外:
                            # 外部ドキュメント上でこれ以上クリックを続けると、相対リンクが
                            # 古い in-scope effective_base で承認されつつ外部ページ基準で
                            # クリックされ複数の不正リクエストになる。探索を中断する。
                            aborted = True
                            break
                        continue

                    if navigated and new_url not in seen_urls:
                        seen_urls.add(new_url)
                        discovered.append(new_url)

                    # Collect any pushState URLs
                    spa_urls = await page.evaluate("window.__wscan_spa_urls || []")
                    for su in spa_urls:
                        if su not in seen_urls:
                            seen_urls.add(su)
                            # Resolve relative URLs
                            full = urljoin(effective_base, su)
                            discovered.append(full)

                    # Navigate back to not get lost
                    if page.url != current_url_before:
                        restored = False
                        try:
                            await page.go_back(timeout=5000)
                            await page.wait_for_load_state("domcontentloaded", timeout=5000)
                            # Re-inject hook after navigation
                            await page.evaluate(hook_script)
                            restored = page.url == current_url_before
                        except Exception:
                            restored = False
                        if not restored:
                            # location.replace 等で go_back が current_url_before へ戻せない
                            # 場合、以降のクリックは置換ドキュメント上で古い effective_base
                            # 基準に承認され、engine の collect_links_rich(url) も元 URL 基準で
                            # 相対リンクを誤解決して偽ターゲットを作る。探索を中断する
                            # （in-scope 遷移でも復帰不能なら止める）。
                            aborted = True
                            break

                except Exception:
                    continue

            if aborted:
                break

        # Final flush of pushState-captured URLs
        try:
            spa_urls = await page.evaluate("window.__wscan_spa_urls || []")
            for su in spa_urls:
                full = urljoin(effective_base, su)
                if full not in seen_urls:
                    seen_urls.add(full)
                    discovered.append(full)
        except Exception:
            pass

        # 復帰不能で中断した場合、ページは置換ドキュメント上に残っている。呼び出し側は
        # 元の queued URL を基準に collect_links_rich(url) 等を行うので、外部/別ページの
        # 相対リンクを誤解決して偽ターゲットを作らないよう、元ページへ戻してから返す。
        # 復元 goto の結果を検証し、戻れなければもう一度試みる。scope route は
        # ここでは剥がさない（engine が settle/harvest 後に clear する）。復元先は in-scope
        # なので route が張ったままでも許可される。
        if aborted:
            for _ in range(2):
                try:
                    await _goto_with_error_page(
                        page, current_url_before, wait_until="domcontentloaded", timeout=8000
                    )
                except Exception:
                    pass
                try:
                    if (page.url or "").split("#")[0] == current_url_before.split("#")[0]:
                        break
                except Exception:
                    break

        return list(dict.fromkeys(discovered))  # preserve order, deduplicate

    # ------------------------------------------------------------------
    # A — Multi-account session management
    # ------------------------------------------------------------------

    async def create_session_for_account(
        self,
        username: str,
        password: str,
        login_url: str,
        user_field: str = "username",
        pass_field: str = "password",
        success_indicator: str = "",
        logged_in_marker: str = "",
    ) -> Optional[str]:
        """
        Open an isolated browser context, log in with the given credentials,
        capture the resulting cookies, close the context, and return a
        cookie string ("name=value; name2=value2") or None on failure.
        """
        if not self._browser:
            return None

        ctx = await self._browser.new_context(
            ignore_https_errors=True,
            proxy=_playwright_proxy_options(self._browser_proxy),
        )
        try:
            page = await ctx.new_page()
            page.set_default_timeout(self.timeout)

            # Navigate to login page
            await page.goto(login_url, wait_until="domcontentloaded")

            # Fill credentials
            await page.evaluate(
                """([userField, passField, user, pw]) => {
                    function _fill(sel, val) {
                        const el = document.querySelector(
                            `[name="${sel}"],[id="${sel}"]`
                        );
                        if (!el) return;
                        el.value = val;
                        ['input','change','blur'].forEach(e =>
                            el.dispatchEvent(new Event(e, {bubbles:true}))
                        );
                    }
                    _fill(userField, user);
                    _fill(passField, pw);
                }""",
                [user_field, pass_field, username, password],
            )

            # Submit the form
            await page.evaluate(
                """([userField]) => {
                    const el = document.querySelector(`[name="${userField}"],[id="${userField}"]`);
                    if (!el) return;
                    const form = el.closest('form');
                    if (!form) return;
                    const btn = form.querySelector(
                        'button[type="submit"],input[type="submit"],[type="submit"]'
                    ) || form.querySelector('button:not([type="button"])');
                    if (btn) btn.click(); else form.submit();
                }""",
                [user_field],
            )

            await page.wait_for_load_state("domcontentloaded", timeout=15000)

            post_url = page.url
            post_body = await _bounded_page_content(page)

            # Check success
            if success_indicator:
                if success_indicator not in post_url and success_indicator not in post_body:
                    return None
            else:
                if post_url.rstrip("/") == login_url.rstrip("/"):
                    return None

            # ログイン後にだけ現れる印が無ければ失敗（auto_login と同じ肯定的証拠）
            if logged_in_marker and logged_in_marker not in post_body:
                return None

            # Extract cookies
            cookies = await ctx.cookies()
            cookie_str = "; ".join(
                f"{c['name']}={c['value']}"
                for c in cookies
                if c.get("name") and c.get("value") is not None
            )
            return cookie_str if cookie_str else None

        except Exception:
            return None
        finally:
            try:
                await ctx.close()
            except Exception:
                pass

    async def close(self):
        """Close browser and playwright."""
        self.browser_session.close()
        from .browser_evidence import emit
        emit(self, "lifecycle", role="cleanup", outcome="skipped")
        try:
            await self.clear_runtime_scope_guard()
            await self._deactivate_header_target_auto_attach()
            self._header_interception_closing = True
            if self._context:
                try:
                    self._context.remove_listener(
                        "page",
                        self._on_header_context_page,
                    )
                except Exception:
                    pass
            if self._header_page_tasks:
                await asyncio.gather(
                    *list(self._header_page_tasks),
                    return_exceptions=True,
                )
            for cdp in list(self._header_cdp_sessions.values()):
                try:
                    await cdp.send("Fetch.disable")
                except Exception:
                    pass
                try:
                    await cdp.detach()
                except Exception:
                    pass
            if self._header_pause_tasks:
                await asyncio.gather(
                    *list(self._header_pause_tasks),
                    return_exceptions=True,
                )
            self._header_cdp_sessions.clear()
            self._header_attached_pages.clear()
            self._header_explicit_target_ids.clear()
            self._header_attach_tasks.clear()
            self._header_auth_answered.clear()
            self._header_intercept_mode = "none"
            self._header_route_active = False
            self._header_debug_port = None
            if self._context:
                await self._context.close()
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await asyncio.wait_for(
                    self._playwright.stop(), timeout=_PLAYWRIGHT_STOP_TIMEOUT
                )
        except Exception:
            pass
        finally:
            # 中止でブラウザの終了が途中になっても、一時 profile と中継は残さない。
            try:
                await self._discard_profile()
            finally:
                relay = getattr(self, "_proxy_relay", None)
                if relay:
                    self._proxy_relay = None
                    await relay.close()


class WorkerBrowser(BrowserManager):
    """
    A BrowserManager slice for one concurrent page worker.

    Inherits ALL methods from BrowserManager so scanners don't need any changes.
    The key difference: ``self.page`` and ``self._context`` point to this worker's
    dedicated Playwright page and isolated BrowserContext, so navigation, cookies,
    authentication, and dialog operations are fully isolated.
    """

    def __init__(
        self,
        real_browser: "BrowserManager",
        page,
        context: Optional[BrowserContext] = None,
    ):
        # Bypass BrowserManager.__init__ — we just copy the fields we need.
        self._test_values = getattr(real_browser, "_test_values", None)
        self.headless = real_browser.headless
        self.timeout = real_browser.timeout
        self.monitor = real_browser.monitor
        self.auth_user = real_browser.auth_user
        self.auth_pass = real_browser.auth_pass
        self.session_cookie_names = set(getattr(real_browser, "session_cookie_names", set()))
        # MFA ソルバも引き継ぐ（worker のセッション切れ再ログインでも MFA を解ける）。
        self.mfa_solver = getattr(real_browser, "mfa_solver", None)
        self.proxy = real_browser.proxy
        self.sleep_factor = real_browser.sleep_factor
        # SPA 描画確定待ちフラグを引き継ぐ（worker の attack navigate でも settle する）。
        self.spa_settle = getattr(real_browser, "spa_settle", False)
        self.target_url = getattr(real_browser, "target_url", "")
        self.tls_config = getattr(real_browser, "tls_config", None)
        self.extra_headers = getattr(real_browser, "extra_headers", {})
        self.header_scope_origins = getattr(real_browser, "header_scope_origins", [])
        self.header_scope_enforce = getattr(real_browser, "header_scope_enforce", True)
        self.expect_late_headers = getattr(real_browser, "expect_late_headers", False)
        self._header_intercept_mode = getattr(real_browser, "_header_intercept_mode", "none")
        self._header_attached_pages = getattr(real_browser, "_header_attached_pages", set())
        self._header_attach_tasks = getattr(real_browser, "_header_attach_tasks", {})
        self._header_cdp_sessions = getattr(real_browser, "_header_cdp_sessions", {})
        self._header_auto_attach_active = getattr(real_browser, "_header_auto_attach_active", False)
        self._header_explicit_target_ids = getattr(real_browser, "_header_explicit_target_ids", set())
        # worker 自身が傍受を張る経路（実行中のヘッダ設定）でも同じ後始末・認証応答を使う。
        self._header_pause_tasks = getattr(real_browser, "_header_pause_tasks", set())
        self._header_auth_answered = getattr(real_browser, "_header_auth_answered", {})
        self._playwright = real_browser._playwright
        self._browser = real_browser._browser
        if context is not None:
            self._context = context
            self._owns_context = (context is not real_browser._context)
        else:
            self._context = real_browser._context
            self._owns_context = False
        self._real = real_browser

        # Worker-private state
        self.page = page
        # sessionStorage is page-local, unlike the shared context's cookies.
        # Recovery must seed only this worker's own per-origin snapshots.
        self._last_session_storage: dict[str, str] = {}
        # Inherit the audit logger so concurrent workers also persist traffic.
        self.request_logger = getattr(real_browser, "request_logger", None)
        from dataclasses import replace
        from .browser_session import new_id
        self.browser_session = replace(
            real_browser.browser_session, session_id=new_id("bs"),
            active_action_id="", state="active",
        )
        self.network = NetworkCapture(logger=self.request_logger, browser_session=self.browser_session,
                                      observation_pipeline=real_browser.network.observation_pipeline)
        self.dialog_fired: bool = False
        self.dialog_total: int = 0
        self.dialog_dismiss_failed: bool = False
        self.dialog_message: str = ""
        self.dialog_screenshot_b64: str = ""
        self.last_login_url: str = ""
        self.last_login_success: bool = False
        self.last_navigation_error: str = ""
        self.last_navigation_status: Optional[int] = None
        self.last_probe_delivered: bool = True
        self.last_probe_delivery_reason: str = "not_submitted"

    async def close(self):
        """Close this worker's page and context (not the whole browser)."""
        self.browser_session.close()
        real = getattr(self, "_real", None)
        if real is not None and hasattr(real, "_unregister_worker"):
            try:
                real._unregister_worker(self)
            except Exception:
                pass
        try:
            await self.page.close()
        except Exception:
            pass
        if getattr(self, "_owns_context", False) and self._context is not None:
            try:
                await self._context.close()
            except Exception:
                pass
