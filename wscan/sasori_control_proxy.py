"""Sasori 用のローカル制御プロキシ（ADR Phase 3a 最小範囲）。

Sasori が起動する Chromium の全ブラウザ通信（``--proxy-server`` + ``--proxy-bypass-list=<-loopback>``）を
127.0.0.1 のエフェメラルポートで受け、送信前に純粋関数 ``decide`` で許可・遮断を強制する。

設計上の制約（Phase 3a 最小範囲）:
- 1 接続 1 リクエスト（``Connection: close``）に固定する。HTTP keep-alive / pipelining を
  無効化することでリクエスト境界の曖昧さとパーサ複雑性を避け、毎リクエストで確実に判定する。
- TLS 復号（MITM）は範囲外のため、``CONNECT`` および ``https://`` は fail-closed で 403 遮断する。
- リダイレクト（3xx）はプロキシ側で追跡せずそのままブラウザへ返し、次ホップも再判定させる。
- 認証情報（Cookie / ヘッダ）の注入・持ち越しは行わない（``httpx`` の cookie jar は無効化）。
- リクエスト全体期限・応答サイズ上限・遮断ログ件数上限を設け、停止時は実行中ハンドラを即座に
  キャンセルして SSE 等のストリーミング応答でも ``stop()`` が確実に復帰するようにする。
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import http.cookiejar
import posixpath
import re
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import unquote, urlsplit, urlunsplit, unquote_plus

import httpx

from . import url_scope
from .permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from .runtime_scope_guard import ScopePolicy, evaluate_scope
from .url_scope import redact_url

_HTTP_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
_MULTI_SLASH_RE = re.compile(r"/{2,}")
# パス内に現れると判定不能・解釈差の原因になるエンコード（大小文字を問わない）。
_AMBIGUOUS_PATH_ENCODING_RE = re.compile(
    r"%(?:2f|5c|3f|23|3b|2e|25)", re.IGNORECASE
)
_MAX_REQUEST_LINE_BYTES = 8 * 1024
_MAX_HEADER_BYTES = 64 * 1024
_MAX_HEADER_COUNT = 200
_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB (scan mode with body allowed)
_DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB
_DEFAULT_MAX_REQUEST_DURATION_SECONDS = 30.0
_DEFAULT_MAX_NOTES = 200
_CLIENT_READ_TIMEOUT_SECONDS = 15.0
_WRITER_CLOSE_TIMEOUT_SECONDS = 1.0

_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
})

_RESPONSE_STRIP_HEADERS: frozenset[str] = _HOP_BY_HOP_HEADERS | frozenset({
    "content-length",
})


class _ResponseTooLargeError(Exception):
    """上流レスポンスが許容サイズ上限を超過したときに送出する内部例外。"""


@dataclass(frozen=True)
class ControlProxyPolicy:
    """制御プロキシの判定ポリシー（不変）。"""

    allowed_methods: frozenset[str] = field(
        default_factory=lambda: frozenset(SAFE_READ_ONLY_HTTP_METHODS)
    )
    allow_request_body: bool = False
    entry_url: str = ""
    target_urls: tuple[str, ...] = ()
    access_urls: tuple[str, ...] = ()
    exclude_urls: tuple[str, ...] = ()
    allow_https: bool = False

    @classmethod
    def from_scope(
        cls,
        *,
        entry_url: str = "",
        scope_policy: Optional[ScopePolicy] = None,
        allowed_methods: Optional[Sequence[str]] = None,
        allow_request_body: bool = False,
        allow_https: bool = False,
    ) -> "ControlProxyPolicy":
        methods = (
            frozenset(str(m).strip().upper() for m in allowed_methods if str(m).strip())
            if allowed_methods is not None
            else frozenset(SAFE_READ_ONLY_HTTP_METHODS)
        )
        if scope_policy is not None:
            return cls(
                allowed_methods=methods,
                allow_request_body=bool(allow_request_body),
                entry_url=str(entry_url or "").strip(),
                target_urls=tuple(scope_policy.target_urls or ()),
                access_urls=tuple(scope_policy.access_urls or ()),
                exclude_urls=tuple(scope_policy.exclude_urls or ()),
                allow_https=bool(allow_https),
            )
        return cls(
            allowed_methods=methods,
            allow_request_body=bool(allow_request_body),
            entry_url=str(entry_url or "").strip(),
            allow_https=bool(allow_https),
        )


def _iter_headers(
    headers: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> list[tuple[str, str]]:
    if headers is None:
        return []
    if isinstance(headers, Mapping):
        return [(str(k).strip().lower(), str(v).strip()) for k, v in headers.items()]
    return [(str(k).strip().lower(), str(v).strip()) for k, v in headers]


def _is_ascii_digits(value: str) -> bool:
    return bool(value) and value.isascii() and value.isdigit()


def _parse_ascii_nonneg_int(value: str) -> Optional[int]:
    """ASCII 数字列だけを非負整数へ変換する（非 ASCII・桁長超過は ``None``）。"""
    if not _is_ascii_digits(value):
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _normalize_path(path: str) -> str:
    raw = path or "/"
    trailing = raw.endswith("/") and raw != "/"
    norm = posixpath.normpath(raw)
    if not norm.startswith("/"):
        norm = "/" + norm
    if trailing and not norm.endswith("/"):
        norm += "/"
    return norm


def _collapse_slashes_and_normalize(path: str) -> str:
    collapsed = _MULTI_SLASH_RE.sub("/", path or "/")
    return _normalize_path(collapsed)


def _raw_path_for_ambiguity_check(raw_url: str) -> str:
    """URL 文字列からパス部分を生のまま取り出す（クエリ・fragment は含めない）。"""
    scheme_sep = raw_url.find("://")
    if scheme_sep <= 0 or not _SCHEME_RE.fullmatch(raw_url[:scheme_sep]):
        return ""
    path_start = -1
    for idx in range(scheme_sep + 3, len(raw_url)):
        ch = raw_url[idx]
        if ch == "/":
            path_start = idx
            break
        if ch in "?#":
            break
    if path_start < 0:
        return ""
    path_end = len(raw_url)
    for idx in range(path_start, len(raw_url)):
        if raw_url[idx] in "?#":
            path_end = idx
            break
    return raw_url[path_start:path_end]


def _is_ambiguous_raw_path(path: str) -> bool:
    """正規化・解釈が食い違い得る形の生パスを fail-closed 判定する。"""
    if not path:
        return False
    if "\\" in path or ";" in path or "//" in path:
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        return True
    if _AMBIGUOUS_PATH_ENCODING_RE.search(path):
        return True
    return any(segment in (".", "..") for segment in path.split("/"))


def _is_excluded_url(candidate_url: str, exclude_urls: Sequence[str]) -> bool:
    if not exclude_urls:
        return False
    from .engine import is_url_excluded

    return is_url_excluded(candidate_url, exclude_urls)


def _matches_origin_and_path(candidate_url: str, scope_url: str, *, origin_only: bool = False) -> bool:
    if not scope_url:
        return False
    if not url_scope.same_origin(candidate_url, scope_url):
        return False
    if origin_only:
        return True
    cand_path = _collapse_slashes_and_normalize(urlsplit(candidate_url).path or "/")
    scope_path = _collapse_slashes_and_normalize(urlsplit(scope_url).path or "/")
    return url_scope.path_within(cand_path, scope_path)


def _decode_scope_path(url: str) -> str:
    p = urlsplit(url)
    path = unquote(p.path)
    if "?" in path or "#" in path or path.count("/") != p.path.count("/"):
        return url
    return urlunsplit((p.scheme, p.netloc, path, p.query, p.fragment))


def _form_decoded_pattern(pattern: str) -> str:
    """クエリの ``+`` を空白に、``%5B`` を fnmatch の文字 ``[`` にそろえた除外パターン。"""
    head, sep, query = re.sub("(?i)%5b", "[[]", pattern).partition("?")
    return unquote(head + sep + query.replace("+", " "))


def _is_in_scope(candidate_url: str, policy: ControlProxyPolicy) -> bool:
    targets = tuple(_decode_scope_path(u) for u in policy.target_urls if u)
    access = tuple(_decode_scope_path(u) for u in policy.access_urls if u)
    explicit_scopes = (*targets, *access)
    if explicit_scopes:
        scope_policy = ScopePolicy(
            target_urls=targets,
            access_urls=access,
            exclude_urls=policy.exclude_urls,
            allow_external=False,
        )
        if not any(
            _matches_origin_and_path(candidate_url, s, origin_only=False)
            for s in explicit_scopes
        ):
            return False
        return evaluate_scope(candidate_url, scope_policy).allowed

    entry = _decode_scope_path(str(policy.entry_url or "").strip())
    if not entry:
        return False
    return _matches_origin_and_path(candidate_url, entry, origin_only=True)


def _connect_reason_code(target: str) -> str:
    """CONNECT は HTTPS/WSS いずれのトンネルも TLS 復号非対応として遮断する（中立な理由コード）。"""
    del target
    return "connect_blocked"


def decide(
    method: str,
    url: str,
    headers: Mapping[str, str] | Sequence[tuple[str, str]] | None,
    policy: ControlProxyPolicy,
) -> tuple[bool, str]:
    """プロキシ受信リクエストを許可するか判定する純粋関数。

    戻り値は ``(allow, reason_code)``。判定不能な入力はすべて fail-closed（``False``）とする。
    """
    raw_method = str(method or "").strip()
    if not raw_method or not _HTTP_TOKEN_RE.fullmatch(raw_method):
        return False, "malformed_request"
    method_upper = raw_method.upper()

    if method_upper == "CONNECT":
        return False, _connect_reason_code(url)

    raw_url = str(url or "")
    raw_path = _raw_path_for_ambiguity_check(raw_url)
    if _is_ambiguous_raw_path(raw_path):
        return False, "ambiguous_path"

    if not raw_url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_url) or "\\" in raw_url:
        return False, "malformed_request"

    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return False, "malformed_request"

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "malformed_request"

    scheme = (parsed.scheme or "").lower()
    if not scheme or not parsed.netloc or not parsed.hostname:
        return False, "non_absolute_form"

    if port is not None and not (1 <= port <= 65535):
        return False, "malformed_request"

    if scheme == "https" and not policy.allow_https:
        return False, "https_not_decryptable"

    if scheme not in ("http", "https"):
        return False, "unsupported_scheme"

    hdr_list = _iter_headers(headers)

    for k, v in hdr_list:
        if k == "upgrade" and v:
            return False, "upgrade_blocked"
        if k == "connection":
            tokens = {tok.strip().lower() for tok in v.split(",") if tok.strip()}
            if "upgrade" in tokens:
                return False, "upgrade_blocked"

    allowed_methods = {str(m).strip().upper() for m in policy.allowed_methods if str(m).strip()}
    if method_upper not in allowed_methods:
        return False, "method_blocked"

    if not policy.allow_request_body:
        content_lengths: list[int] = []
        for k, v in hdr_list:
            if k == "transfer-encoding":
                return False, "request_body_blocked"
            if k == "content-length":
                val = _parse_ascii_nonneg_int(v)
                if val is None:
                    return False, "malformed_request"
                if val > 0:
                    return False, "request_body_blocked"
                content_lengths.append(val)
        if len(set(content_lengths)) > 1:
            return False, "malformed_request"

    # 生パスは上の ambiguous_path 検査を通っているため、通常の 1 段デコードと正規化だけで
    # 除外・スコープ照合に足りる（候補を多段生成しない）。
    decoded_path = unquote(parsed.path or "/")
    if _AMBIGUOUS_PATH_ENCODING_RE.search(decoded_path) or any(ord(c) < 0x20 or ord(c) == 0x7F for c in decoded_path):
        return False, "ambiguous_path"
    normalized_path = _collapse_slashes_and_normalize(decoded_path)
    candidate_url = urlunsplit((scheme, parsed.netloc, normalized_path, parsed.query, ""))

    patterns = (
        *policy.exclude_urls,
        *(unquote(p) for p in policy.exclude_urls),
        *(_form_decoded_pattern(p) for p in policy.exclude_urls),
    )
    form_query_url = urlunsplit((scheme, parsed.netloc, normalized_path, unquote_plus(parsed.query), ""))
    decoded_query_url = urlunsplit((scheme, parsed.netloc, normalized_path, unquote(parsed.query), ""))
    if any(_is_excluded_url(u, patterns) for u in (raw_url, candidate_url, decoded_query_url, form_query_url)):
        return False, "excluded_url"

    if not _is_in_scope(candidate_url, policy):
        return False, "out_of_scope"

    return True, "allowed"


def _status_phrase(code: int) -> str:
    phrases = {
        200: "OK",
        201: "Created",
        202: "Accepted",
        204: "No Content",
        301: "Moved Permanently",
        302: "Found",
        303: "See Other",
        304: "Not Modified",
        307: "Temporary Redirect",
        308: "Permanent Redirect",
        400: "Bad Request",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }
    return phrases.get(code, "OK" if 200 <= code < 300 else "Error")


def _build_plain_response(status_code: int, body_text: str) -> bytes:
    body = body_text.encode("utf-8", errors="replace")
    phrase = _status_phrase(status_code)
    header = (
        f"HTTP/1.1 {status_code} {phrase}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii")
    return header + body


def _make_no_cookie_jar() -> http.cookiejar.CookieJar:
    """Set-Cookie を一切保存・再送しない CookieJar を返す（プロキシによる認証持ち越し防止）。"""
    return http.cookiejar.CookieJar(
        policy=http.cookiejar.DefaultCookiePolicy(allowed_domains=[])
    )


def _abort_writer_transport(writer: Any) -> None:
    transport = getattr(writer, "transport", None)
    abort = getattr(transport, "abort", None)
    if callable(abort):
        try:
            abort()
        except Exception:
            pass


async def _close_writer(writer: Any) -> None:
    try:
        writer.close()
    except Exception:
        pass
    try:
        await asyncio.wait_for(
            writer.wait_closed(),
            timeout=_WRITER_CLOSE_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError:
        _abort_writer_transport(writer)
    except asyncio.CancelledError:
        _abort_writer_transport(writer)
        raise
    except Exception:
        pass


class SasoriControlProxy:
    """127.0.0.1 エフェメラルポートで待ち受ける asyncio HTTP 制御プロキシ。

    1 接続 1 リクエスト（``Connection: close``）で動作し、全リクエストを ``decide`` で
    判定する。遮断・上流エラーは ``redact_url`` 済みの URL とともにカテゴリ別に記録する。
    """

    def __init__(
        self,
        policy: ControlProxyPolicy,
        *,
        host: str = "127.0.0.1",
        upstream_timeout: float = 15.0,
        max_request_duration: float = _DEFAULT_MAX_REQUEST_DURATION_SECONDS,
        max_response_bytes: int = _DEFAULT_MAX_RESPONSE_BYTES,
        max_notes: int = _DEFAULT_MAX_NOTES,
        client_read_timeout: float = _CLIENT_READ_TIMEOUT_SECONDS,
        on_note: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.policy = policy
        self.host = host
        self.port: int = 0
        self.upstream_timeout = max(0.5, float(upstream_timeout))
        self.max_request_duration = max(0.2, float(max_request_duration))
        self.max_response_bytes = max(1, int(max_response_bytes))
        self.max_notes = max(1, int(max_notes))
        self.client_read_timeout = max(0.5, float(client_read_timeout))
        self._on_note = on_note

        self._server: Optional[asyncio.AbstractServer] = None
        self._serve_task: Optional[asyncio.Task[Any]] = None
        self._handlers: set[asyncio.Task[Any]] = set()
        self._http_client: Optional[httpx.AsyncClient] = None
        self._stopping: bool = False
        self._failed: bool = False
        self._failure_reason: str = ""
        self.failed_event = asyncio.Event()

        self.allowed_count: int = 0
        self.blocked_counts: dict[str, int] = {}
        self.upstream_error_count: int = 0
        self._notes: list[str] = []
        self._suppressed_notes: int = 0

    def _record_note(self, note: str) -> None:
        if len(self._notes) < self.max_notes:
            self._notes.append(note)
        else:
            self._suppressed_notes += 1
        if callable(self._on_note):
            try:
                self._on_note(note)
            except Exception:
                pass

    def _record_blocked(self, reason_code: str, target_url: str) -> None:
        self.blocked_counts[reason_code] = self.blocked_counts.get(reason_code, 0) + 1
        safe_url = redact_url(target_url) if target_url else "<unknown>"
        self._record_note(f"control_proxy_blocked:{reason_code}:{safe_url}")

    def _record_upstream_error(self, label: str, target_url: str) -> None:
        self.upstream_error_count += 1
        safe_url = redact_url(target_url) if target_url else "<unknown>"
        self._record_note(f"control_proxy_upstream_error:{label}:{safe_url}")

    def wave_errors(self) -> list[str]:
        """記録済みの遮断・上流エラーログ（URL 秘匿済み・件数上限付き）のコピーを返す。"""
        out = list(self._notes)
        if self._suppressed_notes > 0:
            out.append(f"control_proxy_notes_truncated:{self._suppressed_notes}")
        return out

    def is_alive(self) -> bool:
        """プロキシが正常稼働中か。停止済み・異常終了・serve_task 終了時は False。"""
        if self._stopping or self._failed:
            return False
        if self._server is None or not self._server.is_serving():
            return False
        if self._serve_task is None or self._serve_task.done():
            return False
        return True

    @property
    def failure_reason(self) -> str:
        return self._failure_reason

    async def start(self) -> tuple[str, int]:
        """プロキシを起動し ``(host, port)`` を返す。"""
        self._stopping = False
        self._failed = False
        self._failure_reason = ""
        self.failed_event.clear()

        self._http_client = httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            timeout=self.upstream_timeout,
            cookies=_make_no_cookie_jar(),
        )
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.host,
            port=0,
        )
        sockets = self._server.sockets
        if not sockets:
            await self.stop()
            raise RuntimeError("control_proxy_bind_failed")
        self.port = int(sockets[0].getsockname()[1])
        self._serve_task = asyncio.create_task(self._serve_forever())
        return self.host, self.port

    async def _serve_forever(self) -> None:
        assert self._server is not None
        try:
            async with self._server:
                await self._server.serve_forever()
        except asyncio.CancelledError:
            if not self._stopping:
                self._mark_failed("control_proxy_cancelled")
            raise
        except Exception as exc:
            if not self._stopping:
                self._mark_failed(f"control_proxy_error:{type(exc).__name__}")
        finally:
            if not self._stopping and not self._failed:
                self._mark_failed("control_proxy_stopped_unexpectedly")

    def _mark_failed(self, reason: str) -> None:
        self._failed = True
        self._failure_reason = reason
        self._record_note(f"control_proxy_failed:{reason}")
        self.failed_event.set()

    def force_close_sync(self) -> None:
        """二重キャンセル等で await できない経路向けの同期クローズ。"""
        self._stopping = True
        server = self._server
        self._server = None
        if server is not None:
            try:
                server.close()
            except Exception:
                pass
        for handler in list(self._handlers):
            if not handler.done():
                handler.cancel()
        task = self._serve_task
        self._serve_task = None
        if task is not None and not task.done():
            task.cancel()
        self.port = 0

    async def stop(self) -> None:
        """プロキシを安全に停止し、実行中ハンドラ・ソケット・HTTP クライアントを閉じる。"""
        self._stopping = True
        server = self._server
        self._server = None
        if server is not None:
            server.close()

        # Python 3.12+ の wait_closed() は実行中ハンドラ終了まで待つため、
        # SSE 等のストリーミング応答中ハンドラを待つ前に必ずキャンセルする。
        handlers = [h for h in list(self._handlers) if not h.done()]
        for handler in handlers:
            handler.cancel()

        task = self._serve_task
        self._serve_task = None
        if task is not None and not task.done():
            task.cancel()

        client = self._http_client
        self._http_client = None

        try:
            if handlers:
                await asyncio.gather(*handlers, return_exceptions=True)
            if task is not None:
                # task 自身のキャンセル結果と stop() 呼び出し側のキャンセルを混同しないよう
                # await task ではなく asyncio.wait で完了を待つ。
                await asyncio.wait({task})
        finally:
            if client is not None:
                try:
                    await client.aclose()
                except Exception:
                    pass
            if server is not None:
                try:
                    await server.wait_closed()
                except Exception:
                    pass
            self.port = 0

    async def _read_request_head(
        self,
        reader: asyncio.StreamReader,
    ) -> Optional[tuple[str, str, str, list[tuple[str, str]]]]:
        """1 リクエスト分のリクエスト行とヘッダを読み取る。

        即座の EOF（例: Sasori の TCP 疎通確認 ``proxyCheck``）は ``None`` を返す。
        """
        raw_line = await asyncio.wait_for(
            reader.readline(),
            timeout=self.client_read_timeout,
        )
        if not raw_line:
            return None
        if len(raw_line) > _MAX_REQUEST_LINE_BYTES or not raw_line.endswith(b"\n"):
            raise ValueError("malformed_request_line")
        line_str = raw_line.decode("latin-1").rstrip("\r\n")
        parts = line_str.split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/"):
            raise ValueError("malformed_request_line")
        method, target, version = parts

        headers: list[tuple[str, str]] = []
        total_bytes = len(raw_line)
        while True:
            hdr_line = await asyncio.wait_for(
                reader.readline(),
                timeout=self.client_read_timeout,
            )
            if not hdr_line:
                raise ValueError("incomplete_headers")
            total_bytes += len(hdr_line)
            if total_bytes > _MAX_HEADER_BYTES or len(headers) >= _MAX_HEADER_COUNT:
                raise ValueError("headers_too_large")
            if hdr_line in (b"\r\n", b"\n"):
                break
            decoded = hdr_line.decode("latin-1").rstrip("\r\n")
            if ":" not in decoded:
                raise ValueError("malformed_header")
            name, value = decoded.split(":", 1)
            name = name.strip()
            if not name or not _HTTP_TOKEN_RE.fullmatch(name):
                raise ValueError("malformed_header")
            headers.append((name, value.strip()))
        return method, target, version, headers

    async def _read_request_body(
        self,
        reader: asyncio.StreamReader,
        headers: Sequence[tuple[str, str]],
    ) -> bytes:
        """ボディ許可時（scan モードで明示許可された場合のみ）にリクエスト本文を読む。"""
        content_length = 0
        for name, value in headers:
            if name.lower() == "content-length":
                parsed_length = _parse_ascii_nonneg_int(value)
                if parsed_length is None:
                    raise ValueError("invalid_content_length")
                content_length = parsed_length
                break
        if content_length <= 0:
            return b""
        if content_length > _MAX_REQUEST_BODY_BYTES:
            raise ValueError("request_body_too_large")
        return await asyncio.wait_for(
            reader.readexactly(content_length),
            timeout=self.client_read_timeout,
        )

    async def _forward_upstream(
        self,
        client: httpx.AsyncClient,
        method: str,
        target: str,
        forward_headers: list[tuple[str, str]],
        body: bytes,
    ) -> tuple[int, str, list[tuple[str, str]], bytes]:
        """上流へ転送し、全体期限と応答サイズ上限を守ってステータス・ヘッダ・本文を返す。"""
        async with asyncio.timeout(self.max_request_duration):
            async with client.stream(
                method=method,
                url=target,
                headers=forward_headers,
                content=body if body else None,
            ) as resp:
                chunks: list[bytes] = []
                total = 0
                if method != "HEAD":
                    async for chunk in resp.aiter_raw():
                        total += len(chunk)
                        if total > self.max_response_bytes:
                            raise _ResponseTooLargeError("response_too_large")
                        chunks.append(chunk)
                return (
                    resp.status_code,
                    resp.reason_phrase or _status_phrase(resp.status_code),
                    list(resp.headers.multi_items()),
                    b"".join(chunks),
                )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        # 1 接続 1 リクエスト（Connection: close）: 完了後に必ずソケットを閉じる。
        cur_task = asyncio.current_task()
        if cur_task is not None:
            self._handlers.add(cur_task)
            cur_task.add_done_callback(self._handlers.discard)
        try:
            try:
                head = await self._read_request_head(reader)
            except (asyncio.TimeoutError, ValueError, asyncio.IncompleteReadError):
                self._record_blocked("malformed_request", "")
                writer.write(_build_plain_response(403, "Blocked by Vulix control proxy: malformed_request"))
                await writer.drain()
                return

            if head is None:
                # 空の TCP 接続クローズ（Sasori の起動前 proxyCheck 等）は正常扱い
                return

            method, target, _version, headers = head
            try:
                allowed, reason_code = decide(method, target, headers, self.policy)
            except Exception:
                allowed, reason_code = False, "malformed_request"
            if not allowed:
                self._record_blocked(reason_code, target)
                writer.write(
                    _build_plain_response(403, f"Blocked by Vulix control proxy: {reason_code}")
                )
                await writer.drain()
                return

            body = b""
            if self.policy.allow_request_body:
                try:
                    body = await self._read_request_body(reader, headers)
                except (asyncio.TimeoutError, ValueError, asyncio.IncompleteReadError):
                    self._record_blocked("malformed_request", target)
                    writer.write(
                        _build_plain_response(403, "Blocked by Vulix control proxy: malformed_request")
                    )
                    await writer.drain()
                    return

            # br/zstd デコーダ未導入環境で圧縮バイトを誤転送しないよう Accept-Encoding を identity に固定
            forward_headers = [
                (k, v)
                for k, v in headers
                if k.lower() not in _HOP_BY_HOP_HEADERS and k.lower() not in ("host", "accept-encoding")
            ]
            forward_headers.append(("Accept-Encoding", "identity"))
            forward_headers.append(("Connection", "close"))

            client = self._http_client
            if client is None or self._stopping:
                writer.write(_build_plain_response(502, "Control proxy shutting down"))
                await writer.drain()
                return

            try:
                status_code, reason_phrase, resp_headers, resp_body = await self._forward_upstream(
                    client,
                    method.upper(),
                    target,
                    forward_headers,
                    body,
                )
            except _ResponseTooLargeError:
                self._record_upstream_error("response_too_large", target)
                writer.write(_build_plain_response(502, "Upstream response exceeded size limit"))
                await writer.drain()
                return
            except asyncio.TimeoutError:
                self._record_upstream_error("request_deadline_exceeded", target)
                writer.write(_build_plain_response(502, "Upstream request timed out"))
                await writer.drain()
                return
            except Exception as exc:
                self._record_upstream_error(type(exc).__name__, target)
                writer.write(_build_plain_response(502, "Upstream request failed"))
                await writer.drain()
                return

            self.allowed_count += 1
            lines = [f"HTTP/1.1 {status_code} {reason_phrase}"]
            for hk, hv in resp_headers:
                if hk.lower() in _RESPONSE_STRIP_HEADERS:
                    continue
                safe_hk = hk.replace("\r", "").replace("\n", "")
                safe_hv = hv.replace("\r", "").replace("\n", "")
                lines.append(f"{safe_hk}: {safe_hv}")
            lines.append(f"Content-Length: {len(resp_body)}")
            lines.append("Connection: close")
            raw_head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", errors="replace")
            writer.write(raw_head)
            if method.upper() != "HEAD" and resp_body:
                writer.write(resp_body)
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError):
            pass
        finally:
            await _close_writer(writer)


__all__ = [
    "ControlProxyPolicy",
    "SasoriControlProxy",
    "decide",
]
