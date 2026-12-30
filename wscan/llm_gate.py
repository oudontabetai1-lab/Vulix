"""LLM とその付随通信（検索・取得）の送信境界。

呼び出し側は接続（:class:`ConnectionSpec`）を試行ごとに :func:`bind_spec` してから送る。HTTP クライアントは
:func:`async_client` / :func:`sync_client` で作り、付いている httpx の event hook が送信の直前に
宛先・操作・送信ポリシー・認証ヘッダ・TLS を確かめる。bind の無い送信は拒否する。

拒否は :class:`LLMDenied`。SDK は hook の例外を自分の例外に包むので、呼び出し側は例外の型ではなく
bind に残る ``denied`` / ``redirect_status`` を先に見る。
"""
from __future__ import annotations

import asyncio
import base64
import copy
import hmac
import inspect
import ipaddress
import itertools
import os
import re
import socket
import threading
import time
import weakref
from contextlib import asynccontextmanager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from functools import cached_property
from types import SimpleNamespace
from typing import Any, Mapping

import httpx

from . import llm_endpoint, llm_privacy, output_masks

try:  # anthropic 1.x は httpx の後継の httpx2 で送る。必須の依存にはしない。
    import httpx2
except ImportError:
    httpx2 = None

# event hook が送信の直前に動くと分かっている基底型。SDK のクライアントはこのどれかでなければ使わない。
_SYNC_CLIENTS = tuple(lib.Client for lib in (httpx, httpx2) if lib)
_ASYNC_CLIENTS = tuple(lib.AsyncClient for lib in (httpx, httpx2) if lib)

# provider ごとの「実装あり」の操作。ここに無い操作（/responses、/embeddings、streamGenerateContent 等）は送らない。
GEMINI_GENERATE = "POST /v1beta/models/{model}:generateContent"
OPERATIONS: dict[str, tuple[str, ...]] = {
    "openai": ("GET /models", "POST /chat/completions"),
    "ollama": ("GET /api/tags", "POST /api/generate", "POST /api/chat", "POST /api/show"),
    "claude": ("POST /v1/messages", "GET /v1/models"),
    "gemini": (GEMINI_GENERATE,),
}
INFERENCE: dict[str, str] = {
    "openai": "POST /chat/completions",
    "ollama": "POST /api/generate",
    "claude": "POST /v1/messages",
    "gemini": GEMINI_GENERATE,
}
# モデル名の "." と ".." は許さない。
_GEMINI_PATH = re.compile(r"/v1beta/models/(?!\.{1,2}:)[A-Za-z0-9._-]{1,128}:generateContent")
GEMINI_BASE = "https://generativelanguage.googleapis.com"
WEB_SEARCH_URL = "https://html.duckduckgo.com/html/"
_AUTH_HEADERS = ("authorization", "x-api-key", "x-goog-api-key")
_SAFE_SAVED_HEADERS = frozenset({
    "host", "user-agent", "accept", "accept-encoding", "accept-language",
    "connection", "content-type", "content-length", "transfer-encoding",
    "cache-control", "pragma", "anthropic-version", "anthropic-beta",
    "http-referer", "x-title",
})
_PRIVATE_IP_CATEGORIES = frozenset({"loopback", "private", "cgnat", "ula"})


class LLMDenied(httpx.HTTPError):
    """送信境界が送る前に止めた。``reason`` は秘密を含まない理由コード。"""

    def __init__(self, reason: str) -> None:
        super().__init__(f"llm_denied:{reason}")
        self.reason = reason


class LLMRedirect(httpx.HTTPError):
    """転送応答。追わずに失敗にする。"""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"llm_redirect_refused:{status_code}")
        self.status_code = status_code


@dataclass(frozen=True)
class ConnectionSpec:
    """1 接続の送り先と実行時秘密。秘密は表示・保存しない。"""

    connection_id: str
    provider: str
    base_url: str = field(repr=False)  # userinfo を含み得る
    secrets: tuple[str, ...] = field(default=(), repr=False)
    allowed_ops: tuple[str, ...] | None = None  # None は「実装あり」の全操作
    tls_verify: bool = True
    timeout: float | None = None
    saved: bool = False  # 画面で保存した接続だけ URL・宛先 IP の検査を厳しくする
    allow_private: bool = False
    revision: int = 0
    auth_type: str = ""  # "", "bearer", "header", "none"
    auth_header: str = ""  # auth_type == "header" のときの小文字ヘッダ名
    extra_header_names: tuple[str, ...] = ()
    api_key_destination: str = ""
    header_secrets: tuple[tuple[str, str], ...] = field(default=(), repr=False)
    limited: bool = False  # 接続にレートか予算の上限がある


@dataclass(frozen=True)
class _SecretEntry:
    api_key: str = field(default="", repr=False)
    api_key_destination: str = ""
    auth_type: str = "none"
    auth_header: str = ""
    headers: tuple[tuple[str, str], ...] = field(default=(), repr=False)


class RuntimeSecretStore:
    """``(connection_id, revision)`` を鍵にした実行時秘密の表（直列化不可・終わったら消す）。

    ``with store:`` で使うと、登録済みの API キーと追加ヘッダ値を ``output_masks`` へ登録し、
    抜けるときに伏せ込み解除と秘密の消去を両方行う。
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[tuple[str, int], _SecretEntry] = {}
        self._mask_cm = None

    def __repr__(self) -> str:
        with self._lock:
            return f"<RuntimeSecretStore entries={len(self._entries)}>"

    def _no_serialize(self, *_args):
        raise TypeError("RuntimeSecretStore cannot be serialized")

    __getstate__ = __reduce__ = __reduce_ex__ = _no_serialize

    def register(self, connection_id: str, revision: int, *, api_key: str = "", api_key_destination: str = "",
                 auth_type: str = "none", auth_header: str = "", headers: Mapping[str, str] | None = None) -> tuple[str, int]:
        from . import llm_settings

        dest = llm_settings.canonical_origin(api_key_destination) if api_key_destination else ""
        hdrs = tuple((str(k), str(v)) for k, v in (headers or {}).items() if str(k) and str(v))
        entry = _SecretEntry(str(api_key or ""), dest, str(auth_type or "none"), str(auth_header or ""), hdrs)
        key = (str(connection_id), int(revision))
        with self._lock:
            self._entries[key] = entry
        return key

    @classmethod
    def snapshot_from_saved(cls, saved_connections) -> "RuntimeSecretStore":
        """開始時点の保存接続から秘密を固定コピーする（後の編集・削除の影響を受けない）。"""
        store = cls()
        for conn in saved_connections or ():
            if not isinstance(conn, Mapping):
                continue
            auth = conn.get("auth") if isinstance(conn.get("auth"), Mapping) else {}
            store.register(
                str(conn.get("id") or ""), int(conn.get("revision") or 0),
                api_key=str(conn.get("api_key") or ""), api_key_destination=str(conn.get("api_key_destination") or ""),
                auth_type=str(auth.get("type") or "none"), auth_header=str(auth.get("header") or ""),
                headers=conn.get("headers") if isinstance(conn.get("headers"), Mapping) else None,
            )
        return store

    def has(self, connection_id: str, revision: int) -> bool:
        with self._lock:
            return (str(connection_id), int(revision)) in self._entries

    def _entry(self, connection_id: str, revision: int) -> _SecretEntry | None:
        with self._lock:
            return self._entries.get((str(connection_id), int(revision)))

    def get_secrets(self, connection_id: str, revision: int) -> tuple[str, ...]:
        entry = self._entry(connection_id, revision)
        if entry is None:
            return ()
        return tuple(([entry.api_key] if entry.api_key else []) + [v for _k, v in entry.headers if v])

    def get_header_secrets(self, connection_id: str, revision: int) -> tuple[tuple[str, str], ...]:
        entry = self._entry(connection_id, revision)
        if entry is None:
            return ()
        pairs: list[tuple[str, str]] = []
        if entry.api_key and entry.auth_type == "bearer":
            pairs.append(("authorization", f"Bearer {entry.api_key}"))
        elif entry.api_key and entry.auth_type == "header" and entry.auth_header:
            pairs.append((entry.auth_header.lower(), entry.api_key))
        pairs.extend((name.lower(), value) for name, value in entry.headers)
        return tuple(pairs)

    def auth_headers_for(self, connection_id: str, revision: int, target_url: str) -> dict[str, str]:
        """送り先の origin が ``api_key_destination`` と完全一致するときだけ認証・追加ヘッダを返す。"""
        from . import llm_settings

        entry = self._entry(connection_id, revision)
        if entry is None or (not entry.api_key and not entry.headers):
            return {}
        if not entry.api_key_destination or not llm_settings.same_origin(target_url, entry.api_key_destination):
            raise LLMDenied("destination_mismatch")
        out = dict(entry.headers)
        if entry.api_key and entry.auth_type == "bearer":
            out["Authorization"] = f"Bearer {entry.api_key}"
        elif entry.api_key and entry.auth_type == "header" and entry.auth_header:
            out[entry.auth_header] = entry.api_key
        return out

    def all_secret_values(self) -> tuple[str, ...]:
        from . import llm_settings

        with self._lock:
            entries = list(self._entries.values())
        out: list[str] = []
        for e in entries:
            out.extend(llm_settings.maskable_secret_values(e.api_key, e.headers))
        return tuple(out)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __enter__(self) -> "RuntimeSecretStore":
        self._mask_cm = output_masks.values_scope(self.all_secret_values())
        self._mask_cm.__enter__()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if self._mask_cm is not None:
                self._mask_cm.__exit__(exc_type, exc, tb)
                self._mask_cm = None
        finally:
            self.clear()


@dataclass
class Bind:
    """1 回の試行。拒否や転送はここに残る。"""

    spec: ConnectionSpec  # この試行の間だけ持つ（実行時秘密をプロセス全体の表に残さない）
    role: str
    purpose: str
    operation: str
    policy: llm_privacy.LLMPrivacyPolicy
    scan_limited: bool = False  # 検査の予算がある
    denied: str = ""
    redirect_status: int | None = None
    sent: bool = False  # 検査を通った要求があるか
    response: httpx.Response | None = None  # その応答（無ければ通信の失敗）


_current: ContextVar[Bind | None] = ContextVar("wscan_llm_bind", default=None)
# 権限付きの検査が入れる「もう送らない」の判定。True を返したら LLM も送らない。
phase_fence: ContextVar[Any] = ContextVar("wscan_llm_phase_fence", default=None)
phase_wait: ContextVar[Any] = ContextVar("wscan_llm_phase_wait", default=None)


async def wait_phase() -> None:
    """一時停止中は LLM への送信も待つ（断ると計画が既定値に落ちて見逃す）。"""
    wait = phase_wait.get()
    if wait is not None:
        await wait()


@contextmanager
def bind_spec(spec: ConnectionSpec, *, purpose: str, operation: str,
              policy: llm_privacy.LLMPrivacyPolicy, role: str = "", scan_limited: bool = False):
    """``spec`` で 1 試行を bind する。"""
    bound = Bind(spec, role, purpose, operation, policy, scan_limited=scan_limited)
    token = _current.set(bound)
    try:
        yield bound
    finally:
        _current.reset(token)


def run_bound(bound: Bind, fn, /, *args, **kwargs):
    """別スレッドで ``fn`` を呼ぶときも同じ bind を使う。"""
    token = _current.set(bound)
    try:
        return fn(*args, **kwargs)
    finally:
        _current.reset(token)


# ── 接続の組み立て ────────────────────────────────────────────────────────


def spec_for(provider: str, *, connection_id: str = "default", openai_base_url: str = "",
             ollama_url: str = "", api_key: str | None = None) -> ConnectionSpec:
    """env / YAML / CLI の接続。送信に使う値をそのまま期待値にする。"""
    provider = "claude" if provider == "anthropic" else llm_endpoint.canonical_provider(provider)
    secrets: list[str | None] = []
    if provider == "openai":
        # 送信側の chat_completions_url / models_url と同じ解決（空なら env、前後の空白を除く）。
        base = llm_endpoint.resolve_base_url(openai_base_url)
        secrets = [api_key]
    elif provider == "ollama":
        base = ollama_url or "http://localhost:11434"
        secrets = [os.environ.get("OLLAMA_API_KEY")]  # ollama ライブラリが自分で付ける
    elif provider == "claude":
        # SDK と同じく ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN を読む。
        base = llm_endpoint.anthropic_base_url()
        secrets = [api_key or os.environ.get("ANTHROPIC_API_KEY"),
                   os.environ.get("ANTHROPIC_AUTH_TOKEN")]
    elif provider == "gemini":
        base = GEMINI_BASE
        secrets = [api_key or os.environ.get("GEMINI_API_KEY")]
    else:
        base = ""
    try:  # base URL の userinfo は httpx が Basic 認証にする
        parsed = httpx.URL(base)
        if parsed.userinfo:
            secrets.append(base64.b64encode(
                f"{parsed.username}:{parsed.password}".encode()).decode())
    except (httpx.InvalidURL, TypeError):
        pass
    return ConnectionSpec(connection_id, provider, base,
                          tuple(str(s) for s in secrets if s))


def spec_for_saved(conn: Any, secret_store: RuntimeSecretStore) -> ConnectionSpec:
    """画面で保存した接続から ``ConnectionSpec(saved=True)`` を作る（env は参照しない）。"""
    is_map = isinstance(conn, Mapping)
    get = conn.get if is_map else lambda k, d=None: getattr(conn, k, d)
    conn_id, revision = str(get("id")), int(get("revision"))
    auth = get("auth") if (is_map and isinstance(get("auth"), Mapping)) else {}
    auth_type = str(auth.get("type") if is_map else get("auth_type") or "none")
    auth_header = str((auth.get("header") if is_map else get("auth_header")) or "").lower()
    extra = (get("headers") or {}).keys() if is_map else (get("header_names") or ())
    ops = get("allow") if is_map else get("allowed_ops")
    return ConnectionSpec(
        connection_id=conn_id, provider=llm_endpoint.canonical_provider(str(get("provider"))),
        base_url=str(get("base_url")), secrets=secret_store.get_secrets(conn_id, revision),
        allowed_ops=tuple(ops or ()), tls_verify=bool(get("tls_verify", True)), timeout=get("timeout"),
        saved=True, allow_private=bool(get("allow_private", False)), revision=revision,
        auth_type=auth_type, auth_header=auth_header,
        extra_header_names=tuple(sorted(str(k).lower() for k in extra)),
        api_key_destination=str(get("api_key_destination") or ""),
        header_secrets=secret_store.get_header_secrets(conn_id, revision),
        limited=any((get(k) if is_map else getattr(conn, k, None)) is not None
                    for k in (("rpm", "tpm", "budget") if is_map
                              else ("rpm", "tpm", "budget_tokens", "budget_cost_usd"))),
    )


def apply_saved_headers(
    spec: ConnectionSpec,
    secret_store: RuntimeSecretStore,
    target_url: str,
    headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """保存接続の認証・追加ヘッダを、origin が一致するときだけ付けて返す。"""
    attached = secret_store.auth_headers_for(spec.connection_id, spec.revision, target_url)
    attached_low = {k.lower() for k in attached}
    out = {k: v for k, v in (headers or {}).items() if k.lower() not in attached_low}
    out.update(attached)
    return out


def spec_for_pg(pg: Any, provider: str | None = None) -> ConnectionSpec:
    """PayloadGenerator 互換オブジェクトの「現在の接続」。"""
    active_spec = getattr(pg, "active_spec", None)
    if callable(active_spec):
        spec = active_spec(provider)
        if spec is not None:
            return spec
    provider = llm_endpoint.canonical_provider(provider or getattr(pg, "provider", "none"))
    active = getattr(pg, "active_connection_id", None)
    spec = spec_for(
        provider,
        connection_id=str(active()) if callable(active) else "default",
        openai_base_url=str(getattr(pg, "openai_base_url", "") or ""),
        ollama_url=str(getattr(pg, "ollama_url", "") or ""),
        api_key=getattr(pg, "openai_api_key", None) if provider == "openai" else None,
    )
    from . import llm_budget  # llm_budget はこのモジュールを読むので、呼ぶときに読む

    conn = getattr(pg, "active_connection", None)
    if callable(conn) and llm_budget.has_limits(conn()):
        spec = replace(spec, limited=True)
    return spec


@contextmanager
def bind_pg(pg: Any, *, purpose: str, operation: str = "", provider: str | None = None):
    """``pg`` の現在の接続で 1 試行を bind する。``operation`` 省略時は推論。"""
    spec = spec_for_pg(pg, provider)
    role = pg.current_role() if hasattr(pg, "current_role") else ""
    with bind_spec(spec, purpose=purpose, role=role,
                   operation=operation or INFERENCE.get(spec.provider, ""),
                   policy=llm_privacy.policy_from_pg(pg),
                   scan_limited=getattr(pg, "scan_budget_state", None) is not None) as bound:
        yield bound


# ── 検査（純粋） ──────────────────────────────────────────────────────────


def _parse_nonstandard_ipv4(text: str) -> ipaddress.IPv4Address | None:
    """10 進整数・8 進・16 進・短縮表記（``2130706433``, ``0177.0.0.1``, ``0x7f000001``, ``127.1`` 等）を IPv4 へ解釈する。"""
    raw = str(text or "").strip().rstrip(".")
    if not raw or ":" in raw:
        return None
    parts = raw.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for p in parts:
        if not p:
            return None
        low = p.lower()
        try:
            if low.startswith("0x"):
                if len(low) == 2 or not all(c in "0123456789abcdef" for c in low[2:]):
                    return None
                val = int(low, 16)
            elif len(low) > 1 and low.startswith("0"):
                if not all(c in "01234567" for c in low):
                    return None
                val = int(low, 8)
            elif low.isascii() and low.isdigit():
                val = int(low, 10)
            else:
                return None
        except ValueError:
            return None
        nums.append(val)
    if any(n < 0 or n > 0xFF for n in nums[:-1]):
        return None
    last_max = (1 << (8 * (5 - len(nums)))) - 1
    if nums[-1] < 0 or nums[-1] > last_max:
        return None
    addr_int = nums[-1]
    for idx, octet in enumerate(nums[:-1]):
        addr_int |= octet << (24 - 8 * idx)
    return ipaddress.IPv4Address(addr_int)


def _is_standard_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(str(text).strip().strip("[]").split("%")[0])
        return True
    except ValueError:
        return False


def classify_ip(text: str) -> str:
    """IP アドレスの区分（純粋）。``public`` 以外は公開の宛先ではない。

    IPv6 に埋め込まれた IPv4（射影・互換・NAT64・6to4・Teredo）および 10 進・8 進・16 進・短縮 IPv4 を
    展開してから判定する。
    """
    cleaned = str(text).strip().strip("[]").split("%")[0]
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(cleaned)
    except ValueError:
        v4 = _parse_nonstandard_ipv4(cleaned)
        if v4 is None:
            return "invalid"
        ip = v4
    if ip.version == 6:
        value = int(ip)
        if value == 0:
            return "unspecified"
        if value == 1:
            return "loopback"
        embedded: list[ipaddress.IPv4Address] = []
        if ip.ipv4_mapped:
            embedded = [ip.ipv4_mapped]
        elif value >> 32 == 0 or value >> 32 == int(ipaddress.ip_address("64:ff9b::")) >> 32:
            embedded = [ipaddress.IPv4Address(value & 0xFFFFFFFF)]
        elif ip.sixtofour:
            embedded = [ip.sixtofour]
        elif ip.teredo:
            embedded = list(ip.teredo)  # サーバーとクライアントの両方
        if embedded:
            return next((c for c in (classify_ip(str(v4)) for v4 in embedded) if c != "public"), "public")
        if ip == ipaddress.ip_address("fd00:ec2::254"):
            return "metadata"
        if ip.is_link_local:
            return "link_local"
        if ip in ipaddress.ip_network("fc00::/7"):
            return "ula"
        if ip.is_multicast:
            return "multicast"
        return "public" if ip.is_global and not ip.is_site_local and not ip.is_reserved else "reserved"
    for network, category in _V4_RANGES:
        if ip in network:
            return category
    return "public" if ip.is_global else "reserved"


_V4_RANGES = tuple((ipaddress.ip_network(n), c) for n, c in (
    ("169.254.169.254/32", "metadata"),
    ("255.255.255.255/32", "broadcast"),
    ("0.0.0.0/8", "unspecified"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link_local"),
    ("10.0.0.0/8", "private"),
    ("172.16.0.0/12", "private"),
    ("192.168.0.0/16", "private"),
    ("100.64.0.0/10", "cgnat"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("192.0.0.0/24", "reserved"),
    ("192.0.2.0/24", "reserved"),
    ("192.88.99.0/24", "reserved"),
    ("198.18.0.0/15", "reserved"),
    ("198.51.100.0/24", "reserved"),
    ("203.0.113.0/24", "reserved"),
))


def _match_key(url: str) -> tuple[str, str, int | None, str]:
    """照合用の (scheme, host, port, path)。送信する URL は書き換えない。"""
    parsed = httpx.URL(url)  # scheme/host は小文字、既定 port は省かれる
    path = parsed.raw_path.split(b"?")[0].decode("ascii", "replace")
    return parsed.scheme, parsed.host, parsed.port, re.sub("//+", "/", path).rstrip("/")


def unsafe_url(url: str) -> bool:
    """画面で保存する接続には使えない形の URL か（純粋）。"""
    low = str(url).lower()
    try:
        userinfo = httpx.URL(url).userinfo
    except httpx.InvalidURL:
        return True
    return bool(userinfo) or any(mark in low for mark in ("..", "%2e", "%2f", "\\"))


def _operation_url(provider: str, base: str, path: str) -> str:
    """送信側が組み立てるのと同じ規則の、操作の URL。"""
    if provider == "openai" and path == "/chat/completions":
        return llm_endpoint.chat_completions_url(base)
    if provider == "openai" and path == "/models":
        return llm_endpoint.models_url(base)
    return base.rstrip("/") + path


def match_operation(spec: ConnectionSpec, method: str, url: str) -> tuple[str, str]:
    """``(操作, "")`` か ``("", 拒否理由)`` を返す（純粋）。(method, パス) の完全一致。"""
    try:
        target = _match_key(url)
        base = _match_key(spec.base_url)
        if spec.saved:
            from . import llm_settings

            t_orig, b_orig = llm_settings.origin_parts(url), llm_settings.origin_parts(spec.base_url)
            if t_orig is None or b_orig is None or t_orig != b_orig:
                return "", "url_outside_connection"
        elif target[:3] != base[:3]:
            return "", "url_outside_connection"
        for op in OPERATIONS.get(spec.provider, ()):
            op_method, path = op.split(" ", 1)
            if op_method != method:
                continue
            if op == GEMINI_GENERATE:
                if not (target[3].startswith(base[3])
                        and _GEMINI_PATH.fullmatch(target[3][len(base[3]):])):
                    continue
            elif spec.saved:
                op_key = _match_key(_operation_url(spec.provider, spec.base_url, path))
                if target[3] != op_key[3]:
                    continue
            elif target != _match_key(_operation_url(spec.provider, spec.base_url, path)):
                continue
            if spec.allowed_ops is not None and op not in spec.allowed_ops:
                break
            return op, ""
    except httpx.InvalidURL:
        return "", "invalid_url"
    return "", "operation_not_allowed"


def _iter_headers(headers):
    multi = getattr(headers, "multi_items", None)
    if callable(multi):
        return multi()
    return headers.items()


def _auth_matches(spec: ConnectionSpec, url: str, headers) -> bool:
    """付いている認証情報・追加ヘッダ値がすべてこの接続の実行時秘密か（定数時間で比較）。"""
    if spec.saved and (spec.auth_type or spec.header_secrets or spec.extra_header_names):
        expected = {k.lower(): v for k, v in spec.header_secrets}
        for name, value in _iter_headers(headers):
            low = str(name).lower()
            if low in expected:
                if not hmac.compare_digest(str(value).strip().encode(), expected[low].strip().encode()):
                    return False
            elif low in _AUTH_HEADERS or (spec.auth_header and low == spec.auth_header) or low in spec.extra_header_names:
                return False
            elif low not in _SAFE_SAVED_HEADERS and not low.startswith("x-stainless-"):
                return False
        if spec.provider == "gemini":
            key = httpx.URL(url).params.get("key")
            if key is not None:
                if not any(hmac.compare_digest(key.strip().encode(), s.strip().encode()) for s in spec.secrets):
                    return False
        return True
    values = []
    for name in _AUTH_HEADERS:
        value = headers.get(name)
        if value is None:
            continue
        if name == "authorization":
            value = value.split(" ", 1)[-1]
        values.append(value)
    if spec.provider == "gemini":
        key = httpx.URL(url).params.get("key")
        if key is not None:
            values.append(key)
    return all(
        any(hmac.compare_digest(v.strip().encode(), s.strip().encode()) for s in spec.secrets)
        for v in values
    )


def _policy_endpoint(spec: ConnectionSpec, op: str, url: str) -> str:
    # ollama の Agent は /api/chat を使う。推論の送信先としての許可は、事前判定と同じ /api/generate で見る。
    if spec.provider == "ollama" and op == "POST /api/chat":
        return _operation_url("ollama", spec.base_url, "/api/generate")
    return url


def env_proxy_applies(url: str) -> bool:
    """この要求に環境 proxy が実際に効くか（httpx の ``NO_PROXY`` 解釈と一致。保存接続専用）。"""
    from httpx._utils import URLPattern, get_environment_proxies

    try:
        target = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return False
    raw_mounts = get_environment_proxies()
    if not raw_mounts:
        return False
    for pattern, dest in sorted(((URLPattern(k), v) for k, v in raw_mounts.items()), key=lambda pair: pair[0]):
        if pattern.matches(target):
            return dest is not None
    return False


def _wire_host(url) -> str:
    """実際に接続する名前（IDN は ``url.host`` が Unicode に戻すので、解決には使わない）。"""
    parsed = httpx.URL(url) if isinstance(url, str) else url  # SDK は httpx2.URL を渡すことがある
    return parsed.raw_host.decode("ascii")


def _check_destination_ip(host: str, *, allow_private: bool, resolved: tuple[str, ...], proxy_active: bool) -> str:
    """宛先の IP / 解決結果を検査する共通純粋関数（web_tools と保存接続が共有）。"""
    if proxy_active and allow_private:
        return "proxy_with_allow_private"
    clean = str(host or "").strip().strip("[]")
    if _is_standard_ip(clean):
        cat = classify_ip(clean)
        if cat == "public":
            return ""
        if cat in _PRIVATE_IP_CATEGORIES:
            return "" if allow_private else f"ssrf_{cat}"
        return f"ssrf_{cat}"
    nonstd = _parse_nonstandard_ipv4(clean)
    if nonstd is not None:
        return f"ssrf_{classify_ip(str(nonstd))}"
    is_localhost = clean.rstrip(".").lower() == "localhost"
    if proxy_active:
        return "ssrf_loopback" if is_localhost else ""
    if not resolved:
        return "ssrf_unresolved"
    if is_localhost:
        for addr in resolved:
            cat = classify_ip(addr)
            if cat != "loopback":
                return f"ssrf_{cat}"
        return "" if allow_private else "ssrf_loopback"
    for addr in resolved:
        cat = classify_ip(addr)
        if cat != "public":
            return f"ssrf_{cat}"
    return ""


def check_request(bound: Bind | None, method: str, url: str, headers, *, verify: Any = True,
                  timeout: dict | None = None, resolved: tuple[str, ...] = (),
                  written_url: str = "", proxy_active: bool | None = None) -> str:
    """送ってよければ空文字、拒否なら理由コードを返す（純粋）。"""
    if bound is None:
        return "unbound"
    if bound.redirect_status:  # SDK が転送を接続失敗とみなして同じ試行内で送り直さない
        return "redirect_refused"
    spec = bound.spec
    if spec.provider == "web_tools":
        op = f"{method} {url}"
        if op != f"POST {WEB_SEARCH_URL}":
            parsed = httpx.URL(url)
            if method != "GET" or parsed.scheme != "https":
                return "operation_not_allowed"
        policy_url = url
    else:
        # written_url は httpx が ".." を解決する前の文字列。query（API キー）は見ない。
        if spec.saved and (unsafe_url(spec.base_url)
                           or any(unsafe_url(u.split("?")[0]) for u in (url, written_url))):
            return "unsafe_url"
        op, reason = match_operation(spec, method, url)
        if reason:
            return reason
        if op != bound.operation:
            return "operation_not_bound"
        if spec.saved and (spec.api_key_destination or (spec.auth_type and (spec.secrets or spec.header_secrets))):
            from . import llm_settings

            if not spec.api_key_destination or not llm_settings.same_origin(url, spec.api_key_destination):
                return "destination_mismatch"
        policy_url = _policy_endpoint(spec, op, url)
    decision = llm_privacy.evaluate_egress_policy(
        bound.policy, provider=spec.provider, endpoint=policy_url)
    if not decision.allowed:
        return decision.reason
    # 検索・取得は外部送信を明示的に許可したときだけ（宛先がローカル扱いでも送らない）。
    if spec.provider == "web_tools" and not (
            bound.policy.send_policy == "external_explicit"
            and bound.policy.allow_external_llm is True):
        return "external_llm_not_enabled"
    if spec.provider == "web_tools" and method == "GET":
        ip_reason = _check_destination_ip(
            _wire_host(url), allow_private=False, resolved=resolved, proxy_active=False)
        if ip_reason:
            return ip_reason
    elif spec.saved:
        eff_proxy = env_proxy_applies(url) if proxy_active is None else bool(proxy_active)
        ip_reason = _check_destination_ip(
            _wire_host(url), allow_private=spec.allow_private, resolved=resolved, proxy_active=eff_proxy)
        if ip_reason:
            return ip_reason
    if not _auth_matches(spec, url, headers):
        return "auth_header_mismatch"
    if (verify is not False) != spec.tls_verify:
        return "tls_mismatch"
    if spec.timeout is not None and any(  # 接続の timeout は上限
            v is None or v > spec.timeout for v in (timeout or {None: None}).values()):
        return "timeout_mismatch"
    return _reserve(bound)


def _reserve(bound: Bind) -> str:
    """検査の最後に、推論の送信へ有効な予約が付いているかを確かめる（券はここで使い切る）。"""
    # 一覧・起動前の可用性確認は推論ではないので数えない。
    if bound.operation not in (*INFERENCE.values(), "POST /api/chat"):
        return ""
    from . import llm_budget

    ticket = llm_budget.current_ticket()
    if ticket is None:
        return "budget" if bound.spec.limited or bound.scan_limited else ""
    return "" if ticket.consume(bound.spec.connection_id) else "budget"


# ── httpx hook とクライアント ─────────────────────────────────────────────


_sent_log: ContextVar[list | None] = ContextVar("wscan_llm_sent_log", default=None)


@contextmanager
def count_sends():
    """この中で検査を通って送った推論の要求を集める（送ったかどうかの観測用）。"""
    log: list = []
    token = _sent_log.set(log)
    try:
        yield log
    finally:
        _sent_log.reset(token)


def _needs_dns(bound: Bind | None, request: httpx.Request, proxy_active: bool) -> bool:
    if bound is None:
        return False
    host = request.url.host
    if _is_standard_ip(host) or _parse_nonstandard_ipv4(host) is not None:
        return False
    if bound.spec.provider == "web_tools" and request.method == "GET":
        return True
    return bool(bound.spec.saved and not proxy_active)


def _deny_phase_fenced() -> None:
    bound = _current.get()
    if bound is not None:
        bound.denied = "phase_fenced"
    raise LLMDenied("phase_fenced")


def _enforce(request: httpx.Request, verify: Any, resolved: tuple[str, ...] = (), *, proxy_active: bool | None = None) -> None:
    fenced = phase_fence.get()
    if fenced is not None and fenced():
        _deny_phase_fenced()
    bound = _current.get()
    reason = check_request(
        bound, request.method, str(request.url), request.headers,
        verify=verify, timeout=request.extensions.get("timeout"), resolved=resolved,
        written_url=request.extensions.get("wscan_url", ""), proxy_active=proxy_active)
    if reason:
        if bound is not None:
            bound.denied = reason
        raise LLMDenied(reason)
    bound.sent, bound.response = True, None
    if (log := _sent_log.get()) is not None and bound.operation in (*INFERENCE.values(), "POST /api/chat"):
        log.append(bound.operation)


def _on_response(response: httpx.Response) -> None:
    bound = _current.get()
    if bound is not None:
        bound.response = response
    if response.has_redirect_location:
        if bound is not None:
            bound.redirect_status = response.status_code
        raise LLMRedirect(response.status_code)


def sync_event_hooks(verify: Any = True, *, trust_env: bool = True) -> dict:
    def on_request(request: httpx.Request) -> None:
        bound = _current.get()
        is_saved = bool(bound is not None and bound.spec.saved)
        proxy_active = env_proxy_applies(str(request.url)) if (is_saved and trust_env) else False
        resolved: tuple[str, ...] = ()
        if _needs_dns(bound, request, proxy_active):
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
            try:
                infos = socket.getaddrinfo(_wire_host(request.url), port, type=socket.SOCK_STREAM)
                resolved = tuple(info[4][0] for info in infos)
            except OSError:
                pass
        _enforce(request, verify, resolved, proxy_active=proxy_active)

    on_request.wscan_gate = True
    return {"request": [on_request], "response": [_on_response]}


def async_event_hooks(verify: Any = True, *, trust_env: bool = True) -> dict:
    async def on_request(request: httpx.Request) -> None:
        await wait_phase()
        bound = _current.get()
        is_saved = bool(bound is not None and bound.spec.saved)
        proxy_active = env_proxy_applies(str(request.url)) if (is_saved and trust_env) else False
        resolved: tuple[str, ...] = ()
        if _needs_dns(bound, request, proxy_active):
            port = request.url.port or (443 if request.url.scheme == "https" else 80)
            try:
                infos = await asyncio.get_running_loop().getaddrinfo(
                    _wire_host(request.url), port, type=socket.SOCK_STREAM)
                resolved = tuple(info[4][0] for info in infos)
            except OSError:
                pass
        _enforce(request, verify, resolved, proxy_active=proxy_active)

    async def on_response(response: httpx.Response) -> None:
        _on_response(response)

    on_request.wscan_gate = True
    return {"request": [on_request], "response": [on_response]}


def _keep_written_url(client):
    """httpx が ".." などを解決する前の URL 文字列を要求に残す（保存接続の検査用）。"""
    build = getattr(client, "build_request", None)
    if build is None:  # httpx の代役は要求を組み立てない
        return client

    def build_request(method, url, *args, **kwargs):
        request = build(method, url, *args, **kwargs)
        request.extensions["wscan_url"] = str(url)
        return request

    client.build_request = build_request
    return client


_closing: set = set()  # 走っているループに任せた close の参照（回収されないように持つ）


def _refuse_client():
    bound = _current.get()
    if bound is not None:
        bound.denied = "unsupported_client"
    raise LLMDenied("unsupported_client")


def _close_refused(client) -> None:
    close = getattr(client, "close", None) or getattr(client, "aclose", None)
    pending = close() if callable(close) else None
    if inspect.iscoroutine(pending):
        try:
            task = asyncio.get_running_loop().create_task(pending)
        except RuntimeError:
            asyncio.run(pending)
        else:
            _closing.add(task)
            task.add_done_callback(_closing.discard)


class _PhaseFencedTransport(httpx.BaseTransport, httpx.AsyncBaseTransport):
    """LLM 送信の pool 待ち後・書き出し直前（connect / TLS / header）でも停止を確かめる。"""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    @staticmethod
    def _attach_trace(request: httpx.Request, fenced: Any, *, is_async: bool) -> None:
        prev = request.extensions.get("trace")
        if is_async:
            async def trace(name: str, info: dict) -> None:
                if name.endswith(("connect_tcp.started", "start_tls.started", "send_request_headers.started")):
                    await wait_phase()
                    if fenced():
                        _deny_phase_fenced()
                if callable(prev):
                    res = prev(name, info)
                    if inspect.isawaitable(res):
                        await res

            request.extensions["trace"] = trace
        else:
            def trace(name: str, info: dict) -> None:
                if name.endswith(("connect_tcp.started", "start_tls.started", "send_request_headers.started")):
                    if fenced():
                        _deny_phase_fenced()
                if callable(prev):
                    prev(name, info)

            request.extensions["trace"] = trace

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        fenced = phase_fence.get()
        if fenced is None:
            return self._inner.handle_request(request)
        if fenced():
            _deny_phase_fenced()
        self._attach_trace(request, fenced, is_async=False)
        return self._inner.handle_request(request)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        fenced = phase_fence.get()
        if fenced is None:
            return await self._inner.handle_async_request(request)
        await wait_phase()
        if fenced():
            _deny_phase_fenced()
        self._attach_trace(request, fenced, is_async=True)
        return await self._inner.handle_async_request(request)

    def close(self) -> None:
        self._inner.close()

    async def aclose(self) -> None:
        await self._inner.aclose()


def _wrap_client_transports(client: Any) -> None:
    transport = getattr(client, "_transport", None)
    if transport is not None and not isinstance(transport, _PhaseFencedTransport):
        client._transport = _PhaseFencedTransport(transport)
    mounts = getattr(client, "_mounts", None)
    if isinstance(mounts, dict):
        for pattern, inner in list(mounts.items()):
            if inner is not None and not isinstance(inner, _PhaseFencedTransport):
                mounts[pattern] = _PhaseFencedTransport(inner)


def _new_client(cls, default, allowed, hooks, kwargs):
    """hook を付けたクライアント。``cls`` は SDK が指定する型で、検査できない型なら送らせない。"""
    # 型は作る前に確かめる（引数を受けない型や、作るだけで資源を開く型を作らない）。
    if isinstance(cls, type) and not issubclass(cls, allowed):
        _refuse_client()
    client = (cls or default)(**kwargs)
    # 生成関数は作った後でしか確かめられない。
    if cls is not None and not isinstance(client, allowed):
        try:
            _close_refused(client)
        finally:
            _refuse_client()
    client.event_hooks = hooks(kwargs.get("verify", True), trust_env=kwargs.get("trust_env", True))
    _wrap_client_transports(client)
    return _keep_written_url(client)


def isolate_saved_sdk_client(
    client: Any, provider: str, spec: ConnectionSpec, secret_store: RuntimeSecretStore,
    *, max_retries_limit: int | None = None,
) -> Any:
    """保存接続用 SDK クライアントから環境変数由来の認証・組織・カスタムヘッダを除去し、保存ヘッダだけを残す。

    SDK の ``copy`` / ``with_options`` は作り直しで、``None`` の認証を環境変数やプロファイルから
    探し直す（anthropic 1.x はトークン交換を境界の外の通信で行う）。複製は作り直さない形に差し替える。
    認証プロバイダを持つ、または境界の hook が無いクライアントは使わない。
    """
    hooks = getattr(getattr(client, "_client", None), "event_hooks", None) or {}
    if (getattr(client, "credentials", None) is not None
            or not any(getattr(h, "wscan_gate", False) for h in hooks.get("request", ()))):
        _refuse_client()
    headers = secret_store.auth_headers_for(spec.connection_id, spec.revision, spec.base_url)
    canon = llm_endpoint.canonical_provider(provider)
    if canon == "claude":
        # anthropic 0.86 / 1.17: __init__ で読まれた env 由来の auth_token / api_key /
        # ANTHROPIC_CUSTOM_HEADERS を消し、保存接続の認証・追加ヘッダだけを設定する。
        import anthropic as _anthropic

        client.api_key = None
        client.auth_token = None
        custom_a: dict[str, Any] = {}
        has_std_auth = False
        for k, v in headers.items():
            kl = k.lower()
            if kl == "x-api-key":
                custom_a["X-Api-Key"] = v
                has_std_auth = True
            elif kl == "authorization":
                custom_a["Authorization"] = v
                has_std_auth = True
            else:
                custom_a[k] = v
        if not has_std_auth:
            custom_a["X-Api-Key"] = getattr(_anthropic, "omit", _anthropic.Omit())
        client._custom_headers = custom_a
        if not has_std_auth:
            # 0.86 は省略の指定をリクエスト単位でしか認めず「認証なし」と判定する。認証は保存接続と境界が決める。
            client._validate_headers = lambda *_a, **_kw: None
    elif canon == "openai":
        # openai 2.x: OPENAI_ORG_ID / OPENAI_PROJECT_ID を必ず無効化し、非 bearer 時は Authorization も外す。
        import openai as _openai

        client.organization = None
        client.project = None
        custom: dict[str, Any] = dict(headers)
        if spec.auth_type != "bearer":
            custom["Authorization"] = getattr(_openai, "omit", _openai.Omit())
        client._custom_headers = custom
    elif canon == "ollama":
        # ollama: OLLAMA_API_KEY で自動付与された Authorization を保存接続の指定以外なら除去する。
        inner = getattr(client, "_client", None)
        if inner is not None and hasattr(inner, "headers"):
            if not any(k.lower() == "authorization" for k in headers):
                inner.headers.pop("authorization", None)
            for k, v in headers.items():
                inner.headers[k] = v
    if canon in ("claude", "openai"):
        _use_shallow_copy(client, spec, max_retries_limit)
    return client


def _use_shallow_copy(client: Any, spec: ConnectionSpec, max_retries_limit: int | None) -> None:
    """``copy`` / ``with_options`` を、``__init__`` を通さない複製にする（上限は超えない）。"""

    def with_options(*, timeout: Any = None, max_retries: int | None = None):
        clone = copy.copy(client)
        # ``messages`` などのキャッシュは元のクライアントを指したままなので、作り直させる。
        for name in [n for n in vars(clone) if isinstance(getattr(type(clone), n, None), cached_property)]:
            delattr(clone, name)
        if timeout is not None:
            clone.timeout = timeout if spec.timeout is None else min(float(timeout), float(spec.timeout))
            clone._timeout_overridden = True  # anthropic 1.x が長い既定値へ置き換えないように
        if max_retries is not None:
            clone.max_retries = (max_retries if max_retries_limit is None
                                 else min(max_retries, max_retries_limit))
        _use_shallow_copy(clone, spec, max_retries_limit)
        return clone

    client.copy = client.with_options = with_options


def sync_client(cls=None, **kwargs):
    return _new_client(cls, httpx.Client, _SYNC_CLIENTS, sync_event_hooks, kwargs)


def async_client(cls=None, **kwargs):
    return _new_client(cls, httpx.AsyncClient, _ASYNC_CLIENTS, async_event_hooks, kwargs)


class ClientRegistry:
    """SDK クライアントを接続の内容（:class:`ConnectionSpec`）ごとに持つ。

    鍵や宛先が変われば別のクライアントになる。並行中の呼び出しが使っているので途中では閉じず、
    ``aclose`` でまとめて閉じる。
    """

    def __init__(self) -> None:
        self._clients: dict[tuple[ConnectionSpec, str], Any] = {}

    def get(self, spec: ConnectionSpec, kind: str, make):
        if (spec, kind) not in self._clients:
            self._clients[(spec, kind)] = make()
        return self._clients[(spec, kind)]

    async def aclose(self) -> None:
        clients, self._clients = list(self._clients.values()), {}
        for client in clients:
            close = getattr(client, "aclose", None) or getattr(client, "close", None)
            if not callable(close):
                continue
            try:
                result = close()
                if inspect.isawaitable(result):
                    await result
            except Exception:  # 1 つの失敗（別の event loop で作った等）で残りを閉じ損ねない
                pass


# ── 観測 ────────────────────────────────────────────────────────────────


def note(pg: Any, entry: str) -> None:
    """``wave_errors`` へ同じ行を 1 回だけ残す。"""
    wave_errors = getattr(pg, "wave_errors", None)
    if isinstance(wave_errors, list) and entry not in wave_errors:
        wave_errors.append(entry)


def _retry_delay(bound: Bind, exc: Exception, attempt: int, call: Any, counts: dict[str, int]) -> float | None:
    """一時的な失敗なら次の試行までの秒数、再試行しないなら None。分類は ``llm_client`` と同じ。"""
    from . import llm_client  # llm_client はこのモジュールを読むので、呼ぶときに読む

    if bound.denied or bound.redirect_status or not bound.sent:
        return None
    # 応答があれば HTTP の状態で、無ければ例外で判定する（SDK は読み取りの失敗も 502 にする）。
    failure = exc if bound.response is None else bound.response.status_code
    if bound.response is None and call.retry_limits:
        # SDK が包んだ実際の通信例外を使う。合成された 502 を接続障害に読み替えない。
        cause, seen = exc, set()
        while cause is not None and id(cause) not in seen:
            seen.add(id(cause))
            if llm_client.retry_kind(cause) == "connection_error":
                failure = cause
                break
            cause = cause.__cause__ if cause.__cause__ is not None else (
                None if cause.__suppress_context__ else cause.__context__)
    if not (llm_client.retryable_for(call, failure) and llm_client.retry_allowed(call, failure, attempt, counts)):
        return None
    llm_client.record_retry(call, failure, counts)
    after = llm_client._retry_after_seconds(bound.response)
    return llm_client.backoff_seconds(attempt) if after is None else after


_CONNECTION_SLOTS: "weakref.WeakKeyDictionary[Any, dict]" = weakref.WeakKeyDictionary()


def connection_semaphore(connection_id: str, revision: int, limit: int) -> asyncio.Semaphore:
    """接続ごとの同時送信の上限。同じイベントループの通常経路・対話・Agent で 1 つを分け合う。"""
    slots = _CONNECTION_SLOTS.setdefault(asyncio.get_running_loop(), {})
    key = (connection_id, revision, limit)
    if key not in slots:
        slots[key] = asyncio.Semaphore(limit)
    return slots[key]


def guard_model(llm: Any, spec: ConnectionSpec, *, role: str,
                policy: llm_privacy.LLMPrivacyPolicy, max_retries: int = 0,
                retry_limits: Mapping[str, int] | None = None,
                concurrency: int | None = None, budget_owner=None,
                context_call=None, context_owner=None) -> Any:
    """browser-use のモデルの呼び出しを bind の中で行う。

    ``ainvoke`` / ``invoke`` は通常経路と同じ種類別・未指定種別の共有上限で試し直す（試行ごとに bind する）。
    逐次の呼び出しは試し直さない。一度拒否されたら、以後は SDK を呼ばずに同じ
    :class:`LLMDenied` を返す。
    """
    operation = "POST /api/chat" if spec.provider == "ollama" else INFERENCE[spec.provider]
    state = {"denied": ""}
    retry_call = SimpleNamespace(max_retries=max_retries, retry_limits=dict(retry_limits or {}))

    def _input(args, kwargs):
        if context_call is None or getattr(context_call, "input_limit", None) is None:
            return
        from . import llm_client
        try:
            from .agent_llm_budget import input_parts, CLAUDE_IMAGE_INPUT_TOKENS, IMAGE_INPUT_TOKENS
            prompt, images = input_parts(args, kwargs, strict=True)
            tokens = (len(prompt) + 3) // 4 + images * (CLAUDE_IMAGE_INPUT_TOKENS if spec.provider == "claude" else IMAGE_INPUT_TOKENS)
            reason = llm_client.check_context_window(context_call, prompt, input_tokens=tokens)
        except (TypeError, ValueError):
            reason = "context_input_unmeasurable"
        if reason:
            if context_owner is not None:
                note(context_owner, f"llm_denied:{reason}:{role}")
                gaps = getattr(context_owner, "llm_input_block_gaps", None)
                gap = f"llm_denied:{reason}"
                if isinstance(gaps, list) and gap not in gaps:
                    gaps.append(gap)
            raise LLMDenied(reason)

    def _sem():
        if not concurrency or concurrency < 1:
            return None
        return connection_semaphore(spec.connection_id, spec.revision, int(concurrency))

    def _check(bound: Bind | None = None) -> None:
        if bound is not None and bound.denied:
            state["denied"] = bound.denied
        if state["denied"]:
            if state["denied"] == "budget" and budget_owner is not None:
                from .agent_llm_budget import AgentBudgetExhausted
                budget_owner.reason = "llm_budget_exhausted:send_boundary"
                raise AgentBudgetExhausted(budget_owner.reason)
            raise LLMDenied(state["denied"])

    def _bind():
        return bind_spec(spec, purpose="agent", role=role, operation=operation, policy=policy,
                         scan_limited=bool(budget_owner is not None and budget_owner.limited))

    @asynccontextmanager
    async def _attempt(args, kwargs):
        if budget_owner is None or not budget_owner.limited:
            yield
            return
        from .agent_llm_budget import DEFAULT_MAX_OUTPUT
        maximum = (getattr(llm, "max_tokens", None) or getattr(llm, "max_completion_tokens", None)
                   or (getattr(llm, "ollama_options", None) or {}).get("num_predict") or DEFAULT_MAX_OUTPUT)
        async with budget_owner.attempt(args, kwargs, int(maximum)):
            yield

    def _wrap_async(original):
        async def call(*args, **kwargs):
            _input(args, kwargs)
            retry_counts: dict[str, int] = {}
            for attempt in itertools.count():
                _check()
                sem = _sem()
                if sem is not None:
                    await sem.acquire()
                try:
                    with _bind() as bound:
                        try:
                            async with _attempt(args, kwargs):
                                response = await original(*args, **kwargs)
                                if budget_owner is not None:
                                    budget_owner.note_usage(response)
                                return response
                        except Exception as exc:
                            delay = _retry_delay(bound, exc, attempt, retry_call, retry_counts)
                            if delay is None:
                                raise
                        finally:
                            _check(bound)
                finally:
                    if sem is not None:
                        sem.release()
                await asyncio.sleep(delay)
        return call

    def _wrap_stream(original):
        async def call(*args, **kwargs):
            _input(args, kwargs)
            _check()
            if budget_owner is not None and budget_owner.limited:
                # 導入済み browser-use は ainvoke のみ。未知の逐次経路は券なしで送らない。
                raise LLMDenied("budget")
            async with (_sem() or nullcontext()):
                with _bind() as bound:
                    try:
                        async for chunk in original(*args, **kwargs):
                            yield chunk
                    finally:
                        _check(bound)
        return call

    def _wrap_sync(original):
        def call(*args, **kwargs):
            _input(args, kwargs)
            if budget_owner is not None and budget_owner.limited:
                raise LLMDenied("budget")
            retry_counts: dict[str, int] = {}
            for attempt in itertools.count():
                _check()
                with _bind() as bound:
                    try:
                        return original(*args, **kwargs)
                    except Exception as exc:
                        delay = _retry_delay(bound, exc, attempt, retry_call, retry_counts)
                        if delay is None:
                            raise
                    finally:
                        _check(bound)
                time.sleep(delay)
        return call

    def _wrap_sync_stream(original):
        def call(*args, **kwargs):
            _input(args, kwargs)
            _check()
            if budget_owner is not None and budget_owner.limited:
                raise LLMDenied("budget")
            with _bind() as bound:
                try:
                    yield from original(*args, **kwargs)
                finally:
                    _check(bound)
        return call

    for name, wrap in (("ainvoke", _wrap_async), ("astream", _wrap_stream),
                       ("invoke", _wrap_sync), ("stream", _wrap_sync_stream)):
        original = getattr(llm, name, None)
        if callable(original):
            setattr(llm, name, wrap(original))
    return llm
