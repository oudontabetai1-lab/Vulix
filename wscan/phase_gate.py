"""権限付きの検査で、対象への送信を ``PhaseRunOwner`` の送信判定に通す口。

権限の無い実行（owner 無し・記録専用）では何も変えない。どの口も
``reserve_send`` → 送る直前の ``dispatch_send`` → ``settle_send`` の順に呼ぶ。
"""
from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import contextvars
from dataclasses import dataclass, field
import time
import hashlib
import html
import inspect
import ipaddress
import json
import math
import re
import urllib.request
from types import SimpleNamespace
from typing import Any

import httpx

from . import phase_contract as pc, proxy_relay
from .intervention import AbortScan, PhaseInterrupted, PhaseSendAbandoned
from .phase_runtime import SEND_FACTS, PhaseFenceBlocked
from .runtime_scope_guard import ScopePolicy, runtime_scope_decision


def authority(owner: Any) -> bool:
    """送信の権限を持つ owner か（テストの代役を権限付きと取り違えない）。"""
    return owner is not None and getattr(owner, "recording_only", None) is False


def engine_owner(engine: Any) -> Any:
    owner = getattr(engine, "phase_owner", None)
    return owner if authority(owner) else None


# ── 一時停止: 送る前に断り、再開後にやり直す ──────────────────────────────
# 要求は保留しない。page の timeout や空の画面を「脆弱性なし」と読み、応答時間の判定にも停止時間が混ざる。
_attempt: contextvars.ContextVar = contextvars.ContextVar("vulix_probe_attempt", default=None)
_unit_mark: contextvars.ContextVar = contextvars.ContextVar("vulix_unit_pause_mark", default=None)


@dataclass
class _UnitMark:
    """作業単位ごとの中断の記録。gather で作る子 task も同じものを書き換える。

    成功した試行自身の印だけを取り除く。所属不明の拒否は取り除かない。
    """

    owner: Any
    background: int
    pending: set = field(default_factory=set)
    lost: bool = False  # 送り直さずに捨てた試行がある。


@dataclass(eq=False)
class _Attempt:
    owner: Any
    background: int
    mark: Any
    refused: bool = False


def note_pause(owner: Any) -> None:
    """送信拒否をその試行へ記録する。背景 task の拒否は全開放単位に残す。"""
    owner.pause_hits += 1
    attempt = _attempt.get()
    if attempt is not None and attempt.owner is owner:
        attempt.refused = True
        if attempt.mark is not None:
            attempt.mark.pending.add(attempt)
    else:
        owner.pause_background = getattr(owner, "pause_background", 0) + 1


def in_attempt() -> bool:
    return _attempt.get() is not None


def interrupted(owner: Any) -> bool:
    """今の試行が一時停止で断られたか。"""
    attempt = _attempt.get()
    return attempt is not None and attempt.owner is owner and (
        attempt.refused or getattr(owner, "pause_background", 0) != attempt.background)


async def wait_resume(owner: Any) -> None:
    """一時停止中なら再開まで待つ。取消・失効・保存失敗は直ちに中止する。

    やり直しの単位の中では待たない（送信意図を持ったまま待つと drain が終わらない）。
    """
    if not authority(owner) or _attempt.get() is not None or not owner.pause_pending():
        return
    from .engine import _exclude_from_field_deadline
    start, checked = time.monotonic(), 0.0
    while owner.pause_pending():
        await asyncio.sleep(0.05)
        if time.monotonic() - checked >= 1.0:
            checked = time.monotonic()
            with contextlib.suppress(PhaseFenceBlocked):
                owner.check_owner()
    _exclude_from_field_deadline(start, time.monotonic())
    if owner.sends_halted():
        raise AbortScan(f"Action fenced: {owner.execution_state.reason_code or 'phase_fence_active'}")


async def redo(owner: Any, run: Any, snapshot: Any = None, *,
               once: bool = False, abandon: Any = None):
    """一時停止に当たった試行を捨て、再開後にやり直す。入れ子は外側に任せる。

    ``snapshot()`` は、捨てる試行が残した失敗の印を戻す関数を返す。
    ``once`` は、状態を変える要求を送った試行をやり直さない。得た応答はそのまま返し、
    途中で抜けたら ``abandon()`` の値（無ければ ``PhaseSendAbandoned``）にする。
    どちらも単位は完了にしない。
    """
    if not authority(owner) or _attempt.get() is not None:
        return await run()
    mark = _unit_mark.get()
    if mark is not None and mark.owner is not owner:
        mark = None
    refused = set()
    while True:
        await wait_resume(owner)
        sent = owner.unsafe_dispatches
        restore = snapshot() if snapshot else None
        attempt = _Attempt(owner, getattr(owner, "pause_background", 0), mark)
        token = _attempt.set(attempt)

        def spent() -> bool:
            """送り直せない試行なら、単位を未完にする。"""
            if not once or owner.unsafe_dispatches == sent:
                return False
            if mark is not None:
                mark.lost = True
            return True

        try:
            result = await run()
            if not interrupted(owner):
                if mark is not None:
                    mark.pending.difference_update(refused)
                return result
            if spent():
                return result
        except PhaseInterrupted as exc:
            attempt.refused = True
            if mark is not None:
                mark.pending.add(attempt)
            if spent():
                if abandon is None:
                    raise PhaseSendAbandoned("state-changing request is not repeated") from exc
                return abandon()
        except Exception:
            if not interrupted(owner) or spent():
                raise
        finally:
            _attempt.reset(token)
        refused.add(attempt)
        if restore:
            restore()


async def unsent_retry(owner: Any, run: Any):
    """送る前に断られた要求を、再開後に出し直す。やり直しの単位の中では外側に任せる。"""
    if not authority(owner) or _attempt.get() is not None:
        return await run()
    mark = _unit_mark.get()
    if mark is not None and mark.owner is not owner:
        mark = None
    refused = set()
    while True:
        attempt = _Attempt(owner, getattr(owner, "pause_background", 0), mark)
        token = _attempt.set(attempt)
        try:
            result = await run()
            if mark is not None:
                mark.pending.difference_update(refused)
            return result
        except PhaseInterrupted:
            if mark is not None:
                mark.pending.add(attempt)
            refused.add(attempt)
        finally:
            _attempt.reset(token)
        await wait_resume(owner)


def unit_interrupted(engine: Any) -> bool:
    """今の単位で、やり直せなかった送信があるか（完了にしない）。"""
    owner, mark = engine_owner(engine), _unit_mark.get()
    if owner is None or mark is None or mark.owner is not owner:
        return False
    return bool(mark.lost or mark.pending or getattr(owner, "pause_background", 0) != mark.background)


def mark_unit(engine: Any) -> None:
    """ここからを 1 つの単位として、中断を記録し直す。"""
    owner = engine_owner(engine)
    _unit_mark.set(_UnitMark(owner, getattr(owner, "pause_background", 0)) if owner is not None else None)


def mark_unit_incomplete(engine: Any) -> None:
    """回復したと証明できない失敗を現在の単位へ残す。"""
    owner, mark = engine_owner(engine), _unit_mark.get()
    if owner is not None and mark is not None and mark.owner is owner:
        mark.lost = True


def _blocked(owner: Any, exc: PhaseFenceBlocked):
    """検査全体が閉じたなら中止、その送信だけの拒否ならそのまま伝える。"""
    if exc.reason_code == "operator_pause":
        raise PhaseInterrupted("operator_pause") from exc
    if owner.sends_halted():
        raise AbortScan(f"Action fenced: {exc.reason_code}") from exc
    raise exc


def _reserve(owner: Any, url: str, method: str, resource_type: str = ""):
    try:
        return owner.reserve_send(url, method, resource_type)
    except PhaseFenceBlocked as exc:
        _blocked(owner, exc)


async def _reserve_async(
    owner: Any,
    url: str,
    method: str,
    resource_type: str = "",
    *,
    timeout: float | None = None,
    on_timeout: Any = None,
):
    wait_limit = _BROWSER_SLOT_WAIT_LIMIT if timeout is None else timeout
    try:
        coro = owner.reserve_send_async(url, method, resource_type)
        if wait_limit is not None:
            return await asyncio.wait_for(coro, timeout=wait_limit)
        return await coro
    except asyncio.TimeoutError as exc:
        if callable(on_timeout):
            on_timeout()
        raise PhaseFenceBlocked("concurrency_wait_timeout") from exc
    except PhaseFenceBlocked as exc:
        _blocked(owner, exc)


def _dispatch(owner: Any, ticket: Any) -> None:
    try:
        owner.dispatch_send(ticket)
    except PhaseFenceBlocked as exc:
        _blocked(owner, exc)


def _recheck(owner: Any, ticket: Any) -> None:
    try:
        owner.recheck_send(ticket)
    except PhaseFenceBlocked as exc:
        _blocked(owner, exc)


@contextlib.contextmanager
def send_guard(owner: Any, url: str, method: str = "GET"):
    """同期の 1 送信口。並行上限は待たずに断る。"""
    if not authority(owner):
        yield
        return
    ticket = _reserve(owner, url, method)
    try:
        _dispatch(owner, ticket)
        yield
    finally:
        owner.settle_send(ticket)


@contextlib.asynccontextmanager
async def async_send_guard(
    owner: Any,
    url: str,
    method: str = "GET",
    *,
    timeout: float | None = None,
    on_timeout: Any = None,
    should_abort: Any = None,
):
    """非同期の 1 送信口（APIRequestContext・route.fetch・observe_tls）。並行上限は有限時間だけ空きを待つ。"""
    if not authority(owner):
        yield
        return
    async def open_ticket():
        if callable(should_abort) and should_abort():
            raise PhaseFenceBlocked("navigation_cancelled")
        ticket = await _reserve_async(owner, url, method, timeout=timeout, on_timeout=on_timeout)
        try:
            if callable(should_abort) and should_abort():
                raise PhaseFenceBlocked("navigation_cancelled")
            _dispatch(owner, ticket)
        except BaseException:
            owner.settle_send(ticket)
            raise
        return ticket

    ticket = await unsent_retry(owner, open_ticket)
    try:
        yield
    finally:
        owner.settle_send(ticket)


def finite_depth(engine: Any) -> bool:
    owner = engine_owner(engine)
    return owner is not None and owner.execution_state.spec.depth in (pc.Depth.QUICK, pc.Depth.ADAPTIVE)


seed_send_state = contextvars.ContextVar("seed_send_state", default=None)


async def api_request(owner: Any, url: str, send: Any, *, timeout: float = 30):
    """Python の取消を伝えつつ、Node RPC が終わるまで送信枠を保持する。"""
    seconds = float(timeout or 30)
    seconds = seconds if math.isfinite(seconds) and seconds > 0 else 30
    if not authority(owner):
        return await send(seconds * 1000)
    return await unsent_retry(owner, lambda: _api_request_once(owner, url, send, seconds))


async def _api_request_once(owner: Any, url: str, send: Any, seconds: float):
    state = seed_send_state.get()
    # 予約前に未配達の取消を届け、処理済みの取消履歴と区別する。
    await asyncio.sleep(0)
    caller = asyncio.current_task()
    cancellations_before_request = caller.cancelling()
    ticket = await _reserve_async(owner, url, "GET", timeout=min(seconds, _BROWSER_SLOT_WAIT_LIMIT))
    if state is not None:
        state["tickets"].append(ticket)
    canceled = False

    async def rpc():
        try:
            if canceled or caller.cancelling() > cancellations_before_request:
                raise asyncio.CancelledError()
            budget = owner.execution_state.budget_ref
            remaining = budget.limits.get("active_seconds")
            used = budget.used.get("active_seconds")
            duration = seconds
            if remaining is not None and used is not None:
                elapsed = 0 if owner._clock_mark is None else time.monotonic() - owner._clock_mark
                duration = min(duration, remaining - used - elapsed)
            if duration <= 0:
                raise PhaseFenceBlocked("budget_exhausted")
            # 子 task への移行後、送信と同じ turn で最終判定する。
            _dispatch(owner, ticket)
            return await send(duration * 1000)
        finally:
            owner.settle_send(ticket)

    tasks = getattr(owner, "_api_requests", None)
    if tasks is None:
        owner._api_requests = tasks = set()
    task = asyncio.create_task(rpc())
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        canceled = True
        def discard_result(done):
            if not done.cancelled():
                try:
                    result = done.result()
                    dispose = getattr(result, "dispose", None)
                    if dispose is not None:
                        cleanup = asyncio.create_task(dispose())
                        tasks.add(cleanup)
                        cleanup.add_done_callback(tasks.discard)
                except Exception:
                    pass  # RPC の失敗も finally で一度だけ精算済み。
        task.add_done_callback(discard_result)
        raise


async def drain_api_requests(owner: Any) -> None:
    """有限 timeout を持つ残存 RPC を、lease を返す前に精算する。"""
    while tasks := tuple(getattr(owner, "_api_requests", ())):
        await asyncio.gather(*(asyncio.shield(t) for t in tasks), return_exceptions=True)
        # 全て完了済みだと gather は譲らないので、完了 callback の discard をここで走らせる。
        await asyncio.sleep(0)


def begin_step(engine: Any) -> None:
    """権限付きの検査で作業単位を 1 つ数える。上限・停止なら中止する。"""
    owner = engine_owner(engine)
    if owner is None:
        return
    try:
        owner.begin_step()
    except PhaseFenceBlocked as exc:
        raise AbortScan(f"Action fenced: {exc.reason_code}") from exc
    mark_unit(engine)


# ── HTTPX ────────────────────────────────────────────────────────────────


class GuardedTransport(httpx.BaseTransport, httpx.AsyncBaseTransport):
    """redirect の各 hop と retry を 1 回ずつ判定する transport。

    実 transport では httpcore の trace で「要求を書き出す直前」まで送信中にしないので、
    接続 pool の順番待ちの間に止まれば送られない。
    """

    def __init__(self, owner: Any, options: dict, inner: Any = None) -> None:
        self._owner, self._options, self._inner = owner, options, inner

    def _on_trace(self, ticket: Any, name: str, info: dict) -> None:
        if name.endswith("connect_tcp.started"):
            if self._owner.pause_pending():
                note_pause(self._owner)
                raise PhaseInterrupted("operator_pause")
            if self._owner.sends_halted():
                _blocked(self._owner, PhaseFenceBlocked(
                    self._owner.execution_state.reason_code or "phase_fence_active"))
        elif name.endswith(("start_tls.started", "send_request_headers.started")):
            if ticket.dispatched:
                _recheck(self._owner, ticket)
            else:
                _dispatch(self._owner, ticket)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if self._inner is None:
            self._inner = httpx.HTTPTransport(**self._options)
        ticket = _reserve(self._owner, str(request.url), request.method)
        try:
            if isinstance(self._inner, httpx.HTTPTransport):
                prev = request.extensions.get("trace")

                def trace(name: str, info: dict) -> None:
                    self._on_trace(ticket, name, info)
                    if callable(prev):
                        prev(name, info)

                request.extensions["trace"] = trace
            else:
                _dispatch(self._owner, ticket)
            return self._inner.handle_request(request)
        finally:
            self._owner.settle_send(ticket)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._inner is None:
            self._inner = httpx.AsyncHTTPTransport(**self._options)
        prev = request.extensions.get("trace")
        # 断られるのは本文を書き出す前なので、同じ request を出し直せる。
        return await unsent_retry(self._owner, lambda: self._handle_once(request, prev))

    async def _handle_once(self, request: httpx.Request, prev: Any) -> httpx.Response:
        ticket = await _reserve_async(
            self._owner, str(request.url), request.method, timeout=_httpx_wait_limit(request),
        )
        try:
            if isinstance(self._inner, httpx.AsyncHTTPTransport):
                async def trace(name: str, info: dict) -> None:
                    self._on_trace(ticket, name, info)
                    if callable(prev):
                        res = prev(name, info)
                        if inspect.isawaitable(res):
                            await res

                request.extensions["trace"] = trace
            else:
                _dispatch(self._owner, ticket)
            return await self._inner.handle_async_request(request)
        finally:
            self._owner.settle_send(ticket)

    def close(self) -> None:
        if self._inner is not None:
            self._inner.close()

    async def aclose(self) -> None:
        if self._inner is not None:
            await self._inner.aclose()


def _httpx_wait_limit(request: httpx.Request) -> float:
    """httpx 要求の timeout と送信枠待ち上限のうち短い方を返す。"""
    limit = _BROWSER_SLOT_WAIT_LIMIT
    raw = request.extensions.get("timeout")
    if isinstance(raw, dict):
        for key in ("pool", "connect", "read", "write"):
            val = raw.get(key)
            if isinstance(val, (int, float)) and math.isfinite(val) and val > 0:
                limit = min(limit, float(val))
    return limit


def _is_ip_host(hostname: str, version: int) -> bool:
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    try:
        cls(hostname.split("/", 1)[0])
    except ValueError:
        return False
    return True


def _environment_proxies() -> dict[str, str | None]:
    """環境変数の proxy 設定を httpx の mount 辞書にする（標準ライブラリのみ）。"""
    proxy_info = urllib.request.getproxies()
    mounts: dict[str, str | None] = {}
    for scheme in ("http", "https", "all"):
        if proxy_info.get(scheme):
            hostname = proxy_info[scheme]
            mounts[f"{scheme}://"] = hostname if "://" in hostname else f"http://{hostname}"
    for raw in proxy_info.get("no", "").split(","):
        hostname = raw.strip()
        if hostname == "*":
            return {}
        if not hostname:
            continue
        if "://" in hostname:
            mounts[hostname] = None
        elif _is_ip_host(hostname, 4):
            mounts[f"all://{hostname}"] = None
        elif _is_ip_host(hostname, 6):
            mounts[f"all://[{hostname}]"] = None
        elif hostname.lower() == "localhost":
            mounts[f"all://{hostname}"] = None
        else:
            mounts[f"all://*{hostname}"] = None
    return mounts


def client_kwargs(engine: Any, kwargs: dict) -> dict:
    """``httpx.(Async)Client`` の kwargs を判定付きにする。権限が無ければそのまま返す。"""
    owner = engine_owner(engine)
    if owner is None:
        return kwargs

    kwargs = dict(kwargs)
    options = {key: kwargs.pop(key) for key in ("verify", "cert", "http1", "http2", "limits") if key in kwargs}
    options["trust_env"] = trust_env = kwargs.get("trust_env", True)
    proxy = kwargs.pop("proxy", None)
    transport = kwargs.pop("transport", None)
    mounts = kwargs.pop("mounts", None) or {}

    def wrap(inner: Any = None, **extra: Any) -> GuardedTransport:
        return GuardedTransport(owner, {**options, **extra}, inner)

    # Client に transport を渡すと環境変数の proxy が無効になるので、同じ経路をここで作る。
    if proxy is not None:
        routes = {"all://": wrap(proxy=proxy)}
    elif transport is None and trust_env:
        routes = {key: None if url is None else wrap(proxy=url)
                  for key, url in _environment_proxies().items()}
    else:
        routes = {}
    routes.update({key: None if inner is None else wrap(inner) for key, inner in mounts.items()})
    kwargs["transport"] = wrap(transport)
    if routes:
        kwargs["mounts"] = routes
    return kwargs


# ── 文書の本文の先読み規則 ────────────────────────────────────────────────

# 本文を確かめる上限。超える文書と、時間内に読み終わらない文書は表示しない。
_DOCUMENT_BODY_LIMIT = 5 * 1024 * 1024
_DOCUMENT_BODY_WAIT = 10.0
_BROWSER_SLOT_WAIT_LIMIT = 15.0
# byte 列では読めない文字コードの label (UTF-16 の別名と UTF-32)。
_UNREADABLE_CHARSET = re.compile(r"""charset\s*=\s*["']?\s*(utf-?(16|32)|unicode|ucs-2|iso-10646-ucs-2|csunicode)""", re.I)
_SCRIPT_TAG = re.compile(rb"<(?:[^\t\n\f\r />:<]+:)?script(?=[\t\n\f\r />])", re.I)
# ISO-2022-JP で、文字を生まずに tag の中へ挟める切替。
_ISO2022_SWITCH = re.compile(rb"\x1b(?:\([BJI]|\$[@B]|\$\(D)")
_ATTRIBUTE = re.compile(rb"""[\t\n\f\r /]*([^\t\n\f\r />][^\t\n\f\r />=]*)"""
                        rb"""(?:[\t\n\f\r ]*=[\t\n\f\r ]*("[^"]*"|'[^']*'|[^\t\n\f\r >]*))?""")


def document_headers_judgeable(headers: list[dict]) -> bool | None:
    """本文を確かめる文書なら True、確かめる必要がなければ False、表示してはいけないなら None。"""
    values: dict[str, list[str]] = {}
    for h in headers:  # 同じ名前が重なる応答は、確かめる側に倒す。
        values.setdefault(h["name"].lower(), []).append(h["value"].strip().lower())
    dispositions = values.get("content-disposition", [])
    if dispositions and all(v.startswith("attachment") for v in dispositions):
        return False
    types = values.get("content-type", [])
    kinds = [part.split(";")[0].strip() for v in types for part in v.split(",")]
    if any(k.startswith("multipart/") for k in kinds) or any(_UNREADABLE_CHARSET.search(v) for v in types):
        return None  # 終わらない本文と、byte 列では読めない文字コード。
    # 型が正しく書かれていて HTML でも XML でもないときだけ読まない。
    if kinds and all(re.fullmatch(r"[\w.+-]+/[\w.+-]+", k) and "html" not in k and "xml" not in k
                     and k not in ("unknown/unknown", "application/unknown") for k in kinds):
        return False
    lengths = values.get("content-length", [])
    return None if any(v.isdigit() and int(v) > _DOCUMENT_BODY_LIMIT for v in lengths) else True


def document_body_judgeable(body: bytes) -> bool:
    """元本文をそのまま表示できるか。規則らしい文字列や判定不能な本文は文書だけ断る。"""
    if (len(body) > _DOCUMENT_BODY_LIMIT or body[:2] in (b"\xff\xfe", b"\xfe\xff")
            or b"<\x00" in body or b"<!ENTITY" in body):
        return False
    if _ISO2022_SWITCH.search(body):
        # 切替を除いた本文に規則があれば、ISO-2022-JP として読むと現れ得るので判定しない。
        plain = _ISO2022_SWITCH.sub(b"", body)
        if not document_body_judgeable(plain):
            return False
    budget = 4 * len(body) + 4096  # 属性を読み直させる本文に時間を使い切らない。
    for tag in _SCRIPT_TAG.finditer(body):
        position = tag.end()
        while attribute := _ATTRIBUTE.match(body, position):
            raw = attribute[2] or b""
            quoted = raw[:1] in (b'"', b"'")
            unclosed = quoted and (len(raw) < 2 or raw[-1:] != raw[:1])
            budget -= (len(body) if unclosed else attribute.end()) - position
            if budget < 0:
                return False
            if unclosed:  # 閉じない引用は tag にならない。
                break
            position = attribute.end()
            if attribute[1].lower() == b"type":  # 同じ名前は最初の属性が効く。
                value = html.unescape((raw[1:-1] if quoted else raw).decode("latin-1"))
                if value.strip("\t\n\f\r ").lower() == "speculationrules":
                    return False  # script 内の文字列かもしれない。証拠や CSP hash を変えず、表示を断る。
                break
    return True


def _can_pad_empty_error(headers: list[dict]) -> bool:
    """本文が空のエラー文書を BOM で満たしても、本文の読み取りに現れないか。

    現れないのは文字として読まれる型（型の指定なしを含む）だけ。画像などは bytes に残るので満たさない。
    """
    for h in headers:
        name, value = h["name"].lower(), h["value"].strip().lower()
        if name == "content-disposition" and value.startswith("attachment"):
            return False
        if name == "content-type" and not re.match(r"$|text/|[\w.+-]+/[\w.+-]*(json|xml|javascript)", value):
            return False
    return True


# ── Browser ──────────────────────────────────────────────────────────────

# CDP Fetch が handshake を捕まえない経路は、ページから使えなくする。WebSocket は
# context の route で閉じるが、worker の中のものは閉じられないので worker ごと無効にする。
# ponytail: worker を使う画面は検査できない。worker target ごとに CDP を張れば外せる。
# 先読み (Speculation Rules) の要求は CDP Fetch に出ないので、権限付きの検査は先読みを切った profile で
# 起動する (browser.py)。下の除去・header の削除・本文の判定は重ねて残す。本文を書き換えると script 内の
# 文字列・CSP hash・元本文の証拠を変えるので、書き換えない。これらだけでは次の形を捕まえられない。
#   - window.open(url) の popup で、読み込みの完了前に画面の script が足す規則
#   - script が document.write で閉じた宣言型 shadow root ごと書く規則
#   - HTTP を通らない文書（blob: の URL など）の、閉じた宣言型 shadow root の規則
_HARDEN_SCRIPT = """(() => {
  for (const name of ['Worker', 'SharedWorker', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection']) {
    try { Object.defineProperty(self, name, {value: undefined}); } catch (e) {}
  }
  try { navigator.serviceWorker.register = () => Promise.reject(new Error('disabled')); } catch (e) {}
  // 画面が後から prototype を差し替えたり同名の欄で隠したりしても効くよう、今の実体を握る。
  const call = Function.prototype.call.bind(Function.prototype.call);
  const read = (owner, key) => Object.getOwnPropertyDescriptor(owner, key).get;
  const nodeType = read(Node.prototype, 'nodeType'), localName = read(Element.prototype, 'localName');
  const target = read(MutationRecord.prototype, 'target'), added = read(MutationRecord.prototype, 'addedNodes');
  const size = read(NodeList.prototype, 'length'), item = NodeList.prototype.item;
  const {getAttribute, remove, querySelectorAll, attachShadow} = Element.prototype;
  const {trim, toLowerCase} = String.prototype;
  const Observer = MutationObserver, observe = Observer.prototype.observe, apply = Reflect.apply;
  const drop = n => {
    if (call(nodeType, n) === 1 && call(localName, n) === 'script'
        && call(toLowerCase, call(trim, '' + call(getAttribute, n, 'type'))) === 'speculationrules') call(remove, n);
  };
  const watch = root => call(observe, new Observer(records => {
    for (let i = 0; i < records.length; i++) {
      drop(call(target, records[i]));
      const nodes = call(added, records[i]);
      for (let j = 0; j < call(size, nodes); j++) {
        const n = call(item, nodes, j);
        if (call(nodeType, n) !== 1) continue;
        drop(n);
        const scripts = call(querySelectorAll, n, 'script');
        for (let k = 0; k < call(size, scripts); k++) drop(call(item, scripts, k));
      }
    }
  }), root, {subtree: true, childList: true, attributes: true});  // filter の配列は差し替えられる。
  watch(document);
  addEventListener('load', () => watch(document), true);  // 使い回された window の次の文書。
  Element.prototype.attachShadow = function (init) {
    const root = call(attachShadow, this, init);
    watch(root);
    return root;
  };
  const open = window.open;  // window.open('') の空の画面は、この script より先に書き込める。
  window.open = function (...args) {
    const opened = apply(open, this, args);
    try { watch(opened.document); } catch (e) {}
    return opened;
  };
})();"""


def prepare_launch(engine: Any, manager: Any) -> None:
    """browser の起動前に呼ぶ。権限付きの検査だけが起動の形を変える。"""
    # 同じ manager を次の検査が使うので、権限が無いときは毎回戻す。
    manager.require_prefetch_off = engine_owner(engine) is not None
    # 別 process の iframe の遷移は Fetch に出ず送られないので、site ごとに process を分けない。
    manager.extra_launch_args = ("--disable-site-isolation-trials",) if manager.require_prefetch_off else ()
    if manager.require_prefetch_off:
        errors = getattr(engine, "wave_errors", None)
        manager.on_profile_leak = errors.append if errors is not None else None


def _approved_endpoints(owner: Any) -> set:
    """判定口が送信を認めた宛先の集合。中継はここにある (host, port) だけを通す。

    一覧は判定の事実からだけ作るので、判定口と別の宛先一覧は持たない。browser 自身の通信は判定を
    呼ばないため入らない。context.request・route.fetch の宛先も同じ判定を通るので入る。
    """
    facts = owner.fact_provider
    if (approved := getattr(facts, "approved", None)) is not None:
        return approved
    approved = set()

    def admitting(url: str, method: str, resource_type: str):
        result = facts(url, method, resource_type)
        if url and all(result.get(key) for key in SEND_FACTS) and (place := proxy_relay.endpoint(url)):
            approved.add(place)
        return result

    admitting.approved = approved
    owner.fact_provider = admitting
    return approved


async def guard_browser(engine: Any, manager: Any) -> None:
    """browser 全体の要求（navigation・redirect・iframe・popup）を CDP Fetch で止めて判定する。

    起動直後、何も読み込む前に呼ぶ。張れなければ例外にして検査を始めない。
    """
    owner = engine_owner(engine)
    if owner is None:
        return
    browser = manager._browser
    if relay := getattr(manager, "_active_proxy_relay", None):
        relay.approved = _approved_endpoints(owner)
    cdp = await browser.new_browser_cdp_session()
    # 別 process の iframe の遷移が Fetch に出ず送られないので、この指定の browser では始めない。
    # Browser.getBrowserCommandLine は --enable-automation が無い版で失敗する。
    if "--site-per-process" in ((await cdp.send("SystemInfo.getInfo")) or {}).get("commandLine", ""):
        raise PhaseUnsupported(["site_per_process_unsupported"])
    # 画面を移れなかった URL。残っていれば検査の終端は incomplete（engine._terminal_status）。
    failed_gotos = getattr(engine, "_phase_failed_gotos", None)
    if failed_gotos is None:
        failed_gotos = engine._phase_failed_gotos = set()

    def document_refused() -> None:
        if hasattr(engine, "wave_errors"):
            engine.wave_errors.append("phase_document_not_judged")

    def concurrency_wait_timeout() -> None:
        if hasattr(engine, "wave_errors"):
            engine.wave_errors.append("phase_concurrency_wait_timeout")

    browser._vulix_document_refused = document_refused  # route の予備経路も同じ抜けを記録する。
    browser._vulix_concurrency_wait_timeout = concurrency_wait_timeout

    pending: dict[str, Any] = {}
    network_requests: dict[str, str] = {}
    request_networks: dict[str, str] = {}
    request_frames: dict[str, str] = {}
    frame_pages: dict[str, Any] = {}
    main_frames: dict[Any, str] = {}
    active_gotos: dict[Any, list[dict]] = {}
    network_gotos: dict[str, dict] = {}
    waiting: dict[str, tuple[asyncio.Task, dict | None, Any]] = {}  # 枠待ちの main Document
    handing: set[str] = set()
    finished: set[str] = set()
    sessions: dict[Any, Any] = {}
    watch_lock = asyncio.Lock()

    def _current_nav(page: Any) -> dict | None:
        stack = active_gotos.get(page)
        return stack[-1] if stack else None

    def _push_nav(page: Any) -> dict:
        nav = {"page": page, "cancelled": False, "ambiguous": False, "networks": set()}
        active_gotos.setdefault(page, []).append(nav)
        return nav

    def _pop_nav(page: Any, nav: dict) -> None:
        # 終了済みの nav を非 LIFO 終了で戻さないよう、生存中の nav を object 同一性で管理する。
        stack = active_gotos.get(page)
        if stack is not None:
            remaining = [entry for entry in stack if entry is not nav]
            if remaining:
                active_gotos[page] = remaining
            else:
                active_gotos.pop(page, None)
        if not nav["cancelled"]:
            for nid in nav["networks"]:
                network_gotos.pop(nid, None)

    def _settle_id(request_id: str) -> None:
        # 続行の handoff 中は、失敗・redirect・close が来ても戻るまで枠を保持する。
        if request_id in handing:
            finished.add(request_id)
            return
        ticket = pending.pop(request_id, None)
        if ticket is None:
            return
        network_id = request_networks.pop(request_id, None)
        if network_id and network_requests.get(network_id) == request_id:
            network_requests.pop(network_id, None)
        request_frames.pop(request_id, None)
        finished.discard(request_id)
        owner.settle_send(ticket)

    def _settle_page(page: Any) -> None:
        # BrowserContext.close ends its requests. Page/frame replacement alone does not.
        for request_id, frame_id in list(request_frames.items()):
            if frame_pages.get(frame_id) is page:
                _settle_id(request_id)
        for network_id, nav in list(network_gotos.items()):
            if nav["page"] is page:
                network_gotos.pop(network_id, None)

    def _on_loading_failed(event: dict) -> None:
        # Fetch.networkId と Network.requestId だけで対応付ける。URL/method は使わない。
        # canceled は、文書を離れた keepalive が受信側に届いたままでも通知される。
        # 文書側の取消だけでは送信枠を返さず、応答か非取消の失敗まで保持する。
        if not event.get("canceled") and (rid := network_requests.get(event["requestId"])):
            _settle_id(rid)

    def _on_network_request(event: dict, page: Any) -> None:
        if frame_id := event.get("frameId"):
            frame_pages[frame_id] = page
        nav = _current_nav(page)
        if nav is not None and event.get("type") == "Document" and frame_id == main_frames.get(page):
            nav["url"] = event["request"]["url"]
            nav["networks"].add(event["requestId"])
            network_gotos[event["requestId"]] = nav

    def protect_goto(page: Any) -> None:
        goto, lock = page.goto, asyncio.Lock()

        async def guarded_goto(*args: Any, **kwargs: Any):
            await wait_resume(owner)
            async with lock:
                nav = _push_nav(page)
                url = args[0] if args else kwargs.get("url")
                try:
                    response = await goto(*args, **kwargs)
                    failed_gotos.discard(url)
                    return response
                except BaseException:
                    nav["cancelled"] = True
                    failed_gotos.add(url)
                    if hasattr(engine, "wave_errors"):
                        engine.wave_errors.append("phase_navigation_failed")

                    await drop_waiting(lambda rid, token, _page: token is nav)
                    raise  # 取消完了まで待ち、元の timeout / cancel / AbortScan を返す。
                finally:
                    _pop_nav(page, nav)

        page.goto = guarded_goto

    async def drop_waiting(matches) -> None:
        """枠待ちの要求を取り消す。送る前なので相手には届かない。"""
        async def cancel() -> None:
            for rid, (task, nav, page) in list(waiting.items()):
                if matches(rid, nav, page):
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    waiting.pop(rid, None)
                    with contextlib.suppress(Exception):
                        await cdp.send("Fetch.failRequest", {"requestId": rid, "errorReason": "Aborted"})

        cleanup = asyncio.ensure_future(cancel())
        while not cleanup.done():
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.shield(cleanup)

    def protect_operations(page: Any) -> None:
        # goto 以外の遷移を起こす操作。失敗を返したら、その間に枠待ちになった遷移を後で送らない。
        @contextlib.asynccontextmanager
        async def drop_on_failure():
            before = set(waiting)
            # Each operation owns its cancellation state. Never cancel a goto whose wait
            # merely overlaps an independent operation's failure context.
            nav = _push_nav(page)
            try:
                yield
            except BaseException:
                nav["cancelled"] = True  # 既に送った文書も、遅い応答から次の送信を起こさせない。
                if nav.get("url"):
                    failed_gotos.add(nav["url"])
                    if hasattr(engine, "wave_errors"):
                        engine.wave_errors.append("phase_navigation_failed")
                await drop_waiting(lambda rid, _nav, owner_page: owner_page is page and rid not in before)
                raise
            finally:
                _pop_nav(page, nav)

        def wrap(operation):
            async def guarded(*args: Any, **kwargs: Any):
                await wait_resume(owner)
                async with drop_on_failure():
                    return await operation(*args, **kwargs)

            return guarded

        page._vulix_drop_on_failure = drop_on_failure  # 要素の click を使う送信の待ち (browser.py)。
        for name in ("reload", "go_back", "go_forward", "click", "set_content", "wait_for_url"):
            if operation := getattr(page, name, None):
                setattr(page, name, wrap(operation))

    def _remember_frames(tree: dict, page: Any) -> None:
        frame_pages[tree["frame"]["id"]] = page
        for child in tree.get("childFrames", ()):
            _remember_frames(child, page)

    auth_answered: set = set()
    tasks: set = set()

    def spawn(coroutine) -> None:
        task = asyncio.ensure_future(coroutine)
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    async def send_quietly(session: Any, method: str, params: dict) -> None:
        with contextlib.suppress(Exception):  # 画面が閉じた要求には答えられない。
            await session.send(method, params)

    def answer_auth(session: Any, event: dict) -> None:
        """認証要求は、傍受している一番手前の session に届く。どこに届いても同じ答えを返す。"""
        from .browser import _fetch_auth_response
        request_id = event["requestId"]
        answer = _fetch_auth_response((event.get("authChallenge") or {}).get("source"),
                                      relay, auth_answered, (id(session), request_id), owner)
        spawn(send_quietly(session, "Fetch.continueWithAuth",
                           {"requestId": request_id, "authChallengeResponse": answer}))

    async def pass_through(session: Any) -> None:
        """画面ごとに素通しの傍受を足す。画面遷移で捨てる要求は、この段で消えて判定口に届かない。

        無いと捨てる要求まで dispatch して枠を取り、取消では枠を返さないので一時停止が終わらない。
        """
        session.on("Fetch.requestPaused", lambda e: spawn(send_quietly(
            session, "Fetch.continueRequest", {"requestId": e["requestId"]})))
        session.on("Fetch.authRequired", lambda e: answer_auth(session, e))
        await session.send("Fetch.enable", {"handleAuthRequests": True, "patterns": [{"urlPattern": "*"}]})

    async def watch_pages(*, new_pages: bool = False) -> None:
        # Network は browser session には無い。通常 iframe は親、別 process は frame session で観測。
        async with watch_lock:
            for context in browser.contexts:
                for page in context.pages:
                    if not new_pages and page not in watched_pages:
                        continue
                    for target in (page, *page.frames[1:]):
                        if target in sessions:
                            continue
                        try:
                            session = await context.new_cdp_session(target)
                            session.on("Network.loadingFailed", _on_loading_failed)
                            session.on("Network.requestWillBeSent", lambda e, p=page: _on_network_request(e, p))
                            if target is page:
                                await session.send("Page.enable")
                            await session.send("Network.enable")
                            await pass_through(session)
                            tree = await session.send("Page.getFrameTree")
                            _remember_frames(tree["frameTree"], page)
                            if target is page:
                                main_frames[page] = tree["frameTree"]["frame"]["id"]
                            sessions[target] = session
                        except Exception:
                            sessions[target] = None  # identity が無ければ close まで精算しない。
                    if page not in watched_pages:
                        watched_pages.add(page)
                        protect_goto(page)
                        protect_operations(page)
                        page.on("framenavigated", lambda frame: sessions.pop(frame, None))

    watched_pages: set = set()

    def _settle_all(*_args: Any) -> None:
        for rid in list(pending):
            _settle_id(rid)

    async def close_websocket(route) -> None:
        await route.close()

    async def harden(context) -> None:
        if getattr(relay, "authenticates", False):
            # Playwright は proxy の username があると page 単位で傍受し、対象の 401 にも資格情報を返す。
            # 古い版の Python には消す API が無いので channel を直接使う。context.request の proxy 認証は残る。
            try:
                if hasattr(context, "set_http_credentials"):
                    await context.set_http_credentials(None)
                else:
                    await context._impl_obj._channel.send("setHTTPCredentials", None, {})
            except Exception as exc:
                raise PhaseUnsupported(["proxy_credentials_not_isolated"]) from exc
        await context.add_init_script(_HARDEN_SCRIPT)
        await context.route_web_socket("**/*", close_websocket)
        context.on("close", lambda: [_settle_page(p) for p in watched_pages if p.context is context])
        # 新 page の初期化は Fetch の停止中に待たない（初回 navigation と相互待ちになる）。
        if hasattr(context, "new_page"):
            new_page = context.new_page

            async def watched_page(*args: Any, **kwargs: Any):
                page = await new_page(*args, **kwargs)
                await watch_pages(new_pages=True)
                return page

            context.new_page = watched_page
            context.on("page", lambda _page: asyncio.ensure_future(watch_pages(new_pages=True)))

    new_context = browser.new_context

    async def hardened_context(*args: Any, **kwargs: Any):
        context = await new_context(*args, **kwargs)
        await harden(context)
        return context

    browser.new_context = hardened_context
    for context in browser.contexts:
        await harden(context)
    if hasattr(browser, "on"):
        browser.on("disconnected", _settle_all)

    def out_of_scope(event: dict, page: Any) -> bool:
        """権限付きでは張らない範囲の route と同じ判定（browser.py の関数をそのまま呼ぶ）。"""
        url, method = event["request"]["url"], event["request"]["method"]
        kind = str(event.get("resourceType") or "other").lower()
        check = getattr(manager, "_runtime_scope_check", None)
        if check is not None and not check(SimpleNamespace(
                url=url, method=method, resource_type=kind, frame=SimpleNamespace(page=page),
                redirected_from=event.get("redirectedRequestId"),
                is_navigation_request=lambda: kind == "document")):
            return True
        if spa := getattr(manager, "_spa_scope_check", None):
            context, allowed = spa
            return ((page is None or page.context is context)
                    and url.startswith(("http://", "https://")) and not allowed(url))
        return False

    async def decide(event: dict, nav: dict | None, page: Any = None) -> None:
        request_id = event["requestId"]
        answer = {"requestId": request_id}
        if "responseStatusCode" in event or "responseErrorReason" in event:
            # 応答 header 到達または失敗で送信枠を精算する（HTTPX と同じ粒度にそろえる）。
            _settle_id(request_id)
            # 失敗を返した goto の文書は読み込ませない。その画面の script が次の転送を出す。
            stale = network_gotos.get(event.get("networkId"))
            try:
                if stale is not None and stale["cancelled"]:
                    await cdp.send("Fetch.failRequest", {**answer, "errorReason": "Aborted"})
                else:
                    headers = event.get("responseHeaders") or []
                    kept = [h for h in headers if h["name"].lower() != "speculation-rules"]
                    if len(kept) != len(headers):  # 規則ファイル経由の先読みを断つ。
                        answer = {**answer, "responseCode": event["responseStatusCode"], "responseHeaders": kept}
                    status = event.get("responseStatusCode") or 0
                    document = (event.get("resourceType") == "Document" and status >= 200
                                and not 300 <= status < 400 and status not in (204, 205))
                    judge = document_headers_judgeable(headers) if document else False
                    # 本文が空の 4xx / 5xx は、full 版だけがエラー画面に差し替えて遷移を失敗にする。
                    error = document and status >= 400 and _can_pad_empty_error(headers)
                    if judge is False and not error:
                        await cdp.send("Fetch.continueResponse", answer)
                        return
                    judged, body = judge is False, None
                    if judge is not None:
                        with contextlib.suppress(Exception):  # 読めなければ判定できない文書として扱う。
                            result = await asyncio.wait_for(
                                cdp.send("Fetch.getResponseBody", {"requestId": request_id}), _DOCUMENT_BODY_WAIT)
                            body = (base64.b64decode(result["body"]) if result["base64Encoded"]
                                    else result["body"].encode())
                            judged = judged or document_body_judgeable(body)
                    if stale is not None and stale["cancelled"]:  # 本文を読む間に goto が失敗した。
                        await cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "Aborted"})
                    elif not judged:
                        document_refused()
                        await cdp.send("Fetch.failRequest", {"requestId": request_id, "errorReason": "BlockedByResponse"})
                    elif error and body == b"":
                        # BOM は読み捨てられ、本文は空のまま (headless shell と同じ)。0 でない content-length
                        # (圧縮した空本文) を残すと、Playwright が本文を判定口の外で取り直すので外す。
                        await cdp.send("Fetch.fulfillRequest", {
                            "requestId": request_id, "responseCode": status, "responseHeaders": [
                                h for h in kept if h["name"].lower() != "content-length" or h["value"].strip() == "0"],
                            "body": base64.b64encode(codecs.BOM_UTF8).decode()})
                    else:
                        await cdp.send("Fetch.continueResponse", answer)  # 元の本文・圧縮・CSP を保つ。
            except Exception:
                pass
            return

        if prev_id := event.get("redirectedRequestId"):
            _settle_id(prev_id)
        request, ticket = event["request"], None
        try:
            await watch_pages()
            try:
                if nav is not None and (nav["cancelled"] or nav["ambiguous"]):
                    if nav["ambiguous"] and hasattr(engine, "wave_errors"):
                        engine.wave_errors.append("phase_navigation_identity_ambiguous")
                    raise PhaseFenceBlocked("navigation_cancelled")
                if out_of_scope(event, page):
                    raise PhaseFenceBlocked("out_of_scope")
                # 上限 1 で header 待ちが残ると navigation は呼出元の timeout まで待つ。
                try:
                    ticket = await asyncio.wait_for(owner.reserve_send_async(
                        request["url"], request["method"],
                        str(event.get("resourceType") or "other").lower(),
                    ), timeout=_BROWSER_SLOT_WAIT_LIMIT)
                except asyncio.TimeoutError as exc:
                    if hasattr(engine, "wave_errors"):
                        engine.wave_errors.append("phase_concurrency_wait_timeout")
                    raise PhaseFenceBlocked("concurrency_wait_timeout") from exc
                await asyncio.sleep(0)  # 予約後・dispatch 前の取消も未送信として回収する。
                if nav is not None and (nav["cancelled"] or nav["ambiguous"]):
                    if nav["ambiguous"] and hasattr(engine, "wave_errors"):
                        engine.wave_errors.append("phase_navigation_identity_ambiguous")
                    raise PhaseFenceBlocked("navigation_cancelled")
                owner.dispatch_send(ticket)
            except BaseException as exc:
                if ticket is not None:
                    owner.settle_send(ticket)
                if not isinstance(exc, Exception):
                    raise
                await cdp.send("Fetch.failRequest", {**answer, "errorReason": "BlockedByClient"})
                return
            finally:
                waiting.pop(request_id, None)
            pending[request_id] = ticket
            request_frames[request_id] = event.get("frameId", "")
            if network_id := event.get("networkId"):
                network_requests[network_id] = request_id
                request_networks[request_id] = network_id
            handing.add(request_id)
            handoff = asyncio.ensure_future(cdp.send("Fetch.continueRequest", answer))
            tasks.add(handoff)

            def handed_off(task: asyncio.Future) -> None:
                tasks.discard(task)
                handing.discard(request_id)
                if task.cancelled() or task.exception() is not None:
                    # 続行できなくても使用数は残す。呼出元の取消だけでは精算しない。
                    finished.add(request_id)
                if request_id in finished:
                    _settle_id(request_id)

            handoff.add_done_callback(handed_off)
            await asyncio.shield(handoff)
        except Exception:
            pass  # 応答できなければ要求は止まったまま（送られない）

    def on_paused(event: dict) -> None:
        nav = page = operation_page = None
        if "responseStatusCode" not in event and "responseErrorReason" not in event:
            page = frame_pages.get(event.get("frameId"))
            if page is not None:
                operation_page = page
            if page is not None and event.get("resourceType") == "Document" and event.get("frameId") == main_frames.get(page):
                nav = network_gotos.get(event.get("networkId"))
                if nav is None and (active := _current_nav(page)) is not None:
                    nav = active
                    nav["ambiguous"] = True  # Network identity が不明な main Document は送らない。
        task = asyncio.ensure_future(decide(event, nav, page))
        if operation_page is not None:
            waiting[event["requestId"]] = (task, nav, operation_page)
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    cdp.on("Fetch.requestPaused", on_paused)
    cdp.on("Fetch.authRequired", lambda e: answer_auth(cdp, e))
    await watch_pages(new_pages=True)
    await cdp.send("Fetch.enable", {
        "handleAuthRequests": True,
        "patterns": [
            {"urlPattern": "*", "requestStage": "Request"},
            {"urlPattern": "*", "requestStage": "Response"},
        ]
    })
    # route.fetch は CDP Fetch を通らないので、呼ぶ側がこの owner で判定する。
    browser._vulix_phase_owner = owner
    def redoable(operation):
        async def run(*args: Any, **kwargs: Any):
            # 遷移中の script や login が状態変更を送った後は、操作全体を繰り返さない。
            return await redo(owner, lambda: operation(*args, **kwargs), once=True)

        return run

    def resubmittable(operation):
        async def run(*args: Any, **kwargs: Any):
            start, tried = manager.page.url, False

            async def attempt():
                nonlocal tried
                if tried:  # 断られた画面からは送れないので、送る前の画面へ戻る。
                    await manager.navigate(start)
                tried = True
                return await operation(*args, **kwargs)

            # chain・multi-param は戻り値で送達を見るので、例外にせず未送達で返す。
            def undelivered():
                manager.last_probe_delivered = False
                if hasattr(engine, "wave_errors"):
                    engine.wave_errors.append("phase_pause_send_not_repeated")
                return "", {}

            return await redo(owner, attempt, once=True, abandon=undelivered)

        return run

    for name, wrapper in (("navigate", redoable), ("auto_login", redoable),
                          ("fill_and_submit_form", resubmittable),
                          ("fill_and_submit_form_multi", resubmittable)):
        if operation := getattr(manager, name, None):
            setattr(manager, name, wrapper(operation))
    # route の予備経路が、失敗を返した goto の応答を捨てるために使う。
    browser._vulix_active_goto = lambda frame: _current_nav(frame.page) if frame == frame.page.main_frame else None


async def init_guarded_browser(engine: Any, manager: Any) -> None:
    """検査の途中で別に起動する browser も、起動直後に判定を張る。"""
    prepare_launch(engine, manager)
    await manager.init()
    try:
        await guard_browser(engine, manager)
    except BaseException:
        await manager.close()
        raise


# Playwright は本文が手元に無い（空なのに content-length がある）と URL を取り直し、
# その要求は CDP Fetch に出ない。画像などはこれに当たる。
_RETAINED_BODY_TYPES = frozenset({"document", "stylesheet", "script", "xhr", "fetch"})


def body_read_would_send(manager: Any, response: Any) -> bool:
    """権限付きの検査で、ページの応答本文を読むと要求が出得るか。"""
    owner = getattr(getattr(manager, "_browser", None), "_vulix_phase_owner", None)
    if not authority(owner):
        return False
    request = response.request
    return (owner.sends_halted() or request.resource_type not in _RETAINED_BODY_TYPES
            or request.method == "HEAD" or response.status == 304)


# ── 事実と開始前の判定 ────────────────────────────────────────────────────


def _policy_rules(engine: Any) -> dict:
    policy = ScopePolicy.from_engine(engine)
    rules = {
        "target_urls": sorted(policy.target_urls),
        "access_urls": sorted(policy.access_urls),
        "exclude_urls": sorted(policy.exclude_urls),
        "login_url": policy.login_url,
        "allow_external": policy.allow_external,
        "allowed_external_origins": sorted(policy.allowed_external_origins),
        "target_only": bool(getattr(engine, "target_only", False)),
    }
    plan = getattr(engine, "_phase_read_plan", None)
    if plan is not None:
        rules["read_plan"] = plan.fingerprint()
    return rules


def policy_fingerprint(engine: Any) -> str:
    """保存する指紋は伏せた規則から作る。実行中の変化はメモリ上の規則で比較する。"""
    from .url_scope import redact_url
    from .output_masks import mask

    rules = {key: [mask(redact_url(u)) for u in value] if isinstance(value, list)
             else mask(redact_url(value)) if isinstance(value, str) else value
             for key, value in _policy_rules(engine).items()}
    payload = json.dumps(rules, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "policy-" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def send_facts(engine: Any, owner: Any, url: str = "", method: str = "GET",
               resource_type: str = "") -> dict[str, bool]:
    """送信 1 回の権限の事実（``phase_runtime.SEND_FACTS``）。``url`` が空なら検査対象そのもの。"""
    from .browser import BrowserManager

    control_facts = not url and not method and not resource_type
    url = url or engine.target_url
    policy = ScopePolicy.from_engine(engine)
    decision = runtime_scope_decision(
        url, policy, target_only=False if resource_type else bool(getattr(engine, "target_only", False)))
    in_scope = decision.allowed
    if not in_scope and resource_type:
        # browser の scope guard と同じ例外（ログイン中の context・受動的な静的資産）。
        paused = getattr(getattr(engine, "_browser", None), "_runtime_scope_paused_contexts", None)
        passive = (resource_type in BrowserManager._PASSIVE_RESOURCE_TYPES
                   and method.upper() in ("GET", "HEAD") and decision.reason == "out_of_scope_destination")
        in_scope = bool(paused) or passive
    state = owner.execution_state
    # 開始（または継続）の確定は承認の事実だけに使う。成果物・前提は artifact_refs から確認する。
    approved = any(r.reason_code in ("start_committed", "continuation_committed")
                   for r in state.receipts.values())
    if state.spec.depth != pc.Depth.FULL:
        from .phase_depth import ready, eligible_reads
        approved = (approved and ready(owner)
                    and getattr(engine, "_phase_read_plan", None) == owner._read_plan
                    and (control_facts or (method.upper() == "GET" and not resource_type
                                          and url.split("#", 1)[0] in eligible_reads(owner))))
    artifacts = state.artifact_refs
    required_kinds = pc.PHASE_REQUIRED_ARTIFACTS.get(state.phase, (pc.ArtifactKind.SCAN_CONTEXT,))
    present_kinds = {a.kind for a in artifacts}
    current_policy = getattr(owner, "_send_policy_revision", None) or policy_fingerprint(engine)
    # prepare() で指紋を束縛した後は、送信ごとに開始時の範囲規則との一致を確かめる。
    policy_current = (
        all(a.policy_revision == current_policy for a in artifacts)
        if any(a.policy_revision != "policy-v1" for a in artifacts)
        else True
    )
    bound_rules = getattr(owner, "_send_policy_rules", None)
    policy_current = policy_current and (bound_rules is None or _policy_rules(engine) == bound_rules)
    # 失効後に自動再ログインまで失敗したときだけ session_valid を偽にする（再ログイン自身は止めない）。
    session_current = (
        not bool(getattr(engine, "_relogin_failed", False))
        and state.reason_code != "auth_revalidation_required"
    )
    artifacts_ready = (
        bool(artifacts)
        and all(a.validity == pc.ArtifactValidity.READY for a in artifacts)
        and all(kind in present_kinds for kind in required_kinds)
        and policy_current
        and session_current
    )
    controller = engine.controller
    aborted = bool(getattr(engine, "scan_aborted", False)) or controller.abort_requested()
    return {
        "registered_capability": owner.mode == pc.Mode.NORMAL and (
            state.spec.depth == pc.Depth.FULL or getattr(owner, "_read_plan", None) is not None),
        "action_in_scope": policy.is_configured and in_scope,
        "scope_valid": policy.is_configured,
        "grants_valid": approved,
        "explicit_approval_covers": approved,
        "artifacts_valid": artifacts_ready,
        "prerequisites_current": artifacts_ready,
        "plan_review_completed": state.is_plan_review_approved(),
        "policy_valid": (not aborted) and policy_current,
        "session_valid": session_current,
    }


class PhaseUnsupported(RuntimeError):
    """権限付きの検査では送信を止められない構成。開始前に断る。"""

    def __init__(self, reasons: list[str]) -> None:
        super().__init__("unsupported_execution_contract: " + ", ".join(reasons))
        self.reasons = reasons


# 送信を判定に通せない経路と理由コード。ここが唯一の一覧。
_UNCONTROLLED = (
    ("checkpoint_disabled", lambda e: not getattr(e, "enable_checkpoint", True)),
    ("tls_connections_uncontrolled", lambda e: e.tls_scan_enabled or "tls_scan" in e.checks),
    ("websocket_frames_uncontrolled", lambda e: "websocket" in e.checks),
    ("external_crawler_uncontrolled", lambda e: e.sasori_crawl),
    ("external_command_uncontrolled", lambda e: e.header_manager.refresh_cmd),
    ("mfa_helper_uncontrolled", lambda e: e._mfa_solver is not None),
    ("mail_protocol_uncontrolled", lambda e: e.oob_sink is not None),
    ("notification_uncontrolled", lambda e: e._notifier is not None),
    ("third_party_lookup_uncontrolled",
     lambda e: e.component_intel.get("enabled") or e.payload_gen.enable_web_browsing),
)


def unsupported_reasons(engine: Any, owner: Any) -> list[str]:
    spec = owner.execution_state.spec
    reasons = []
    if owner.mode != pc.Mode.NORMAL:
        reasons.append("mode_unsupported")
    if spec.start_phase != pc.Phase.PREPARE and owner.execution_state.source is None:
        reasons.append("depth_or_start_phase_unsupported")
    if spec.depth != pc.Depth.FULL:
        from .phase_depth import ready
        if not ready(owner):
            reasons.append("depth_or_start_phase_unsupported")
    if getattr(engine, "resume_dir", "") and owner.execution_state.source is None:
        reasons.append("continuation_required")
    if (owner.execution_state.source is not None
            and owner.execution_state.phase not in (pc.Phase.PREPARE, pc.Phase.DISCOVER)):
        reasons.append("continuation_artifact_unavailable")
    reasons.extend(code for code, used in _UNCONTROLLED if used(engine))
    return reasons


def prepare(engine: Any) -> Any:
    """権限付きの検査の開始前。通せない構成は断り、事実の供給元と範囲規則の指紋を付けて返す。"""
    if getattr(engine, "_phase_start_rejected", False):
        raise PhaseUnsupported(["continuation_rejected"])
    owner = engine_owner(engine)
    if owner is None:
        return None
    if reasons := unsupported_reasons(engine, owner):
        raise PhaseUnsupported(reasons)
    if getattr(owner, "_read_plan", None) is not None:
        engine._phase_read_plan = owner._read_plan
    if hasattr(owner, "bind_policy_revision"):
        owner._send_policy_rules = _policy_rules(engine)
        owner._send_policy_revision = policy_fingerprint(engine)
        owner.bind_policy_revision(owner._send_policy_revision)
    owner.fact_provider = lambda url, method, resource_type: send_facts(
        engine, owner, url, method, resource_type)
    limit = owner.execution_state.budget_ref.limits.get("concurrency")
    if limit is not None:
        engine.concurrency = max(1, min(engine.concurrency, int(limit)))
    return owner
