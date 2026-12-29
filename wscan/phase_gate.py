"""権限付きの検査で、対象への送信を ``PhaseRunOwner`` の送信判定に通す口。

権限の無い実行（owner 無し・記録専用）では何も変えない。どの口も
``reserve_send`` → 送る直前の ``dispatch_send`` → ``settle_send`` の順に呼ぶ。
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import ipaddress
import json
import urllib.request
from typing import Any

import httpx

from . import phase_contract as pc
from .intervention import AbortScan
from .phase_runtime import PhaseFenceBlocked
from .runtime_scope_guard import ScopePolicy, runtime_scope_decision


def authority(owner: Any) -> bool:
    """送信の権限を持つ owner か（テストの代役を権限付きと取り違えない）。"""
    return owner is not None and getattr(owner, "recording_only", None) is False


def engine_owner(engine: Any) -> Any:
    owner = getattr(engine, "phase_owner", None)
    return owner if authority(owner) else None


def _blocked(owner: Any, exc: PhaseFenceBlocked):
    """検査全体が閉じたなら中止、その送信だけの拒否ならそのまま伝える。"""
    if owner.fence_active():
        raise AbortScan(f"Action fenced: {exc.reason_code}") from exc
    raise exc


def _reserve(owner: Any, url: str, method: str, resource_type: str = ""):
    try:
        return owner.reserve_send(url, method, resource_type)
    except PhaseFenceBlocked as exc:
        _blocked(owner, exc)


async def _reserve_async(owner: Any, url: str, method: str, resource_type: str = ""):
    try:
        return await owner.reserve_send_async(url, method, resource_type)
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
async def async_send_guard(owner: Any, url: str, method: str = "GET"):
    """非同期の 1 送信口（APIRequestContext・route.fetch・observe_tls）。並行上限は空きを待つ。"""
    if not authority(owner):
        yield
        return
    ticket = await _reserve_async(owner, url, method)
    try:
        _dispatch(owner, ticket)
        yield
    finally:
        owner.settle_send(ticket)


def begin_step(engine: Any) -> None:
    """権限付きの検査で作業単位を 1 つ数える。上限・停止なら中止する。"""
    owner = engine_owner(engine)
    if owner is None:
        return
    try:
        owner.begin_step()
    except PhaseFenceBlocked as exc:
        raise AbortScan(f"Action fenced: {exc.reason_code}") from exc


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
            if self._owner.fence_active():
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
        ticket = await _reserve_async(self._owner, str(request.url), request.method)
        try:
            if isinstance(self._inner, httpx.AsyncHTTPTransport):
                prev = request.extensions.get("trace")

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


# ── Browser ──────────────────────────────────────────────────────────────

# CDP Fetch が handshake を捕まえない経路は、ページから使えなくする。WebSocket は
# context の route で閉じるが、worker の中のものは閉じられないので worker ごと無効にする。
# ponytail: worker を使う画面は検査できない。worker target ごとに CDP を張れば外せる。
# 先読み (Speculation Rules) はブラウザ側で切れず、CDP Fetch にも出ないので、規則の script と
# header を外す。これは普通の画面で試した形では外れるというだけで、画面側が妨げれば外れない。
# 権限付きの検査を使えるようにする前に必ず閉じる: 次の規則は残り、範囲の判定も使用数も通らず、
# 停止後にも送られ得る。
#   - HTML の宣言型 shadow root
#   - opener のある popup (window を使い回し、この script が走り直さない)
#   - 画面側が DOM の remove / getAttribute / trim / querySelectorAll / localName を上書きするか、
#     同名の入力欄で隠す (clobbering) 画面 (この script は画面と同じ world で走る)
_HARDEN_SCRIPT = """(() => {
  for (const name of ['Worker', 'SharedWorker', 'WebTransport', 'RTCPeerConnection', 'webkitRTCPeerConnection']) {
    try { Object.defineProperty(self, name, {value: undefined}); } catch (e) {}
  }
  try { navigator.serviceWorker.register = () => Promise.reject(new Error('disabled')); } catch (e) {}
  // 先読み (Speculation Rules) は判定に出ないので、規則の script を外す (限界は上のコメント)。
  const drop = n => {
    if (n.localName === 'script' && String(n.getAttribute('type')).trim().toLowerCase() === 'speculationrules') n.remove();
  };
  const watch = root => new MutationObserver(records => {
    for (const record of records) {
      drop(record.target);
      for (const n of record.addedNodes) if (n.nodeType === 1) { drop(n); n.querySelectorAll('script').forEach(drop); }
    }
  }).observe(root, {subtree: true, childList: true, attributes: true, attributeFilter: ['type']});
  watch(document);
  const attach = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function (init) {
    const root = attach.call(this, init);
    watch(root);
    return root;
  };
  const open = window.open;  // window.open('') の空の画面は、この script より先に書き込める。
  window.open = function (...args) {
    const opened = open.apply(this, args);
    try { watch(opened.document); } catch (e) {}
    return opened;
  };
})();"""


def prepare_launch(engine: Any, manager: Any) -> None:
    """browser の起動前に呼ぶ。権限付きの検査だけが起動引数を足す。"""
    if engine_owner(engine) is not None:
        # 別 process の iframe の遷移は Fetch に出ず送られないので、site ごとに process を分けない。
        manager.extra_launch_args = ("--disable-site-isolation-trials",)


async def guard_browser(engine: Any, manager: Any) -> None:
    """browser 全体の要求（navigation・redirect・iframe・popup）を CDP Fetch で止めて判定する。

    起動直後、何も読み込む前に呼ぶ。張れなければ例外にして検査を始めない。
    """
    owner = engine_owner(engine)
    if owner is None:
        return
    browser = manager._browser
    cdp = await browser.new_browser_cdp_session()
    # 別 process の iframe の遷移が Fetch に出ず送られないので、この指定の browser では始めない。
    # Browser.getBrowserCommandLine は --enable-automation が無い版で失敗する。
    if "--site-per-process" in ((await cdp.send("SystemInfo.getInfo")) or {}).get("commandLine", ""):
        raise PhaseUnsupported(["site_per_process_unsupported"])
    # 画面を移れなかった URL。残っていれば検査の終端は incomplete（engine._terminal_status）。
    failed_gotos = getattr(engine, "_phase_failed_gotos", None)
    if failed_gotos is None:
        failed_gotos = engine._phase_failed_gotos = set()

    pending: dict[str, Any] = {}
    network_requests: dict[str, str] = {}
    request_networks: dict[str, str] = {}
    request_frames: dict[str, str] = {}
    frame_pages: dict[str, Any] = {}
    main_frames: dict[Any, str] = {}
    active_gotos: dict[Any, dict] = {}
    network_gotos: dict[str, dict] = {}
    waiting: dict[str, tuple[asyncio.Task, dict]] = {}
    handing: set[str] = set()
    pings: set[str] = set()  # beacon / ping は frame が消えても送信中のまま残る。
    finished: set[str] = set()
    sessions: dict[Any, Any] = {}
    watch_lock = asyncio.Lock()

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
        pings.discard(request_id)
        owner.settle_send(ticket)

    def _on_loading_failed(event: dict) -> None:
        # Fetch.networkId と Network.requestId だけで対応付ける。URL/method は使わない。
        if rid := network_requests.get(event["requestId"]):
            _settle_id(rid)

    def _on_network_request(event: dict, page: Any) -> None:
        if frame_id := event.get("frameId"):
            frame_pages[frame_id] = page
        nav = active_gotos.get(page)
        if nav is not None and event.get("type") == "Document" and frame_id == main_frames.get(page):
            nav["networks"].add(event["requestId"])
            network_gotos[event["requestId"]] = nav

    def protect_goto(page: Any) -> None:
        goto, lock = page.goto, asyncio.Lock()

        async def guarded_goto(*args: Any, **kwargs: Any):
            async with lock:
                nav = {"page": page, "cancelled": False, "ambiguous": False, "networks": set()}
                active_gotos[page] = nav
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

                    async def cancel_waiting() -> None:
                        for rid, (task, token) in list(waiting.items()):
                            if token is nav:
                                task.cancel()
                                await asyncio.gather(task, return_exceptions=True)
                                with contextlib.suppress(Exception):
                                    await cdp.send("Fetch.failRequest", {"requestId": rid, "errorReason": "Aborted"})

                    cleanup = asyncio.ensure_future(cancel_waiting())
                    while not cleanup.done():
                        with contextlib.suppress(asyncio.CancelledError):
                            await asyncio.shield(cleanup)
                    raise  # 取消完了まで待ち、元の timeout / cancel / AbortScan を返す。
                finally:
                    active_gotos.pop(page, None)
                    if not nav["cancelled"]:
                        for nid in nav["networks"]:
                            network_gotos.pop(nid, None)

        page.goto = guarded_goto

    def _settle_page(page: Any) -> None:
        for rid, frame_id in list(request_frames.items()):
            if frame_pages.get(frame_id) is page:
                _settle_id(rid)
        for nid, nav in list(network_gotos.items()):
            if nav["page"] is page:
                network_gotos.pop(nid, None)

    def _has_child(tree: dict, frame_id: str) -> bool:
        return any(child["frame"]["id"] == frame_id or _has_child(child, frame_id)
                   for child in tree.get("childFrames", ()))

    async def _release_destroyed(target_id: str) -> None:
        # popup の最初の遷移と別 process の iframe は、消えると通知が来ないので枠が残る。
        # iframe が親の process へ戻るときも target は消える。子として残る frame は返さない。
        # ponytail: keepalive の fetch は通常の fetch と区別できず、page を閉じた時と同じく返す。
        if target_id not in request_frames.values():
            return
        for session in list(sessions.values()):
            if session is None:
                continue
            with contextlib.suppress(Exception):
                if _has_child((await session.send("Page.getFrameTree"))["frameTree"], target_id):
                    return
        for rid, frame_id in list(request_frames.items()):
            if frame_id == target_id and rid not in pings:
                _settle_id(rid)

    def _remember_frames(tree: dict, page: Any) -> None:
        frame_pages[tree["frame"]["id"]] = page
        for child in tree.get("childFrames", ()):
            _remember_frames(child, page)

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
                            await session.send("Network.enable")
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
                        page.on("close", lambda p=page: _settle_page(p))
                        page.on("framenavigated", lambda frame: sessions.pop(frame, None))

    watched_pages: set = set()

    def _settle_all(*_args: Any) -> None:
        for rid in list(pending):
            _settle_id(rid)

    async def close_websocket(route) -> None:
        await route.close()

    async def harden(context) -> None:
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

    tasks: set = set()

    async def decide(event: dict, nav: dict | None) -> None:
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
                    await cdp.send("Fetch.continueResponse", answer)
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
                # 上限 1 で header 待ちが残ると navigation は呼出元の timeout まで待つ。
                ticket = await owner.reserve_send_async(
                    request["url"], request["method"],
                    str(event.get("resourceType") or "other").lower(),
                )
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
            if event.get("resourceType") == "Ping":
                pings.add(request_id)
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
        nav = None
        if "responseStatusCode" not in event and "responseErrorReason" not in event and event.get("resourceType") == "Document":
            page = frame_pages.get(event.get("frameId"))
            if page is not None and event.get("frameId") == main_frames.get(page):
                nav = network_gotos.get(event.get("networkId"))
                if nav is None and page in active_gotos:
                    nav = active_gotos[page]
                    nav["ambiguous"] = True  # Network identity が不明な main Document は送らない。
        task = asyncio.ensure_future(decide(event, nav))
        if nav is not None:
            waiting[event["requestId"]] = (task, nav)
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    def on_destroyed(event: dict) -> None:
        task = asyncio.ensure_future(_release_destroyed(event["targetId"]))
        tasks.add(task)
        task.add_done_callback(tasks.discard)

    cdp.on("Fetch.requestPaused", on_paused)
    cdp.on("Target.targetDestroyed", on_destroyed)
    await cdp.send("Target.setDiscoverTargets", {"discover": True})
    await watch_pages(new_pages=True)
    await cdp.send("Fetch.enable", {
        "patterns": [
            {"urlPattern": "*", "requestStage": "Request"},
            {"urlPattern": "*", "requestStage": "Response"},
        ]
    })
    # route.fetch は CDP Fetch を通らないので、呼ぶ側がこの owner で判定する。
    browser._vulix_phase_owner = owner
    # route の予備経路が、失敗を返した goto の応答を捨てるために使う。
    browser._vulix_active_goto = lambda frame: active_gotos.get(frame.page) if frame == frame.page.main_frame else None


async def init_guarded_browser(engine: Any, manager: Any) -> None:
    """検査の途中で別に起動する browser も、起動直後に判定を張る。"""
    prepare_launch(engine, manager)
    await manager.init()
    await guard_browser(engine, manager)


# Playwright は本文が手元に無い（空なのに content-length がある）と URL を取り直し、
# その要求は CDP Fetch に出ない。画像などはこれに当たる。
_RETAINED_BODY_TYPES = frozenset({"document", "stylesheet", "script", "xhr", "fetch"})


def body_read_would_send(manager: Any, response: Any) -> bool:
    """権限付きの検査で、ページの応答本文を読むと要求が出得るか。"""
    owner = getattr(getattr(manager, "_browser", None), "_vulix_phase_owner", None)
    if not authority(owner):
        return False
    request = response.request
    return (owner.fence_active() or request.resource_type not in _RETAINED_BODY_TYPES
            or request.method == "HEAD" or response.status == 304)


# ── 事実と開始前の判定 ────────────────────────────────────────────────────


def _policy_rules(engine: Any) -> dict:
    policy = ScopePolicy.from_engine(engine)
    return {
        "target_urls": sorted(policy.target_urls),
        "access_urls": sorted(policy.access_urls),
        "exclude_urls": sorted(policy.exclude_urls),
        "login_url": policy.login_url,
        "allow_external": policy.allow_external,
        "allowed_external_origins": sorted(policy.allowed_external_origins),
        "target_only": bool(getattr(engine, "target_only", False)),
    }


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
        "registered_capability": owner.mode == pc.Mode.NORMAL and state.spec.depth == pc.Depth.FULL,
        "action_in_scope": policy.is_configured and in_scope,
        "scope_valid": policy.is_configured,
        "grants_valid": approved,
        "explicit_approval_covers": approved,
        "artifacts_valid": artifacts_ready,
        "prerequisites_current": artifacts_ready,
        "plan_review_completed": not state.spec.plan_review_required,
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
    if spec.depth != pc.Depth.FULL or spec.start_phase != pc.Phase.PREPARE:
        reasons.append("depth_or_start_phase_unsupported")
    reasons.extend(code for code, used in _UNCONTROLLED if used(engine))
    return reasons


def prepare(engine: Any) -> Any:
    """権限付きの検査の開始前。通せない構成は断り、事実の供給元と範囲規則の指紋を付けて返す。"""
    owner = engine_owner(engine)
    if owner is None:
        return None
    if reasons := unsupported_reasons(engine, owner):
        raise PhaseUnsupported(reasons)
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
