"""送信直前 scope 判定（RuntimeScopeSentinel）の transport 配線テスト。

合成データとモック transport のみ（fixture サーバー・実ブラウザ不要）。
"""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from wscan.engine import ScanEngine
from wscan.request_logger import RequestLogger
from wscan.runtime_scope_guard import OutOfScopeUrlError, ScopePolicy, runtime_scope_decision
from wscan.tls_config import TLSConfig


def _engine(tmp_path, **extra):
    return SimpleNamespace(
        proxy="", tls_config=TLSConfig.from_values(),
        target_urls=["http://app.test/shop"], access_urls=["http://app.test/static"],
        exclude_urls=["*/logout*"], login_url="",
        wave_errors=[], request_logger=RequestLogger(tmp_path), **extra,
    )


def _blocks(tmp_path):
    path = tmp_path / "scope_blocks.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def _client(engine, sent, *, follow=True):
    def handler(request):
        sent.append(str(request.url))
        if request.url.path == "/shop/jump":
            return httpx.Response(302, headers={"location": "http://evil.test/collect?token=abc123"})
        return httpx.Response(200, text="ok")

    kwargs = ScanEngine.httpx_client_kwargs(engine, transport=httpx.MockTransport(handler),
                                            follow_redirects=follow)
    return httpx.AsyncClient(**kwargs)


async def _get(engine, sent, url):
    async with _client(engine, sent) as client:
        return await client.get(url)


def test_httpx_in_scope_passes_without_record(tmp_path):
    engine, sent = _engine(tmp_path), []
    resp = asyncio.run(_get(engine, sent, "http://app.test/shop/item?id=1"))
    assert resp.status_code == 200 and sent == ["http://app.test/shop/item?id=1"]
    assert engine.wave_errors == [] and _blocks(tmp_path) == []


def test_httpx_out_of_scope_is_blocked_before_send_and_recorded(tmp_path):
    engine, sent = _engine(tmp_path), []
    with pytest.raises(OutOfScopeUrlError):
        asyncio.run(_get(engine, sent, "http://other.test/shop"))
    assert sent == []
    assert any(n.startswith("scope_guard_blocked:") for n in engine.wave_errors)
    [rec] = _blocks(tmp_path)
    assert rec["reason"] == "out_of_scope_destination"
    assert rec["source_action"] == "http" and rec["actor"] == "httpx" and rec["transport"] == "httpx"


def test_httpx_redirect_to_out_of_scope_is_rechecked_and_blocked(tmp_path):
    engine, sent = _engine(tmp_path), []
    with pytest.raises(OutOfScopeUrlError):
        asyncio.run(_get(engine, sent, "http://app.test/shop/jump"))
    # 最初の hop だけ送られ、redirect 先は送信されない。
    assert sent == ["http://app.test/shop/jump"]
    [rec] = _blocks(tmp_path)
    assert rec["source_action"] == "redirect"
    assert "abc123" not in json.dumps(rec)  # token 値を監査ログへ出さない


def test_unparseable_destination_is_fail_closed():
    policy = ScopePolicy(target_urls=("http://app.test",))
    for bad in ("", "http://app.test:99999/", "http://app.test\\evil.test/", "javascript:alert(1)"):
        decision = runtime_scope_decision(bad, policy)
        assert not decision.allowed, bad
    assert runtime_scope_decision("http://app.test:99999/", policy).reason.startswith("normalization_failed")


def test_httpx_userinfo_out_of_scope_is_blocked_and_redacted(tmp_path):
    engine, sent = _engine(tmp_path), []
    with pytest.raises(OutOfScopeUrlError):
        asyncio.run(_get(engine, sent, "http://user:s3cret@other.test/shop"))
    assert sent == []
    assert "s3cret" not in json.dumps(_blocks(tmp_path)) + "".join(engine.wave_errors)


def test_httpx_excluded_wildcard_inside_target_is_blocked(tmp_path):
    engine, sent = _engine(tmp_path), []
    with pytest.raises(OutOfScopeUrlError):
        asyncio.run(_get(engine, sent, "http://app.test/shop/logout"))
    assert sent == [] and _blocks(tmp_path)[0]["reason"] == "excluded_url"


def test_trailing_slash_and_default_port_keep_existing_scope():
    policy = ScopePolicy(target_urls=("http://app.test/shop/",))
    assert runtime_scope_decision("http://app.test:80/shop", policy).allowed
    assert runtime_scope_decision("http://APP.test/shop/a", policy).allowed
    assert not runtime_scope_decision("http://app.test/shopping", policy).allowed


def test_target_only_rejects_access_url_even_when_under_target():
    policy = ScopePolicy(target_urls=("http://app.test",), access_urls=("http://app.test/static",))
    assert runtime_scope_decision("http://app.test/static/a.js", policy).allowed
    decision = runtime_scope_decision("http://app.test/static/a.js", policy, target_only=True)
    assert not decision.allowed and decision.reason == "access_url"
    assert not runtime_scope_decision("http://x.test/", ScopePolicy(access_urls=("http://x.test",)),
                                      target_only=True).allowed


def test_request_smuggling_client_gets_scope_hook(tmp_path):
    from wscan.scanners.request_smuggling import RequestSmugglingScanner

    engine = _engine(tmp_path)
    engine.runtime_scope_request_hook = lambda **kw: ScanEngine.runtime_scope_request_hook(engine, **kw)
    scanner = RequestSmugglingScanner.__new__(RequestSmugglingScanner)
    scanner.engine = engine
    client = scanner._client(5.0, None)
    hooks = client.event_hooks["request"]
    assert type(hooks[0]).__name__ == "RuntimeScopeGuardHook"
    asyncio.run(client.aclose())


# ---- Playwright route ----------------------------------------------------


class _Req:
    def __init__(self, url, *, method="GET", resource_type="document", nav=True, redirected_from=None):
        self.url, self.method, self.resource_type = url, method, resource_type
        self._nav, self.redirected_from = nav, redirected_from

    def is_navigation_request(self):
        return self._nav


class _Route:
    def __init__(self, request):
        self.request, self.result = request, None

    async def abort(self):
        self.result = "abort"

    async def fallback(self):
        self.result = "fallback"


class _Ctx:
    async def route(self, pattern, handler):
        self.handler = handler


def _browser():
    from wscan.browser import BrowserManager

    browser = BrowserManager.__new__(BrowserManager)
    browser._context = _Ctx()
    return browser


def _run_route(browser, request):
    route = _Route(request)
    asyncio.run(browser._context.handler(route))
    return route.result


def test_browser_route_blocks_out_of_scope_and_allows_in_scope():
    browser, blocked = _browser(), []
    policy = ScopePolicy(target_urls=("http://app.test",))
    assert asyncio.run(browser.install_runtime_scope_guard(
        policy, on_block=lambda *a: blocked.append(a), target_only=False, allow_passive_assets=True))
    assert _run_route(browser, _Req("http://app.test/a")) == "fallback"
    # form submit / fetch / redirect / popup 遷移は scope 外なら止まる。
    assert _run_route(browser, _Req("http://evil.test/post", method="POST")) == "abort"
    assert _run_route(browser, _Req("http://evil.test/x", resource_type="fetch", nav=False)) == "abort"
    assert _run_route(browser, _Req("http://evil.test/r", redirected_from=object())) == "abort"
    assert [b[2] for b in blocked] == ["navigation", "fetch", "redirect"]
    # 受動的な静的資産 GET は通す（CDN 等）。POST の script は通さない。
    assert _run_route(browser, _Req("http://cdn.test/a.js", resource_type="script", nav=False)) == "fallback"
    assert _run_route(browser, _Req("http://cdn.test/a.js", method="POST", resource_type="script",
                                    nav=False)) == "abort"


def test_browser_route_paused_only_for_login_context_and_legacy_two_arg_callback():
    browser, blocked = _browser(), []
    policy = ScopePolicy(target_urls=("http://app.test",))
    asyncio.run(browser.install_runtime_scope_guard(policy, on_block=lambda u, r: blocked.append(r)))
    login_ctx, other_ctx = object(), object()

    def req_in(ctx):
        req = _Req("http://idp.test/login")
        req.frame = SimpleNamespace(page=SimpleNamespace(context=ctx))
        return req

    browser._runtime_scope_paused_contexts = {login_ctx}
    assert _run_route(browser, req_in(login_ctx)) == "fallback"
    # 他 worker の context と、context が分からないリクエストは判定を続ける
    assert _run_route(browser, req_in(other_ctx)) == "abort"
    assert _run_route(browser, _Req("http://idp.test/login")) == "abort"
    assert blocked == ["out_of_scope_destination"] * 2


def test_passive_asset_still_honours_exclusions():
    browser = _browser()
    policy = ScopePolicy(target_urls=("http://app.test",), exclude_urls=("http://cdn.test/private",))
    asyncio.run(browser.install_runtime_scope_guard(policy, target_only=False, allow_passive_assets=True))
    assert _run_route(browser, _Req("http://cdn.test/private/a.js", resource_type="script", nav=False)) == "abort"
    assert _run_route(browser, _Req("http://cdn.test/public/a.js", resource_type="script", nav=False)) == "fallback"


def test_engine_login_pauses_only_its_own_context(tmp_path):
    seen = {}

    class _LoginBrowser:
        _context = object()

        async def auto_login(self, *a, **k):
            seen["during"] = set(manager._runtime_scope_paused_contexts)
            return False

    manager = _LoginBrowser()
    engine = _engine(tmp_path, login_user_field="", login_pass_field="",
                     login_success_indicator="", logged_in_marker="")
    engine.login_url = "http://app.test/login"
    engine.clear_synced_token = lambda: None
    engine._protected_access_candidate = lambda: ""
    asyncio.run(ScanEngine._auto_login(engine, manager))
    assert seen["during"] == {manager._context}
    assert manager._runtime_scope_paused_contexts == set()


def test_engine_installs_browser_guard_once_and_records_blocks(tmp_path):
    engine = _engine(tmp_path)
    engine._browser = _browser()
    engine.record_runtime_scope_block = lambda *a, **k: ScanEngine.record_runtime_scope_block(engine, *a, **k)
    asyncio.run(ScanEngine._install_browser_scope_guard(engine))
    assert engine._browser._runtime_scope_route is not None
    assert _run_route(engine._browser, _Req("http://evil.test/")) == "abort"
    # access_urls は通常スキャンでは訪問可
    assert _run_route(engine._browser, _Req("http://app.test/static/x")) == "fallback"
    [rec] = _blocks(tmp_path)
    assert rec["transport"] == "playwright" and rec["source_action"] == "navigation"


def test_header_route_applies_scope_check_regardless_of_route_order():
    """chain を終端するヘッダ route が先に呼ばれても scope 外は abort される。"""
    browser, blocked = _browser(), []
    browser.header_scope_origins = set()
    asyncio.run(browser.install_runtime_scope_guard(
        ScopePolicy(target_urls=("http://app.test",)), on_block=lambda *a: blocked.append(a[1])))
    request = _Req("http://evil.test/collect", method="POST")
    route = _Route(request)
    asyncio.run(browser._auth_header_route(route, request))
    assert route.result == "abort" and blocked == ["out_of_scope_destination"]
    # guard を外せばヘッダ route は従来どおり（scope 判定なし）
    browser._context.unroute = lambda *a: asyncio.sleep(0)
    asyncio.run(browser.clear_runtime_scope_guard())
    assert browser._runtime_scope_check is None


def test_blocked_third_party_beacon_keeps_evidence_complete(tmp_path):
    """ページ由来のスコープ外ビーコン遮断は境界の正常動作で、証跡の欠落ではない。"""
    engine = _engine(tmp_path)
    engine._browser = _browser()
    engine.record_runtime_scope_block = lambda *a, **k: ScanEngine.record_runtime_scope_block(engine, *a, **k)
    asyncio.run(ScanEngine._install_browser_scope_guard(engine))
    beacon = _Req("https://www.google-analytics.com/g/collect", method="POST", resource_type="ping", nav=False)
    assert _run_route(engine._browser, beacon) == "abort"
    assert _blocks(tmp_path) and any(n.startswith("scope_guard_blocked:") for n in engine.wave_errors)
    assert engine.request_logger.probe_ledger.evidence_incomplete is False


def test_blocked_intended_probe_still_marks_evidence_gap(tmp_path):
    """Vulix 自身が組み立てた httpx 送信の遮断は、検査が実行されなかった欠落として残す。"""
    engine, sent = _engine(tmp_path), []
    with pytest.raises(OutOfScopeUrlError):
        asyncio.run(_get(engine, sent, "http://other.test/shop"))
    assert engine.request_logger.probe_ledger.evidence_incomplete is True
