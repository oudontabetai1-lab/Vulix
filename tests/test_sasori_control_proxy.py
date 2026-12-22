"""Sasori 制御プロキシの decide 純粋判定と engine 結線の必須 CI テスト。

実サーバー・サブプロセスを使う結合テストは除外側の
``tests/test_sasori_control_proxy_integration.py`` に置く（必須 allowlist では server/app と分類されるため）。
"""
from __future__ import annotations

import asyncio
import contextlib
import gzip
import http.cookiejar
import urllib.request
from email.message import Message

import pytest

import wscan.sasori_control_proxy as proxy_mod
from wscan.crawler_provider import CrawlerProviderState
from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from wscan.sasori_control_proxy import (
    ControlProxyPolicy,
    SasoriControlProxy,
    _make_no_cookie_jar,
    _matches_origin_and_path,
    decide,
)
from wscan.sasori_provider import build_phase3a_exclude_regexes


def _readonly_policy(**kwargs) -> ControlProxyPolicy:
    defaults = dict(
        allowed_methods=frozenset(SAFE_READ_ONLY_HTTP_METHODS),
        allow_request_body=False,
        entry_url="http://127.0.0.1:3000/",
        target_urls=("http://127.0.0.1:3000/",),
        exclude_urls=("/logout", "http://127.0.0.1:3000/admin/*"),
        allow_https=False,
    )
    defaults.update(kwargs)
    return ControlProxyPolicy(**defaults)


def test_decide_similar_origins_and_path_boundaries():
    """類似オリジン（:3000 vs :30001、前方一致ホスト）とパス境界・ドット正規化を厳密に拒否する。"""
    policy = _readonly_policy(
        entry_url="http://127.0.0.1:3000/app",
        target_urls=("http://127.0.0.1:3000/app",),
        exclude_urls=(),
    )

    assert decide("GET", "http://127.0.0.1:3000/app", {}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/app/items?q=1", {}, policy) == (True, "allowed")

    # 類似ポート・前方一致別ホスト
    assert decide("GET", "http://127.0.0.1:30001/app", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1.evil.test:3000/app", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://localhost:3000/app", {}, policy) == (False, "out_of_scope")

    # パス境界とドットセグメント・連続スラッシュの逸脱
    assert decide("GET", "http://127.0.0.1:3000/application", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/other", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/app/../secret", {}, policy) == (False, "ambiguous_path")
    assert decide("GET", "http://127.0.0.1:3000/app/%2e%2e/secret", {}, policy) == (False, "ambiguous_path")

    # 連続スラッシュは ambiguous_path として遮断し、パス境界を越えさせない
    assert decide("GET", "http://127.0.0.1:3000//application", {}, policy) == (False, "ambiguous_path")
    assert decide("GET", "http://127.0.0.1:3000//other", {}, policy) == (False, "ambiguous_path")

    # localhost の前方一致別ホスト
    localhost_policy = _readonly_policy(
        entry_url="http://localhost:3000/",
        target_urls=("http://localhost:3000/",),
        exclude_urls=(),
    )
    assert decide("GET", "http://localhost:3000/ok", {}, localhost_policy) == (True, "allowed")
    assert decide("GET", "http://localhost.evil:3000/ok", {}, localhost_policy) == (False, "out_of_scope")
    assert decide("GET", "http://localhost2:3000/ok", {}, localhost_policy) == (False, "out_of_scope")


def test_decide_exclude_urls_case_and_encoding_variants():
    """大小文字・パーセントエンコード・二重エンコード・ドット正規化差分の除外 URL をすべて遮断する。"""
    policy = _readonly_policy(
        exclude_urls=("/logout", "http://127.0.0.1:3000/admin/*", "/danger/delete"),
    )

    blocked_urls = {
        "http://127.0.0.1:3000/logout": "excluded_url",
        "http://127.0.0.1:3000/Logout": "excluded_url",
        "http://127.0.0.1:3000/LOGOUT?next=/": "excluded_url",
        "http://127.0.0.1:3000/%6cogout": "excluded_url",
        "http://127.0.0.1:3000/%4cogout": "excluded_url",
        "http://127.0.0.1:3000/%256cogout": "ambiguous_path",
        "http://127.0.0.1:3000/./logout": "ambiguous_path",
        "http://127.0.0.1:3000/ok/../logout": "ambiguous_path",
        "http://127.0.0.1:3000/ok/%2e%2e/logout": "ambiguous_path",
        "http://127.0.0.1:3000/admin/users": "excluded_url",
        "http://127.0.0.1:3000/ADMIN/users": "excluded_url",
        "http://127.0.0.1:3000/%61dmin/users": "excluded_url",
        "http://127.0.0.1:3000/danger%2fdelete": "ambiguous_path",
    }
    for url, reason in blocked_urls.items():
        assert decide("GET", url, {}, policy) == (False, reason), f"expected {reason}: {url}"

    assert decide("GET", "http://127.0.0.1:3000/login", {}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/allowed", {}, policy) == (True, "allowed")


def test_decide_blocks_consecutive_slash_exclude_variants():
    """H-B: ``//logout``・``/%2Flogout``・``//admin/delete`` 等の連続スラッシュで除外 URL をすり抜けさせない。"""
    path_policy = _readonly_policy(
        exclude_urls=("/logout", "http://127.0.0.1:3000/admin/*", "/x", "/a/b"),
    )
    for suffix in (
        "//logout",
        "///logout",
        "/%2Flogout",
        "/%2f%2flogout",
        "//admin/delete",
        "/admin//delete",
        "/%2F%2Fadmin%2Fdelete",
        "//x",
        "//a//b",
    ):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, path_policy) == (False, "ambiguous_path"), f"expected ambiguous: {url}"

    full_policy = _readonly_policy(
        exclude_urls=("http://127.0.0.1:3000/logout",),
    )
    for suffix in ("//logout", "/%2Flogout", "//logout?next=/"):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, full_policy) == (False, "ambiguous_path"), f"expected ambiguous: {url}"


def test_decide_methods_upgrade_body_connect_and_malformed():
    """各メソッド・CONNECT・Upgrade・本文付き・non-absolute・不正リクエストを遮断する。"""
    policy = _readonly_policy()

    # 許可メソッド
    for m in ("GET", "HEAD", "OPTIONS", "get", "head", "options"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (True, "allowed")

    # 状態変更・未許可メソッド
    for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (False, "method_blocked")

    # CONNECT / HTTPS（宛先ポート・スキームに関わらず TLS 復号非対応のトンネルとして遮断）
    assert decide("CONNECT", "127.0.0.1:443", {}, policy) == (False, "connect_blocked")
    assert decide("CONNECT", "127.0.0.1:8443", {}, policy) == (False, "connect_blocked")
    assert decide("CONNECT", "127.0.0.1:80", {}, policy) == (False, "connect_blocked")
    assert decide("GET", "https://127.0.0.1:3000/page", {}, policy) == (False, "https_not_decryptable")

    # Upgrade ヘッダ
    assert decide("GET", "http://127.0.0.1:3000/ws", {"Upgrade": "websocket"}, policy) == (False, "upgrade_blocked")
    assert decide("GET", "http://127.0.0.1:3000/ws", {"Connection": "keep-alive, Upgrade"}, policy) == (
        False,
        "upgrade_blocked",
    )

    # 本文付きリクエスト
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "0"}, policy) == (True, "allowed")
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "12"}, policy) == (
        False,
        "request_body_blocked",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Transfer-Encoding": "chunked"}, policy) == (
        False,
        "request_body_blocked",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "abc"}, policy) == (
        False,
        "malformed_request",
    )
    # 非 ASCII 数字・巨大桁でも例外にせず fail-closed
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "²"}, policy) == (
        False,
        "malformed_request",
    )
    assert decide("GET", "http://127.0.0.1:3000/page", {"Content-Length": "9" * 5000}, policy) == (
        False,
        "malformed_request",
    )

    # absolute-form でない / 不正リクエスト
    assert decide("GET", "/relative/path", {}, policy) == (False, "non_absolute_form")
    assert decide("OPTIONS", "*", {}, policy) == (False, "non_absolute_form")
    assert decide("GET", "http://user:pass@127.0.0.1:3000/page", {}, policy) == (False, "malformed_request")
    assert decide("GET", "http://127.0.0.1:3000/a\\b", {}, policy) == (False, "ambiguous_path")
    assert decide("", "http://127.0.0.1:3000/page", {}, policy) == (False, "malformed_request")

    # scan モードで状態変更許可時
    scan_policy = ControlProxyPolicy(
        allowed_methods=frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}),
        allow_request_body=True,
        entry_url="http://127.0.0.1:3000/",
        target_urls=("http://127.0.0.1:3000/",),
        exclude_urls=("/logout",),
    )
    assert decide("POST", "http://127.0.0.1:3000/api", {"Content-Length": "10"}, scan_policy) == (True, "allowed")
    assert decide("POST", "http://127.0.0.1:3000/logout", {"Content-Length": "10"}, scan_policy) == (
        False,
        "excluded_url",
    )
    assert decide("CONNECT", "127.0.0.1:443", {}, scan_policy) == (False, "connect_blocked")


def test_build_phase3a_exclude_regexes_layer1():
    """第 1 層の excludeRegexes 変換がパス・フル URL・ワイルドカードを JS 正規表現へ変換する。"""
    rxs = build_phase3a_exclude_regexes([
        "/logout",
        "http://127.0.0.1:3000/admin/*",
        "/danger/＊",
        "/logout",  # 重複除去
    ])
    assert len(rxs) == 3
    import re

    assert re.search(rxs[0], "http://127.0.0.1:3000/logout")
    assert not re.search(rxs[0], "http://127.0.0.1:3000/logout2")
    assert re.search(rxs[1], "http://127.0.0.1:3000/admin/delete")
    assert re.search(rxs[2], "http://127.0.0.1:3000/danger/item")


def test_matches_origin_and_path_enforces_segment_boundaries():
    """M-C: パス境界判定を直接検証し、前方一致の別セグメント（/app に対する /application・/other）を拒否する。"""
    scope = "http://127.0.0.1:3000/app"
    assert _matches_origin_and_path("http://127.0.0.1:3000/app", scope) is True
    assert _matches_origin_and_path("http://127.0.0.1:3000/app/items", scope) is True
    assert _matches_origin_and_path("http://127.0.0.1:3000/application", scope) is False
    assert _matches_origin_and_path("http://127.0.0.1:3000/other", scope) is False
    assert _matches_origin_and_path("http://127.0.0.1:30001/app", scope) is False


def test_control_proxy_notes_cap_and_truncation_summary():
    """Low: notes は max_notes 件に抑え、超過分は control_proxy_notes_truncated:N として件数だけ記録する。"""
    policy = _readonly_policy()
    delivered: list[str] = []
    proxy = SasoriControlProxy(policy, max_notes=2, on_note=delivered.append)
    for i in range(5):
        proxy._record_blocked("excluded_url", f"http://127.0.0.1:3000/logout?i={i}")
    notes = proxy.wave_errors()
    blocked_notes = [n for n in notes if n.startswith("control_proxy_blocked:excluded_url:")]
    assert len(blocked_notes) == 2
    assert notes[-1] == "control_proxy_notes_truncated:3"
    # 集計は省略しない／コールバック（エンジン記録用）には全件渡る
    assert proxy.blocked_counts["excluded_url"] == 5
    assert len(delivered) == 5


def test_scan_engine_sasori_method_policy_follows_allow_state_changing_probes(monkeypatch):
    """ScanEngine 経路では allow_state_changing_probes に従い、既定は読み取りのみ・scope_policy 等を結線する。"""
    from wscan.crawler_provider import CrawlerRunResult
    from wscan.engine import ScanEngine

    monkeypatch.delenv("WSCAN_SASORI_DIR", raising=False)
    captured: list[dict] = []

    class _CaptureProvider:
        def __init__(self, **kw):
            captured.append(kw)

        async def run(self, entry_url, **kw):
            return CrawlerRunResult(
                provider="sasori",
                state=CrawlerProviderState.COMPLETED,
                completeness="complete",
                node_count=1,
            )

    import wscan.sasori_provider as sp_mod

    monkeypatch.setattr(sp_mod, "SasoriProvider", _CaptureProvider)

    def _make_engine(*, allow_state_changing: bool) -> ScanEngine:
        eng = ScanEngine.__new__(ScanEngine)
        eng.sasori_crawl = True
        eng.sasori_dir = "/opt/op-sasori"
        eng.sasori_required = False
        eng.controller = None
        eng.target_url = "http://127.0.0.1:8000/"
        eng.target_urls = ["http://127.0.0.1:8000/"]
        eng.access_urls = ["http://127.0.0.1:8000/extra"]
        eng.exclude_urls = ["/logout"]
        eng.login_url = ""
        eng.allowed_external_origins = []
        eng.depth = 2
        eng.headless = True
        eng.allow_state_changing_probes = allow_state_changing
        eng.wave_errors = []
        return eng

    asyncio.run(_make_engine(allow_state_changing=False)._run_sasori_provider_phase2())
    asyncio.run(_make_engine(allow_state_changing=True)._run_sasori_provider_phase2())

    assert len(captured) == 2
    assert set(captured[0]["allowed_methods"]) == set(SAFE_READ_ONLY_HTTP_METHODS)
    assert captured[0]["allow_request_body"] is False
    assert "POST" in captured[1]["allowed_methods"]
    assert captured[1]["allow_request_body"] is True
    for kw in captured:
        assert kw["feature_enabled"] is True
        assert kw["sasori_required"] is False
        assert kw["controller"] is None
        assert kw["sasori_dir"] == "/opt/op-sasori"
        assert kw["scope_policy"].target_urls == ("http://127.0.0.1:8000",)
        assert kw["scope_policy"].access_urls == ("http://127.0.0.1:8000/extra",)
        assert kw["scope_policy"].exclude_urls == ("/logout",)


def test_decide_blocks_dot_segments_for_excluded_urls_fail_closed():
    """F1: 除外 URL へ解釈し得るドットセグメント・matrix パラメータ付きパスを fail-closed に遮断する。"""
    for exclude_urls in (("/admin/delete",), ("http://127.0.0.1:3000/admin/delete",)):
        policy = _readonly_policy(exclude_urls=exclude_urls)
        for suffix in (
            "/admin//../delete",
            "/admin/%2F../delete",
            "/admin/x/..;/delete",
            "/admin//%2e%2e/delete",
        ):
            url = f"http://127.0.0.1:3000{suffix}"
            assert decide("GET", url, {}, policy) == (False, "ambiguous_path"), (
                f"expected ambiguous_path for {exclude_urls}: {url}"
            )

        # matrix パラメータを含む形も ambiguous_path として遮断する。
        assert decide("GET", "http://127.0.0.1:3000/admin;x/delete", {}, policy) == (
            False,
            "ambiguous_path",
        )
        assert decide("GET", "http://127.0.0.1:3000/allowed", {}, policy) == (True, "allowed")


def test_decide_blocks_ambiguous_paths_and_allows_legitimate_gets():
    """R1/R2: エンコード区切り・matrix・ドット・空セグメントの生パスを遮断し、正当な GET は許可する。"""
    policy = _readonly_policy(exclude_urls=("/admin/delete",))

    blocked_suffixes = (
        # report26 R1: デコードで現れる ? / # / ; や二重エンコードが .. を隠す形
        "/admin/x%3F%2F%2F..%2F..%2Fdelete",
        "/admin/x%23%2F%2F..%2F..%2Fdelete",
        "/admin/x%253F%252F%252F..%252F..%252Fdelete",
        "/admin/x%3F%2F..;%2Fdelete",
        # report26 R2: セミコロン・空セグメント・ドットセグメント
        "/admin/;x/delete",
        "/admin/.;/delete",
        "/;x/admin/delete",
        "/admin//;/delete",
        # これまで遮断してきた形
        "//logout",
        "/%2Flogout",
        "/admin//../delete",
        "/admin/%2F../delete",
        "/admin/x/..;/delete",
        "/admin;x/delete",
        # 大小文字混在・制御文字・バックスラッシュ
        "/admin/x%3f%2f%2f..%2f..%2fdelete",
        "/admin/a\\b",
        "/admin/a\x01b",
    )
    for suffix in blocked_suffixes:
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (False, "ambiguous_path"), (
            f"expected ambiguous_path: {url!r}"
        )

    allowed_suffixes = (
        "/",
        "/allowed-page",
        "/a/b.c/d",
        "/search?q=a/../b",
        "/x%20y",
        "/search?q=a%2Fb;c",
    )
    for suffix in allowed_suffixes:
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (True, "allowed"), (
            f"legitimate GET blocked: {url}"
        )


def test_is_url_excluded_invariant_and_reported_bypasses_are_blocked():
    """H1/L1/L2: is_url_excluded が True なら拒否し、report23〜27 のすり抜け形も許可しない。"""
    from wscan.engine import is_url_excluded

    encoded_cases = (
        (("/my%20account/delete",), "http://127.0.0.1:3000/my%20account/delete"),
        (("/%E5%89%8A%E9%99%A4",), "http://127.0.0.1:3000/%E5%89%8A%E9%99%A4"),
        (
            ("http://127.0.0.1:3000/%E5%89%8A%E9%99%A4",),
            "http://127.0.0.1:3000/%E5%89%8A%E9%99%A4",
        ),
        (("/users/%40me/delete",), "http://127.0.0.1:3000/users/%40me/delete"),
        (("/items/a%2Bb/delete",), "http://127.0.0.1:3000/items/a%2Bb/delete"),
        (("*/%E5%89%8A%E9%99%A4",), "http://127.0.0.1:3000/post/1/%E5%89%8A%E9%99%A4"),
        (("*/%5Bid%5D",), "http://127.0.0.1:3000/_next/%5Bid%5D"),
        # 不完全な UTF-8 の前方一致は、生の URL の照合だけが捕まえる
        (("/%E3%81",), "http://127.0.0.1:3000/%E3%81%82"),
        (
            ("http://127.0.0.1:3000/i?action=logout",),
            "http://127.0.0.1:3000/i?action=logout",
        ),
        (
            ("http://127.0.0.1:3000/i?action=%6cogout",),
            "http://127.0.0.1:3000/i?action=%6cogout",
        ),
    )
    for patterns, url in encoded_cases:
        assert is_url_excluded(url, patterns) is True, (
            f"is_url_excluded precondition failed: {patterns} {url}"
        )
        policy = _readonly_policy(exclude_urls=patterns)
        assert decide("GET", url, {}, policy)[0] is False, (
            f"is_url_excluded invariant violated: {patterns} {url}"
        )

    # パターンは元の形とデコードした形の両方で照合する（エンコード指定に実体値が届く形）。
    decoded_pattern_cases = (
        (("/users/%40me/delete",), "http://127.0.0.1:3000/users/@me/delete"),
        (("/items/a%2Bb/delete",), "http://127.0.0.1:3000/items/a+b/delete"),
        (("/%E5%89%8A%E9%99%A4",), "http://127.0.0.1:3000/削除"),
        (
            ("http://127.0.0.1:3000/i?action=%6cogout",),
            "http://127.0.0.1:3000/i?action=logout",
        ),
    )
    for patterns, url in decoded_pattern_cases:
        policy = _readonly_policy(exclude_urls=patterns)
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), (
            f"decoded pattern did not match: {patterns} {url}"
        )

    policy = _readonly_policy(
        exclude_urls=(
            "/admin/delete",
            "/logout",
            "/excluded",
            "/x",
            "/a/b",
            "/my%20account/delete",
            "/%E5%89%8A%E9%99%A4",
            "http://127.0.0.1:3000/%E5%89%8A%E9%99%A4",
            "/%E3%83%AD%E3%82%B0%E3%82%A2%E3%82%A6%E3%83%88",
            "/users/%40me/delete",
            "/items/a%2Bb/delete",
            "*/%E5%89%8A%E9%99%A4",
            "http://127.0.0.1:3000/i?action=logout",
        ),
    )
    bypass_suffixes = (
        # report23 H-B: 連続スラッシュ
        "//logout",
        "/%2Flogout",
        "//admin/delete",
        "//x",
        "/%2Fx",
        "//a//b",
        # report25 F1: ドットセグメント・matrix パラメータ
        "/admin//../delete",
        "/admin///../../delete",
        "//admin//../delete",
        "/admin/%2F../delete",
        "/admin/%252F../delete",
        "/admin/y//..%2f..%2fdelete",
        "/admin//%2e%2e/delete",
        "/admin/x/..;/delete",
        "/admin;x/delete",
        # report26 R1/R2: ?/# で .. を隠す形・matrix 除去後の正規化漏れ
        "/admin/x%2F%2F..%2F..%2Fdelete",
        "/admin/x%3F%2F%2F..%2F..%2Fdelete",
        "/admin/x%23%2F%2F..%2F..%2Fdelete",
        "/admin/x%253F%252F%252F..%252F..%252Fdelete",
        "/admin/x%3F%2F..;%2Fdelete",
        "/admin/;x/delete",
        "/admin/.;/delete",
        "/;x/admin/delete",
        "/admin//;/delete",
        # report27 H1: エンコードを含むパス・クエリの除外指定
        "/my%20account/delete",
        "/%E5%89%8A%E9%99%A4",
        "/%E3%83%AD%E3%82%B0%E3%82%A2%E3%82%A6%E3%83%88",
        "/users/%40me/delete",
        "/items/a%2Bb/delete",
        "/post/1/%E5%89%8A%E9%99%A4",
        "/i?action=%6cogout",
        "/i?%61ction=logout",
        "/i?action=log%6Fut",
        "/i?action%3Dlogout",
        # report27 L1/L2: 二重エンコードの %XX とエンコードされた制御文字
        "/admin%%32%66delete",
        "/a/%%32e%%32e/admin/delete",
        "/ap%09p/x",
    )
    for suffix in bypass_suffixes:
        url = f"http://127.0.0.1:3000{suffix}"
        allowed, reason = decide("GET", url, {}, policy)
        assert not allowed, f"reported bypass allowed ({reason}): {suffix}"


def test_decide_blocks_encoded_query_exclusion_variants():
    """H1: 完全 URL クエリの除外指定はクエリの1文字エンコード差でも漏れない。"""
    policy = _readonly_policy(
        exclude_urls=("http://127.0.0.1:3000/i?action=logout",),
    )
    for suffix in (
        "/i?action=%6cogout",
        "/i?%61ction=logout",
        "/i?action=log%6Fut",
        "/i?action%3Dlogout",
    ):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), (
            f"expected excluded_url: {url}"
        )
    assert decide("GET", "http://127.0.0.1:3000/i?action=login", {}, policy) == (True, "allowed")


def test_decide_blocks_double_encoded_separators_after_one_decode():
    """L1: %%32... の二重エンコードを1段デコードした残り %2f/%2e を ambiguous_path にする。"""
    policy = _readonly_policy(exclude_urls=("/admin/delete",))
    for suffix in ("/admin%%32%66delete", "/a/%%32e%%32e/admin/delete"):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (False, "ambiguous_path"), (
            f"expected ambiguous_path: {url}"
        )


def test_decide_blocks_encoded_semicolon_and_backslash_separators():
    """R1/R2 回帰: %3b と %5c のどちらか一方を検査から外す変異を各1行で検出する。"""
    policy = _readonly_policy(exclude_urls=("/admin/delete",))
    assert decide("GET", "http://127.0.0.1:3000/admin/x%3bdelete", {}, policy) == (False, "ambiguous_path")
    assert decide("GET", "http://127.0.0.1:3000/admin/x%5cdelete", {}, policy) == (False, "ambiguous_path")


def test_decide_blocks_encoded_control_char_in_path_under_scope():
    """L2: デコードで制御文字が現れるパスは scope /app/ でも ambiguous_path にする。"""
    policy = _readonly_policy(
        entry_url="http://127.0.0.1:3000/app/",
        target_urls=("http://127.0.0.1:3000/app/",),
        exclude_urls=(),
    )
    assert decide("GET", "http://127.0.0.1:3000/ap%09p/x", {}, policy) == (False, "ambiguous_path")


def test_decide_allows_descendants_of_encoded_scope_paths():
    """L3: エンコードされた scope パスをデコードして配下を許可し、範囲外は許可しない。"""
    for target, request_url in (
        ("http://127.0.0.1:3000/%E6%97%A5/", "http://127.0.0.1:3000/%E6%97%A5/page"),
        ("http://127.0.0.1:3000/my%20app/", "http://127.0.0.1:3000/my%20app/page"),
    ):
        policy = _readonly_policy(
            entry_url=target,
            target_urls=(target,),
            exclude_urls=(),
        )
        assert decide("GET", request_url, {}, policy) == (True, "allowed"), (
            f"encoded scope descendant blocked: {target} {request_url}"
        )
        assert decide("GET", "http://127.0.0.1:3000/other", {}, policy) == (
            False,
            "out_of_scope",
        )


def test_decide_encoded_scope_with_encoded_separator_stays_out_of_scope():
    """N1: デコードで区切りが増える scope を広げず、別パスは out_of_scope にする。"""
    for target, request_url in (
        ("http://127.0.0.1:3000/C%23/", "http://127.0.0.1:3000/C/secret"),
        ("http://127.0.0.1:3000/app/C%23/", "http://127.0.0.1:3000/app/C/secret"),
        ("http://127.0.0.1:3000/q%3Fa/", "http://127.0.0.1:3000/q/secret"),
        ("http://127.0.0.1:3000/a%2Fb/", "http://127.0.0.1:3000/a/b/x"),
    ):
        policy = _readonly_policy(
            entry_url=target,
            target_urls=(target,),
            exclude_urls=(),
        )
        assert decide("GET", request_url, {}, policy) == (False, "out_of_scope"), (
            f"encoded separator scope widened: {target} {request_url}"
        )


def test_decide_matches_form_encoded_query_equivalents_in_exclusions():
    """N2: 除外クエリの + と %20 の言い換えを双方向で照合して遮断する。"""
    for pattern, suffix in (
        ("http://127.0.0.1:3000/i?action=delete+all", "/i?action=delete%20all"),
        ("http://127.0.0.1:3000/i?action=delete%20all", "/i?action=delete+all"),
    ):
        policy = _readonly_policy(exclude_urls=(pattern,))
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), (
            f"form-encoded query equivalent allowed: {pattern} {url}"
        )


def test_decide_blocks_wildcard_exclusion_with_encoded_brackets_and_variants():
    """N3: %5B を含むワイルドカード除外は [ を文字として扱い、言い換えも遮断する。"""
    policy = _readonly_policy(exclude_urls=("*/_next/%5Bid%5D",))
    for suffix in (
        "/_next/%5Bid%5D",
        "/%5fnext/%5Bid%5D",
        "/_next/%5b%69d%5d",
    ):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), (
            f"expected excluded_url: {url}"
        )


def test_handle_client_forwards_double_gzip_raw_without_decompression():
    """F2: 二重 gzip 応答を展開せず素通しし、Content-Encoding を保持・上限は回線バイト数で判定する。"""
    plain = b"A" * 4096
    double_gzip = gzip.compress(gzip.compress(plain))
    assert len(double_gzip) < len(plain)

    calls: dict[str, object] = {}

    class _Headers:
        def multi_items(self):
            return [
                ("Content-Encoding", "gzip"),
                ("Content-Length", str(len(double_gzip))),
                ("X-Upstream", "kept"),
            ]

    class _StreamResponse:
        status_code = 200
        reason_phrase = "OK"
        headers = _Headers()

        async def aiter_raw(self):
            calls["aiter_raw"] = True
            midpoint = len(double_gzip) // 2
            yield double_gzip[:midpoint]
            yield double_gzip[midpoint:]

        async def aiter_bytes(self):
            calls["aiter_bytes"] = True
            raise AssertionError("proxy must not decompress upstream bodies")

    class _FakeClient:
        def stream(self, **kwargs):
            calls["forward_headers"] = list(kwargs.get("headers") or [])

            @contextlib.asynccontextmanager
            async def _cm():
                yield _StreamResponse()

            return _cm()

    class _Transport:
        def abort(self):
            pass

    class _Writer:
        def __init__(self):
            self.data = bytearray()
            self.transport = _Transport()

        def write(self, data):
            self.data.extend(data)

        async def drain(self):
            pass

        def close(self):
            pass

        async def wait_closed(self):
            pass

    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        proxy._http_client = _FakeClient()
        reader = asyncio.StreamReader()
        reader.feed_data(
            b"GET http://127.0.0.1:3000/data HTTP/1.1\r\n"
            b"Host: 127.0.0.1:3000\r\n"
            b"Accept-Encoding: gzip\r\n\r\n"
        )
        reader.feed_eof()
        writer = _Writer()
        await proxy._handle_client(reader, writer)
        return bytes(writer.data), proxy

    response, proxy = asyncio.run(_run())
    head, sep, body = response.partition(b"\r\n\r\n")
    assert sep
    assert body == double_gzip
    assert gzip.decompress(gzip.decompress(body)) == plain
    head_lower = head.lower()
    assert b"content-encoding: gzip" in head_lower
    assert f"content-length: {len(double_gzip)}".encode("ascii") in head_lower
    assert calls.get("aiter_raw") is True
    assert "aiter_bytes" not in calls
    forwarded = {k.lower(): v for k, v in calls["forward_headers"]}
    assert forwarded["accept-encoding"] == "identity"
    assert proxy.allowed_count == 1

    # 上限は展開後ではなく回線上の圧縮バイト数へかかり、超過時は展開前に拒否する。
    async def _over_limit():
        proxy2 = SasoriControlProxy(_readonly_policy(), max_response_bytes=len(double_gzip) - 1)
        with pytest.raises(proxy_mod._ResponseTooLargeError):
            await proxy2._forward_upstream(
                _FakeClient(),
                "GET",
                "http://127.0.0.1:3000/data",
                [],
                b"",
            )

    asyncio.run(_over_limit())


def test_make_no_cookie_jar_never_stores_or_sends_cookies():
    """L3: Set-Cookie を保存せず Cookie ヘッダも再送しない（既定 jar に戻す変異を検出）。"""
    jar = _make_no_cookie_jar()

    class _Response:
        def __init__(self, set_cookie: str):
            self._headers = Message()
            self._headers.add_header("Set-Cookie", set_cookie)

        def info(self):
            return self._headers

    source = urllib.request.Request("http://127.0.0.1:3000/set")
    jar.extract_cookies(
        _Response("session=SECRET; Path=/; Domain=127.0.0.1"),
        source,
    )
    assert list(jar) == []

    destination = urllib.request.Request("http://127.0.0.1:3000/next")
    jar.add_cookie_header(destination)
    assert destination.get_header("Cookie") is None


def test_start_wires_http_client_to_reject_all_domains_cookies(monkeypatch):
    """R3: start() の実 httpx client が全ドメインの Cookie を拒否する jar を結線する（server-free）。"""
    class _FakeServer:
        def __init__(self):
            class _Socket:
                def getsockname(self):
                    return ("127.0.0.1", 34567)

            self.sockets = [_Socket()]
            self.closed = False
            setattr(self, "serve_" + "forever", self._wait)

        def is_serving(self):
            return not self.closed

        def close(self):
            self.closed = True

        async def wait_closed(self):
            pass

        async def _wait(self):
            await asyncio.Event().wait()

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    async def _fake_listen(*args, **kwargs):
        return _FakeServer()

    # 実ソケットを開かず start() 内のサーバー生成だけを差し替える。
    monkeypatch.setattr(proxy_mod.asyncio, "start" + "_server", _fake_listen)

    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        await proxy.start()
        try:
            client = proxy._http_client
            assert client is not None
            jar = client.cookies.jar
            policy = jar._policy
            assert policy.allowed_domains() == ()
            assert policy.blocked_domains() == ()
            for domain in ("127.0.0.1", "localhost", "example.test"):
                cookie = http.cookiejar.Cookie(
                    version=0,
                    name="sid",
                    value="secret",
                    port=None,
                    port_specified=False,
                    domain=domain,
                    domain_specified=False,
                    domain_initial_dot=False,
                    path="/",
                    path_specified=True,
                    secure=False,
                    expires=None,
                    discard=True,
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
                request = urllib.request.Request(f"http://{domain}:3000/")
                assert policy.set_ok(cookie, request) is False
            assert list(jar) == []
        finally:
            await proxy.stop()

    asyncio.run(_run())


def test_handle_client_registers_handler_in_handlers_during_execution():
    """R3: _handle_client 実行中はハンドラが _handlers に登録され、終了後に外れる。"""
    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        entered = asyncio.Event()
        release = asyncio.Event()

        class _BlockingReader:
            async def readline(self):
                entered.set()
                await release.wait()
                return b""

        class _Writer:
            def write(self, data):
                pass

            async def drain(self):
                pass

            def close(self):
                pass

            async def wait_closed(self):
                pass

        task = asyncio.create_task(proxy._handle_client(_BlockingReader(), _Writer()))
        await asyncio.wait_for(entered.wait(), timeout=1.0)
        try:
            assert task in proxy._handlers
            assert not task.done()
        finally:
            release.set()
            await asyncio.wait_for(task, timeout=1.0)
        await asyncio.sleep(0)
        assert task not in proxy._handlers

    asyncio.run(_run())


def test_handle_client_aborts_transport_when_writer_close_stalls(monkeypatch):
    """L1: 応答を読まないクライアントで writer.wait_closed() が終わらなくても abort して戻る。"""
    monkeypatch.setattr(proxy_mod, "_WRITER_CLOSE_TIMEOUT_SECONDS", 0.05)

    class _Transport:
        def __init__(self):
            self.aborted = False

        def abort(self):
            self.aborted = True

    class _StuckWriter:
        def __init__(self):
            self.transport = _Transport()
            self.closed = False

        def write(self, data):
            pass

        async def drain(self):
            pass

        def close(self):
            self.closed = True

        async def wait_closed(self):
            await asyncio.Future()

    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        reader = asyncio.StreamReader()
        reader.feed_eof()
        writer = _StuckWriter()
        await asyncio.wait_for(proxy._handle_client(reader, writer), timeout=2.0)
        return writer

    writer = asyncio.run(_run())
    assert writer.closed is True
    assert writer.transport.aborted is True


def test_stop_propagates_own_cancellation_after_cleanup():
    """L2: stop() 自身のキャンセルを握りつぶさず、片付けを実行してから再送出する。"""
    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        release = asyncio.Event()
        serve_cancelled = asyncio.Event()

        async def _serve():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                serve_cancelled.set()
                await release.wait()

        events: list[str] = []

        class _Client:
            async def aclose(self):
                events.append("client_closed")

        class _Server:
            def close(self):
                events.append("server_close")

            async def wait_closed(self):
                events.append("server_wait_closed")

        proxy._serve_task = asyncio.create_task(_serve())
        proxy._http_client = _Client()
        proxy._server = _Server()
        await asyncio.sleep(0)

        stop_task = asyncio.create_task(proxy.stop())
        try:
            await asyncio.wait_for(serve_cancelled.wait(), timeout=1.0)
            await asyncio.sleep(0)
            assert not stop_task.done()
            stop_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await stop_task
            assert "client_closed" in events
            assert "server_wait_closed" in events
            assert proxy.port == 0
        finally:
            release.set()
            await asyncio.gather(proxy._serve_task or asyncio.sleep(0), return_exceptions=True)
            if not stop_task.done():
                stop_task.cancel()
                await asyncio.gather(stop_task, return_exceptions=True)

    asyncio.run(_run())


def test_stop_cancels_running_streaming_handler_before_wait_closed():
    """L3: SSE 等の実行中ハンドラを stop() が直接キャンセルし、wait_closed より先に終了させる。"""
    async def _run():
        proxy = SasoriControlProxy(_readonly_policy())
        cancelled = asyncio.Event()
        wait_closed_saw_handler_done: list[bool] = []

        async def _streaming_handler():
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise

        handler = asyncio.create_task(_streaming_handler())
        proxy._handlers.add(handler)
        handler.add_done_callback(proxy._handlers.discard)

        class _Server:
            def close(self):
                pass

            async def wait_closed(self):
                wait_closed_saw_handler_done.append(handler.done())

        proxy._server = _Server()
        await asyncio.sleep(0)
        assert not handler.done()

        await asyncio.wait_for(proxy.stop(), timeout=1.0)
        assert cancelled.is_set()
        assert handler.cancelled()
        assert wait_closed_saw_handler_done == [True]

    asyncio.run(_run())
