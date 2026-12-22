"""Sasori 制御プロキシの decide 純粋判定と engine 結線の必須 CI テスト。

実サーバー・サブプロセスを使う結合テストは除外側の
``tests/test_sasori_control_proxy_integration.py`` に置く（必須 allowlist では server/app と分類されるため）。
"""
from __future__ import annotations

import asyncio

from wscan.crawler_provider import CrawlerProviderState
from wscan.permission_boundary import SAFE_READ_ONLY_HTTP_METHODS
from wscan.sasori_control_proxy import (
    ControlProxyPolicy,
    SasoriControlProxy,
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

    # パス境界とドットセグメント逸脱
    assert decide("GET", "http://127.0.0.1:3000/application", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/other", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/app/../secret", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000/app/%2e%2e/secret", {}, policy) == (False, "out_of_scope")

    # 連続スラッシュでもパス境界を越えない
    assert decide("GET", "http://127.0.0.1:3000//application", {}, policy) == (False, "out_of_scope")
    assert decide("GET", "http://127.0.0.1:3000//other", {}, policy) == (False, "out_of_scope")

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

    blocked_urls = [
        "http://127.0.0.1:3000/logout",
        "http://127.0.0.1:3000/Logout",
        "http://127.0.0.1:3000/LOGOUT?next=/",
        "http://127.0.0.1:3000/%6cogout",
        "http://127.0.0.1:3000/%4cogout",
        "http://127.0.0.1:3000/%256cogout",
        "http://127.0.0.1:3000/./logout",
        "http://127.0.0.1:3000/ok/../logout",
        "http://127.0.0.1:3000/ok/%2e%2e/logout",
        "http://127.0.0.1:3000/admin/users",
        "http://127.0.0.1:3000/ADMIN/users",
        "http://127.0.0.1:3000/%61dmin/users",
        "http://127.0.0.1:3000/danger%2fdelete",
    ]
    for url in blocked_urls:
        assert decide("GET", url, {}, policy) == (False, "excluded_url"), f"expected excluded: {url}"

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
        assert decide("GET", url, {}, path_policy) == (False, "excluded_url"), f"expected excluded: {url}"

    full_policy = _readonly_policy(
        exclude_urls=("http://127.0.0.1:3000/logout",),
    )
    for suffix in ("//logout", "/%2Flogout", "//logout?next=/"):
        url = f"http://127.0.0.1:3000{suffix}"
        assert decide("GET", url, {}, full_policy) == (False, "excluded_url"), f"expected excluded: {url}"


def test_decide_methods_upgrade_body_connect_and_malformed():
    """各メソッド・CONNECT・Upgrade・本文付き・non-absolute・不正リクエストを遮断する。"""
    policy = _readonly_policy()

    # 許可メソッド
    for m in ("GET", "HEAD", "OPTIONS", "get", "head", "options"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (True, "allowed")

    # 状態変更・未許可メソッド
    for m in ("POST", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND"):
        assert decide(m, "http://127.0.0.1:3000/page", {}, policy) == (False, "method_blocked")

    # CONNECT / HTTPS（:443 は HTTPS 復号不可、その他ポートはトンネル遮断）
    assert decide("CONNECT", "127.0.0.1:443", {}, policy) == (False, "https_not_decryptable")
    assert decide("CONNECT", "127.0.0.1:8443", {}, policy) == (False, "connect_tunnel_blocked")
    assert decide("CONNECT", "127.0.0.1:80", {}, policy) == (False, "connect_tunnel_blocked")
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
    assert decide("GET", "http://127.0.0.1:3000/a\\b", {}, policy) == (False, "malformed_request")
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
    assert decide("CONNECT", "127.0.0.1:443", {}, scan_policy) == (False, "https_not_decryptable")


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
