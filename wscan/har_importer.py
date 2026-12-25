"""
HAR File Importer
=================
HTTP Archive (HAR) ファイルを読み込み、スキャンのシードデータを生成する。

ブラウザの DevTools「ネットワーク → HAR としてエクスポート」や
Burp Suite の「Save items」機能で取得した HAR を利用し、
発見済みエンドポイント・Cookie・Authorization ヘッダを
スキャンに引き渡す。

使い方:
    from wscan.har_importer import HarImporter
    seed = HarImporter().load("captured.har")
    # seed.urls      — 発見されたエンドポイント URL リスト
    # seed.cookies   — Playwright 形式の Cookie リスト
    # seed.headers   — Authorization などの共通ヘッダ
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import urlparse, urlencode


@dataclass
class HarSeedData:
    """HAR から抽出したスキャンシードデータ。"""
    urls: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)   # Playwright 形式
    headers: dict[str, str] = field(default_factory=dict)  # Authorization など
    cookie_sources: list[tuple[str, dict]] = field(default_factory=list)
    scoped_headers: list[tuple[str, str, str]] = field(default_factory=list)

    def __repr__(self) -> str:
        return (
            f"HarSeedData(urls={len(self.urls)}, "
            f"cookies={len(self.cookies)}, "
            f"headers={list(self.headers.keys())})"
        )


@dataclass
class FilteredHarSeed:
    """対象範囲で絞り込んだ HAR シードと除外件数（秘密値は含めない）。"""
    urls: list[str] = field(default_factory=list)
    cookies: list[dict] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    dropped_urls: int = 0
    dropped_cookies: int = 0
    dropped_headers: int = 0
    skipped_existing_headers: int = 0
    had_input_cookies: bool = False
    had_input_headers: bool = False


def seed_origin_set(urls: Iterable[str]) -> set[tuple[str, str, int | None]]:
    """URL 群から有効な ``(scheme, IDNA ホスト, 実効ポート)`` 集合を作る（純粋）。"""
    from . import url_scope

    origins: set[tuple[str, str, int | None]] = set()
    for u in urls:
        orig = url_scope.origin_tuple(str(u or ""))
        if orig[0] and orig[1]:
            origins.add(orig)
    return origins


def seed_source_origin_in(
    source_url: str,
    allowed_origins: set[tuple[str, str, int | None]],
) -> bool:
    """取り出し元 URL の origin が許可 origin 集合に含まれるか（純粋）。

    大小文字・IDN・既定ポートは ``url_scope.origin_tuple`` で吸収し、http/https は別扱い。
    """
    from . import url_scope

    if not source_url or not allowed_origins:
        return False
    orig = url_scope.origin_tuple(source_url)
    return bool(orig[0] and orig[1] and orig in allowed_origins)


def _cookie_domain_in_scope(cookie: dict, allowed_hosts: Iterable[str]) -> bool:
    """Cookie の domain が許可ホスト群に一致するか（純粋）。"""
    from . import url_scope

    raw_dom = str(cookie.get("domain", "") or "").strip()
    if not raw_dom:
        return False
    is_domain_cookie = raw_dom.startswith(".")
    dom_host = url_scope.idna_host(raw_dom.lstrip("."))
    if not dom_host:
        return False
    return any(
        url_scope.host_matches(ah, dom_host, allow_subdomain=is_domain_cookie)
        for ah in allowed_hosts
        if ah
    )


def filter_har_seed_for_scope(
    seed: HarSeedData,
    *,
    is_url_allowed: Callable[[str], bool],
    attack_origins: set[tuple[str, str, int | None]],
    access_origins: set[tuple[str, str, int | None]],
    allowed_hosts: Iterable[str],
    has_existing_header: Callable[[str], bool] = lambda _name: False,
) -> FilteredHarSeed:
    """HAR シードを対象範囲内だけに絞る（純粋）。値はログ用結果に含めない。

    - URL: ``is_url_allowed``（対象範囲＋除外 URL）。
    - Cookie: 出どころの origin が ``access_origins``（攻撃対象または訪問先）に一致し、
      かつ Cookie の domain が ``allowed_hosts`` に一致するものだけ。除外 URL は見ない。
    - 認証ヘッダ: 出どころの origin が ``attack_origins``（攻撃対象のみ）に一致するものだけ。
      訪問だけのホストや出どころ不明の値は採らずに除外件数へ数える。
    """
    hosts = [h for h in allowed_hosts if h]
    out = FilteredHarSeed()

    for url in seed.urls:
        if is_url_allowed(url):
            out.urls.append(url)
        else:
            out.dropped_urls += 1

    if seed.cookie_sources:
        out.had_input_cookies = True
        in_scope_cookies: list[dict] = []
        for source_url, cookie in seed.cookie_sources:
            if not seed_source_origin_in(source_url, access_origins):
                out.dropped_cookies += 1
                continue
            if not isinstance(cookie, dict) or not _cookie_domain_in_scope(cookie, hosts):
                out.dropped_cookies += 1
                continue
            in_scope_cookies.append(cookie)
        out.cookies = HarImporter._dedup_cookies(in_scope_cookies)
    elif seed.cookies:
        # 出どころ不明の Cookie は採らずに除外件数へ数える。
        out.had_input_cookies = True
        out.dropped_cookies += len(seed.cookies)

    skip_names = {"cookie", "content-length", "host"}
    if seed.scoped_headers:
        for source_url, name, value in seed.scoped_headers:
            if not name or name.lower() in skip_names:
                continue
            out.had_input_headers = True
            if not seed_source_origin_in(source_url, attack_origins):
                out.dropped_headers += 1
                continue
            if has_existing_header(name):
                out.skipped_existing_headers += 1
                continue
            out.headers[name] = value
    elif seed.headers:
        # 出どころ不明のヘッダは採らずに除外件数へ数える。
        unknown = [k for k in seed.headers if k and k.lower() not in skip_names]
        if unknown:
            out.had_input_headers = True
            out.dropped_headers += len(unknown)

    return out


class HarImporter:
    """HAR ファイルを解析してスキャンシードデータを生成する。"""

    # 静的アセットは URL として収集しない
    _SKIP_EXTENSIONS = {
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
        ".woff", ".woff2", ".ttf", ".eot",
        ".css", ".map",
        ".mp4", ".webm", ".ogg",
    }

    # これらの Content-Type は動的コンテンツとみなす
    _DYNAMIC_CONTENT_TYPES = {
        "text/html", "application/json", "application/xml",
        "text/xml", "text/plain",
        "application/x-www-form-urlencoded", "multipart/form-data",
    }

    def load(self, har_path: str) -> HarSeedData:
        """
        HAR ファイルを読み込んで HarSeedData を返す。

        Parameters
        ----------
        har_path : HAR ファイルのパス

        Returns
        -------
        HarSeedData
        """
        p = Path(har_path)
        if not p.exists():
            raise FileNotFoundError(f"HAR ファイルが見つかりません: {har_path}")

        # HAR は cp932/Shift-JIS で保存されたり gzip 圧縮で渡されることがあるため、
        # 生の UTF-8 読み込みではなく耐性のあるデコーダを使う（byte 0x8b 対策）。
        from .textio import read_text_resilient

        try:
            har = json.loads(read_text_resilient(p))
        except json.JSONDecodeError as exc:
            raise ValueError(f"HAR ファイルの JSON 解析に失敗しました: {exc}") from exc

        entries: list[dict] = har.get("log", {}).get("entries", [])
        if not entries:
            return HarSeedData()

        urls: list[str] = []
        all_cookies: list[dict] = []
        cookie_sources: list[tuple[str, dict]] = []
        common_headers: dict[str, str] = {}
        scoped_headers: list[tuple[str, str, str]] = []
        seen_urls: set[str] = set()

        for entry in entries:
            req = entry.get("request", {})
            resp = entry.get("response", {})

            url = req.get("url", "")
            method = req.get("method", "GET").upper()

            # スキップ判定
            if not url or not url.startswith(("http://", "https://")):
                continue
            if self._should_skip(url, resp):
                continue

            # URL 正規化 (POST の場合もクエリパラメータを含めたベース URL を保持)
            normalized = self._normalize_url(url)
            if normalized not in seen_urls:
                seen_urls.add(normalized)
                urls.append(url)

            # Cookie 収集 (Set-Cookie ヘッダから)
            for hdr in resp.get("headers", []):
                if hdr.get("name", "").lower() == "set-cookie":
                    cookie = self._parse_set_cookie(hdr.get("value", ""), url)
                    if cookie:
                        all_cookies.append(cookie)
                        cookie_sources.append((url, cookie))

            # Cookie ヘッダから既存セッション Cookie を収集
            for hdr in req.get("headers", []):
                name = hdr.get("name", "").lower()
                value = hdr.get("value", "")
                if name == "cookie":
                    for cookie in self._parse_cookie_header(value, url):
                        all_cookies.append(cookie)
                        cookie_sources.append((url, cookie))
                # Authorization / API キーなどの共通ヘッダを抽出
                elif name in ("authorization", "x-api-key", "x-auth-token",
                               "x-access-token", "bearer"):
                    orig_name = hdr.get("name", name)
                    common_headers[orig_name] = value
                    scoped_headers.append((url, orig_name, value))

        # Cookie の重複除去 (name + domain で一意化、後勝ち)
        deduped_cookies = self._dedup_cookies(all_cookies)

        return HarSeedData(
            urls=urls,
            cookies=deduped_cookies,
            headers=common_headers,
            cookie_sources=cookie_sources,
            scoped_headers=scoped_headers,
        )

    # ──────────────────────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────────────────────

    def _should_skip(self, url: str, response: dict) -> bool:
        """静的アセットや無関係なリクエストをスキップするか判定する。"""
        # 拡張子チェック
        parsed = urlparse(url)
        path = parsed.path.lower()
        _, ext = path.rsplit(".", 1) if "." in path.split("/")[-1] else (path, "")
        if f".{ext}" in self._SKIP_EXTENSIONS:
            return True

        # ステータスコードチェック (リダイレクトや 4xx/5xx を除外しない — 脆弱なレスポンスの可能性)
        status = response.get("status", 200)
        if status in (301, 302, 303, 307, 308):
            return False  # リダイレクトも収集する

        return False

    @staticmethod
    def _normalize_url(url: str) -> str:
        """URL を正規化してクエリパラメータ名のみ保持した形式にする。"""
        try:
            p = urlparse(url)
            # クエリパラメータの値を除いてキーのみ正規化 (同一パターンの URL 重複防止)
            if p.query:
                params = [kv.split("=")[0] for kv in p.query.split("&") if kv]
                normalized_query = "&".join(sorted(params))
                return f"{p.scheme}://{p.netloc}{p.path}?{normalized_query}"
            return f"{p.scheme}://{p.netloc}{p.path}"
        except Exception:
            return url

    @staticmethod
    def _parse_set_cookie(header_value: str, request_url: str) -> dict | None:
        """Set-Cookie ヘッダ値を Playwright 形式の Cookie dict に変換する。"""
        if not header_value:
            return None
        parts = [p.strip() for p in header_value.split(";")]
        if not parts:
            return None
        name_value = parts[0]
        if "=" not in name_value:
            return None
        name, _, value = name_value.partition("=")

        parsed_url = urlparse(request_url)
        domain = parsed_url.hostname or ""
        path = "/"
        secure = False
        http_only = False
        same_site = "Lax"
        expires = -1

        for part in parts[1:]:
            lower = part.lower()
            if lower.startswith("domain="):
                domain = part[7:].lstrip(".")
            elif lower.startswith("path="):
                path = part[5:]
            elif lower == "secure":
                secure = True
            elif lower == "httponly":
                http_only = True
            elif lower.startswith("samesite="):
                same_site = part[9:].capitalize()
            elif lower.startswith("expires="):
                pass  # expires は無視 (セッション Cookie として扱う)
            elif lower.startswith("max-age="):
                try:
                    age = int(part[8:])
                    if age <= 0:
                        return None  # 削除 Cookie は無視
                except ValueError:
                    pass

        return {
            "name":     name.strip(),
            "value":    value.strip(),
            "domain":   domain,
            "path":     path,
            "secure":   secure,
            "httpOnly": http_only,
            "sameSite": same_site,
            "expires":  expires,
        }

    @staticmethod
    def _parse_cookie_header(header_value: str, request_url: str) -> list[dict]:
        """Cookie リクエストヘッダを Playwright 形式の Cookie リストに変換する。"""
        cookies: list[dict] = []
        parsed_url = urlparse(request_url)
        domain = parsed_url.hostname or ""
        for pair in header_value.split(";"):
            pair = pair.strip()
            if "=" not in pair:
                continue
            name, _, value = pair.partition("=")
            cookies.append({
                "name":     name.strip(),
                "value":    value.strip(),
                "domain":   domain,
                "path":     "/",
                "secure":   parsed_url.scheme == "https",
                "httpOnly": False,
                "sameSite": "Lax",
                "expires":  -1,
            })
        return cookies

    @staticmethod
    def _dedup_cookies(cookies: list[dict]) -> list[dict]:
        """name + domain の組み合わせで重複を除去 (後勝ち)。"""
        seen: dict[tuple, dict] = {}
        for c in cookies:
            key = (c.get("name", ""), c.get("domain", ""))
            seen[key] = c
        return list(seen.values())
