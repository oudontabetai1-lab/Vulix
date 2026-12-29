"""コンポーネント/バージョンの EOL 照会（endoflife.date）— 通常ツール層の外部エンリッチ。

サーバが開示する技術バナー（``Server`` / ``X-Powered-By`` / ``X-AspNet-Version`` /
``X-Generator``）や CMS 検出から得た **製品名+バージョン**を、無料の endoflife.date API へ
照会し、サポート終了（EOL）を判定する。全ローカル実装ではなく無料 API を叩く方針で、
API 情報（base URL・timeout 等）は設定で管理する（``config/wscan.yaml`` の ``component_intel``）。

設計原則（``llm_web_tools`` と同じ薄い足場）:
- **純粋関数**（``parse_components_from_headers`` / ``match_cycle`` / ``evaluate_eol``）は
  ネットワーク非依存でテスト可能。判定ロジックはここに集約する。
- **ネットワーク層**（``fetch_product_cycles`` / ``check_component_eol`` / ``lookup_osv``）は
  到達失敗（timeout/接続断/5xx/429/JSON 破損）を **``ComponentIntelUnavailable`` で raise** する
  （呼び出し側スキャナが捕捉して coverage gap として記録＝未到達を「0 finding＝安全」に丸めない・
  偽陰性にしない）。データ無し/不一致/判定不能や runtime 不在（httpx 未 import・slug 空）は
  ``None`` を返す。任意の httpx client を注入でき、テストで差し替え可能。
- 外部へ送るのは **製品名（slug）のみ**。target URL・ヘッダ値全体・個人情報は送らない。

opt-in（``features.component_intel``＝既定 off）で、スキャンのネット非依存原則を壊さない。
"""
from __future__ import annotations

import datetime as _dt
import re
from dataclasses import dataclass
from typing import Optional

try:  # httpx はランタイム依存だが、純粋関数だけ使うテスト/経路では未 import でも動くように保護
    import httpx
except Exception:  # pragma: no cover
    httpx = None  # type: ignore


# 既定の endoflife.date base URL（設定で上書き可能）。
DEFAULT_EOL_BASE_URL = "https://endoflife.date"

# 既定の OSV.dev base URL（JS ライブラリの既知脆弱性照会・鍵不要）。
DEFAULT_OSV_BASE_URL = "https://api.osv.dev"

# 既定の NVD base URL（CVE 照会・任意 API キーでレート緩和）。
DEFAULT_NVD_BASE_URL = "https://services.nvd.nist.gov"

# NVD 照会用の **保守的な** vendor:product CPE マップ（限定オプション）。CPE の当たり判定は
# ノイズが多い（古い CVE も混じる）ため、対応付けが確実な少数の製品だけを対象にする。実測で
# 件数が返る vendor を採用。ここに無い製品は NVD 照会しない（誤 CPE で誤検知しない）。
_NVD_CPE_MAP: dict[str, str] = {
    "nginx": "cpe:2.3:a:f5:nginx",
    "php": "cpe:2.3:a:php:php",
    "apache": "cpe:2.3:a:apache:http_server",
    "httpd": "cpe:2.3:a:apache:http_server",
    "tomcat": "cpe:2.3:a:apache:tomcat",
    "openssl": "cpe:2.3:a:openssl:openssl",
}
_NVD_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "none": 0}

# ネットワーク層の既定タイムアウト（秒）。
DEFAULT_TIMEOUT = 8.0


async def test_connection(service: str, *, base_url: str, timeout: float = 3.0,
                          api_key: str = "", client=None) -> str:
    """固定の公開問い合わせを既存の経路で送る。本文・例外・キーは結果へ載せない。"""
    import asyncio
    if service not in ("eol", "osv", "nvd"):
        raise ValueError("unknown_service")
    timeout = min(timeout, 3.0)
    status = None

    class ProbeClient:
        async def get(self, *args, **kwargs):
            nonlocal status
            response = await client.get(*args, **kwargs, follow_redirects=False)
            status = response.status_code
            if status == 200:
                data = response.json()
                if service == "eol" and (not isinstance(data, list) or not data or not all(isinstance(row, dict) and {"cycle", "eol"} <= row.keys() for row in data)):
                    raise ValueError("invalid_eol")
                if service == "osv" and (not isinstance(data, dict) or (data != {} and not isinstance(data.get("vulns"), list))):
                    raise ValueError("invalid_osv")
            return response

        async def post(self, *args, **kwargs):
            nonlocal status
            response = await client.post(*args, **kwargs, follow_redirects=False)
            status = response.status_code
            if status == 200:
                data = response.json()
                if service == "eol" and (not isinstance(data, list) or not data or not all(isinstance(row, dict) and {"cycle", "eol"} <= row.keys() for row in data)):
                    raise ValueError("invalid_eol")
                if service == "osv" and (not isinstance(data, dict) or (data != {} and not isinstance(data.get("vulns"), list))):
                    raise ValueError("invalid_osv")
            return response

    if client is None:
        # 通常の component_intel と同じ環境 proxy / TLS を使う。転送先へのキー送信はしない。
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as owned:
            return await test_connection(service, base_url=base_url, timeout=timeout, api_key=api_key, client=owned)
    try:
        async with asyncio.timeout(timeout):
            probe = ProbeClient()
            if service == "eol":
                result = await fetch_product_cycles("python", base_url=base_url, timeout=timeout, client=probe)
            elif service == "osv":
                result = await lookup_osv("npm", "jquery", "3.7.1", base_url=base_url, timeout=timeout, client=probe)
            else:
                result = await lookup_nvd("nginx", "1.18.0", base_url=base_url, timeout=timeout,
                                          api_key=api_key, results_per_page=1, client=probe)
        return "success" if status == 200 and result is not None else "unreachable"
    except Exception:
        if status in (401, 403):
            return "auth_failed"
        return "rate_limited" if status == 429 else "unreachable"


@dataclass(frozen=True)
class Component:
    """検出した 1 コンポーネント（製品名+バージョン+開示元）。"""

    product: str      # 正規化した製品名（例: "nginx", "php", "apache"）
    version: str      # 検出バージョン（例: "1.18.0"）
    source: str       # 開示元（例: "server", "x-powered-by", "cms"）
    raw: str = ""     # 元の生値（監査用）


# ``Server`` / ``X-Powered-By`` の "name/version" 形（例: nginx/1.18.0, PHP/7.4.3）。
_BANNER_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*)\s*/\s*([0-9][A-Za-z0-9_.+-]*)")
# ``X-Generator`` の "name version" 形（例: Drupal 7, WordPress 6.1）。
_GENERATOR_RE = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]*)\s+v?([0-9][A-Za-z0-9_.+-]*)")

# 検出製品名（小文字）→ endoflife.date の product slug。
# ここに無い製品は EOL 照会をスキップする（保守側＝誤照会しない）。実測で存在する slug のみ。
_PRODUCT_SLUGS: dict[str, str] = {
    "nginx": "nginx",
    "apache": "apache",
    "httpd": "apache",
    "php": "php",
    "drupal": "drupal",
    "wordpress": "wordpress",
    "django": "django",
    "laravel": "laravel",
    "joomla": "joomla",
    "magento": "magento",
    "python": "python",
    "node": "nodejs",
    "nodejs": "nodejs",
    "node.js": "nodejs",  # 正規表記 `Node.js/18.12.1`
    "openssl": "openssl",
    "tomcat": "tomcat",
    "iis": "internet-explorer",  # 注: IIS 単体 slug は無いため既定では扱わない（下の除外を参照）
}
# slug が信頼できないものは照会対象から外す（誤 slug で誤判定しないため）。
_EXCLUDED_PRODUCTS = frozenset({"iis"})


@dataclass(frozen=True)
class Library:
    """ページが読み込む外部 JS ライブラリ（name+version+ecosystem+URL）。"""

    name: str
    version: str
    ecosystem: str    # OSV の ecosystem（例: "npm"）
    url: str
    # 抽出元の信頼度: "cdn"=構造化 CDN URL（name/version が明示）/ "filename"=ファイル名推測
    # （任意 origin の name-x.y.z.js。内容と一致しない可能性があるため報告は tentative）。
    reliability: str = "cdn"


def _norm_product(name: str) -> str:
    return (name or "").strip().lower()


# 構造化 CDN レイアウト（PATH に対して照合）と、それを実際に使う CDN ホストの束縛。
#   jsdelivr: https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js
#   cdnjs/google: .../ajax/libs/jquery/3.4.1/jquery.min.js
#   unpkg: https://unpkg.com/jquery@3.4.1/dist/jquery.min.js
# 各パターンは PATH の先頭（^）に固定し、クエリ文字列や無関係ホストで誤って cdn 認定しない
# （例: cdn.jsdelivr.net/app.js?fallback=/npm/jquery@3.4.1 は path=/app.js で不一致）。
_CDN_LAYOUTS = (
    (re.compile(r"^/npm/((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.\-]*)"), frozenset({"cdn.jsdelivr.net"})),
    (re.compile(r"^/ajax/libs/([\w.-]+)/(\d[\w.\-]*)/"),
     frozenset({"cdnjs.cloudflare.com", "ajax.googleapis.com"})),
    (re.compile(r"^/((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.\-]*)"), frozenset({"unpkg.com"})),
)
# CDN 固有の識別子を npm 名へ写す（cdnjs/Google AJAX は npm と名前が食い違うことがある）。
# 一律 `.js` 除去は誤り（`chart.js` は npm 名そのもの）なので、確実に食い違う既知識別子だけを
# 明示マップする。未知の名前は従来どおり保持（保守側＝実在パッケージを誤マップしない）。
_CDN_NPM_ALIASES = {
    "lodash.js": "lodash",
    "angularjs": "angular",
    "angular.js": "angular",
    "moment.js": "moment",
    "jqueryui": "jquery-ui",
    "handlebars.js": "handlebars",
    "backbone.js": "backbone",
    "underscore.js": "underscore",
    "mustache.js": "mustache",
    "zepto.js": "zepto",
}

# ファイル名埋め込み（.../jquery-3.4.1.min.js）。任意 origin でも一致するため推測（filename）扱い。
_LIB_FILENAME_PATTERN = re.compile(r"/([\w.-]+?)-(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js(?:$|[?#])")


def _norm_version(v: str) -> str:
    v = (v or "").strip()
    return v[1:] if v[:1] in ("v", "V") and v[1:2].isdigit() else v


def _library_from_url(absolute: str) -> "Optional[Library]":
    """1 つの script URL から (name, version, reliability) を抽出する（純粋）。取れなければ None。"""
    from urllib.parse import urlparse
    parsed = urlparse(absolute)
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    # 構造化 CDN レイアウトは PATH に対して照合し、そのレイアウトを使う CDN ホストのときだけ
    # 信頼度 cdn。ホストが一致しない（自己ホスト等が同レイアウトを模す）場合は filename 扱い。
    for pat, cdn_hosts in _CDN_LAYOUTS:
        m = pat.search(path)
        if not m:
            continue
        name = m.group(1).strip().lower()
        version = _norm_version(m.group(2))
        if not name or not version or not version[0].isdigit():
            continue
        reliability = "cdn" if host in cdn_hosts else "filename"
        if host in cdn_hosts and path.startswith("/ajax/libs/"):
            name = _CDN_NPM_ALIASES.get(name, name)
        return Library(name=name, version=version, ecosystem="npm",
                       url=absolute, reliability=reliability)
    # 構造化 URL に一致しなければ、ファイル名埋め込み（任意 origin の推測＝filename）を試す。
    # query/fragment ではなく path に対して照合する。`app.js?fallback=/jquery-3.4.1.js` のように
    # クエリに版付きファイル名を持つ URL を誤ってそのライブラリと判定しない。
    m = _LIB_FILENAME_PATTERN.search(path)
    if m:
        name = m.group(1).strip().lower()
        version = _norm_version(m.group(2))
        if name and version and version[0].isdigit():
            return Library(name=name, version=version, ecosystem="npm",
                           url=absolute, reliability="filename")
    return None


def parse_js_libraries_from_urls(urls) -> list[Library]:
    """script URL の集合から (name, version, npm) を抽出する（純粋・ネットワーク非依存）。

    クロールが捕捉した external_scripts のキー（絶対 URL・全件）を直接渡す用途。50KB 打ち切りの
    HTML 本文に依存しないため、大きなページで末尾の script を取りこぼさない。
    重複は (name, version) で排除。
    """
    out: list[Library] = []
    seen: set[tuple[str, str]] = set()
    for u in (urls or []):
        lib = _library_from_url(str(u or "").strip())
        if lib is None:
            continue
        key = (lib.name, lib.version)
        if key in seen:
            continue
        seen.add(key)
        out.append(lib)
    return out


def parse_js_libraries(html: str, base_url: str = "") -> list[Library]:
    """HTML の外部 ``<script src>`` から (name, version, npm) を抽出する（純粋・ネットワーク非依存）。

    主要 CDN（jsdelivr/cdnjs/unpkg/google）とファイル名埋め込みバージョンに限定して保守的に解析する
    （誤検出を避ける＝確実性重視）。バージョンを取れないものは返さない。重複は (name, version) で排除。
    ``base_url`` は相対 src の解決に使う。
    """
    from urllib.parse import urljoin  # 局所 import（純粋関数を軽く保つ）

    if not html:
        return []
    srcs, base_href = _active_script_srcs(html)
    # ブラウザと同じく <base href> を文書の base URI にしてから相対 src を解決する。
    doc_base = urljoin(base_url, base_href) if base_href else base_url
    return parse_js_libraries_from_urls(urljoin(doc_base, src) for src in srcs)


# ブラウザが JavaScript として実行する MIME essence（WHATWG MIME Sniffing の JavaScript MIME type）。
_JS_MIME_ESSENCES = frozenset({
    "application/ecmascript", "application/javascript", "application/x-ecmascript",
    "application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0",
    "text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4",
    "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript",
    "text/x-javascript",
})


def _is_js_script_type(value: str) -> bool:
    """script の type 属性が実行される JS か（空/module/JS MIME。parameter は essence で判定・純粋）。

    ``text/javascript; charset=utf-8`` や ``application/ecmascript`` も実行されるため、完全一致の
    allowlist だと有効な依存を取りこぼす。
    """
    t = (value or "").strip().lower()
    if t in ("", "module"):
        return True
    return t.split(";", 1)[0].strip() in _JS_MIME_ESSENCES


def normalize_script_src(src: str) -> str:
    """HTML 文字参照（&amp; や &#38; 等）をデコードし、前後の空白を除去して正規化する（純粋）。"""
    import html
    return html.unescape((src or "").strip())


def follow_redirect_chain_in_network(network, start_url: str, max_redirects: int = 5) -> tuple[str, Optional[dict]]:
    """network 捕捉からリダイレクト（301/302/303/307/308）を追跡し、最終 URL と response pair を返す（純粋・ブラウザ非依存）。

    外部スクリプトの snapshot 時にリダイレクト応答（302 等）の空本文で打ち切らず、最終的なスクリプト実体の
    本文と pair を解決する。ループや過剰リダイレクトは安全に中断する。
    """
    from urllib.parse import urljoin

    if not network or not hasattr(network, "latest_for_url"):
        return start_url, None

    curr_url = start_url
    visited: set[str] = set()
    final_pair: Optional[dict] = None

    for _ in range(max_redirects + 1):
        if curr_url in visited:
            break
        visited.add(curr_url)
        try:
            pair = network.latest_for_url(curr_url, match_query=True)
            if not pair:
                pair = network.latest_for_url(curr_url, match_query=False)
        except Exception:
            pair = None
        if not pair:
            break
        final_pair = pair
        resp = pair.get("response", {})
        status = resp.get("status")
        headers = resp.get("headers", {}) or {}
        # 大小文字非依存で location ヘッダを取得
        loc = next((v for k, v in headers.items() if str(k).lower() == "location"), None)
        if status in (301, 302, 303, 307, 308) and loc:
            curr_url = urljoin(curr_url, str(loc).strip())
            continue
        break

    return curr_url, final_pair


def _active_script_srcs(html: str) -> tuple[list[str], str]:
    """HTML から**実際に読み込まれる**外部 script の src と最初の ``<base href>`` を返す（純粋）。

    regex だとコメント・``<template>``/``<noscript>`` 内・非 JS type の ``<script src>`` まで拾い、
    実行時に存在しない依存を OSV finding にしてしまう。stdlib の HTMLParser で
    要素として解析し（コメントは要素にならない）、inert な文脈を除外する。
    """
    from html.parser import HTMLParser

    class _P(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.srcs: list[str] = []
            self.base = ""
            self._inert = 0  # template/noscript のネスト深さ

        def handle_starttag(self, tag, attrs):
            a = {k: (v or "") for k, v in attrs}
            if tag in ("template", "noscript"):
                self._inert += 1
            elif (tag == "base" and not self._inert and not self.base
                  and a.get("href", "").strip()):
                # template/noscript 内の <base> はブラウザが無視する。
                self.base = normalize_script_src(a["href"])
            elif tag == "script" and not self._inert:
                raw_src = a.get("src", "").strip()
                src = normalize_script_src(raw_src)
                if (src and _is_js_script_type(a.get("type", ""))
                        and not src.startswith(("data:", "javascript:", "about:"))
                        and src not in self.srcs):
                    self.srcs.append(src)

        def handle_endtag(self, tag):
            if tag in ("template", "noscript") and self._inert:
                self._inert -= 1

    p = _P()
    try:
        p.feed(html)
        p.close()
    except Exception:
        pass  # 壊れた HTML でもそこまでの結果を返す（graceful）
    return p.srcs, p.base


def _cvss3_roundup(x: float) -> float:
    """CVSS v3.1 仕様の Roundup（純粋）。"""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (i // 10000 + 1) / 10.0


def cvss3_base_severity(vector: str) -> str:
    """CVSS v3.x ベクタ文字列からベース深刻度バンドを返す（純粋・"" は不明）。

    OSV の top-level ``severity`` は CVSS ベクタ文字列で来ることが多く、数値スコアが無い。
    仕様どおりベーススコアを計算しバンド（CRITICAL/HIGH/MEDIUM/LOW/NONE）へ写す。
    未知/破損ベクタは ""（呼び出し側は他のシグナルへフォールバック）。
    """
    if not vector or "CVSS:3" not in vector:
        return ""
    m = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            m[k] = v
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        scope_c = m["S"] == "C"
        pr_raw = m["PR"]
        pr = ({"N": 0.85, "L": 0.68, "H": 0.5} if scope_c
              else {"N": 0.85, "L": 0.62, "H": 0.27})[pr_raw]
        imp = {"H": 0.56, "L": 0.22, "N": 0.0}
        c, i, a = imp[m["C"]], imp[m["I"]], imp[m["A"]]
    except (KeyError, TypeError):
        return ""
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_c else 6.42 * iss
    if impact <= 0:
        return "NONE"
    expl = 8.22 * av * ac * pr * ui
    base = _cvss3_roundup(min(1.08 * (impact + expl), 10) if scope_c
                          else min(impact + expl, 10))
    if base >= 9.0:
        return "CRITICAL"
    if base >= 7.0:
        return "HIGH"
    if base >= 4.0:
        return "MEDIUM"
    if base >= 0.1:
        return "LOW"
    return "NONE"


def _osv_toplevel_severity(v: dict) -> str:
    """OSV vuln の top-level ``severity``（CVSS ベクタ）からバンドを導く（純粋・"" は不明）。"""
    best, best_rank = "", -1
    rank = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1, "none": 0}
    for s in (v.get("severity") or []):
        if not isinstance(s, dict):
            continue
        band = cvss3_base_severity(str(s.get("score", "") or ""))
        r = rank.get(band.lower(), -1)
        if r > best_rank:
            best_rank, best = r, band
    return best


def summarize_osv_vulns(vulns: list[dict]) -> dict:
    """OSV の vulns から報告用サマリを作る（純粋）。

    ``{"ids": [...], "cves": [...], "max_severity": "CRITICAL|HIGH|MODERATE|LOW|",
       "summary": "先頭 vuln の要約"}``。severity は database_specific.severity を優先。
    """
    ids: list[str] = []
    cves: list[str] = []
    rank = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}
    max_sev, max_rank = "", -1
    summary = ""
    for v in vulns or []:
        if not isinstance(v, dict):
            continue
        vid = v.get("id")
        if vid:
            ids.append(str(vid))
        for a in v.get("aliases", []) or []:
            if isinstance(a, str) and a.upper().startswith("CVE-"):
                cves.append(a)
        sev = str((v.get("database_specific") or {}).get("severity", "") or "").strip()
        if not rank.get(sev.lower()):
            # database_specific が無い/未知なら top-level CVSS ベクタから導く。
            sev = _osv_toplevel_severity(v) or sev
        r = rank.get(sev.lower(), -1)
        if r > max_rank:
            max_rank, max_sev = r, sev.upper()
        if not summary and v.get("summary"):
            summary = str(v["summary"])
    # 重複 CVE を排除しつつ順序保持
    cves = list(dict.fromkeys(cves))
    return {"ids": ids, "cves": cves, "max_severity": max_sev, "summary": summary}


def parse_components_from_headers(headers: dict) -> list[Component]:
    """レスポンスヘッダから (製品名, バージョン) を抽出する（純粋・ネットワーク非依存）。

    対象ヘッダ:
      - ``Server``            例: ``nginx/1.18.0`` / ``Apache/2.4.29 (Ubuntu)``
      - ``X-Powered-By``      例: ``PHP/7.4.3``
      - ``X-AspNet-Version``  例: ``4.0.30319``（製品は asp.net 固定）
      - ``X-Generator``       例: ``Drupal 7 (https://drupal.org)`` / ``WordPress 6.1``

    バージョンを伴わないバナー（``ASP.NET`` 単体等）は返さない（照会不能）。重複は
    (product, version) で排除する。判定は ``version`` が明示されているものだけ＝確実性重視。
    """
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    found: list[Component] = []
    seen: set[tuple[str, str]] = set()

    def _add(product: str, version: str, source: str, raw: str) -> None:
        p, v = _norm_product(product), (version or "").strip()
        if not p or not v:
            return
        key = (p, v)
        if key in seen:
            return
        seen.add(key)
        found.append(Component(product=p, version=v, source=source, raw=raw))

    for hdr in ("server", "x-powered-by"):
        val = lower.get(hdr, "")
        for m in _BANNER_RE.finditer(val):
            _add(m.group(1), m.group(2), hdr, val)

    aspnet = lower.get("x-aspnet-version", "").strip()
    if aspnet and aspnet[0].isdigit():
        _add("asp.net", aspnet, "x-aspnet-version", aspnet)

    gen = lower.get("x-generator", "")
    for m in _GENERATOR_RE.finditer(gen):
        _add(m.group(1), m.group(2), "x-generator", gen)

    return found


def eol_product_slug(product: str) -> Optional[str]:
    """正規化製品名を endoflife.date の slug へ写す（未対応/除外は ``None``）。"""
    p = _norm_product(product)
    if p in _EXCLUDED_PRODUCTS:
        return None
    return _PRODUCT_SLUGS.get(p)


def match_cycle(cycles: list[dict], version: str) -> Optional[dict]:
    """endoflife.date の cycle 一覧から、検出バージョンに一致する cycle を返す（純粋）。

    cycle は "7.4" のような release train 識別子。``version`` が cycle と完全一致、または
    ``cycle + "."`` で始まるものを一致とみなし、複数一致時は **最も具体的（長い cycle）** を採る
    （例: version "7.4.3" は cycle "7.4" に一致、"7" より優先）。一致無しは ``None``。
    """
    ver = (version or "").strip()
    if not ver or not isinstance(cycles, list):
        return None
    best: Optional[dict] = None
    best_len = -1
    for c in cycles:
        if not isinstance(c, dict):
            continue
        cyc = str(c.get("cycle", "")).strip()
        if not cyc:
            continue
        # 完全一致 / ドット区切りの子（1.1.1 に対する 1.1.1.x）に加え、ドットを挟まない
        # letter-suffix リリース（OpenSSL の 1.1.1f 等）も cycle 1.1.1 に一致させる。数字が続く
        # 場合（1.1.10 → cycle 1.1.1 でない）は除外する。
        letter_suffix = (
            ver.startswith(cyc)
            and len(ver) > len(cyc)
            and ver[len(cyc)].isalpha()
        )
        if ver == cyc or ver.startswith(cyc + ".") or letter_suffix:
            if len(cyc) > best_len:
                best, best_len = c, len(cyc)
    return best


def evaluate_eol(cycle: dict, today: Optional[_dt.date] = None) -> Optional[bool]:
    """cycle の ``eol`` フィールドから EOL 判定する（純粋）。

    ``eol`` は endoflife.date 仕様で bool（``True``/``False``）または ISO 日付文字列。
    - ``True``            → EOL（True）
    - ``False``           → サポート中（False）
    - ``"YYYY-MM-DD"``    → その日付 <= today なら EOL（True）、未来なら False
    - 欠落/解釈不能        → 不明（None）
    """
    if not isinstance(cycle, dict) or "eol" not in cycle:
        return None
    eol = cycle.get("eol")
    if isinstance(eol, bool):
        return eol
    if isinstance(eol, str):
        try:
            eol_date = _dt.date.fromisoformat(eol.strip())
        except ValueError:
            return None
        ref = today or _dt.date.today()
        return eol_date <= ref
    return None


class ComponentIntelUnavailable(Exception):
    """外部 API への到達失敗（timeout/接続断/5xx/429/応答破損）を表す。

    「一時的に照会できなかった（＝retry/observability 対象・キャッシュしない）」を
    「照会できたがデータ無し（＝確定・None/[] を返しキャッシュ可）」と区別するために使う。
    呼び出し側（scanner）はこれを捕捉して _record_scan_note し、結果をキャッシュしない。
    """


def _require_dict(data: object, ctx: str) -> dict:
    """成功応答の JSON オブジェクトを検証する（純粋・不正なら未確定）。"""
    if not isinstance(data, dict):
        raise ComponentIntelUnavailable(f"{ctx}:not_a_dict")
    return data


# 一時的（retry 相当・照会不能）として扱う HTTP ステータス。408/425/429 と 5xx 全域
# （501/507/520 等の proxy/CDN コードも含む）。これ以外の非 200（404 等）は「無データ」= None。
_TRANSIENT_STATUS = frozenset({408, 425, 429})


def _raise_if_transient(status: int, ctx: str) -> None:
    # 5xx は一律 unavailable（選択列挙だと 501/507/520 等を無データ＝None キャッシュして黙った FN になる）。
    if status in _TRANSIENT_STATUS or 500 <= status <= 599:
        raise ComponentIntelUnavailable(f"{ctx}: HTTP {status}")


async def fetch_product_cycles(
    product_slug: str,
    *,
    base_url: str = DEFAULT_EOL_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    client: "Optional[httpx.AsyncClient]" = None,
) -> Optional[list[dict]]:
    """endoflife.date の ``/api/{product}.json`` を取得する。

    到達失敗（timeout/接続断/5xx/429/JSON 破損）は ``ComponentIntelUnavailable`` を投げる
    （黙って None にしない＝偽陰性の可視化・キャッシュ汚染防止）。**404 のみ**「無データ」＝None。
    401/403 等（自己ホスト EOL の認証拒否・誤設定）は照会失敗として投げる。
    外部へ送るのは product slug のみ。``client`` を注入するとテストで差し替え可能。
    """
    slug = (product_slug or "").strip().strip("/")
    if not slug or httpx is None:
        return None
    url = f"{base_url.rstrip('/')}/api/{slug}.json"
    try:
        if client is not None:
            resp = await client.get(url, timeout=timeout)
        else:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as c:
                resp = await c.get(url)
    except ComponentIntelUnavailable:
        raise
    except Exception as exc:
        raise ComponentIntelUnavailable(f"eol:{slug}:{type(exc).__name__}") from exc
    _raise_if_transient(resp.status_code, f"eol:{slug}")
    if resp.status_code == 404:
        return None  # 404 のみ「無データ」（product 未登録・確定・キャッシュ可）
    if resp.status_code != 200:
        # 401/403 等（自己ホスト EOL の認証拒否・誤設定）は無データではなく照会失敗。None を
        # _scan_eol がキャッシュし checkpoint 完了＝恒久 FN になるので投げる（OSV/NVD と同様）。
        raise ComponentIntelUnavailable(f"eol:{slug}: HTTP {resp.status_code}")
    try:
        data = resp.json()
    except Exception as exc:
        raise ComponentIntelUnavailable(f"eol:{slug}:bad_json") from exc
    # 200 だが cycle リストでない（誤設定の self-host EOL / proxy が JSON エラーを 200 で返す等）は
    # 「無データ」ではなく照会失敗。None キャッシュで恒久 FN にせず、bad_json 同様に投げる。
    if not isinstance(data, list):
        raise ComponentIntelUnavailable(f"eol:{slug}:not_a_list")
    return data


async def check_component_eol(
    component: Component,
    *,
    base_url: str = DEFAULT_EOL_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    today: Optional[_dt.date] = None,
    client: "Optional[httpx.AsyncClient]" = None,
) -> Optional[dict]:
    """1 コンポーネントの EOL を照会する。結果 dict、照会不能/不一致/不明は ``None``。

    戻り値（EOL/サポート中を確定できたときのみ非 None）:
      ``{"product","version","source","slug","cycle","eol","is_eol","latest"}``
    ``is_eol`` は True=EOL / False=サポート中。判定不能（cycle 不一致や eol 不明）は None を返す
    （偽の Finding を作らない・確実性重視）。
    """
    slug = eol_product_slug(component.product)
    if not slug:
        return None
    cycles = await fetch_product_cycles(
        slug, base_url=base_url, timeout=timeout, client=client
    )
    if not cycles:
        return None
    cycle = match_cycle(cycles, component.version)
    if not cycle:
        return None
    is_eol = evaluate_eol(cycle, today=today)
    if is_eol is None:
        return None
    return {
        "product": component.product,
        "version": component.version,
        "source": component.source,
        "slug": slug,
        "cycle": str(cycle.get("cycle", "")),
        "eol": cycle.get("eol"),
        "is_eol": bool(is_eol),
        "latest": cycle.get("latest", ""),
    }


async def lookup_osv(
    ecosystem: str,
    name: str,
    version: str,
    *,
    base_url: str = DEFAULT_OSV_BASE_URL,
    timeout: float = DEFAULT_TIMEOUT,
    client: "Optional[httpx.AsyncClient]" = None,
) -> Optional[list[dict]]:
    """OSV.dev へ (ecosystem, name, version) を照会し vulns 一覧を返す（graceful・失敗時 None）。

    ``POST /v1/query`` に **パッケージ名+バージョン+ecosystem のみ**を送る（target 情報は送らない）。
    脆弱性なしは ``[]``、照会不能/失敗は ``None``（区別して呼び出し側が扱えるように）。
    """
    if not (name and version and ecosystem) or httpx is None:
        return None
    url = f"{base_url.rstrip('/')}/v1/query"
    body = {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
    try:
        if client is not None:
            resp = await client.post(url, json=body, timeout=timeout)
        else:
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as c:
                resp = await c.post(url, json=body)
    except ComponentIntelUnavailable:
        raise
    except Exception as exc:
        raise ComponentIntelUnavailable(f"osv:{name}:{type(exc).__name__}") from exc
    _raise_if_transient(resp.status_code, f"osv:{name}")
    # OSV の /v1/query は固定エンドポイント。脆弱性なしは 200＋空 vulns で返るため、401/403/404
    # 等の非 200 は「advisory 無し」ではなく照会失敗（base URL 誤設定/権限）。None で返すと
    # _scan_osv がキャッシュし checkpoint 完了＝恒久 FN になるので、失敗として投げる。
    if resp.status_code != 200:
        raise ComponentIntelUnavailable(f"osv:{name}: HTTP {resp.status_code}")
    try:
        data = resp.json()
    except Exception as exc:
        raise ComponentIntelUnavailable(f"osv:{name}:bad_json") from exc
    data = _require_dict(data, f"osv:{name}")
    vulns = data.get("vulns")
    if vulns is None:
        return []  # 脆弱性なし（vulns 省略）
    # 200 でも vulns が list でない（{"vulns": {"error": ...}} 等）応答は照会失敗。空扱いで
    # キャッシュ・checkpoint 完了すると resume で再照会されず恒久 FN になる。
    # 要素も object であること。`{"vulns": ["upstream error"]}` を受けると truthy な list が
    # 「advisory 0 件の vulnerable_library」finding を生む。
    if not isinstance(vulns, list) or not all(isinstance(v, dict) for v in vulns):
        raise ComponentIntelUnavailable(f"osv:{name}:malformed_vulns")
    return vulns


def nvd_product_cpe(product: str) -> Optional[str]:
    """製品名を NVD の vendor:product CPE prefix へ写す（未対応は None・保守側）。"""
    return _NVD_CPE_MAP.get(_norm_product(product))


def summarize_nvd(data: dict) -> dict:
    """NVD の /cves 応答から報告用サマリを作る（純粋）。

    ``{"total": int, "cve_ids": [...上位], "max_severity": "CRITICAL|HIGH|..."}``。
    深刻度は cvssMetricV31/V30/V2 の baseSeverity（V2 は baseScore→段階）から最大を採る。
    """
    total = int(data.get("totalResults", 0) or 0)
    ids: list[str] = []
    max_sev, max_rank = "", -1
    for item in (data.get("vulnerabilities") or []):
        cve = (item or {}).get("cve") or {}
        cid = cve.get("id")
        if cid:
            ids.append(str(cid))
        metrics = cve.get("metrics") or {}
        sev = ""
        for key in ("cvssMetricV31", "cvssMetricV30"):
            arr = metrics.get(key) or []
            if arr:
                sev = str((arr[0].get("cvssData") or {}).get("baseSeverity", "") or "")
                break
        if not sev:
            arr = metrics.get("cvssMetricV2") or []
            if arr:
                sev = str(arr[0].get("baseSeverity", "") or "")
        r = _NVD_SEV_RANK.get(sev.lower(), -1)
        if r > max_rank:
            max_rank, max_sev = r, sev.upper()
    return {"total": total, "cve_ids": ids, "max_severity": max_sev}


async def lookup_nvd(
    product: str,
    version: str,
    *,
    base_url: str = DEFAULT_NVD_BASE_URL,
    api_key: str = "",
    timeout: float = DEFAULT_TIMEOUT,
    results_per_page: int = 5,
    client: "Optional[httpx.AsyncClient]" = None,
) -> Optional[dict]:
    """NVD の CVE API を CPE で照会し summarize_nvd の結果を返す（graceful・失敗時 None）。

    限定オプション（保守的 CPE マップにある製品のみ）。API キーは任意で、あればヘッダ
    ``apiKey`` を付けてレート制限を緩和する（無くても動作）。外部へ送るのは CPE（製品名+
    バージョン）のみで target 情報は送らない。CVE なし（total=0）は ``{"total":0,...}`` を返す。
    """
    cpe_prefix = nvd_product_cpe(product)
    if not cpe_prefix or not version or httpx is None:
        return None
    cpe_name = f"{cpe_prefix}:{version}:*:*:*:*:*:*:*"
    url = f"{base_url.rstrip('/')}/rest/json/cves/2.0"
    params = {"cpeName": cpe_name, "resultsPerPage": results_per_page}
    headers = {"apiKey": api_key} if api_key else None
    try:
        if client is not None:
            resp = await client.get(url, params=params, headers=headers, timeout=timeout)
        else:
            # apiKey ヘッダを別 origin のリダイレクト先へ渡さないよう follow_redirects=False。
            async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as c:
                resp = await c.get(url, params=params, headers=headers)
    except ComponentIntelUnavailable:
        raise
    except Exception as exc:
        raise ComponentIntelUnavailable(f"nvd:{product}:{type(exc).__name__}") from exc
    _raise_if_transient(resp.status_code, f"nvd:{product}")
    # NVD の /cves も固定エンドポイント。CVE 無しは 200＋totalResults:0 で返るため、401/403/404 等の
    # 非 200 は「CVE 無し」ではなく照会失敗（base URL 誤設定/APIキー不正・throttle）。None ではなく
    # 失敗として投げ、恒久 FN（checkpoint 完了）を防ぐ。
    if resp.status_code != 200:
        raise ComponentIntelUnavailable(f"nvd:{product}: HTTP {resp.status_code}")
    try:
        data = resp.json()
    except Exception as exc:
        raise ComponentIntelUnavailable(f"nvd:{product}:bad_json") from exc
    data = _require_dict(data, f"nvd:{product}")
    # 必須フィールドの型も検証する。不正型を 0 件扱いにするとキャッシュ・checkpoint 完了で恒久 FN
    # になる（OSV と同様）。
    total = data.get("totalResults")
    vulns = data.get("vulnerabilities")
    if (not isinstance(total, int) or isinstance(total, bool)
            or (vulns is not None and not isinstance(vulns, list))):
        raise ComponentIntelUnavailable(f"nvd:{product}:malformed_response")
    return summarize_nvd(data)
