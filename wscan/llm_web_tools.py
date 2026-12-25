"""
Web Search & Fetch Tools for LLM-assisted vulnerability research.

When "LLM web browsing" is enabled, these utilities let the LLM enrich its
attack planning and payload generation with live intelligence:
  - Search DuckDuckGo for known vulnerabilities in the target technology
  - Fetch CVE / exploit-db / security advisory pages
  - Discover real-world bypass payloads for specific WAFs or frameworks

No API key is required.

検索・取得も外部送信なので、LLM と同じ送信境界（:mod:`wscan.llm_gate`）を通す。Web 参照が ON で、
送信ポリシーが ``external_explicit`` かつ外部送信を明示許可したときだけ送る。送れないときは理由を
``wave_errors`` に残して空文字を返す。取得先は ``https`` の公開 IP だけで、リダイレクトは追わない。
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import httpx

from . import llm_gate, llm_privacy

_TIMEOUT = 20.0
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (compatible; wscan-llm/1.0; security-research-tool)"
    )
}

# DuckDuckGo "lite" HTML endpoint — works without JS or API key
_DDG_ENDPOINT = llm_gate.WEB_SEARCH_URL


# 匿名化はブロックリスト（危険な形を列挙）ではなくアローリストで行う。URL 文法（host/path/
# port/query/fragment）は多様で列挙しきれない（同一関数で host→path/port→相対 path と
# 漏れが続いた）。逆に「素のプレーンな技術語トークンだけ通す」＝URL 構造文字（. : / @ ? # 等）を含む
# トークンは構造的に全て弾く、という安全側の設計にする。`C#`/`C++`/`ASP-NET` 等は許容、
# `Node.js`/`ASP.NET` はドットで巻き込まれ落ちる（over-strip 許容）。`#`/`+` は末尾のみ許可＝
# `C#`/`C++`/`F#` は通すが、SPA の複合ハッシュルート `app#tenant-42`（中間に `#`）は弾く。
_WEB_QUERY_TECH_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*[#+]*$")


def _known_target_identifiers(
    target_url: str,
) -> tuple[frozenset[str], frozenset[str]]:
    """既知の検査対象 URL から、クエリから除くべき識別子（host・host:port・IP）を抽出。

    ヒューリスティックでは捕まらない単一ラベルの内部 host（例 `intranet`）や、区切り無しで
    現れる path/query/fragment 由来の識別子（例 `tenant-42`、SPA hash route）も、対象が既知なら確実に落とせる。

    返り値は `(host_ids, exact_ids)`:
      - `host_ids`  … host・host:port。subdomain/port 付きも拾うため **部分一致**で使う。
      - `exact_ids` … path segment・query の key/値・fragment route。一般語の巻き込みを避け **完全一致**で使う。
    いずれも純粋・小文字正規化。"""
    empty: tuple[frozenset[str], frozenset[str]] = (frozenset(), frozenset())
    if not target_url:
        return empty
    host_ids: set[str] = set()
    exact_ids: set[str] = set()

    def _add_exact(raw: str) -> None:
        # 値そのものと、空白区切りの各語を exact_ids へ（`Acme Corp` のような複数語 identifier は
        # title 側で `Acme`/`Corp` に分割されるため、語単位でも落とす）。純粋・小文字化。
        raw = raw.strip().lower()
        if len(raw) >= 2:
            exact_ids.add(raw)
        for part in raw.split():
            if len(part) >= 2:
                exact_ids.add(part)

    try:
        from urllib.parse import parse_qsl, unquote

        parsed = urlparse(target_url if "://" in target_url else "//" + target_url, scheme="")
        host = (parsed.hostname or "").strip().lower()
        if len(host) >= 2:
            host_ids.add(host)
            if parsed.port:
                host_ids.add(f"{host}:{parsed.port}")
        # path/fragment は %エンコードを解いてから抽出（title は decode 済みで表示されるため
        # `%74enant-42` を `tenant-42` に一致させる）。query は parse_qsl が decode 済み。
        for seg in unquote(parsed.path or "").split("/"):
            _add_exact(seg)  # 対象固有の path segment（tenant-42 等）
        for key, val in parse_qsl(parsed.query or "", keep_blank_values=False):
            _add_exact(key)
            _add_exact(val)  # 対象固有の query 識別子（複数語＝Acme Corp も語単位で）
        # fragment（SPA の hash-router `#/`・`#!/` 由来の route も対象固有識別子）
        frag = unquote(parsed.fragment or "").lstrip("#!/")
        for seg in frag.replace("?", "/").replace("&", "/").split("/"):
            _add_exact(seg)
    except Exception:
        return empty
    return (frozenset(host_ids), frozenset(exact_ids))


def build_planner_web_query(tech_hints: str, target_url: str = "") -> str:
    """planner の web intel クエリを組む（純粋・匿名化）。

    LLM-007: 検査対象の host/URL/path を外部検索へ送らない。tech_hints は untrusted な
    ページ title を含みうるため二段構えで落とす:
      (1) 既知の対象 host / path segment / query 識別子（`target_url` 由来）を明示 redact
          — 単一ラベル host も、区切り無しで現れる path/query 値（tenant-42 等）も確実に。
      (2) アローリスト: 素のプレーンな技術語トークンだけ通す。URL 構造文字（. : / @ ? # 等）を
          含むトークンは構造的に全て弾く＝host/path/port/query/fragment を一括で除去（安全側）。
    """
    host_ids, exact_ids = _known_target_identifiers(target_url)
    safe: list[str] = []
    for tok in (tech_hints or "").split():
        low = tok.lower()
        if host_ids and any(h in low for h in host_ids):
            continue  # 既知の対象 host/host:port を含むトークンは落とす（部分一致）
        if low in exact_ids:
            continue  # 既知の対象 path segment / query 識別子（区切り無しの tenant-42 等）
        if not _WEB_QUERY_TECH_TOKEN.match(tok):
            continue  # URL 構造文字を含む（host/path/port/query/fragment）トークンは弾く
        safe.append(tok)
    return ("web application vulnerability " + " ".join(safe)).strip()


async def _request(pg: Any, method: str, url: str, **kwargs) -> str | None:
    """境界を通して 1 回だけ送り、本文を返す。送れないときは理由を記録して None。"""
    if not getattr(pg, "enable_web_browsing", False):
        llm_gate.note(pg, "llm_web_tools_blocked:web_browsing_disabled")
        return None
    spec = llm_gate.ConnectionSpec("web_tools", "web_tools", "")
    with llm_gate.bind_spec(spec, purpose="web_tools", operation=f"{method.upper()} web",
                            policy=llm_privacy.policy_from_pg(pg)):
        try:
            async with llm_gate.async_client(
                headers=_HEADERS, follow_redirects=False, timeout=_TIMEOUT
            ) as client:
                resp = await getattr(client, method)(url, **kwargs)
                resp.raise_for_status()
                return resp.text
        except llm_gate.LLMDenied as exc:
            llm_gate.note(pg, f"llm_web_tools_blocked:{exc.reason}")
            return None


async def search_web(query: str, max_results: int = 5, pg: Any = None) -> str:
    """
    Search DuckDuckGo and return top result titles + snippets as plain text.

    Returns a formatted string ready to inject into an LLM prompt.
    Returns an error string (never raises) so callers can always proceed.
    Returns "" when the send is not allowed.
    """
    try:
        html = await _request(pg, "post", _DDG_ENDPOINT, data={"q": query})
        if html is None:
            return ""
    except Exception as exc:
        from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

        return wrap_untrusted_observation(
            f"[Web search unavailable: {exc}]",
            source=ContentSource.WEB.value,
            origin=_DDG_ENDPOINT,
            content_type=ContentType.TOOL_OUTPUT.value,
        ).format_tagged_block()

    # --- Parse results with regex (no BeautifulSoup dependency) ----------
    # DDG HTML result links have class "result__a"
    # Snippets follow in class "result__snippet"
    link_pat = re.compile(
        r'class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>',
        re.DOTALL,
    )
    snip_pat = re.compile(
        r'class="result__snippet"[^>]*>(.*?)</(?:span|div)>',
        re.DOTALL,
    )

    links = [(m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip())
             for m in link_pat.finditer(html)]
    snippets = [re.sub(r"<[^>]+>", "", m.group(1)).strip()
                for m in snip_pat.finditer(html)]

    lines: list[str] = []
    for i, ((url, title), snippet) in enumerate(
        zip(links[:max_results], snippets[:max_results]), 1
    ):
        lines.append(f"{i}. {title}\n   {url}\n   {snippet}")

    if not lines:
        return "[No results found]"

    from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    raw_results = "\n\n".join(lines)
    return wrap_untrusted_observation(
        raw_results,
        source=ContentSource.WEB.value,
        origin=_DDG_ENDPOINT,
        content_type=ContentType.TOOL_OUTPUT.value,
    ).format_tagged_block()


async def fetch_url(url: str, max_chars: int = 3000, pg: Any = None) -> str:
    """
    Fetch *url* and return its text content with HTML/JS/CSS stripped.

    Returns an error string (never raises), or "" when the send is not allowed.
    """
    try:
        html = await _request(pg, "get", url)
        if html is None:
            return ""
    except Exception as exc:
        from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

        return wrap_untrusted_observation(
            f"[Fetch failed: {exc}]",
            source=ContentSource.WEB.value,
            origin=url,
            content_type=ContentType.TOOL_OUTPUT.value,
        ).format_tagged_block()

    # Strip script / style blocks first, then all tags
    text = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.DOTALL)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()

    from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    return wrap_untrusted_observation(
        text,
        source=ContentSource.WEB.value,
        origin=url,
        content_type=ContentType.OBSERVATION.value,
        max_len=max_chars,
    ).format_tagged_block()


async def research_vulnerability(check_type: str, context: str, pg: Any = None) -> str:
    """
    Convenience wrapper: search for known exploits / bypass techniques
    relevant to *check_type* in the given *context* (URL, technology, etc.).

    Returns a compact "Web Intelligence" block for inclusion in LLM prompts.
    """
    _SEARCH_QUERIES: dict[str, str] = {
        "xss":              "XSS bypass payload {ctx} site:portswigger.net OR site:owasp.org",
        "sqli":             "SQL injection bypass payload {ctx} site:exploit-db.com OR site:owasp.org",
        "ssti":             "SSTI template injection {ctx} bypass",
        "os":               "OS command injection payload {ctx}",
        "path_traversal":   "path traversal bypass {ctx}",
        "ssrf":             "SSRF bypass payload {ctx} cloud metadata",
        "open_redirect":    "open redirect bypass {ctx}",
        "csrf":             "CSRF bypass techniques {ctx}",
        "header_injection": "HTTP header injection bypass {ctx}",
    }
    query_template = _SEARCH_QUERIES.get(
        check_type,
        "{ctx} vulnerability exploit payload bypass",
    )
    from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

    # Keep only generic technical terms in the external query. URLs, identifiers,
    # credentials, and arbitrary target text are neither needed for research nor safe
    # to echo into the follow-up prompt.
    safe_context = build_planner_web_query(context, target_url=context).removeprefix(
        "web application vulnerability "
    )
    query = query_template.replace("{ctx}", safe_context[:80])
    results = await search_web(query, max_results=4, pg=pg)
    if not results:
        return ""
    intelligence = (
        f"--- Web Intelligence ({check_type}) ---\n"
        f"Query: {query}\n\n"
        f"{results}\n"
        f"--- End Web Intelligence ---"
    )
    return wrap_untrusted_observation(
        intelligence,
        source=ContentSource.WEB.value,
        origin=_DDG_ENDPOINT,
        content_type=ContentType.TOOL_OUTPUT.value,
    ).format_tagged_block()
