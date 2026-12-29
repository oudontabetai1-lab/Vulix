"""
Attack Planner
==============
AI-driven attack-strategy planning.

Before payload injection starts, the planner:

  1. Extracts page context  — title, visible text, form purposes, field names / types.
  2. Asks the LLM to reason about the application and produce a per-field attack plan.
  3. Returns prioritised check lists and targeted payloads for every discovered field.
  4. Falls back to a fast heuristic analyser when no LLM is available.

Result is a PageAttackPlan that the ScanEngine uses to:
  - Skip irrelevant checks per field (reduce noise / scan time).
  - Run highest-risk fields first.
  - Inject purpose-built payloads instead of generic lists.
"""
from __future__ import annotations

from . import output_masks
import json
import re
import sys
from dataclasses import dataclass, field, replace
from typing import Optional, TYPE_CHECKING

from rich.console import Console
from rich.rule import Rule

from . import llm_budget, llm_client, llm_gate

if TYPE_CHECKING:
    from wscan.payload_gen import PayloadGenerator

console = Console()


# planner に渡す技術フィンガープリント用ヘッダ（小文字比較）。
_TECH_HEADER_KEYS = (
    "server", "x-powered-by", "via", "x-aspnet-version", "x-aspnetmvc-version",
    "x-generator", "x-runtime", "x-drupal-cache", "x-varnish", "x-turbo-charged-by",
)


def _sanitize_header_value(value: str, *, max_len: int = 120) -> str:
    """応答ヘッダ値をプロンプト埋め込み用に無害化（純粋）。改行/バッククォート除去・長さ制限。"""
    try:
        s = str(value or "")
    except Exception:
        return ""
    s = s.replace("`", "").replace("\r", " ").replace("\n", " ").strip()
    try:
        return s[:max(0, int(max_len))]
    except (TypeError, ValueError, OverflowError):
        return ""


def extract_tech_headers(headers: dict) -> dict:
    """応答ヘッダから技術を示す主要項目だけを大小無視で抽出する（純粋）。"""
    out: dict = {}
    if not isinstance(headers, dict):
        return out
    for k, v in headers.items():
        try:
            lk = str(k).lower().strip()
        except Exception:
            continue
        if lk in _TECH_HEADER_KEYS and lk not in out:
            val = _sanitize_header_value(v)
            if val:
                out[lk] = val
    return out


def canonical_origin(url: str) -> str:
    """URL から正規化した origin(scheme://host[:port]) を返す純粋関数。

    IDNA(punycode)・IPv6・既定ポート除去・大小正規化はリポジトリ共通の
    ``header_scope._url_origin`` に委譲する。Chromium は landed ``page.url`` を
    正規化（``https://EXAMPLE.test:443/`` → ``https://example.test/``、Unicode ホストは
    punycode 化）するため、capture 側(landed)と lookup 側(CrawledPage.url=キュー URL)で
    同一表現に揃えないとキーが食い違い、捕捉したヘッダを取りこぼす。壊れた入力は ""。
    """
    try:
        from wscan.header_scope import _url_origin
        return _url_origin(url)
    except Exception:
        return ""


def _escape_ptr_token(token) -> str:
    """RFC6901 の JSON Pointer トークンをエスケープ（~→~0, /→~1）。純粋。"""
    return str(token).replace("~", "~0").replace("/", "~1")


def _json_leaf_pointers(obj, *, max_pointers: int = 12, max_depth: int = 4) -> list[str]:
    """JSON body を RFC6901 の leaf pointer 群へ平坦化する（純粋・bounded）。

    dict は各キー、list は先頭要素へ再帰。深さ/件数の上限で肥大・DoS を防ぐ。
    harvest 済み JSON 注入点（例 ``/profile/email``）と表現を一致させる。
    """
    out: list[str] = []

    def rec(node, prefix: str, depth: int) -> None:
        if len(out) >= max_pointers:
            return
        if isinstance(node, dict) and node and depth < max_depth:
            for k in node.keys():
                if len(out) >= max_pointers:
                    return
                rec(node[k], prefix + "/" + _escape_ptr_token(k), depth + 1)
        elif isinstance(node, list) and node and depth < max_depth:
            rec(node[0], prefix + "/0", depth + 1)
        else:
            out.append(prefix or "/")

    try:
        rec(obj, "", 0)
    except Exception:
        return out
    return out


def summarize_api_schema(json_points, api_seed_requests=None, *, max_lines: int = 8, origin: str = "") -> list[str]:
    """JSON body 注入点を代表的な ``METHOD path — pointers`` 行に要約する（純粋）。"""
    from urllib.parse import urlparse

    grouped: dict = {}
    order: list = []
    try:
        points = iter(json_points or [])
    except (TypeError, ValueError):
        return []
    origin_norm = canonical_origin(origin) if origin else ""
    for ip in points:
        try:
            if getattr(ip, "location", "") != "json_body":
                continue
            ip_url = str(getattr(ip, "url", "") or "")
            if origin_norm and canonical_origin(ip_url) != origin_norm:
                continue
            method = str(getattr(ip, "method", "") or "").upper()
            path = urlparse(ip_url).path or "/"
            pointer = str(getattr(ip, "parameter_id", "") or "")
            key = (method, path)
            if key not in grouped:
                grouped[key] = []
                order.append(key)
            if pointer and pointer not in grouped[key]:
                grouped[key].append(pointer)
        except Exception:
            continue
    # API スペック由来テンプレート（--api-spec）も集約する。API-first スキャンでは
    # ブラウザ traffic が harvest されず json_injection_points が空になり得るため、
    # これを読まないと OpenAPI/Postman の method/path/JSON fields が planner から欠落する。
    for tmpl in (api_seed_requests or []):
        try:
            tmpl_url = str(getattr(tmpl, "url", "") or "")
            if origin_norm and canonical_origin(tmpl_url) != origin_norm:
                continue
            method = str(getattr(tmpl, "method", "") or "").upper()
            path = urlparse(tmpl_url).path or "/"
            body = getattr(tmpl, "json_body", None)
            key = (method, path)
            if key not in grouped:
                grouped[key] = []
                order.append(key)
            # dict だけでなくトップレベル配列 body（例: [{"email": "x"}]）も leaf 展開する。
            # _example_from_schema は root-array スキーマを list で表現するため、ここで
            # 弾くと /0/email 等の注入可能 leaf が (root) に潰れてしまう。
            if isinstance(body, (dict, list)):
                for pointer in _json_leaf_pointers(body):
                    if pointer not in grouped[key]:
                        grouped[key].append(pointer)
        except Exception:
            continue

    try:
        limit = max(0, int(max_lines))
    except (TypeError, ValueError, OverflowError):
        return []
    lines: list[str] = []
    for key in order[:limit]:
        method, path = key
        ptrs = ", ".join(grouped[key][:6]) if grouped[key] else "(root)"
        lines.append(f"{method} {path} — JSON fields: {ptrs}")
    return lines


def build_planner_fingerprint(
    *, waf=None, cms=None, tech_headers=None, api_schema=None
) -> str:
    """検出済み技術情報を planner プロンプト用の一節に整形する（純粋）。"""
    lines: list[str] = []
    if waf:
        waf_value = _sanitize_header_value(waf)
        if waf_value:
            lines.append(f"- WAF: {waf_value}")
    try:
        cms_is_known = cms is not None and getattr(cms, "is_known", False)
    except Exception:
        cms_is_known = False
    if cms_is_known:
        try:
            name = _sanitize_header_value(getattr(cms, "name", "") or "")
            ver = _sanitize_header_value(getattr(cms, "version", "") or "")
            conf = _sanitize_header_value(getattr(cms, "confidence", "") or "")
        except Exception:
            name = ver = conf = ""
        if name:
            extra = "".join([
                f" v{ver}" if ver else "",
                f" (confidence: {conf})" if conf else "",
            ])
            lines.append(f"- CMS: {name}{extra}")
    if isinstance(tech_headers, dict):
        for k, v in tech_headers.items():
            key = _sanitize_header_value(k)
            value = _sanitize_header_value(v)
            if key and value:
                lines.append(f"- Response header {key}: {value}")
    try:
        schema_lines = iter(api_schema or [])
    except (TypeError, ValueError):
        schema_lines = iter(())
    for line in schema_lines:
        value = _sanitize_header_value(line, max_len=200)
        if value:
            lines.append(f"- API: {value}")
    if not lines:
        return ""
    body = "\n".join(lines)
    return (
        "## Detected server fingerprint (from this scan — use to prioritise checks)\n"
        f"{body}\n"
    )


def _thinking_header(provider: str, model: str) -> None:
    console.print(Rule(f"[bold cyan] AI AttackPlanner ({provider}: {model}) ", style="cyan"))
    console.print()


def _thinking_footer() -> None:
    console.print()
    console.print(Rule(style="cyan"))

# ---------------------------------------------------------------------------
# All check names the planner can recommend
# ---------------------------------------------------------------------------
ALL_CHECKS = [
    "sqli", "xss", "os", "path_traversal",
    "csrf", "header_injection", "mail_header",
    "open_redirect", "clickjacking", "session", "ssti",
]

# ---------------------------------------------------------------------------
# Heuristic rules — field name substrings → likely checks
# ---------------------------------------------------------------------------
_HEURISTIC_RULES: list[tuple[set[str], list[str], int]] = [
    # (name-hint substrings, checks, risk_score)
    ({"search", "query", "q", "keyword", "term", "find", "filter", "s"},
     ["sqli", "xss"], 8),
    ({"id", "user_id", "userid", "product_id", "item", "order", "cat", "category",
      "page", "offset", "limit", "sort", "order_by"},
     ["sqli"], 8),
    ({"cmd", "exec", "command", "run", "shell", "ping", "host", "ip", "addr"},
     ["os", "sqli"], 9),
    ({"file", "path", "filepath", "dir", "directory", "filename", "include",
      "document", "doc", "download", "load", "read", "src"},
     ["path_traversal", "xss"], 9),
    ({"template", "theme", "layout", "view", "tpl"},
     ["ssti", "xss"], 8),
    ({"email", "mail", "e-mail", "e_mail"},
     ["mail_header", "xss", "sqli"], 7),
    ({"to", "from", "cc", "bcc", "subject", "reply_to", "replyto", "recipient",
      "sender"},
     ["mail_header", "xss"], 8),
    ({"next", "redirect", "redirect_to", "redirect_url", "return", "return_to",
      "returnto", "url", "forward", "goto", "target", "dest", "destination",
      "redir", "continue", "ref", "callback", "back", "link", "jump", "location"},
     ["open_redirect", "xss"], 8),
    ({"comment", "message", "content", "body", "text", "note", "feedback",
      "description", "input", "data", "value"},
     ["xss", "sqli", "ssti"], 7),
    ({"username", "user", "login", "name", "firstname", "lastname", "fullname"},
     ["sqli", "xss"], 6),
    ({"password", "passwd", "pwd", "pass"},
     ["sqli"], 4),  # Low risk score — common field, less likely to be reflected
    ({"header", "x-header", "referer", "referrer", "origin", "agent",
      "user_agent", "useragent"},
     ["header_injection", "xss"], 8),
    ({"age", "price", "qty", "quantity", "amount", "count", "num", "number"},
     ["sqli"], 6),
]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class FieldAttackPlan:
    """Attack plan for a single form field / URL parameter."""
    name: str
    form_index: int
    is_url_param: bool
    risk_score: int                       # 1–10, higher = scan first
    priority_checks: list[str]            # ordered, highest priority first
    rationale: str                        # LLM / heuristic reasoning
    custom_payloads: dict[str, list[str]] = field(default_factory=dict)
    # check_type → targeted payloads
    skip: bool = False                    # 利用者が飛ばすと決めた欄（攻撃の値を送らない）


@dataclass
class PageAttackPlan:
    """Full attack plan for one page URL."""
    url: str
    page_purpose: str                          # brief description of the page
    planned_by: str                            # "llm" | "heuristic"
    fields: list[FieldAttackPlan] = field(default_factory=list)
    skip: bool = False                         # ページごと飛ばす（端末の編集）

    def align_to_inputs(self, forms: list[dict], url_params: list[str]) -> None:
        """行を実際の入力欄と 1 対 1 にする（利用者が欄を選んで飛ばせるように）。

        LLM の ``form_index`` の取り違えや行の欠落があっても欄ごとの行ができる。
        補った行は検査順も内容も変えない（risk 5・優先検査なし）。
        """
        wanted = [(inp["name"], index, False) for index, form in enumerate(forms)
                  for inp in form.get("inputs", []) if inp.get("name")]
        wanted += [(name, 0, True) for name in url_params]
        rows = []
        for name, index, is_url in dict.fromkeys(wanted):
            found = self.get_field_plan(name, index, is_url) or next(
                (fp for fp in self.fields if fp.name == name and fp.is_url_param == is_url), None,
            ) or FieldAttackPlan(name, index, is_url, 5, [], "")
            rows.append(replace(found, form_index=index,
                                priority_checks=list(found.priority_checks),
                                custom_payloads=dict(found.custom_payloads)))
        self.fields = rows

    def sorted_fields(self) -> list[FieldAttackPlan]:
        """Return fields sorted by descending risk score."""
        return sorted(self.fields, key=lambda f: f.risk_score, reverse=True)

    def get_field_plan(self, name: str, form_index: int,
                       is_url_param: bool) -> Optional[FieldAttackPlan]:
        for fp in self.fields:
            if fp.name == name and fp.form_index == form_index \
                    and fp.is_url_param == is_url_param:
                return fp
        return None


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

def _safe_int(value, default: int) -> int:
    """LLM 由来の値を安全に int 化する（None/非数値/範囲外文字列は default）。"""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _is_complete_plan(d) -> bool:
    """LLM 応答 object が完全な attack-plan か（純粋）。

    list 値の fields を持ち、その中に **dict でかつ非空 name を持つ要素が最低 1 つ** ある
    ことを要求する。page_purpose だけの metadata・空 fields 下書き・文字列要素だけの
    `{"fields":["username"]}` を plan と誤認せず、本物か heuristic fallback を採らせる。
    """
    fields = d.get("fields")
    if not isinstance(fields, list):
        return False
    return any(
        isinstance(f, dict) and str(f.get("name", "")).strip()
        for f in fields
    )


class AttackPlanner:
    """
    Analyses a page and produces a PageAttackPlan.

    With LLM: deep contextual analysis → precise checks + targeted payloads.
    Without LLM: fast heuristic field-name analysis.
    """

    _LLM_PROMPT = """You are a senior web application penetration tester.
Analyse the following web page and produce a detailed attack plan.

## Site Map (all pages discovered in this crawl)
{site_map}

## Current Page
URL: {url}
Title: {title}
Page purpose (your initial guess): {purpose_hint}

## Discovered Inputs
{inputs_desc}

{fingerprint}
## Cross-page attack awareness
Consider stored / second-order attacks carefully:
- If this page ACCEPTS input that could be DISPLAYED on another page (e.g., a comment that
  appears in a feed, or a username shown on a profile page), mark XSS / SQLi risk HIGH even
  if the reflection is not immediate on this same page.
- If another page in the site map looks like it could render input from this page, note it
  in the rationale.

## Your task
1. State the page's actual purpose (login, search, file upload, admin, etc.).
2. For EACH input field / URL parameter, decide:
   - Which vulnerability checks are most relevant (pick from: {all_checks})
   - A risk score 1-10 (10 = almost certainly vulnerable given context)
   - A brief rationale (1-2 sentences, mention cross-page risk if applicable)
   - Up to 5 targeted payloads for the most likely check type (optional but preferred)

## Return ONLY valid JSON in this exact schema (no markdown, no extra text):
{{
  "page_purpose": "<one sentence>",
  "fields": [
    {{
      "name": "<field name>",
      "form_index": <int>,
      "is_url_param": <bool>,
      "risk_score": <1-10>,
      "priority_checks": ["<check1>", "<check2>"],
      "rationale": "<why, including any cross-page risk>",
      "custom_payloads": {{
        "<check_type>": ["<payload1>", "<payload2>"]
      }}
    }}
  ]
}}"""

    _last_call_timeout = llm_client.CallLocal(False)
    _last_call_bad_status = llm_client.CallLocal(None)
    _last_call_error = llm_client.CallLocal(False)
    _last_call_exception = llm_client.CallLocal(None)
    _last_call_refused = llm_client.CallLocal(False)
    _last_call_received_body = llm_client.CallLocal(False)
    _last_call_bad_body = llm_client.CallLocal("")
    _last_call_retry_after = llm_client.CallLocal(None)
    _last_call_sent_params = llm_client.CallLocal(frozenset())
    _stream_dropped = llm_client.CallLocal(frozenset())
    _stream_use_mct = llm_client.CallLocal(None)

    def __init__(
        self,
        payload_gen: "PayloadGenerator",
        enabled_checks: list[str],
    ):
        self.payload_gen = payload_gen
        self.enabled_checks: set[str] = set(enabled_checks)
        # Inherited from payload_gen so both stay in sync
        self.enable_web_browsing: bool = getattr(payload_gen, "enable_web_browsing", False)
        self._last_call_timeout: bool = False
        # 非 200 で終わった直近の HTTP status（4xx≠429 → 恒久失敗として可用性を倒す）。
        self._last_call_bad_status: Optional[int] = None

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def analyze_page(
        self,
        url: str,
        page_html: str,
        forms: list[dict],
        url_params: list[str],
        site_map: str = "",
        fingerprint: str = "",
    ) -> PageAttackPlan:
        """
        Build a PageAttackPlan for the given page.
        site_map: newline-separated summary of all crawled pages (for cross-page XSS awareness).
        Tries LLM first; falls back to heuristic analysis.
        """
        from contextlib import nullcontext
        _use_role = getattr(self.payload_gen, "use_role", None)
        with (_use_role("planner") if callable(_use_role) else nullcontext()):
            _note_unavail = getattr(self.payload_gen, "_note_role_unavailable", None)
            _block_kind = _note_unavail() if callable(_note_unavail) else ""
            _can_plan = (
                not _block_kind
                and self.payload_gen.provider != "none"
                and await self.payload_gen._check_llm_available()
            )
        if _can_plan:
            plan = await self._llm_plan(
                url, page_html, forms, url_params, site_map, fingerprint
            )
            if plan:
                self._print_plan_summary(plan)
                return plan

        plan = self._heuristic_plan(url, forms, url_params)
        console.print(
            f"  [dim cyan][AttackPlanner][/dim cyan] Heuristic plan — "
            f"{len(plan.fields)} fields"
        )
        return plan

    def _print_plan_summary(self, plan: "PageAttackPlan") -> None:
        """Print a rich table summarising the LLM-generated attack plan."""
        from rich.table import Table
        from rich import box as rbox

        console.print(
            f"\n  [bold cyan][AttackPlanner][/bold cyan] "
            f"LLM plan ready — purpose: [yellow]{output_masks.clip(plan.page_purpose, 80)}[/yellow]"
        )
        t = Table(
            show_header=True,
            header_style="bold magenta",
            box=rbox.SIMPLE,
            padding=(0, 1),
        )
        t.add_column("Field",          style="cyan",  no_wrap=True)
        t.add_column("Risk", justify="center", style="bold")
        t.add_column("Checks",         style="green")
        t.add_column("Rationale",      style="dim", overflow="fold")

        for fp in plan.sorted_fields():
            score = fp.risk_score
            risk_color = "red" if score >= 8 else ("yellow" if score >= 5 else "green")
            t.add_row(
                fp.name,
                f"[{risk_color}]{score}[/{risk_color}]",
                " · ".join(fp.priority_checks[:4]),
                output_masks.clip(fp.rationale, 80),
            )
        console.print(t)

    # ------------------------------------------------------------------
    # LLM-based planning
    # ------------------------------------------------------------------

    async def _llm_plan(
        self,
        url: str,
        page_html: str,
        forms: list[dict],
        url_params: list[str],
        site_map: str = "",
        fingerprint: str = "",
    ) -> Optional[PageAttackPlan]:
        """Ask the LLM to produce a structured attack plan with cross-page awareness."""
        inputs_lines: list[str] = []
        for fi, form in enumerate(forms):
            for inp in form.get("inputs", []):
                name = inp.get("name", f"field_{fi}")
                itype = inp.get("type", "text")
                inputs_lines.append(
                    f"  - Form[{fi}] field '{name}' (type={itype}, is_url_param=false)"
                )
        for param in url_params:
            inputs_lines.append(f"  - URL param '{param}' (is_url_param=true)")

        if not inputs_lines:
            return None

        title = self._extract_title(page_html)
        text_snippet = self._extract_text(page_html, max_chars=800)
        purpose_hint = self._guess_purpose(title, text_snippet, forms)

        from .content_provenance import ContentSource, ContentType, wrap_untrusted_observation

        wrapped_title = wrap_untrusted_observation(
            title,
            source=ContentSource.DOM.value,
            origin=url,
            content_type=ContentType.OBSERVATION.value,
        ).format_tagged_block()

        wrapped_inputs = wrap_untrusted_observation(
            "\n".join(inputs_lines),
            source=ContentSource.DOM.value,
            origin=url,
            content_type=ContentType.OBSERVATION.value,
        ).format_tagged_block()

        wrapped_sitemap = wrap_untrusted_observation(
            site_map or "  (only this page was crawled)",
            source=ContentSource.DOM.value,
            origin=url,
            content_type=ContentType.OBSERVATION.value,
        ).format_tagged_block()

        prompt = self._LLM_PROMPT.format(
            url=wrap_untrusted_observation(
                url, source=ContentSource.HTTP.value, origin=url,
                content_type=ContentType.OBSERVATION.value,
            ).format_tagged_block(),
            title=wrapped_title,
            purpose_hint=wrap_untrusted_observation(
                purpose_hint,
                source=ContentSource.DOM.value,
                origin=url,
                content_type=ContentType.OBSERVATION.value,
            ).format_tagged_block(),
            inputs_desc=wrapped_inputs,
            all_checks=", ".join(sorted(self.enabled_checks)),
            site_map=wrapped_sitemap,
            fingerprint=wrap_untrusted_observation(
                fingerprint or "",
                source=ContentSource.HTTP.value,
                origin=url,
                content_type=ContentType.OBSERVATION.value,
            ).format_tagged_block(),
        )

        # ── Web intelligence enrichment (optional) ───────────────────────
        if self.enable_web_browsing:
            from .llm_web_tools import search_web, build_planner_web_query
            try:
                # LLM-007: 外部検索（DuckDuckGo）へ対象を特定できる情報を送らない。
                # 生の page title は untrusted な描画テキストで、host/path/query 等の対象識別子が
                # 任意の表現で混ざりうる（エンコード・複数語・複合ルート…列挙不能）。そこで root
                # では **信頼できるソースのみ**を送る＝`_guess_purpose` の固定語彙 purpose_hint だけを
                # クエリ材料にし、生 title は渡さない（フレームワーク等の技術文脈は prompt 側の
                # fingerprint が別途担う）。build_planner_web_query の sanitize は多層防御として維持。
                tech_hints = purpose_hint or ""
                query = build_planner_web_query(tech_hints, target_url=url)
                web_ctx = await search_web(query, max_results=3, pg=self.payload_gen)
                if web_ctx:
                    from rich.console import Console as _C
                    _C().print(
                        f"[dim cyan][Web] Research injected into planner prompt "
                        f"({output_masks.clip(url, 60)})[/dim cyan]"
                    )
                    prompt = (
                        f"## Live Web Intelligence\n"
                        # search_web already returns a provenance-tagged block.
                        f"{web_ctx}\n\n"
                        f"Use the above intelligence to inform your attack plan.\n\n"
                        f"{prompt}"
                    )
            except Exception:
                pass

        # 既に記録された試行（全 check の結果・block/error・未実行・欠落）を前置する。空なら従来 prompt。
        from .probe_evidence_ledger import evidence_for_llm
        evidence_block, evidence = evidence_for_llm(self.payload_gen, "planner", origin=url)
        if evidence_block:
            prompt = f"{evidence_block}\n\n{prompt}"

        import time as _time
        from . import llm_privacy
        from .llm_client import record_llm_call

        async def _attempt():
            # 接続 1 件分。use_role / フォールバック接続内で呼ばれ、egress 判定・鍵チェック・
            # 実呼び出し・監査のすべてを同じ解決結果で行う。prompt は毎回元から sanitize する。
            _t0 = _time.monotonic()
            llm_client.new_call_state()
            provider = self.payload_gen.provider
            _resolved_model = getattr(self.payload_gen, f"{provider}_model", "") or ""
            _avail_key = llm_client.availability_key(self.payload_gen, model=_resolved_model)
            egress = llm_privacy.prepare_llm_egress(
                self.payload_gen,
                prompt,
                caller="attack_planner._llm_plan",
                source_categories=("dom", "http", "prompt"),
            )
            if not egress.allowed:
                record_llm_call(
                    self.payload_gen, provider=provider, role="planner",
                    model=_resolved_model,
                    timeout_seconds=0.0, elapsed_seconds=0.0,
                    status="blocked", retries=0,
                    prompt_chars=len(prompt) if isinstance(prompt, str) else None,
                    response_chars=0,
                    caller="attack_planner._llm_plan",
                    prompt_template_version=llm_client.template_version("planner", self._LLM_PROMPT),
                    input_evidence=evidence,
                    destination=egress.destination,
                    sent_categories=egress.sent_categories,
                    redaction_counts=egress.redaction_counts,
                    privacy_decision="blocked",
                    privacy_reason=egress.reason,
                )
                blocked = egress.reason.startswith("unclassifiable_")
                return None, "blocked" if blocked else "unavailable", egress.reason
            safe_prompt = egress.sanitized_prompt
            # 鍵単位の short-circuit：この role の接続/モデルが既に恒久不達（例: モデル不在
            # 404）なら実試行せず打ち切る。他接続・別モデルを使う他 role は生かされる。
            _is_unavail = getattr(self.payload_gen, "is_llm_unavailable", None)
            if callable(_is_unavail) and _is_unavail(_avail_key):
                return None, "unavailable", "unavailable"
            async def _invoke(dropped, use_mct):
                self._stream_dropped = dropped
                self._stream_use_mct = use_mct
                if provider == "claude":
                    return await self._call_claude(safe_prompt)
                if provider == "openai":
                    return await self._call_openai(safe_prompt)
                if provider == "gemini":
                    return await self._call_gemini(safe_prompt)
                return await self._call_ollama(safe_prompt)

            raw, bound, _retries_done, _call_meta, _cw_err, _blocked = await llm_client.run_stream_attempts(
                self.payload_gen, self, safe_prompt,
                purpose="attack_planner", role="planner", max_tokens=2000, invoke=_invoke,
            )
            if _cw_err:
                llm_gate.note(self.payload_gen, f"llm_denied:{_cw_err}:planner")
                return None, "context_exceeded", _cw_err
            # LLM 呼び出し観測性。planner は complete_text 非経由の自前実装なので個別記録する。
            # timeout_seconds は設定された実効 stream timeout（llm_stream_timeout_seconds）。
            _planner_timeout = getattr(self.payload_gen, "llm_stream_timeout_seconds", 90.0)
            try:
                _planner_timeout = float(_planner_timeout)
            except (TypeError, ValueError):
                _planner_timeout = 90.0

            is_timeout = getattr(self, "_last_call_timeout", False)
            # 自前 streaming は complete_text 非経由のため失敗種別をここで分類する。
            # 4xx≠429 は恒久失敗＝complete_text と同じ基準で可用性を倒す（ページ単位の
            # planner 呼び出しが失敗を繰り返さない）。429/5xx/接続系は一時＝倒さない。
            _bad = getattr(self, "_last_call_bad_status", None)
            # 予算で送り直せなかった 400（パラメータ非対応など）は恒久失敗にしない。
            _perm = _blocked is None and llm_client.is_permanent_status(_bad)
            status = "timeout" if is_timeout else (
                "ok" if raw else ("permanent" if _perm else "empty")
            )
            if bound is not None and bound.denied:
                status = "denied"
            if _blocked is not None:
                status = "budget"
            exc_type = "TimeoutError" if is_timeout else None
            record_llm_call(
                self.payload_gen, provider=provider, role="planner",
                model=_resolved_model,
                timeout_seconds=_planner_timeout, elapsed_seconds=_time.monotonic() - _t0,
                status=status,
                # 共有ループで送り直した回数。0 回のとき Claude は SDK 経由で実回数不明＝None、
                # ほかの自前 helper は httpx 1 回きりなので 0 と確定できる。
                retries=(_retries_done if _retries_done > 0 else (None if provider == "claude" else 0)),
                prompt_chars=len(safe_prompt),
                response_chars=len(raw) if isinstance(raw, str) else 0,
                caller="attack_planner._llm_plan",
                exception_type=exc_type,
                prompt_template_version=llm_client.template_version("planner", self._LLM_PROMPT),
                input_evidence=evidence, output=raw,
                destination=egress.destination,
                sent_categories=egress.sent_categories,
                redaction_counts=egress.redaction_counts,
                privacy_decision="allowed",
            )
            if is_timeout:
                wave_errors = getattr(self.payload_gen, "wave_errors", None)
                if wave_errors is not None:
                    wave_errors.append(f"llm_timeout:planner:{url}")
            if _perm:
                # 恒久失敗（モデル不在 404 等）を鍵 (provider, base, model) 単位で pg の
                # 共有可用性へ反映。鍵単位のため別モデルを使う他 role は生かされる。
                mark = getattr(self.payload_gen, "mark_llm_unavailable", None)
                if callable(mark):
                    mark(
                        "permanent",
                        caller="attack_planner._llm_plan",
                        key=_avail_key,
                    )

            if _blocked is not None:
                raise _blocked
            switch_status = llm_client.stream_status(
                self.payload_gen, raw, timed_out=is_timeout, permanent=_perm,
                bad_status=_bad, errored=getattr(self, "_last_call_error", False),
                refused=getattr(self, "_last_call_refused", False),
            )
            if bound is not None and bound.denied:
                return None, "denied", bound.denied
            return raw, switch_status, switch_status

        from contextlib import nullcontext
        _use_role = getattr(self.payload_gen, "use_role", None)
        with (_use_role("planner") if callable(_use_role) else nullcontext()):
            raw, _status = await llm_client.run_with_fallback(self.payload_gen, _attempt)

        if not raw:
            return None

        return self._parse_llm_response(url, raw)

    async def _call_claude(self, prompt: str) -> Optional[str]:
        """Claude streaming attack plan — prints chunks live."""
        client = self.payload_gen._get_async_anthropic_client()
        if not client:
            return None
        _model = getattr(self.payload_gen, "claude_model", "claude-haiku-4-5-20251001")
        _thinking_header("Claude", _model)
        try:
            import asyncio
            from .payload_gen import resolve_active_call_params
            call = resolve_active_call_params(self.payload_gen, stream=True, max_tokens=2000, model=_model)
            claude_kw, sent_params = llm_client.build_provider_payload(
                "claude", _model, prompt, max_output=call.max_output,
                temperature=call.temperature, dropped=getattr(self, "_stream_dropped", frozenset()),
            )
            self._last_call_sent_params = sent_params
            # AsyncAnthropic の単一 create を wait_for(call.timeout) で縛る（猶予なし・executor 不使用で
            # cancel が HTTP リクエストを打ち切る）。max_retries=0 で SDK retry も抑止。
            _c = (client.with_options(timeout=call.timeout, max_retries=0)
                  if hasattr(client, "with_options") else client)
            resp = await asyncio.wait_for(_c.messages.create(**claude_kw), timeout=call.timeout)
            llm_budget.note_usage("claude", resp)
            if getattr(resp, "stop_reason", None) == "refusal":
                self._last_call_refused = True
                return None
            text = resp.content[0].text if getattr(resp, "content", None) else ""
            if text:
                self._last_call_received_body = True
                sys.stdout.write(text)
                sys.stdout.flush()
            _thinking_footer()
            return text if text else None
        except asyncio.TimeoutError as exc:
            llm_budget.note_failure(exc)
            _thinking_footer()
            console.print("[yellow][AttackPlanner] Claude timeout[/yellow]")
            self._last_call_timeout = True
            self._last_call_exception = exc
            return None
        except Exception as e:
            llm_budget.note_failure(e)
            _thinking_footer()
            # APIStatusError 等は HTTP status を持つ（4xx≠429 → 恒久失敗分類に使う）。
            _sc = getattr(e, "status_code", None)
            if isinstance(_sc, int):
                self._last_call_bad_status = _sc
            self._last_call_bad_body = str(getattr(e, "body", "") or e)
            self._last_call_retry_after = llm_client._retry_after_seconds(getattr(e, "response", None))
            self._last_call_error = True
            self._last_call_exception = e
            self._last_call_refused = llm_client.is_content_refusal(_sc, e)
            console.print(f"[yellow][AttackPlanner] Claude error: {type(e).__name__}[/yellow]")
            return None

    async def _call_ollama(self, prompt: str) -> Optional[str]:
        """Ollama streaming attack plan — prints chunks live."""
        import httpx
        import asyncio
        _thinking_header("Ollama", self.payload_gen.ollama_model)
        full = ""
        status_holder: dict = {"bad": None}
        from .payload_gen import resolve_active_call_params
        call = resolve_active_call_params(
            self.payload_gen, stream=True, max_tokens=2000, default_temperature=0.3, model=self.payload_gen.ollama_model,
        )
        use_stream = (call.capabilities or {}).get("streaming", {}).get("state") != "unsupported"
        req_body, sent_params = llm_client.build_provider_payload(
            "ollama", self.payload_gen.ollama_model, prompt,
            max_output=call.max_output, temperature=call.temperature, stream=use_stream,
            dropped=getattr(self, "_stream_dropped", frozenset()),
        )
        self._last_call_sent_params = sent_params

        async def _run() -> None:
            nonlocal full
            _u = f"{self.payload_gen.ollama_url}/api/generate"
            async with llm_gate.async_client(timeout=call.timeout, **call.client_kwargs) as client:
                if not use_stream:
                    resp = await client.post(_u, **call.headers_kwargs(_u), json=req_body)
                    if resp.status_code != 200:
                        status_holder["bad"] = resp.status_code
                        status_holder["body"] = resp.text
                        status_holder["ra"] = llm_client._retry_after_seconds(resp)
                        return
                    data = resp.json()
                    llm_budget.note_usage("ollama", data)
                    chunk = data.get("response", "")
                    if chunk:
                        self._last_call_received_body = True
                        sys.stdout.write(chunk); sys.stdout.flush()
                        full += chunk
                    return
                async with client.stream("POST", _u, **call.headers_kwargs(_u), json=req_body) as resp:
                    if resp.status_code != 200:
                        status_holder["bad"] = resp.status_code
                        status_holder["body"] = (await resp.aread()).decode("utf-8", "replace")
                        status_holder["ra"] = llm_client._retry_after_seconds(resp)
                        return
                    async for line in resp.aiter_lines():
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                            llm_budget.note_usage("ollama", data)
                            chunk = data.get("response", "")
                            if chunk:
                                self._last_call_received_body = True
                                sys.stdout.write(chunk)
                                sys.stdout.flush()
                                full += chunk
                            if data.get("done"):
                                break
                        except json.JSONDecodeError:
                            pass
        try:
            # scalar httpx timeout は操作単位のため、streaming 全体を wait_for で有界化する
            # （llm_stream_timeout_seconds を1応答の上限として効かせる）。
            await asyncio.wait_for(_run(), timeout=self.payload_gen.llm_stream_timeout_seconds)
            _thinking_footer()
            if status_holder["bad"] is not None:
                self._last_call_bad_status = status_holder["bad"]
                self._last_call_bad_body = status_holder.get("body", "")
                self._last_call_retry_after = status_holder.get("ra")
                console.print(f"[yellow][AttackPlanner] Ollama error {status_holder['bad']}[/yellow]")
                return None
            return full if full else None
        except (asyncio.TimeoutError, httpx.TimeoutException) as exc:
            llm_budget.note_failure(exc)
            _thinking_footer()
            console.print("[yellow][AttackPlanner] Ollama stream overall timeout[/yellow]")
            self._last_call_timeout = True
            self._last_call_exception = exc
            return full if full else None
        except Exception as e:
            llm_budget.note_failure(e)
            _thinking_footer()
            self._last_call_error = True
            self._last_call_exception = e
            console.print(f"[yellow][AttackPlanner] Ollama error: {type(e).__name__}[/yellow]")
        return None

    async def _call_openai(self, prompt: str) -> Optional[str]:
        """OpenAI streaming attack plan — prints chunks live."""
        import httpx
        from . import llm_endpoint
        from .payload_gen import resolve_active_call_params
        call = resolve_active_call_params(
            self.payload_gen, stream=True, max_tokens=2000, default_temperature=0.3, model=self.payload_gen.openai_model,
        )
        if not call.has_credentials("openai"):
            return None
        import asyncio
        _thinking_header("OpenAI", self.payload_gen.openai_model)
        full = ""
        status_holder: dict = {"bad": None}
        use_stream = (call.capabilities or {}).get("streaming", {}).get("state") != "unsupported"
        req_body, sent_params = llm_client.build_provider_payload(
            "openai", self.payload_gen.openai_model, prompt,
            max_output=call.max_output, temperature=call.temperature,
            reasoning_effort=call.reasoning_effort, stream=use_stream,
            dropped=getattr(self, "_stream_dropped", frozenset()),
            use_max_completion_tokens=getattr(self, "_stream_use_mct", None),
            is_official_openai=llm_client.is_official_openai_base(self.payload_gen.openai_base_url),
        )
        self._last_call_sent_params = sent_params

        async def _run() -> None:
            nonlocal full
            _u = llm_endpoint.chat_completions_url(self.payload_gen.openai_base_url)
            async with llm_gate.async_client(timeout=call.timeout, **call.client_kwargs) as client:
                if not use_stream:
                    resp = await client.post(_u, **call.headers_kwargs(_u), json=req_body)
                    if resp.status_code != 200:
                        status_holder["bad"] = resp.status_code
                        status_holder["body"] = resp.text
                        status_holder["ra"] = llm_client._retry_after_seconds(resp)
                        if resp.status_code == 400:
                            status_holder["refused"] = llm_client.is_content_refusal(400, resp.text)
                        return
                    data = resp.json()
                    llm_budget.note_usage("openai", data)
                    choice = (data.get("choices") or [{}])[0]
                    if llm_client.is_refusal_choice(choice):
                        self._last_call_refused = True
                        return
                    chunk = (choice.get("message") or {}).get("content") or ""
                    if chunk:
                        self._last_call_received_body = True
                        sys.stdout.write(chunk); sys.stdout.flush()
                        full += chunk
                    return
                async with client.stream("POST", _u, **call.headers_kwargs(_u), json=req_body) as resp:
                    if resp.status_code != 200:
                        status_holder["bad"] = resp.status_code
                        body = (await resp.aread()).decode("utf-8", "replace")
                        status_holder["body"] = body
                        status_holder["ra"] = llm_client._retry_after_seconds(resp)
                        if resp.status_code == 400:
                            status_holder["refused"] = llm_client.is_content_refusal(400, body)
                        return
                    async for line in resp.aiter_lines():
                        if not line.startswith("data: "):
                            continue
                        data_str = line[6:]
                        if data_str.strip() == "[DONE]":
                            break
                        try:
                            data = json.loads(data_str)
                            llm_budget.note_usage("openai", data)
                            if llm_client.is_refusal_choice((data.get("choices") or [None])[0]):
                                self._last_call_refused = True
                                break
                            chunk = data["choices"][0]["delta"].get("content", "")
                            if chunk:
                                self._last_call_received_body = True
                                sys.stdout.write(chunk)
                                sys.stdout.flush()
                                full += chunk
                        except (json.JSONDecodeError, KeyError, IndexError):
                            pass
        try:
            # scalar httpx timeout は操作単位のため streaming 全体を wait_for で有界化する。
            await asyncio.wait_for(_run(), timeout=call.timeout)
            _thinking_footer()
            if status_holder["bad"] is not None:
                self._last_call_bad_status = status_holder["bad"]
                self._last_call_bad_body = status_holder.get("body", "")
                self._last_call_retry_after = status_holder.get("ra")
                self._last_call_refused = bool(status_holder.get("refused"))
                console.print(f"[yellow][AttackPlanner] OpenAI error {status_holder['bad']}[/yellow]")
                return None
            if self._last_call_refused:
                return None
            return full if full else None
        except (asyncio.TimeoutError, httpx.TimeoutException) as exc:
            llm_budget.note_failure(exc)
            _thinking_footer()
            console.print("[yellow][AttackPlanner] OpenAI stream overall timeout[/yellow]")
            self._last_call_timeout = True
            self._last_call_exception = exc
            return full if full else None
        except Exception as e:
            llm_budget.note_failure(e)
            _thinking_footer()
            self._last_call_error = True
            self._last_call_exception = e
            console.print(f"[yellow][AttackPlanner] OpenAI error: {type(e).__name__}[/yellow]")
        return None

    async def _call_gemini(self, prompt: str) -> Optional[str]:
        """Gemini attack plan — prints response after generation."""
        import httpx
        from .payload_gen import resolve_active_call_params
        call = resolve_active_call_params(self.payload_gen, stream=True, max_tokens=2000, model=self.payload_gen.gemini_model)
        if not call.has_credentials("gemini"):
            return None
        _thinking_header("Gemini", self.payload_gen.gemini_model)
        try:
            model = self.payload_gen.gemini_model
            url = call.gemini_url(model)
            _body, sent_params = llm_client.build_provider_payload(
                "gemini", model, prompt,
                max_output=call.max_output if call.role_max_output_set else None,
                temperature=call.temperature,
                include_max_output=call.role_max_output_set,
                dropped=getattr(self, "_stream_dropped", frozenset()),
            )
            self._last_call_sent_params = sent_params
            async with llm_gate.async_client(timeout=call.timeout, **call.client_kwargs) as client:
                resp = await client.post(url, **call.headers_kwargs(url), json=_body)
            # 判定結果は await（client の close）の後で書く（並行呼び出しに上書きさせない）。
            if resp.status_code == 200:
                data = resp.json()
                llm_budget.note_usage("gemini", data)
                if llm_client._gemini_block_reason(data) is not None:
                    self._last_call_refused = True
                    _thinking_footer()
                    return None
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                self._last_call_received_body = bool(text)
                sys.stdout.write(text)
                sys.stdout.flush()
                _thinking_footer()
                return text
            self._last_call_bad_status = resp.status_code
            self._last_call_bad_body = resp.text
            self._last_call_retry_after = llm_client._retry_after_seconds(resp)
            self._last_call_refused = llm_client.is_content_refusal(resp.status_code, resp.text)
            console.print(f"[yellow][AttackPlanner] Gemini error {resp.status_code}[/yellow]")
        except httpx.TimeoutException as exc:
            llm_budget.note_failure(exc)
            console.print("[yellow][AttackPlanner] Gemini timeout[/yellow]")
            self._last_call_timeout = True
            self._last_call_exception = exc
        except Exception as e:
            llm_budget.note_failure(e)
            self._last_call_error = True
            self._last_call_exception = e
            console.print(f"[yellow][AttackPlanner] Gemini error: {type(e).__name__}[/yellow]")
        _thinking_footer()
        return None

    def _parse_llm_response(self, url: str, raw: str) -> Optional[PageAttackPlan]:
        """Parse the LLM's JSON response into a PageAttackPlan."""
        # フォールバック連鎖で JSON オブジェクトを頑健に抽出（`<think>`/フェンス/
        # 前置き/貪欲マッチの取りこぼしを解消）。前置きに無関係な object があっても、
        # **attack-plan スキーマ（fields/page_purpose を持つ）** に合う候補まで探索する。
        # 合致無し/壊れは None＝ヒューリスティックへ安全側フォールバック。
        from .llm_output_parser import extract_json_object
        # 完全な plan スキーマ（**非空** list 値の fields を持つ）を要求する。page_purpose
        # だけの前置き metadata や、下書きの zero-field object（{"fields":[]}）を採用して
        # heuristic を握りつぶさないため。_llm_plan は入力ゼロなら
        # _parse 前に return するので、このパスでは有効 plan は必ず 1 つ以上の field を持つ。
        # 空 fields なら候補探索を続け、無ければ None＝heuristic fallback。
        data = extract_json_object(
            raw,
            predicate=lambda d: _is_complete_plan(d),
        )
        if data is None:
            return None

        page_purpose = data.get("page_purpose", "unknown")
        field_plans: list[FieldAttackPlan] = []

        for fd in data.get("fields", []):
            # 非 dict 要素（{"fields":["username"]} のような文字列）は skip する。
            # predicate ですり抜けても fd.get(...) の AttributeError を出さない防御。
            if not isinstance(fd, dict):
                continue
            name = str(fd.get("name", ""))
            if not name:
                continue
            # collection-valued メンバは **malformed 値耐性** で読む。LLM は
            # priority_checks:null / custom_payloads:null / 非 list を返しうる。dict.get の
            # default は「キー欠落時のみ」効き値が None のときは None を返すため、型を明示
            # 検査して None/非コレクションは空扱いにする。1 フィールドの型崩れで analyze_page
            # を突き抜け heuristic fallback を失わないための防御。
            raw_checks = fd.get("priority_checks")
            priority_checks = (
                [c for c in raw_checks if c in self.enabled_checks]
                if isinstance(raw_checks, list) else []
            )
            # Fallback: if LLM gave no valid checks, use heuristic
            if not priority_checks:
                priority_checks = self._heuristic_checks_for(name)

            custom_payloads = {}
            raw_custom = fd.get("custom_payloads")
            if isinstance(raw_custom, dict):
                for check_type, payloads in raw_custom.items():
                    if check_type in self.enabled_checks and isinstance(payloads, list):
                        custom_payloads[check_type] = [str(p) for p in payloads if p]

            field_plans.append(FieldAttackPlan(
                name=name,
                form_index=_safe_int(fd.get("form_index"), 0),
                is_url_param=bool(fd.get("is_url_param", False)),
                risk_score=max(1, min(10, _safe_int(fd.get("risk_score"), 5))),
                priority_checks=priority_checks,
                rationale=str(fd.get("rationale", "")),
                custom_payloads=custom_payloads,
            ))

        return PageAttackPlan(
            url=url,
            page_purpose=page_purpose,
            planned_by="llm",
            fields=field_plans,
        )

    # ------------------------------------------------------------------
    # Heuristic-based planning (LLM fallback)
    # ------------------------------------------------------------------

    def _heuristic_plan(
        self,
        url: str,
        forms: list[dict],
        url_params: list[str],
    ) -> PageAttackPlan:
        """Fast rule-based attack plan using field name heuristics."""
        field_plans: list[FieldAttackPlan] = []

        for fi, form in enumerate(forms):
            for inp in form.get("inputs", []):
                name = inp.get("name", f"field_{fi}")
                checks = self._heuristic_checks_for(name)
                score = self._heuristic_score_for(name)
                field_plans.append(FieldAttackPlan(
                    name=name,
                    form_index=fi,
                    is_url_param=False,
                    risk_score=score,
                    priority_checks=checks,
                    rationale=(
                        f"Heuristic: field name '{name}' matches rule for "
                        f"{', '.join(checks[:2]) if checks else 'generic'} testing"
                    ),
                ))

        for param in url_params:
            checks = self._heuristic_checks_for(param)
            score = self._heuristic_score_for(param)
            field_plans.append(FieldAttackPlan(
                name=param,
                form_index=0,
                is_url_param=True,
                risk_score=score,
                priority_checks=checks,
                rationale=(
                    f"Heuristic: URL param '{param}' matches rule for "
                    f"{', '.join(checks[:2]) if checks else 'generic'} testing"
                ),
            ))

        return PageAttackPlan(
            url=url,
            page_purpose="(heuristic analysis — LLM unavailable)",
            planned_by="heuristic",
            fields=field_plans,
        )

    def _heuristic_checks_for(self, field_name: str) -> list[str]:
        """Return ordered check list for a field name using heuristic rules."""
        name_lower = field_name.lower().replace("-", "_")
        for hints, checks, _ in _HEURISTIC_RULES:
            if any(hint in name_lower for hint in hints):
                return [c for c in checks if c in self.enabled_checks]
        # Generic fallback: run all enabled injection checks
        return [c for c in ["sqli", "xss", "os"] if c in self.enabled_checks]

    def _heuristic_score_for(self, field_name: str) -> int:
        """Return a risk score for a field name."""
        name_lower = field_name.lower().replace("-", "_")
        for hints, _, score in _HEURISTIC_RULES:
            if any(hint in name_lower for hint in hints):
                return score
        return 5  # default medium risk

    # ------------------------------------------------------------------
    # HTML helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_title(html: str) -> str:
        m = re.search(r'<title[^>]*>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
        return re.sub(r'\s+', ' ', m.group(1)).strip() if m else ""

    @staticmethod
    def _extract_text(html: str, max_chars: int = 800) -> str:
        text = re.sub(r'<script[^>]*>.*?</script>', '', html, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<style[^>]*>.*?</style>', '', text, flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<[^>]+>', ' ', text)
        text = re.sub(r'\s+', ' ', text).strip()
        return text[:max_chars]

    @staticmethod
    def _guess_purpose(title: str, text: str, forms: list[dict]) -> str:
        combined = (title + " " + text).lower()
        if any(w in combined for w in ["login", "sign in", "log in", "password", "username"]):
            return "authentication / login form"
        if any(w in combined for w in ["register", "sign up", "create account"]):
            return "user registration form"
        if any(w in combined for w in ["search", "find", "query", "results"]):
            return "search / query interface"
        if any(w in combined for w in ["upload", "file", "attach", "import"]):
            return "file upload interface"
        if any(w in combined for w in ["admin", "dashboard", "manage", "panel"]):
            return "administration panel"
        if any(w in combined for w in ["contact", "message", "feedback", "support"]):
            return "contact / feedback form"
        if any(w in combined for w in ["checkout", "payment", "cart", "order", "purchase"]):
            return "e-commerce / checkout form"
        if any(w in combined for w in ["profile", "account", "settings", "preferences"]):
            return "user profile / settings"
        return "general web form"
