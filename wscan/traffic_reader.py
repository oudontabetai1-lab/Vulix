"""Read-only HTTP traffic reader and projection for Vulix audit logs.

Provides pure-function parsing, redaction, projection, and pagination over the
audit log (http_requests.jsonl) recorded by wscan/request_logger.py.

INVARIANTS:
- Pure functions only: no capture engine, proxy, MITM, replay, or mutation.
- Strict redaction: credentials, Authorization/Cookie/Set-Cookie header values,
  URL userinfo, and query/body secret values are always masked.
- Input-point kinds are parsed and exposed as booleans and counts only — never raw secrets.
- Wholesale raw bodies are never returned; previews are strictly length-capped and redacted.
- Honest status: absent or unreadable logs return available=False with an explicit reason,
  never a fake empty success.
"""
from __future__ import annotations

import collections
from . import output_masks
import datetime
import hashlib
import json
import logging
import os
from pathlib import Path
import re
from typing import Any, Iterable, Mapping, Optional, Sequence
import urllib.parse

from wscan import url_scope
from wscan.request_logger import is_sensitive_header, redact_text

logger = logging.getLogger(__name__)

SCHEMA_VERSION: str = "1.0.0"
MAX_PREVIEW_LENGTH: int = 256
DEFAULT_PAGE_LIMIT: int = 100
MAX_PAGE_LIMIT: int = 500
MAX_PAGE_OFFSET: int = 1_000_000
MAX_SEARCH_LENGTH: int = 256
MAX_URL_FILTER_LENGTH: int = 2048
MAX_ENTRY_ID_LENGTH: int = 256

_VALID_INPUT_KINDS = frozenset({
    "query", "form", "json", "xml", "multipart", "cookie", "header", "graphql",
})
_RE_METHOD_FILTER = re.compile(r"^[A-Za-z]{1,16}$")
_RE_STATUS_FILTER = re.compile(r"^(?:all|[1-5]xx|[1-5][0-9]{2})$", re.IGNORECASE)
_RE_SOURCE_FILTER = re.compile(r"^[a-z0-9_-]{1,32}$", re.IGNORECASE)
_RE_TYPE_FILTER = re.compile(r"^[a-z0-9/+._-]{1,64}$", re.IGNORECASE)
_RE_ENTRY_ID_FILTER = re.compile(r"^[A-Za-z0-9._:-]{1,256}$")

_RE_ACTION_ID = re.compile(r"act_[0-9a-f]{32}")

# 画面側の SENSITIVE_KEY_REGEX と揃えた機微パラメータ名規則（url_scope.py は変更しない）。
_RE_LINK_SENSITIVE_KEY = re.compile(
    r"(?:^key$|(?:api|access|auth)[_-]?key|password|passwd|pwd|secret|token|cookie|session[_-]?id"
    r"|csrf|xsrf|credentials?|signature|samlresponse"
    r"|(?:^|[._-])(?:sid|sessid|jwt|sig|jsessionid|phpsessid|bearer)(?:$|[._-])"
    r"|(?:^|[._-])(?:auth|authentication|authorization|session|otp|ticket)$)",
    re.IGNORECASE,
)
_RE_LINK_TAIL_SPLIT = re.compile(r"[?#]")
_RE_AUTHORITY_START = re.compile(r"(?a:\b)https?://|(?:^|(?<=[?&#;=,\s]))//", re.IGNORECASE)
_RE_AUTH_END_ROOT = re.compile(r"[/?#\s]")
_RE_AUTH_END_EMBEDDED_PROTO_REL = re.compile(r"[/?#\s]|[&;](?=[^&;=/?#@\s]+=)")
_RE_TRAILING_HTTP_SCHEME = re.compile(r"(?a:\b)https?:$", re.IGNORECASE)
# 伏せた後の安全確認用（画面 3 実装と同じ規則）。
_RE_LEADING_AUTHORITY = re.compile(
    r"^(?:(?:https?|ftp|wss?):[/\\]*|[/\\]{2,}|[a-z][a-z0-9+.\-]*://(?![/\\]))([^/\\?#]*)", re.IGNORECASE | re.ASCII)
_RE_SAFE_HOSTPORT = re.compile(r"(?:\[[0-9A-Za-z:.%]+\]|[^\s\x00-\x1f\x7f<>\[\]^|:]+)(?::[0-9]*)?")
# ホストに書けない文字の percent 表記（空白・区切り等）。
_RE_FORBIDDEN_HOST_ESCAPE = re.compile(r"%(?:[01][0-9a-f]|2[035f]|3[acef]|40|5[b-e]|7[cf])", re.IGNORECASE)
# file:/// や webpack:/// は userinfo ではない。http(s)・ftp・ws は余分なスラッシュを読み飛ばすので隠す。
_RE_LEFTOVER_USERINFO = re.compile(
    r"(?:(?:^|(?<=[?&#;=,\s]))[/\\]{2,}|(?<=:)[/\\]{2}(?![/\\])"
    r"|(?:(?<=http:)|(?<=https:)|(?<=ftp:)|(?<=ws:)|(?<=wss:))[/\\]{3,})"
    r"(?!<redacted>@)[^/\\?#\s&;]+@", re.IGNORECASE)
_RE_LINK_PATH_PARAM = re.compile(r"([;&])([^;&=/?#\s]+)=([^;&/\s]*)")
_RE_LINK_TAIL_PARAM = re.compile(r"([?&#;])([^&=?#;\s]+)=([^&#;\s]*)")

_RE_GRAPHQL_PATH = re.compile(r"(?i)/graphql(?:[/?#]|$)")
_RE_XML_START = re.compile(r"^\s*<(?:\?xml|[A-Za-z_][\w:.-]*)")
_RE_MULTIPART_FIELD = re.compile(r'(?i)\bname="([^"]+)"')


def _mask_sensitive_headers(headers: Any) -> dict[str, str]:
    """Return headers dict with sensitive header values masked.

    Values of Authorization, Cookie, Set-Cookie, API keys, etc. are replaced
    with <redacted>. Other header values are scanned for embedded credentials.
    """
    if not isinstance(headers, Mapping):
        return {}

    sanitized: dict[str, str] = {}
    for k, v in headers.items():
        key_str = str(k).strip()
        val_str = str(v) if v is not None else ""
        if is_sensitive_header(key_str):
            sanitized[key_str] = url_scope.REDACTED
        else:
            sanitized[key_str] = output_masks.mask(url_scope.redact_kv_values(val_str))
    return sanitized


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _norm_link_url(value: str) -> str:
    """crosslink 比較用の URL 正規化（伏せ字 userinfo・fragment・末尾 / を除いて小文字化）。"""
    text = re.sub(r"^(https?://)(?:<redacted>|__redacted__)@", r"\1", str(value or "").strip(), flags=re.IGNORECASE)
    return re.sub(r"/+$", "", re.sub(r"#.*$", "", text)).lower()


def _strip_query_url(value: str) -> str:
    """crosslink 比較用のクエリ除外ベース URL。"""
    return re.sub(r"/+$", "", re.sub(r"\?.*$", "", value))


def _empty_traffic_response(scan_id: str, reason: str, offset: int, limit: int) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "available": False,
        "reason": reason,
        "scan_id": scan_id,
        "entries": [],
        "counts": {
            "total": 0,
            "methods": {},
            "statuses": {},
            "sources": {},
            "input_points": {k: 0 for k in _VALID_INPUT_KINDS},
        },
        "total": 0,
        "matched_total": 0,
        "filtered": False,
        "server_filtered": True,
        "resolved_entry_index": None,
        "offset": offset,
        "limit": limit,
        "truncated": False,
    }


def validate_traffic_query(
    *,
    method: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    input_type: Optional[str] = None,
    q: Optional[str] = None,
    url_filter: Optional[str] = None,
    url_match: Optional[str] = None,
    entry_id: Optional[str] = None,
    order: Optional[str] = None,
    offset: int = 0,
) -> tuple[dict[str, Any], Optional[str]]:
    """新規の検索・フィルタ・順序パラメータを境界で検証する（純粋関数）。

    offset / limit 自体は既存契約どおり範囲内へ丸めるが、order=desc は新しい方から
    limit 件のみの取得に限定するため offset >= 1 を 400 で拒否する。
    """
    out: dict[str, Any] = {
        "method": None, "status": None, "source": None, "input_type": None,
        "q": None, "url_filter": None, "url_match": "contains",
        "entry_id": None, "order": "asc",
    }
    for key, raw, pattern, label in (
        ("method", method, _RE_METHOD_FILTER, "method"),
        ("status", status, _RE_STATUS_FILTER, "status"),
        ("source", source, _RE_SOURCE_FILTER, "source"),
        ("input_type", input_type, _RE_TYPE_FILTER, "type"),
    ):
        if raw is not None:
            val = str(raw).strip()
            if val and val.lower() != "all":
                if _has_control_chars(val) or not pattern.fullmatch(val):
                    return {}, f"{label} パラメータが不正です"
                out[key] = val.lower()

    for key, raw, max_len, label in (
        ("q", q, MAX_SEARCH_LENGTH, "検索語"),
        ("url_filter", url_filter, MAX_URL_FILTER_LENGTH, "url パラメータ"),
    ):
        if raw is not None:
            val = str(raw).strip()
            if val:
                if _has_control_chars(val):
                    return {}, f"{label}に制御文字は指定できません"
                if len(val) > max_len:
                    return {}, f"{label}は {max_len} 文字以内で指定してください"
                out[key] = val

    if url_match is not None and str(url_match).strip():
        um = str(url_match).strip().lower()
        if um not in ("contains", "crosslink"):
            return {}, "url_match は contains または crosslink を指定してください"
        out["url_match"] = um

    if entry_id is not None:
        eid = str(entry_id).strip()
        if eid:
            if len(eid) > MAX_ENTRY_ID_LENGTH or ".." in eid or not _RE_ENTRY_ID_FILTER.fullmatch(eid):
                return {}, "entry_id パラメータが不正です"
            out["entry_id"] = eid

    if order is not None and str(order).strip():
        ord_val = str(order).strip().lower()
        if ord_val not in ("asc", "desc"):
            return {}, "order は asc または desc を指定してください"
        out["order"] = ord_val

    if out["order"] == "desc" and int(offset) >= 1:
        return {}, "order=desc では offset=0 のみ指定できます"

    return out, None


def _detect_query_input_points(url: str) -> tuple[bool, int]:
    """Detect query parameter input points from URL."""
    if not url or not isinstance(url, str):
        return (False, 0)
    try:
        parts = urllib.parse.urlsplit(url)
        if not parts.query:
            return (False, 0)
        qsl = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        return (len(qsl) > 0, len(qsl))
    except Exception:
        return (False, 0)


def _detect_cookie_input_points(headers: Mapping[str, Any]) -> tuple[bool, int]:
    """Detect cookie input points from request headers."""
    if not isinstance(headers, Mapping):
        return (False, 0)
    for k, v in headers.items():
        if str(k).lower() == "cookie" and v:
            parts = [c.strip() for c in str(v).split(";") if c.strip()]
            return (len(parts) > 0, len(parts))
    return (False, 0)


def _detect_header_input_points(headers: Mapping[str, Any]) -> tuple[bool, int]:
    """Detect custom or standard injectable HTTP header input points."""
    if not isinstance(headers, Mapping) or not headers:
        return (False, 0)
    return (len(headers) > 0, len(headers))


def _detect_body_input_points(
    headers: Mapping[str, Any],
    post_data: Any,
    url: str = "",
) -> dict[str, tuple[bool, int]]:
    """Detect form, json, xml, multipart, and graphql input points from request body and headers."""
    results: dict[str, tuple[bool, int]] = {
        "form": (False, 0),
        "json": (False, 0),
        "xml": (False, 0),
        "multipart": (False, 0),
        "graphql": (False, 0),
    }

    content_type = ""
    for k, v in (headers.items() if isinstance(headers, Mapping) else ()):
        if str(k).lower() == "content-type" and v:
            content_type = str(v).lower()
            break

    # 1. GraphQL check (can be GET query param or POST JSON/body)
    is_graphql = bool(_RE_GRAPHQL_PATH.search(url))
    gql_count = 1 if is_graphql else 0

    if not is_graphql and url and ("query=" in url or "mutation=" in url):
        try:
            parts = urllib.parse.urlsplit(url)
            q_dict = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            if "query" in q_dict or "mutation" in q_dict:
                is_graphql = True
                gql_count = 1
        except Exception:
            pass

    body_str = ""
    if isinstance(post_data, str):
        body_str = post_data
    elif isinstance(post_data, bytes):
        try:
            body_str = post_data.decode("utf-8", errors="replace")
        except Exception:
            body_str = ""
    elif isinstance(post_data, (dict, list)):
        try:
            body_str = json.dumps(post_data)
        except Exception:
            body_str = ""

    stripped_body = body_str.strip()

    # 2. JSON detection
    is_json_ct = "application/json" in content_type or "+json" in content_type
    if is_json_ct or stripped_body.startswith(("{", "[")):
        try:
            parsed_json = json.loads(stripped_body) if stripped_body else None
            if isinstance(parsed_json, dict):
                count = len(parsed_json)
                results["json"] = (True, count)
                if "query" in parsed_json or "mutation" in parsed_json:
                    is_graphql = True
                    gql_count = max(gql_count, 1)
            elif isinstance(parsed_json, list):
                results["json"] = (True, len(parsed_json))
        except Exception:
            if is_json_ct:
                results["json"] = (True, 1)

    # 3. Form / urlencoded detection
    is_form_ct = "application/x-www-form-urlencoded" in content_type
    if is_form_ct or (not results["json"][0] and stripped_body and "=" in stripped_body and not stripped_body.startswith("<")):
        try:
            qsl = urllib.parse.parse_qsl(stripped_body, keep_blank_values=True)
            if qsl:
                results["form"] = (True, len(qsl))
            elif is_form_ct:
                results["form"] = (True, 1)
        except Exception:
            if is_form_ct:
                results["form"] = (True, 1)

    # 4. XML detection
    is_xml_ct = "text/xml" in content_type or "application/xml" in content_type or "+xml" in content_type
    if is_xml_ct or bool(_RE_XML_START.search(stripped_body)):
        tag_count = len(re.findall(r"<[A-Za-z_][\w:.-]*", stripped_body))
        results["xml"] = (True, max(1, tag_count))

    # 5. Multipart detection
    if "multipart/form-data" in content_type or "multipart/" in content_type:
        fields = _RE_MULTIPART_FIELD.findall(stripped_body)
        count = len(fields) if fields else 1
        results["multipart"] = (True, count)

    # Finalize GraphQL
    if "application/graphql" in content_type:
        is_graphql = True
        gql_count = max(gql_count, 1)

    results["graphql"] = (is_graphql, gql_count)
    return results


def parse_input_points(
    url: str,
    headers: Mapping[str, Any],
    post_data: Any,
) -> dict[str, dict[str, Any]]:
    """Parse all 8 input-point kinds (query, form, json, xml, multipart, cookie, header, graphql).

    Returns a dictionary mapping each kind to {'present': bool, 'count': int}.
    No secret values are included.
    """
    has_query, query_count = _detect_query_input_points(url)
    has_cookie, cookie_count = _detect_cookie_input_points(headers)
    has_header, header_count = _detect_header_input_points(headers)
    body_res = _detect_body_input_points(headers, post_data, url=url)

    return {
        "query": {"present": has_query, "count": query_count},
        "form": {"present": body_res["form"][0], "count": body_res["form"][1]},
        "json": {"present": body_res["json"][0], "count": body_res["json"][1]},
        "xml": {"present": body_res["xml"][0], "count": body_res["xml"][1]},
        "multipart": {"present": body_res["multipart"][0], "count": body_res["multipart"][1]},
        "cookie": {"present": has_cookie, "count": cookie_count},
        "header": {"present": has_header, "count": header_count},
        "graphql": {"present": body_res["graphql"][0], "count": body_res["graphql"][1]},
    }


def _is_link_sensitive_key(raw_key: str) -> bool:
    if not raw_key:
        return False
    if _RE_LINK_SENSITIVE_KEY.search(raw_key):
        return True
    decoded = urllib.parse.unquote(raw_key, errors="replace")
    return decoded != raw_key and bool(_RE_LINK_SENSITIVE_KEY.search(decoded))


def _redact_authority_userinfo(url: str) -> str:
    """文字列内のすべての authority（http(s)://、先頭または区切り直後の //）で最後の @ までを伏せる。

    先頭以外の authority は & と ; でも終端し、後続の query パラメータ（email=a@b.test 等）や
    path 内の二重スラッシュ（http://h.test//a/b@c）は壊さない。O(N) 線形走査。
    """
    if not url or "@" not in url:
        return url
    out: list[str] = []
    pos = 0
    n = len(url)
    while pos < n:
        m = _RE_AUTHORITY_START.search(url, pos)
        if not m:
            out.append(url[pos:])
            break
        prefix_end = m.end()
        matched_lower = m.group(0).lower()
        # 区切り 1 文字だけが前にある // は先頭扱い。
        # 長い s（httpſ://）も http 側の一致として扱う（IGNORECASE は一致するが lower() では揃わない）。
        is_proto_rel_embedded = m.start() > 1 and matched_lower == "//"
        end_re = _RE_AUTH_END_EMBEDDED_PROTO_REL if is_proto_rel_embedded else _RE_AUTH_END_ROOT
        end_m = end_re.search(url, prefix_end)
        auth_end = end_m.start() if end_m else n
        authority = url[prefix_end:auth_end]
        if url[auth_end:auth_end + 2] == "//":
            tm = _RE_TRAILING_HTTP_SCHEME.search(authority)
            if tm:
                auth_end = prefix_end + tm.start()
                authority = authority[:tm.start()]
        at = authority.rfind("@")
        if at > 0:
            out.append(url[pos:prefix_end])
            out.append(f"{url_scope.REDACTED}@")
            out.append(authority[at + 1:])
        else:
            out.append(url[pos:auth_end])
        pos = auth_end
    return "".join(out)


def _may_keep_userinfo(original: str, redacted: str) -> bool:
    """userinfo らしい形が残るか、先頭の authority を安全に解釈できないか。O(N)。"""
    if "@" not in original:
        return False
    lead = _RE_LEADING_AUTHORITY.match(redacted.strip())
    if lead and lead.group(1).rpartition("@")[0] not in ("", url_scope.REDACTED):
        return True
    # ホストは伏せる前の形で調べる（userinfo の伏せ処理が壊れた部分を飲み込むことがある）。
    lead = _RE_LEADING_AUTHORITY.match(original.strip())
    if lead:
        host = lead.group(1).rpartition("@")[2].replace(url_scope.REDACTED, "x")
        if not _RE_SAFE_HOSTPORT.fullmatch(host) or _RE_FORBIDDEN_HOST_ESCAPE.search(host):
            return True
    return _RE_LEFTOVER_USERINFO.search(redacted) is not None


def _redact_link_url_params(url: str) -> str:
    """URL を最初の ? または # で分割し、全 authority の userinfo・path の ;/& パラメータ・query/fragment の機微値を画面と同一規則で伏せる。伏せ切れない壊れた URL は全体を [redacted-url] にする。"""
    if not url:
        return url
    original, url = url, _redact_authority_userinfo(url)
    split_m = _RE_LINK_TAIL_SPLIT.search(url)
    before = url[:split_m.start()] if split_m else url
    tail = url[split_m.start():] if split_m else ""
    if ";" in before or "&" in before:
        before = _RE_LINK_PATH_PARAM.sub(
            lambda m: f"{m.group(1)}{m.group(2)}={url_scope.REDACTED}" if _is_link_sensitive_key(m.group(2)) else m.group(0),
            before,
        )
    if tail:
        tail = _RE_LINK_TAIL_PARAM.sub(
            lambda m: f"{m.group(1)}{m.group(2)}={url_scope.REDACTED}" if _is_link_sensitive_key(m.group(2)) else m.group(0),
            tail,
        )
    result = before + tail
    return "[redacted-url]" if _may_keep_userinfo(original, result) else result


def _make_preview(text: Any, max_len: int = MAX_PREVIEW_LENGTH) -> Optional[str]:
    """Create a length-capped, strictly redacted preview of body content."""
    if text is None:
        return None
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8", errors="replace")
        except Exception:
            return None
    raw = str(text)
    if not raw.strip():
        return ""
    # Redact sensitive key-values and embedded user credentials
    redacted = url_scope.redact_kv_values(raw)
    redacted = re.sub(r"\b(https?://)[^\s/?#@]+@", r"\1<redacted>@", redacted)
    redacted = re.sub(r"\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*", r"\1<redacted>", redacted, flags=re.IGNORECASE)
    redacted = re.sub(r"\b(Basic\s+)[A-Za-z0-9+/=]+", r"\1<redacted>", redacted, flags=re.IGNORECASE)

    redacted = output_masks.mask(redacted)
    if len(redacted) > max_len:
        return redacted[:max_len] + "...<truncated>"
    return redacted


def traffic_match_url(raw_url: Any) -> str:
    """Traffic 行の URL と同じ規則（url_scope.redact_url → output_masks.mask → 画面側機微キー伏せ字）で照合用 URL を作る。"""
    text = str(raw_url or "").strip()
    if not text:
        return ""
    return _redact_link_url_params(output_masks.mask(url_scope.redact_url(text)))


def redacted_finding_dedup_key(finding: Mapping[str, Any]) -> str:
    """秘密値を除いた URL で Finding の dedup キーを作る（純粋。ハッシュ入力に秘密を入れない）。"""
    base = [
        traffic_match_url(finding.get("url")),
        str(finding.get("field_name") or ""),
        str(finding.get("check_type") or ""),
        str(finding.get("evidence_type") or ""),
        str(finding.get("payload") or ""),
    ]
    if finding.get("injection_location") == "json_body":
        base.append(json.dumps(finding.get("injection_method"), ensure_ascii=False))
        base.append(json.dumps(finding.get("injection_pointer"), ensure_ascii=False))
    return "||".join(base)


def finding_base_ref(finding: Mapping[str, Any], index: int = 0) -> str:
    """単一 Finding の基準識別子を返す（純粋）。明示 id が無ければ伏字後 dedup の sha256 先頭 16 桁。"""
    for key in ("id", "finding_id"):
        val = finding.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    dedup = redacted_finding_dedup_key(finding)
    if dedup.replace("|", ""):
        digest = hashlib.sha256(dedup.encode("utf-8", errors="replace")).hexdigest()[:16]
        return f"finding_{digest}"
    return f"finding_{index}"


def assign_finding_refs(findings: Sequence[Any]) -> list[str]:
    """Finding 一覧の各要素へ一意・安定・秘密非含有の finding_ref を割り当てる（純粋）。

    同じ基準識別子が 2 件以上現れた場合は一覧の順で ``-2``, ``-3`` ... を付け、
    既出の明示 id や別名とも衝突しないようにする。
    """
    used: set[str] = set()
    refs: list[str] = []
    next_suffix: dict[str, int] = {}  # used は増えるだけなので、基準ごとに続きから探せる
    for idx, item in enumerate(findings):
        if not isinstance(item, Mapping):
            base = f"finding_{idx}"
        else:
            base = finding_base_ref(item, idx)
        candidate = base
        if candidate in used:
            suffix = next_suffix.get(base, 2)
            while (candidate := f"{base}-{suffix}") in used:
                suffix += 1
            next_suffix[base] = suffix + 1
        used.add(candidate)
        refs.append(candidate)
    return refs


def attach_traffic_match_urls(findings: Iterable[Any]) -> list[Any]:
    """findings 応答の各項目へ照合用 URL（traffic_match_url）と共通識別子（finding_ref）を非破壊で付与する。"""
    items = list(findings)
    refs = assign_finding_refs(items)
    out: list[Any] = []
    for item, ref in zip(items, refs):
        if isinstance(item, Mapping):
            copied = dict(item)
            copied["traffic_match_url"] = traffic_match_url(item.get("url"))
            copied["finding_ref"] = ref
            out.append(copied)
        else:
            out.append(item)
    return out


def project_traffic_entry(raw_record: dict[str, Any], index: int = 0) -> dict[str, Any]:
    """Project a raw JSONL log record into a safe, bounded, redacted traffic entry.

    Pure function: no external dependencies or I/O.
    """
    raw_url = str(raw_record.get("url") or "")
    redacted_url = traffic_match_url(raw_url)

    method = str(raw_record.get("method") or "GET").upper()

    status_raw = raw_record.get("status")
    try:
        status: Optional[int] = int(status_raw) if status_raw is not None else None
    except (ValueError, TypeError):
        status = None

    ts_raw = raw_record.get("ts") or raw_record.get("timestamp") or 0.0
    try:
        ts = float(ts_raw)
    except (ValueError, TypeError):
        ts = 0.0

    iso_str = ""
    time_str = ""
    if ts > 0:
        try:
            dt = datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc)
            iso_str = dt.isoformat()
            time_str = dt.strftime("%H:%M:%S")
        except Exception:
            pass

    source = str(
        raw_record.get("source")
        or raw_record.get("actor")
        or raw_record.get("origin")
        or raw_record.get("transport")
        or "browser"
    ).lower()

    req_headers = _mask_sensitive_headers(raw_record.get("request_headers") or raw_record.get("headers") or {})
    resp_headers = _mask_sensitive_headers(raw_record.get("response_headers") or {})

    req_ct = ""
    for k, v in req_headers.items():
        if k.lower() == "content-type":
            req_ct = v
            break

    resp_ct = ""
    for k, v in resp_headers.items():
        if k.lower() == "content-type":
            resp_ct = v
            break

    raw_post = raw_record.get("post_data")
    if raw_post is None and "request" in raw_record and isinstance(raw_record["request"], dict):
        raw_post = raw_record["request"].get("post_data")

    post_preview = _make_preview(raw_post)
    raw_resp_body = raw_record.get("response_body") or raw_record.get("body")
    resp_preview = _make_preview(raw_resp_body)

    # Compute sizes safely
    req_size = 0
    if "content-length" in {k.lower(): v for k, v in req_headers.items()}:
        try:
            cl = int(next(v for k, v in req_headers.items() if k.lower() == "content-length"))
            req_size = max(0, cl)
        except Exception:
            pass
    if req_size == 0 and raw_post:
        req_size = len(str(raw_post).encode("utf-8", errors="replace"))

    resp_size = None
    if "content-length" in {k.lower(): v for k, v in resp_headers.items()}:
        try:
            cl = int(next(v for k, v in resp_headers.items() if k.lower() == "content-length"))
            resp_size = max(0, cl)
        except Exception:
            pass
    if resp_size is None and raw_resp_body is not None:
        resp_size = len(str(raw_resp_body).encode("utf-8", errors="replace"))

    input_points = parse_input_points(redacted_url, req_headers, raw_post)
    input_point_kinds = {k: v["present"] for k, v in input_points.items()}
    input_point_counts = {k: v["count"] for k, v in input_points.items()}

    entry_id = str(raw_record.get("id") or f"traffic_{index}")

    # 観測メタデータ（保存済み envelope があれば優先し、旧レコードは安全に導出する）
    raw_obs = raw_record.get("observation") if isinstance(raw_record.get("observation"), Mapping) else None
    if raw_obs and isinstance(raw_obs.get("capture_status"), Mapping):
        obs_cs = dict(raw_obs["capture_status"])
        capture_status = {
            "state": str(obs_cs.get("state") or "captured"),
            "request_body_status": str(obs_cs.get("request_body_status") or "not_applicable"),
            "response_body_status": str(obs_cs.get("response_body_status") or "missing"),
            "missing_fields": [str(x) for x in (obs_cs.get("missing_fields") or [])],
            "omitted_fields": [str(x) for x in (obs_cs.get("omitted_fields") or [])],
            "truncated_fields": [str(x) for x in (obs_cs.get("truncated_fields") or [])],
            "storage_status": str(obs_cs.get("storage_status") or "persisted"),
        }
        protocol = str(raw_obs.get("protocol") or ("https" if redacted_url.startswith("https://") else "http"))
        protocol_supported = bool(raw_obs.get("protocol_supported", True))
        unsupported_reason = raw_obs.get("unsupported_reason")
        actor = str(raw_obs.get("actor") or source)
        capture_id = str(raw_obs.get("capture_id") or entry_id)
        is_binary = bool(raw_obs.get("is_binary", False))
        binary_metadata = raw_obs.get("binary_metadata")
        is_redirect = bool(raw_obs.get("is_redirect", status is not None and 300 <= status < 400))
        redirect_location = traffic_match_url(raw_obs["redirect_location"]) if raw_obs.get("redirect_location") else None
    else:
        missing_fields: list[str] = []
        omitted_fields: list[str] = []
        truncated_fields: list[str] = []
        is_auth_masked = redacted_url == "[authentication]"
        if is_auth_masked:
            omitted_fields.extend(["auth_url", "auth_headers", "auth_body"])
        if raw_post is None:
            req_body_status = "omitted_auth" if is_auth_masked else ("not_applicable" if method in ("GET", "HEAD", "OPTIONS") else "missing")
            if req_body_status == "missing":
                missing_fields.append("request_body")
        elif (isinstance(post_preview, str) and post_preview.endswith("...<truncated>")) or bool(raw_record.get("request_body_truncated")):
            req_body_status = "truncated"
            truncated_fields.append("request_body")
        else:
            req_body_status = "captured"
        if raw_resp_body is None:
            resp_body_status = "omitted_auth" if is_auth_masked else "missing"
            if resp_body_status == "missing":
                missing_fields.append("response_body")
        elif isinstance(resp_preview, str) and resp_preview.endswith("...<truncated>"):
            resp_body_status = "truncated"
            truncated_fields.append("response_body")
        else:
            resp_body_status = "captured"
        if not req_headers and not is_auth_masked:
            missing_fields.append("request_headers")
        if not resp_headers and status is not None and not is_auth_masked:
            missing_fields.append("response_headers")
        if truncated_fields:
            overall_state = "truncated"
        elif omitted_fields:
            overall_state = "omitted"
        elif missing_fields:
            overall_state = "partial"
        else:
            overall_state = "captured"
        capture_status = {
            "state": overall_state,
            "request_body_status": req_body_status,
            "response_body_status": resp_body_status,
            "missing_fields": missing_fields,
            "omitted_fields": omitted_fields,
            "truncated_fields": truncated_fields,
            "storage_status": "persisted",
        }
        scheme = urllib.parse.urlsplit(redacted_url).scheme.lower() if redacted_url and not is_auth_masked else "http"
        protocol = scheme or "http"
        protocol_supported = protocol in ("http", "https")
        unsupported_reason = None if protocol_supported else f"unsupported_protocol:{protocol}"
        actor = str(raw_record.get("actor") or source)
        capture_id = entry_id
        is_binary = any(
            (resp_ct or "").lower().startswith(p) or (req_ct or "").lower().startswith(p)
            for p in ("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf")
        )
        binary_metadata = {"content_type": (resp_ct or req_ct).split(";")[0].strip(), "size_bytes": resp_size} if is_binary else None
        loc = next((v for k, v in resp_headers.items() if k.lower() == "location"), None)
        is_redirect = bool((status is not None and 300 <= status < 400) or loc)
        redirect_location = traffic_match_url(loc) if loc else None

    raw_session_id = str(
        raw_record.get("session_id")
        or (raw_obs.get("session_id") if raw_obs else "")
        or ""
    ).strip()
    session_id = redact_text(raw_session_id) if raw_session_id else ""
    raw_action_id = str(
        raw_record.get("action_id")
        or (raw_obs.get("action_id") if raw_obs else "")
        or ""
    ).strip()
    action_id = raw_action_id if _RE_ACTION_ID.fullmatch(raw_action_id) else ""
    raw_correlation_id = str(
        raw_record.get("correlation_id")
        or (raw_obs.get("correlation_id") if raw_obs else "")
        or action_id
        or ""
    ).strip()
    correlation_id = redact_text(raw_correlation_id) if raw_correlation_id else ""

    return {
        "id": entry_id,
        "capture_id": capture_id,
        "index": index,
        "url": redacted_url,
        "method": method,
        "status": status,
        "timestamp": ts,
        "timestamp_iso": iso_str,
        "time": time_str,
        "source": source,
        "actor": actor,
        "session_id": session_id,
        "action_id": action_id,
        "correlation_id": correlation_id,
        "observation": {
            key: redact_text(url_scope.redact_url(str(raw_obs.get(key) or "")))
            for key in ("state_key", "exploration_method", "exploration_status", "exploration_error", "evidence_provenance", "source")
        } if raw_obs else {},
        "protocol": protocol,
        "protocol_supported": protocol_supported,
        "unsupported_reason": unsupported_reason,
        "request_content_type": req_ct,
        "request_size": req_size,
        "response_content_type": resp_ct,
        "response_size": resp_size,
        "is_binary": is_binary,
        "binary_metadata": binary_metadata,
        "is_redirect": is_redirect,
        "redirect_location": redirect_location,
        "capture_status": capture_status,
        "input_points": input_points,
        "input_point_kinds": input_point_kinds,
        "input_point_counts": input_point_counts,
        "request_headers": req_headers,
        "response_headers": resp_headers,
        "post_data_preview": post_preview,
        "response_preview": resp_preview,
    }


def _summarize_traffic_record(raw_record: dict[str, Any]) -> tuple[str, str, str, str, dict[str, bool]]:
    """ページ外レコード向けに集計用メタデータだけを軽量抽出する（純粋関数）。"""
    raw_url = str(raw_record.get("url") or "")
    method = str(raw_record.get("method") or "GET").upper()
    status_raw = raw_record.get("status")
    try:
        status: Optional[int] = int(status_raw) if status_raw is not None else None
    except (ValueError, TypeError):
        status = None
    status_key = str(status) if status is not None else "unknown"
    source = str(
        raw_record.get("source")
        or raw_record.get("actor")
        or raw_record.get("origin")
        or raw_record.get("transport")
        or "browser"
    ).lower()

    raw_obs = raw_record.get("observation") if isinstance(raw_record.get("observation"), Mapping) else None
    if raw_obs and isinstance(raw_obs.get("capture_status"), Mapping):
        c_state = str(raw_obs["capture_status"].get("state") or "captured")
    else:
        raw_post = raw_record.get("post_data")
        if raw_post is None and "request" in raw_record and isinstance(raw_record["request"], dict):
            raw_post = raw_record["request"].get("post_data")
        raw_resp_body = raw_record.get("response_body") or raw_record.get("body")
        req_headers = raw_record.get("request_headers") or raw_record.get("headers") or {}
        resp_headers = raw_record.get("response_headers") or {}
        is_auth_masked = raw_url == "[authentication]"
        truncated = bool(raw_record.get("request_body_truncated"))
        if not truncated and isinstance(raw_post, str) and len(raw_post) > MAX_PREVIEW_LENGTH:
            truncated = True
        if not truncated and isinstance(raw_resp_body, str) and len(raw_resp_body) > MAX_PREVIEW_LENGTH:
            truncated = True
        if truncated:
            c_state = "truncated"
        elif is_auth_masked:
            c_state = "omitted"
        elif (
            (raw_post is None and method not in ("GET", "HEAD", "OPTIONS"))
            or raw_resp_body is None
            or not req_headers
            or (not resp_headers and status is not None)
        ):
            c_state = "partial"
        else:
            c_state = "captured"

    req_headers_raw = raw_record.get("request_headers") or raw_record.get("headers") or {}
    raw_post_val = raw_record.get("post_data")
    if raw_post_val is None and "request" in raw_record and isinstance(raw_record["request"], dict):
        raw_post_val = raw_record["request"].get("post_data")
    if raw_obs and isinstance(raw_obs.get("input_points"), Mapping):
        ip_kinds = {
            k: bool(isinstance(v, Mapping) and v.get("present"))
            for k, v in raw_obs["input_points"].items()
        }
    else:
        parsed_ip = parse_input_points(raw_url, req_headers_raw if isinstance(req_headers_raw, Mapping) else {}, raw_post_val)
        ip_kinds = {k: v["present"] for k, v in parsed_ip.items()}
    return method, status_key, source, c_state, ip_kinds


def _matches_facet_filters(
    method_str: str,
    status_key: str,
    source_str: str,
    ip_kinds: Mapping[str, bool],
    raw_record: Mapping[str, Any],
    *,
    method_f: Optional[str],
    status_f: Optional[str],
    source_f: Optional[str],
    type_f: Optional[str],
) -> bool:
    """非機密のメタデータ項目だけで先に絞り込む（純粋関数）。"""
    if method_f and method_str.lower() != method_f:
        return False

    if status_f:
        try:
            st_num: Optional[int] = int(status_key)
        except (ValueError, TypeError):
            st_num = None
        if status_f == "2xx":
            if st_num is None or not (200 <= st_num < 300):
                return False
        elif status_f == "3xx":
            if st_num is None or not (300 <= st_num < 400):
                return False
        elif status_f == "4xx":
            if st_num is None or not (400 <= st_num < 500):
                return False
        elif status_f == "5xx":
            if st_num is None or st_num < 500:
                return False
        elif status_f.endswith("xx") and len(status_f) == 3 and status_f[0].isdigit():
            lo = int(status_f[0]) * 100
            if st_num is None or not (lo <= st_num < lo + 100):
                return False
        else:
            if st_num is None or st_num != int(status_f):
                return False

    if source_f and source_str.lower() != source_f:
        return False

    if type_f:
        if type_f in _VALID_INPUT_KINDS:
            if not ip_kinds.get(type_f):
                return False
        else:
            req_ct = ""
            resp_ct = ""
            for hdrs, is_req in (
                (raw_record.get("request_headers") or raw_record.get("headers") or {}, True),
                (raw_record.get("response_headers") or {}, False),
            ):
                if isinstance(hdrs, Mapping):
                    for hk, hv in hdrs.items():
                        if str(hk).lower() == "content-type" and hv:
                            safe_ct = output_masks.mask(url_scope.redact_kv_values(str(hv))).lower()
                            if is_req:
                                req_ct = safe_ct
                            else:
                                resp_ct = safe_ct
                            break
            if type_f not in req_ct and type_f not in resp_ct:
                return False

    return True


def _match_redacted_text_kind(
    entry: Mapping[str, Any],
    *,
    q_lower: Optional[str],
    url_f_lower: Optional[str],
    url_norm_target: Optional[str],
    url_base_target: Optional[str],
    url_match: str,
) -> Optional[str]:
    """伏せ字・切詰め後の表示フィールドのみに対して URL・文字列検索を行う（純粋関数）。

    生 URL や生ボディは一切参照せず、伏せ字前の値への一致を件数からも推測させない。
    一致種別（``"exact"`` / ``"base_only"``）または不一致 ``None`` を返す。
    """
    shown_url = str(entry.get("url") or "")
    match_kind = "exact"
    if url_f_lower:
        if url_match == "crosslink":
            norm_entry = _norm_link_url(shown_url)
            if norm_entry == url_norm_target:
                match_kind = "exact"
            elif _strip_query_url(norm_entry) == url_base_target:
                match_kind = "base_only"
            else:
                return None
        else:
            if url_f_lower not in shown_url.lower():
                return None

    if q_lower:
        if (
            q_lower not in shown_url.lower()
            and q_lower not in str(entry.get("method") or "").lower()
            and q_lower not in str(entry.get("post_data_preview") or "").lower()
            and q_lower not in str(entry.get("response_preview") or "").lower()
        ):
            return None

    return match_kind


def parse_traffic_records(
    lines_or_records: Iterable[str | dict[str, Any]],
    *,
    offset: int = 0,
    limit: Optional[int] = None,
    method: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    input_type: Optional[str] = None,
    q: Optional[str] = None,
    url_filter: Optional[str] = None,
    url_match: str = "contains",
    entry_id: Optional[str] = None,
    order: str = "asc",
    return_meta: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]] | tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Parse multiple JSONL lines or record dicts into safe projected entries and summary counts.

    Pure function: returns (projected_entries, summary_counts) or, when return_meta=True,
    (projected_entries, summary_counts, meta).
    When ``limit`` is provided, only entries inside the target page are projected/retained
    in memory while summary counts still cover the full stream.
    Text/URL filters run strictly against redacted projected fields only.
    Corrupt or empty lines are skipped gracefully.
    """
    entries: list[dict[str, Any]] = []
    methods_count: dict[str, int] = {}
    statuses_count: dict[str, int] = {}
    sources_count: dict[str, int] = {}
    capture_states_count: dict[str, int] = {}
    ip_counts: dict[str, int] = {
        "query": 0,
        "form": 0,
        "json": 0,
        "xml": 0,
        "multipart": 0,
        "cookie": 0,
        "header": 0,
        "graphql": 0,
    }

    safe_offset = max(0, min(MAX_PAGE_OFFSET, int(offset)))
    safe_limit = max(0, int(limit)) if limit is not None else None
    window_end = (safe_offset + safe_limit) if safe_limit is not None else None

    method_f = method.lower() if method else None
    status_f = status.lower() if status else None
    source_f = source.lower() if source else None
    type_f = input_type.lower() if input_type else None
    q_lower = q.lower() if q else None
    url_f_lower = url_filter.lower() if url_filter else None
    url_norm_target = _norm_link_url(url_filter) if (url_filter and url_match == "crosslink") else None
    url_base_target = _strip_query_url(url_norm_target) if url_norm_target else None
    need_redacted_match = bool(q_lower or url_f_lower)
    has_filter = bool(method_f or status_f or source_f or type_f or need_redacted_match)
    use_desc = order == "desc" and not entry_id
    use_crosslink_tiers = bool(url_f_lower and url_match == "crosslink")

    # entry_id 指定時は単一パスで該当ページだけを保持（メモリ O(limit)）
    resolved_entry_index: Optional[int] = None
    resolved_page_offset: Optional[int] = None
    entry_page_buf: list[dict[str, Any]] = []
    fallback_page_buf: list[dict[str, Any]] = []
    # order=desc は offset=0 の新しい方から limit 件のみ（deque(maxlen=limit) で有界）
    desc_buf: Optional[collections.deque[dict[str, Any]]] = (
        collections.deque(maxlen=safe_limit) if use_desc else None
    )
    # crosslink は 1 回の走査で完全一致と query 違いを別バッファへ積む（完全一致があればそれだけを返す）
    base_entries: list[dict[str, Any]] = []
    base_entry_page_buf: list[dict[str, Any]] = []
    base_resolved_entry_index: Optional[int] = None
    base_resolved_page_offset: Optional[int] = None
    base_desc_buf: Optional[collections.deque[dict[str, Any]]] = (
        collections.deque(maxlen=safe_limit) if (use_crosslink_tiers and use_desc) else None
    )
    base_matched_total = 0

    index = 0
    matched_total = 0

    for item in lines_or_records:
        rec: Optional[dict[str, Any]] = None
        if isinstance(item, dict):
            rec = item
        elif isinstance(item, str):
            line = item.strip()
            if not line:
                continue
            try:
                loaded = json.loads(line)
                if isinstance(loaded, dict):
                    rec = loaded
            except Exception:
                continue

        if not rec:
            continue

        # フィルタなし・昇順・entry_id なしの最速パス（既存挙動と同一）
        if not has_filter and not entry_id and not use_desc:
            in_window = window_end is None or (safe_offset <= index < window_end)
            if in_window:
                entry = project_traffic_entry(rec, index=index)
                entries.append(entry)
                m = entry["method"]
                s = str(entry["status"]) if entry["status"] is not None else "unknown"
                src = entry["source"]
                c_state = str((entry.get("capture_status") or {}).get("state") or "unknown")
                ip_kinds = entry["input_point_kinds"]
            else:
                m, s, src, c_state, ip_kinds = _summarize_traffic_record(rec)
            index += 1
            matched_total = index
        else:
            m, s, src, c_state, ip_kinds = _summarize_traffic_record(rec)
            projected_entry: Optional[dict[str, Any]] = None
            is_match = _matches_facet_filters(
                m, s, src, ip_kinds, rec,
                method_f=method_f, status_f=status_f, source_f=source_f, type_f=type_f,
            )
            match_kind: Optional[str] = "exact" if is_match else None
            if is_match and need_redacted_match:
                projected_entry = project_traffic_entry(rec, index=index)
                match_kind = _match_redacted_text_kind(
                    projected_entry,
                    q_lower=q_lower,
                    url_f_lower=url_f_lower,
                    url_norm_target=url_norm_target,
                    url_base_target=url_base_target,
                    url_match=url_match,
                )
                is_match = match_kind is not None

            if is_match and use_crosslink_tiers and match_kind == "base_only":
                b_idx = base_matched_total
                base_matched_total += 1
                if matched_total == 0:
                    if entry_id:
                        page_sz = safe_limit if (safe_limit and safe_limit > 0) else DEFAULT_PAGE_LIMIT
                        rec_id = (
                            projected_entry["id"]
                            if projected_entry is not None
                            else str(rec.get("id") or f"traffic_{index}")
                        )
                        cur_entry = projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                        if base_resolved_entry_index is None:
                            if b_idx % page_sz == 0:
                                base_entry_page_buf = []
                            base_entry_page_buf.append(cur_entry)
                            if window_end is None or (safe_offset <= b_idx < window_end):
                                base_entries.append(cur_entry)
                            if rec_id == entry_id:
                                base_resolved_entry_index = b_idx
                                base_resolved_page_offset = (b_idx // page_sz) * page_sz
                        else:
                            assert base_resolved_page_offset is not None
                            if b_idx < base_resolved_page_offset + page_sz:
                                base_entry_page_buf.append(cur_entry)
                    elif use_desc:
                        assert base_desc_buf is not None
                        cur_entry = projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                        base_desc_buf.append(cur_entry)
                    elif window_end is None or (safe_offset <= b_idx < window_end):
                        base_entries.append(
                            projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                        )
            elif is_match:
                match_idx = matched_total
                matched_total += 1
                if entry_id:
                    page_sz = safe_limit if (safe_limit and safe_limit > 0) else DEFAULT_PAGE_LIMIT
                    rec_id = (
                        projected_entry["id"]
                        if projected_entry is not None
                        else str(rec.get("id") or f"traffic_{index}")
                    )
                    if resolved_entry_index is None:
                        if match_idx % page_sz == 0:
                            entry_page_buf = []
                        cur_entry = projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                        entry_page_buf.append(cur_entry)
                        if window_end is None or (safe_offset <= match_idx < window_end):
                            fallback_page_buf.append(cur_entry)
                        if rec_id == entry_id:
                            resolved_entry_index = match_idx
                            resolved_page_offset = (match_idx // page_sz) * page_sz
                    else:
                        assert resolved_page_offset is not None
                        if match_idx < resolved_page_offset + page_sz:
                            cur_entry = projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                            entry_page_buf.append(cur_entry)
                elif use_desc:
                    assert desc_buf is not None
                    cur_entry = projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                    desc_buf.append(cur_entry)
                else:
                    in_window = window_end is None or (safe_offset <= match_idx < window_end)
                    if in_window:
                        entries.append(
                            projected_entry if projected_entry is not None else project_traffic_entry(rec, index=index)
                        )

            index += 1

        # Aggregate counts (always over full stream)
        methods_count[m] = methods_count.get(m, 0) + 1
        statuses_count[s] = statuses_count.get(s, 0) + 1
        sources_count[src] = sources_count.get(src, 0) + 1
        capture_states_count[c_state] = capture_states_count.get(c_state, 0) + 1

        for kind, val in ip_kinds.items():
            if val and kind in ip_counts:
                ip_counts[kind] += 1

    url_match_kind: Optional[str] = None
    effective_offset = 0 if use_desc else safe_offset
    if use_crosslink_tiers and matched_total == 0 and base_matched_total > 0:
        matched_total = base_matched_total
        url_match_kind = "base_only"
        if entry_id and base_resolved_entry_index is not None and base_resolved_page_offset is not None:
            entries = base_entry_page_buf
            effective_offset = base_resolved_page_offset
            resolved_entry_index = base_resolved_entry_index
        elif use_desc and base_desc_buf is not None:
            entries = list(reversed(base_desc_buf))
        else:
            entries = base_entries
    else:
        if use_crosslink_tiers:
            url_match_kind = "exact" if matched_total > 0 else "none"
        if entry_id:
            if resolved_entry_index is not None and resolved_page_offset is not None:
                entries = entry_page_buf
                effective_offset = resolved_page_offset
            else:
                entries = fallback_page_buf
        elif use_desc and desc_buf is not None:
            entries = list(reversed(desc_buf))

    counts = {
        "total": index,
        "methods": methods_count,
        "statuses": statuses_count,
        "sources": sources_count,
        "capture_states": capture_states_count,
        "input_points": ip_counts,
    }

    if return_meta:
        meta = {
            "matched_total": matched_total,
            "filtered": has_filter,
            "server_filtered": True,
            "effective_offset": effective_offset,
            "resolved_entry_index": resolved_entry_index,
            "url_match_kind": url_match_kind,
        }
        return entries, counts, meta
    return entries, counts


def read_traffic_log(
    scan_dir: Path | str,
    *,
    scan_id: str = "",
    offset: int = 0,
    limit: int = DEFAULT_PAGE_LIMIT,
    method: Optional[str] = None,
    status: Optional[str] = None,
    source: Optional[str] = None,
    input_type: Optional[str] = None,
    q: Optional[str] = None,
    url_filter: Optional[str] = None,
    url_match: str = "contains",
    entry_id: Optional[str] = None,
    order: str = "asc",
) -> dict[str, Any]:
    """Read and project traffic from a scan's http_requests.jsonl audit log.

    Handles absent and unreadable logs with explicit available=False reason.
    Limits and offsets are clamped to safe bounds for 10k+ log lines.
    """
    path = Path(scan_dir)
    target_scan_id = scan_id or path.name

    # Clamp offset/limit safely (backward-compatible bounds)
    safe_offset = max(0, min(MAX_PAGE_OFFSET, int(offset)))
    safe_limit = max(1, min(MAX_PAGE_LIMIT, int(limit)))

    validated, err = validate_traffic_query(
        method=method,
        status=status,
        source=source,
        input_type=input_type,
        q=q,
        url_filter=url_filter,
        url_match=url_match,
        entry_id=entry_id,
        order=order,
        offset=offset,
    )
    if err is not None:
        raise ValueError(err)

    if not path.exists():
        return _empty_traffic_response(
            target_scan_id, f"スキャンディレクトリが見つかりません ({path.name})", safe_offset, safe_limit
        )

    log_file = path / "http_requests.jsonl" if path.is_dir() else path
    if not log_file.is_file():
        return _empty_traffic_response(
            target_scan_id, "監査ログ (http_requests.jsonl) が存在しません", safe_offset, safe_limit
        )

    try:
        # Stream read line by line with replace decoding to avoid choking on partial UTF-8
        with open(log_file, "r", encoding="utf-8", errors="replace") as f:
            paginated, counts, meta = parse_traffic_records(
                f, offset=safe_offset, limit=safe_limit, return_meta=True, **validated,
            )
    except Exception as exc:
        logger.warning("Failed to read traffic log %s: %s", log_file, exc)
        return _empty_traffic_response(
            target_scan_id, f"監査ログの読み取りに失敗しました: {exc}", safe_offset, safe_limit
        )

    total = int(counts.get("total", 0))
    matched_total = int(meta["matched_total"])
    effective_offset = int(meta["effective_offset"])
    is_truncated = (effective_offset + len(paginated)) < matched_total

    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "reason": None,
        "scan_id": target_scan_id,
        "entries": paginated,
        "counts": counts,
        "total": total,
        "matched_total": matched_total,
        "filtered": bool(meta["filtered"]),
        "server_filtered": True,
        "resolved_entry_index": meta["resolved_entry_index"],
        "url_match_kind": meta["url_match_kind"],
        "offset": effective_offset,
        "limit": safe_limit,
        "truncated": is_truncated,
    }
