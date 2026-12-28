"""手動ブラウザ・Proxy・既存 Scanner の常時受動観測を統合する共通モジュール。

既存の capture / traffic / browser イベントを共通イベント封筒（Envelope）へ正規化し、
通信処理から分離された非同期パイプライン（capture → parse → enrich → knowledge/alert）で
冪等かつ受動的に処理する。

不変条件:
- 純粋受動: 観測を理由に HTTP リクエストの再送・リプレイ・追加送信を行わない。
- 安全側既定（fail closed）: 未設定・無効・停止中・スコープ外のイベントは記録しない。
- 二重正本を作らない: 永続化は既存の監査ログ（http_requests.jsonl）へ委譲し、
  新規 DB や新規 Scanner を作らない。
- 厳格な伏字: URL userinfo・機密クエリ・Authorization/Cookie/Set-Cookie・本文内秘匿値・
  手動入力値は既存の request_logger / url_scope 方針で伏字化する。
- LLM 非依存: LLM なしでも観測・解析・知識要約・UI 表示が完結する。
"""
from __future__ import annotations

from . import output_masks
import asyncio
import collections
from dataclasses import dataclass, field
import datetime
import hashlib
import html
import itertools
import json
import logging
import re
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Optional
from urllib.parse import parse_qsl, quote, quote_plus, unquote, unquote_plus, urlsplit

from wscan import request_logger, url_scope
from wscan.runtime_scope_guard import ScopePolicy, evaluate_scope
from wscan.tls_config import TLSConfig
from wscan.traffic_reader import MAX_PREVIEW_LENGTH, parse_input_points

logger = logging.getLogger(__name__)

OBSERVATION_ENVELOPE_VERSION: str = "1.0"
DEFAULT_RETENTION_MAX_EVENTS: int = 5000
DEFAULT_QUEUE_MAXSIZE: int = 2048

SUPPORTED_SOURCES: frozenset[str] = frozenset({
    "manual_browser",
    "proxy",
    "scanner",
    "browser",
    "httpx",
    "har_import",
})

SUPPORTED_PROTOCOLS: frozenset[str] = frozenset({"http", "https"})

# 既存アダプタごとの取得能力と未対応プロトコルの明示
ADAPTER_CAPABILITIES: dict[str, dict[str, Any]] = {
    "manual_browser": {
        "http_https": True,
        "headers": True,
        "body": False,
        "compression_header": True,
        "binary_metadata": True,
        "redirect": True,
        "browser_actions": True,
        "unsupported_protocols": ["ws", "wss", "grpc", "http3_raw"],
    },
    "scanner": {
        "http_https": True,
        "headers": True,
        "body": True,
        "compression_header": True,
        "binary_metadata": True,
        "redirect": True,
        "browser_actions": False,
        "unsupported_protocols": ["ws", "wss", "grpc"],
    },
    "browser": {
        "http_https": True,
        "headers": True,
        "body": True,
        "compression_header": True,
        "binary_metadata": True,
        "redirect": True,
        "browser_actions": True,
        "unsupported_protocols": ["ws", "wss", "grpc"],
    },
    "httpx": {
        "http_https": True,
        "headers": True,
        "body": False,
        "compression_header": True,
        "binary_metadata": True,
        "redirect": True,
        "browser_actions": False,
        "unsupported_protocols": ["ws", "wss", "grpc"],
    },
    "proxy": {
        "http_https": True,
        "headers": True,
        "body": True,
        "compression_header": True,
        "binary_metadata": True,
        "redirect": True,
        "browser_actions": False,
        "unsupported_protocols": ["ws", "wss", "grpc"],
    },
}

_BINARY_CONTENT_TYPE_PREFIXES = (
    "image/",
    "audio/",
    "video/",
    "font/",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/wasm",
    "application/protobuf",
    "application/grpc",
)

_RE_AUTH_BEARER = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)
_RE_AUTH_BASIC = re.compile(r"\b(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE)
_RE_URL_USERINFO = re.compile(r"\b(https?://)[^\s/?#@]+@", re.IGNORECASE)


def normalize_source(raw: Any) -> str:
    """イベント出自（source）を正規化する。"""
    val = str(raw or "").strip().lower()
    aliases = {
        "manual": "manual_browser",
        "manual_crawl": "manual_browser",
        "manual-browser": "manual_browser",
        "manual_browser": "manual_browser",
        "zap": "proxy",
        "burp": "proxy",
        "proxy_import": "proxy",
        "proxy": "proxy",
        "har": "har_import",
        "har_import": "har_import",
        "playwright": "browser",
        "browser": "browser",
        "scanner": "scanner",
        "scan": "scanner",
        "httpx": "httpx",
        "transport_capture": "scanner",
    }
    return aliases.get(val, val if val in SUPPORTED_SOURCES else "unknown")


def detect_protocol(url: str, headers: Optional[Mapping[str, Any]] = None) -> tuple[str, bool, Optional[str]]:
    """URL とヘッダからプロトコルと対応可否を判定する（純粋関数）。

    HTTP/HTTPS は対応済み。WebSocket・gRPC・その他スキームは未対応として理由を明示する。
    """
    raw_url = str(url or "").strip()
    scheme = ""
    if raw_url:
        try:
            scheme = (urlsplit(raw_url).scheme or "").lower()
        except Exception:
            scheme = ""

    hdrs = headers if isinstance(headers, Mapping) else {}
    lowered = {str(k).lower(): str(v).lower() for k, v in hdrs.items() if v is not None}
    upgrade = lowered.get("upgrade", "")
    content_type = lowered.get("content-type", "")

    if scheme in ("ws", "wss") or "websocket" in upgrade:
        proto = scheme if scheme in ("ws", "wss") else "ws"
        return proto, False, "websocket_not_supported_by_http_passive_observer"
    if "application/grpc" in content_type or scheme == "grpc":
        return "grpc", False, "grpc_streaming_not_supported_by_http_passive_observer"
    if scheme in SUPPORTED_PROTOCOLS:
        return scheme, True, None
    if not scheme:
        return "other", False, "missing_protocol_scheme"
    return scheme, False, f"unsupported_protocol:{scheme}"


def describe_tls_policy(tls_config: Optional[TLSConfig] = None) -> dict[str, Any]:
    """既存 TLSConfig と整合する非秘匿の TLS/CA 方針要約を返す（パスやパスワードは出さない）。"""
    if tls_config is None:
        return {
            "verify_tls": False,
            "has_custom_ca": False,
            "has_client_cert": False,
            "policy_aligned": True,
        }
    return {
        "verify_tls": bool(getattr(tls_config, "verify_tls", False)),
        "has_custom_ca": bool(tls_config.has_custom_ca()),
        "has_client_cert": bool(tls_config.has_client_certificate()),
        "policy_aligned": True,
    }


def _header_value(headers: Optional[Mapping[str, Any]], name: str) -> str:
    if not isinstance(headers, Mapping):
        return ""
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target and v is not None:
            return str(v).strip()
    return ""


MAX_OBSERVED_HEADERS: int = 128
MAX_HEADER_VALUE_LEN: int = 2048
MAX_RETAINED_ENDPOINTS: int = 1000
# ponytail: 64 KiB は capture envelope の総本文上限。必要なら preview/storage budget と fixture を揃えて上げる。
MAX_OBSERVATION_TEXT_CHARS: int = 65536
# ponytail: field 名256字・値4096字を解析境界にする。長い値を扱うならストリーミング比較と負荷fixtureを追加する。
MAX_REFLECTION_FIELD_NAME_CHARS: int = 256
MAX_REFLECTION_VALUE_CHARS: int = 4096
# ponytail: 秘密値が4 KiBを超えたら本文全体を伏字化し、部分マスク漏れを防ぐ。拡張時は置換負荷fixtureも増やす。
MAX_SECRET_VALUE_CHARS: int = 4096
MIN_REFLECTION_VALUE_CHARS: int = url_scope.MIN_SECRET_LEN
# ponytail: 入力128点・各20一致・全体200件で計算量とメタデータを制限。拡張時は比例上限も更新する。
MAX_REFLECTION_INPUTS: int = 128
MAX_REFLECTIONS_PER_FIELD: int = 20
MAX_REFLECTIONS_PER_ENVELOPE: int = 200
# ponytail: JSON は1024 node/深さ16までを観測する。大きな構造が必要なら fixture と負荷上限を更新する。
MAX_JSON_SCAN_NODES: int = 1024
MAX_JSON_SCAN_DEPTH: int = 16
# ponytail: 1 envelope あたり128 token ref、保持中10000 scope refs。規模を上げるときは retention 試験も拡張する。
MAX_TOKEN_OBSERVATIONS: int = 128
MAX_TOKEN_REF_STATES: int = 10000
# ponytail: 1本文128個まで置換候補にする。超過時は本文全体を伏字化し、拡張時は1-event置換コストも計測する。
MAX_MASKED_SECRET_VALUES: int = MAX_TOKEN_OBSERVATIONS
# ponytail: marker は500出現・5000 envelope まで検索。ページング導入時は cursor と併せて上限を見直す。
MAX_MARKER_OCCURRENCES: int = 500
MAX_MARKER_SCAN_ENVELOPES: int = 5000
MAX_MARKER_LENGTH: int = 256


def _request_values_for_observation(
    url: str, body: Any, headers: Mapping[str, Any],
) -> tuple[list[tuple[str, str, str]], bool]:
    """取得済みリクエストから値を一時抽出する（返却・保存対象は field 名と位置だけ）。"""
    values: list[tuple[str, str, str]] = []
    truncated = False

    def add(kind: str, name: Any, value: Any) -> None:
        nonlocal truncated
        field_name, field_value = str(name), str(value)
        if not field_name or len(field_name) > MAX_REFLECTION_FIELD_NAME_CHARS or len(field_value) > MAX_REFLECTION_VALUE_CHARS:
            truncated = True
            return
        item = (kind, field_name, field_value)
        if item in values:
            return
        if len(values) >= MAX_REFLECTION_INPUTS:
            truncated = True
            return
        values.append(item)
        if len(values) >= MAX_REFLECTION_INPUTS:
            truncated = True

    def parse_bounded(text: str) -> list[tuple[str, str]]:
        nonlocal truncated
        fields = text.split("&")
        if len(fields) >= MAX_REFLECTION_INPUTS:
            truncated = True
        return parse_qsl("&".join(fields[:MAX_REFLECTION_INPUTS]), keep_blank_values=True,
                         max_num_fields=MAX_REFLECTION_INPUTS)

    bounded_url = str(url or "")[:MAX_OBSERVATION_TEXT_CHARS]
    if len(str(url or "")) > MAX_OBSERVATION_TEXT_CHARS:
        truncated = True
    try:
        for key, value in parse_bounded(urlsplit(bounded_url).query):
            if value:
                add("query", key, value)
    except Exception:
        truncated = True
    for key, raw in itertools.islice(headers.items(), MAX_OBSERVED_HEADERS):
        name, full_value = str(key).strip(), str(raw or "")
        value = full_value[:MAX_HEADER_VALUE_LEN]
        if len(full_value) > MAX_HEADER_VALUE_LEN:
            truncated = True
        if name.lower() == "cookie":
            for pair in value.split(";"):
                cookie_name, sep, cookie_value = pair.strip().partition("=")
                if sep and cookie_value:
                    add("cookie", cookie_name.strip(), cookie_value.strip())
        elif name.lower() not in {"authorization", "proxy-authorization", "content-type", "content-length", "host", "user-agent"} and value:
            add("header", name, value)
    if isinstance(body, bytes):
        if len(body) > MAX_OBSERVATION_TEXT_CHARS:
            truncated = True
        body = body[:MAX_OBSERVATION_TEXT_CHARS].decode("utf-8", errors="replace")
    if isinstance(body, str):
        if len(body) > MAX_OBSERVATION_TEXT_CHARS:
            truncated = True
        body = body[:MAX_OBSERVATION_TEXT_CHARS]
    content_type = _header_value(headers, "content-type").lower()
    if isinstance(body, str) and body and "application/x-www-form-urlencoded" in content_type:
        try:
            for key, value in parse_bounded(body):
                if value:
                    add("form", key, value)
        except Exception:
            truncated = True
    if isinstance(body, str) and body and ("json" in content_type or body.lstrip().startswith(("{", "["))):
        try:
            parsed = json.loads(body)
            budget = [MAX_JSON_SCAN_NODES]
            def walk(node: Any, path: str = "") -> None:
                nonlocal truncated
                if budget[0] <= 0 or path.count("/") > MAX_JSON_SCAN_DEPTH:
                    truncated = True
                    return
                budget[0] -= 1
                if budget[0] <= 0:
                    truncated = True
                if isinstance(node, Mapping):
                    for key, value in node.items():
                        if budget[0] <= 0:
                            break
                        walk(value, f"{path}/{key}")
                elif isinstance(node, list):
                    for idx, value in enumerate(node):
                        if budget[0] <= 0:
                            truncated = True
                            break
                        walk(value, f"{path}/{idx}")
                elif node is not None and str(node):
                    add("json", path or "/", str(node))
            walk(parsed)
        except (ValueError, TypeError):
            pass
    return values, truncated


def analyze_passive_reflections(
    *, url: str, request_body: Any, request_headers: Mapping[str, Any], response_body: Any,
    truncated: bool = False, scope_id: str = "", dom_body: Any = None, dom_truncated: bool = False,
    method: str = "",
) -> list[dict[str, Any]]:
    """取得済み通信の値一致位置を観測化する。脆弱性判定や Finding 生成はしない。"""
    if isinstance(response_body, bytes):
        response_body = response_body.decode("utf-8", errors="replace")
    bodies: list[tuple[str, str, bool]] = []
    if response_body is not None:
        raw = response_body.decode("utf-8", errors="replace") if isinstance(response_body, bytes) else str(response_body)
        bodies.append(("http_body", raw[:MAX_OBSERVATION_TEXT_CHARS], bool(truncated or len(raw) > MAX_OBSERVATION_TEXT_CHARS)))
    if dom_body is not None:
        raw_dom = dom_body.decode("utf-8", errors="replace") if isinstance(dom_body, bytes) else str(dom_body)
        bodies.append(("dom", raw_dom[:MAX_OBSERVATION_TEXT_CHARS], bool(dom_truncated or len(raw_dom) > MAX_OBSERVATION_TEXT_CHARS)))
    if not bodies:
        return []
    matches: list[dict[str, Any]] = []
    request_values, cap_reached = _request_values_for_observation(url, request_body, request_headers)
    field_counts: dict[tuple[str, str], int] = {}
    for kind, field_name, value in request_values:
        if len(value) < MIN_REFLECTION_VALUE_CHARS:
            continue
        from wscan.injection_point import InjectionPoint
        location = {"query": "url_param", "form": "form", "json": "json_body", "cookie": "form", "header": "form"}.get(kind, "form")
        point_method = str(method or ("GET" if kind == "query" else "POST")).upper()
        point = InjectionPoint(location=location, url=url, parameter_id=field_name,
                               display_name=field_name, method=point_method)
        surface_key = "\0".join((kind, point.method, *point.stable_key_parts(), scope_id))
        surface_id = "surface_" + hashlib.sha256(surface_key.encode()).hexdigest()[:16]
        variants = ((value, "exact"), (html.escape(value, quote=True), "html_escaped"))
        for response_source, response, was_truncated in bodies:
            field_key = (surface_id, response_source)
            seen: set[tuple[int, str]] = set()
            for needle, match_kind in variants:
                if not needle or needle == value and match_kind != "exact":
                    continue
                if field_counts.get(field_key, 0) >= MAX_REFLECTIONS_PER_FIELD:
                    cap_reached = True
                    break
                start = 0
                while (offset := response.find(needle, start)) >= 0:
                    key = (offset, match_kind)
                    if key not in seen:
                        matches.append({"surface_ref_id": surface_id, "input_kind": kind,
                                        "input_location": field_name, "response_source": response_source,
                                        "response_offset": offset, "match_kind": match_kind,
                                        "truncated": was_truncated, "confidence": "text_match_observation"})
                        seen.add(key)
                        field_counts[field_key] = field_counts.get(field_key, 0) + 1
                        if field_counts[field_key] >= MAX_REFLECTIONS_PER_FIELD:
                            cap_reached = True
                            break
                        if len(matches) >= MAX_REFLECTIONS_PER_ENVELOPE:
                            cap_reached = True
                            break
                    start = offset + max(1, len(needle))
                if field_counts.get(field_key, 0) >= MAX_REFLECTIONS_PER_FIELD or len(matches) >= MAX_REFLECTIONS_PER_ENVELOPE:
                    break
            if len(matches) >= MAX_REFLECTIONS_PER_ENVELOPE:
                cap_reached = True
                break
        if len(matches) >= MAX_REFLECTIONS_PER_ENVELOPE:
            cap_reached = True
            break
    if cap_reached:
        for match in matches:
            match["truncated"] = True
    return sorted(matches, key=lambda item: (item["response_offset"], item["surface_ref_id"], item["match_kind"]))


def trace_passive_marker(envelopes: Iterable[Mapping[str, Any]], marker: str) -> dict[str, Any]:
    """保持済み envelope の本文 preview に対する無害な marker の時系列照会。"""
    needle = str(marker or "")
    if not needle.strip() or len(needle) > MAX_MARKER_LENGTH:
        return {"marker_ref_id": "", "first_seen": None, "occurrences": [], "truncated": False,
                "coverage": {"observations_scanned": 0}}
    inspected_plus_one = list(itertools.islice(envelopes, MAX_MARKER_SCAN_ENVELOPES + 1))
    scan_truncated = len(inspected_plus_one) > MAX_MARKER_SCAN_ENVELOPES
    inspected = inspected_plus_one[:MAX_MARKER_SCAN_ENVELOPES]
    marker_id = "marker_" + hashlib.sha256(needle.encode("utf-8")).hexdigest()[:16]
    occurrences: list[dict[str, Any]] = []
    occurrence_truncated = False
    for env in inspected:
        http = env.get("http") or {}
        for source, body, truncated in (
            ("http_body_preview", http.get("response_body_preview"), "response_body" in (env.get("capture_status") or {}).get("truncated_fields", [])),
            ("dom_preview", http.get("dom_preview"), bool((env.get("capture_status") or {}).get("dom_truncated"))),
        ):
            if not isinstance(body, str):
                continue
            start = 0
            while (offset := body.find(needle, start)) >= 0:
                occurrences.append({"observation_id": str(env.get("capture_id") or ""),
                                    "captured_at": float(env.get("captured_at") or 0),
                                    "source": str(env.get("source") or "unknown"),
                                    "response_source": source, "offset": offset, "truncated": truncated})
                if len(occurrences) >= MAX_MARKER_OCCURRENCES:
                    occurrence_truncated = True
                    break
                start = offset + max(1, len(needle))
            if occurrence_truncated:
                break
        if occurrence_truncated:
            break
    occurrences.sort(key=lambda item: (item["captured_at"], item["observation_id"], item["offset"]))
    return {"marker_ref_id": marker_id, "first_seen": occurrences[0] if occurrences else None,
            "occurrences": occurrences,
            "truncated": bool(scan_truncated or occurrence_truncated),
            "coverage": {"observations_scanned": len(inspected),
                         "scan_truncated": scan_truncated,
                         "truncated_bodies": sum("response_body" in (e.get("capture_status") or {}).get("truncated_fields", []) for e in inspected),
                         "dom_truncated": sum(bool((e.get("capture_status") or {}).get("dom_truncated")) for e in inspected)}}


def summarize_token_headers(request_headers: Mapping[str, Any], response_headers: Mapping[str, Any]) -> list[dict[str, Any]]:
    """既存 token_lifecycle の安全な参照IDで取得済み token header を要約する。"""
    from wscan.token_lifecycle import derive_token_ref_id
    observations: list[dict[str, Any]] = []
    for key, raw in itertools.islice(request_headers.items(), MAX_OBSERVED_HEADERS):
        if len(observations) >= MAX_TOKEN_OBSERVATIONS:
            break
        name = str(key).lower()
        value = str(raw or "")[:MAX_HEADER_VALUE_LEN]
        if name == "cookie":
            for part in value.split(";"):
                if len(observations) >= MAX_TOKEN_OBSERVATIONS:
                    break
                cookie_name, sep, cookie_value = part.strip().partition("=")
                if sep and cookie_value:
                    observations.append({"kind": "cookie", "name": cookie_name.strip(),
                                         "token_ref_id": derive_token_ref_id(cookie_value.strip()), "state": "present"})
        elif name == "authorization" and value.lower().startswith("bearer "):
            token = value[7:].strip()
            if token:
                observations.append({"kind": "bearer", "name": "authorization",
                                     "token_ref_id": derive_token_ref_id(token), "state": "present"})
        elif name in {"x-csrf-token", "csrf-token", "x-xsrf-token"} and value:
            observations.append({"kind": "csrf", "name": name,
                                 "token_ref_id": derive_token_ref_id(value), "state": "present"})
    for key, raw in itertools.islice(response_headers.items(), MAX_OBSERVED_HEADERS):
        if len(observations) >= MAX_TOKEN_OBSERVATIONS:
            break
        if str(key).lower() != "set-cookie":
            continue
        value = str(raw or "")[:MAX_HEADER_VALUE_LEN]
        cookie_name, sep, cookie_value = value.partition("=")
        if not sep:
            continue
        attrs = cookie_value.split(";")
        actual_value = attrs[0].strip()
        max_age = next((match for part in attrs[1:]
                        if (match := re.fullmatch(r"\s*max-age\s*=\s*(-?\d+)\s*", part, re.IGNORECASE))), None)
        deleted = bool(max_age and int(max_age.group(1)) <= 0)
        observations.append({"kind": "cookie", "name": cookie_name.strip(),
                             "token_ref_id": derive_token_ref_id(actual_value) if actual_value else "",
                             "state": "expired" if deleted else "present"})
    return observations[:MAX_TOKEN_OBSERVATIONS]


def _mask_observed_token_values(
    text: Any, request_headers: Mapping[str, Any], response_headers: Mapping[str, Any] | None = None,
    *, request_body: Any = None, url: str = "",
) -> Any:
    """取得済み通信から認識した秘密値とその符号化表現を本文から除去する。"""
    if not isinstance(text, (str, bytes)):
        return text
    raw = text.decode("utf-8", errors="replace") if isinstance(text, bytes) else text
    raw = output_masks.clip(raw, MAX_OBSERVATION_TEXT_CHARS)
    secrets: list[str] = []
    oversized_sensitive_value = False
    from wscan.token_lifecycle import is_token_field_name

    def add_secret(value: Any) -> None:
        nonlocal oversized_sensitive_value
        secret = str(value or "")
        if len(secret) > MAX_SECRET_VALUE_CHARS:
            oversized_sensitive_value = True
        elif secret:
            secrets.append(secret)

    def collect_headers(headers: Mapping[str, Any]) -> None:
        for key, value in itertools.islice(headers.items(), MAX_OBSERVED_HEADERS):
            name, val = str(key).strip().lower(), str(value or "")
            sensitive = name in {"cookie", "set-cookie", "authorization", "proxy-authorization"} or request_logger.is_sensitive_header(name)
            if len(val) > MAX_OBSERVATION_TEXT_CHARS and sensitive:
                oversized_sensitive_value = True
                continue
            val = val[:MAX_OBSERVATION_TEXT_CHARS]
            if name == "cookie":
                for part in re.split(r";\s*", val):
                    cookie_name, sep, cookie_value = part.partition("=")
                    if sep and cookie_value.strip():
                        add_secret(cookie_value.strip())
            elif name == "set-cookie":
                first_pair = val.split(";", 1)[0]
                _, sep, cookie_value = first_pair.partition("=")
                if sep and cookie_value.strip():
                    add_secret(cookie_value.strip())
            elif request_logger.is_sensitive_header(name):
                credentials = val.split(None, 1)
                add_secret(credentials[-1].strip() if credentials else val)
                if name not in {"authorization", "proxy-authorization"}:
                    add_secret(val.strip())
            elif name in {"authorization", "proxy-authorization"} and val:
                credentials = val.split(None, 1)
                add_secret(credentials[-1].strip() if len(credentials) > 1 else val.strip())

    req_headers = request_headers if isinstance(request_headers, Mapping) else {}
    resp_headers = response_headers if isinstance(response_headers, Mapping) else {}
    collect_headers(req_headers)
    if len(secrets) > MAX_TOKEN_OBSERVATIONS:
        oversized_sensitive_value = True
    request_header_secrets = secrets[:MAX_TOKEN_OBSERVATIONS]
    secrets.clear()
    collect_headers(resp_headers)
    if len(secrets) > MAX_TOKEN_OBSERVATIONS:
        oversized_sensitive_value = True
    response_header_secrets = secrets[:MAX_TOKEN_OBSERVATIONS]
    secrets.clear()
    try:
        parsed_url = urlsplit(str(url or "")[:MAX_OBSERVATION_TEXT_CHARS])
        if parsed_url.username:
            add_secret(parsed_url.username)
        if parsed_url.password:
            add_secret(parsed_url.password)
        for key, value in parse_qsl(parsed_url.query, keep_blank_values=True, max_num_fields=MAX_REFLECTION_INPUTS):
            if value and url_scope.is_sensitive_query_key(key):
                add_secret(value)
    except Exception:
        pass
    url_secrets = secrets[:MAX_TOKEN_OBSERVATIONS]
    if len(secrets) > MAX_TOKEN_OBSERVATIONS:
        oversized_sensitive_value = True
    secrets.clear()
    body = request_body.decode("utf-8", errors="replace") if isinstance(request_body, bytes) else str(request_body or "")
    body = body[:MAX_OBSERVATION_TEXT_CHARS]
    content_type = _header_value(req_headers, "content-type").lower()
    if "application/x-www-form-urlencoded" in content_type:
        try:
            for key, value in parse_qsl(body, keep_blank_values=True, max_num_fields=MAX_TOKEN_OBSERVATIONS):
                if value and (url_scope.is_sensitive_query_key(key) or is_token_field_name(key)):
                    add_secret(value)
        except ValueError:
            pass
    if "json" in content_type or body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(body)
            budget = [MAX_JSON_SCAN_NODES]
            def walk_secret_fields(node: Any, field_name: str = "", depth: int = 0) -> None:
                if budget[0] <= 0 or depth > MAX_JSON_SCAN_DEPTH:
                    return
                budget[0] -= 1
                if isinstance(node, Mapping):
                    for key, value in node.items():
                        if budget[0] <= 0:
                            break
                        walk_secret_fields(value, str(key), depth + 1)
                elif isinstance(node, list):
                    for value in node:
                        if budget[0] <= 0:
                            break
                        walk_secret_fields(value, field_name, depth + 1)
                elif node is not None and (url_scope.is_sensitive_query_key(field_name) or is_token_field_name(field_name)):
                    add_secret(node)
            walk_secret_fields(parsed)
        except (ValueError, TypeError):
            pass

    if oversized_sensitive_value:
        return "<redacted:oversize-sensitive-value>"
    body_secrets = secrets[:MAX_TOKEN_OBSERVATIONS]
    secrets = request_header_secrets + response_header_secrets + url_secrets + body_secrets
    if len(secrets) > MAX_MASKED_SECRET_VALUES:
        return "<redacted:oversize-sensitive-value>"

    # MIN_SECRET_LEN は意図的に短い値を本文全体から置換しない境界（例: theme=a）。
    min_length = url_scope.MIN_SECRET_LEN
    variants: set[str] = set()
    for secret in secrets:
        if len(secret) < min_length:
            continue
        json_escaped = json.dumps(secret, ensure_ascii=True)[1:-1]
        decoded = (unquote(secret), unquote_plus(secret))
        unicode_escaped = (json_escaped.replace("/", "\\/").replace("<", "\\u003c")
                           .replace(">", "\\u003e").replace("&", "\\u0026"))
        for variant in (secret, *decoded, html.escape(secret, quote=True), quote(secret, safe=""), quote_plus(secret), json_escaped, unicode_escaped):
            if variant and len(variant) >= min_length:
                variants.add(variant)
                variants.add(variant.lower())

    # 既存の redaction placeholder 中の断片（例: "dact"）を再置換しない。
    parts = re.split(r"(<redacted>)", raw, flags=re.IGNORECASE)
    for index in range(0, len(parts), 2):
        segment = parts[index]
        for variant in sorted(variants, key=len, reverse=True):
            segment = segment.replace(variant, "<redacted>")
        parts[index] = segment
    raw = "".join(parts)
    return raw


def _normalize_timestamp(raw: Any) -> float:
    """epoch 秒・ミリ秒・ISO-8601 文字列を epoch 秒（float）へ正規化する。"""
    if raw is None or raw == "":
        return time.time()
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val > 1e12:
            val /= 1000.0
        return val if val > 0 else time.time()
    text = str(raw).strip()
    if not text:
        return time.time()
    try:
        val = float(text)
        if val > 1e12:
            val /= 1000.0
        return val if val > 0 else time.time()
    except ValueError:
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        return datetime.datetime.fromisoformat(iso).timestamp()
    except Exception:
        return time.time()


def _redact_headers_safe(headers: Any) -> dict[str, str]:
    if not isinstance(headers, Mapping):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        if len(out) >= MAX_OBSERVED_HEADERS:
            break
        key = str(k).strip()
        if not key:
            continue
        val = "" if v is None else str(v)
        if request_logger.is_sensitive_header(key):
            out[key] = url_scope.REDACTED
        elif key.lower() == "location":
            redacted = url_scope.redact_url(val)
            out[key] = output_masks.clip(redacted, MAX_HEADER_VALUE_LEN)
        else:
            cleaned = request_logger.redact_text(val)
            out[key] = output_masks.clip(cleaned, MAX_HEADER_VALUE_LEN)
    return out


def _redact_observed_text_for_queue(
    text: Any, request_headers: Mapping[str, Any], response_headers: Mapping[str, Any],
    *, request_body: Any, url: str,
) -> Any:
    """本文全体を上限までマスクし、preview 長を適用せず queue に安全化して渡す。"""
    masked = _mask_observed_token_values(
        text, request_headers, response_headers, request_body=request_body, url=url,
    )
    if masked is None:
        return None
    raw = masked.decode("utf-8", errors="replace") if isinstance(masked, bytes) else str(masked)
    cleaned = request_logger.redact_text(output_masks.mask(raw)[:MAX_OBSERVATION_TEXT_CHARS])
    cleaned = url_scope.redact_kv_values(cleaned)
    cleaned = _RE_URL_USERINFO.sub(r"\1<redacted>@", cleaned)
    cleaned = _RE_AUTH_BEARER.sub(r"\1<redacted>", cleaned)
    return _RE_AUTH_BASIC.sub(r"\1<redacted>", cleaned)


def sanitize_raw_event_for_queue(
    raw_event: Mapping[str, Any],
    *,
    max_body_preview_chars: int = MAX_PREVIEW_LENGTH,
    scan_id: str = "",
    session_id: str = "",
    capture_bodies: bool = True,
) -> dict[str, Any]:
    """同期・非同期共通の前処理。上限まで伏字化してから envelope 側で preview 化する。"""
    sanitized = dict(raw_event)
    action_id = str(sanitized.get("action_id") or "")
    sanitized["action_id"] = action_id if re.fullmatch(r"act_[0-9a-f]{32}", action_id) else ""
    if sanitized.get("_observation_prepared"):
        return sanitized
    max_body_preview_chars = max(1, min(int(max_body_preview_chars), MAX_OBSERVATION_TEXT_CHARS))
    if scan_id and not sanitized.get("scan_id"):
        sanitized["scan_id"] = scan_id
    if session_id and not sanitized.get("session_id"):
        sanitized["session_id"] = session_id
    is_auth_masked = bool(sanitized.get("_authentication") or sanitized.get("authentication_active"))
    omitted_before_capture: list[str] = []
    if not is_auth_masked:
        raw_url = str(sanitized.get("url") or "")
        raw_req_hdrs = sanitized.get("request_headers") or sanitized.get("headers") or {}
        raw_resp_hdrs = sanitized.get("response_headers") or {}
        raw_post = sanitized.get("post_data")
        raw_resp = sanitized.get("response_body", sanitized.get("body"))
        raw_dom = sanitized.get("dom_snapshot") or sanitized.get("dom")

        def bounded_body(value: Any) -> Any:
            if isinstance(value, (bytes, bytearray)):
                return bytes(value[:MAX_OBSERVATION_TEXT_CHARS])
            if isinstance(value, str):
                return value[:MAX_OBSERVATION_TEXT_CHARS]
            return value

        raw_post_len = len(raw_post) if isinstance(raw_post, (str, bytes, bytearray)) else 0
        raw_resp_len = len(raw_resp) if isinstance(raw_resp, (str, bytes, bytearray)) else len(str(raw_resp or ""))
        raw_dom_len = len(raw_dom) if isinstance(raw_dom, (str, bytes, bytearray)) else len(str(raw_dom or ""))
        raw_post_size = len(raw_post) if isinstance(raw_post, (bytes, bytearray)) else len(str(raw_post).encode("utf-8", errors="replace")) if raw_post else 0
        raw_resp_size = len(raw_resp) if isinstance(raw_resp, (bytes, bytearray)) else len(str(raw_resp).encode("utf-8", errors="replace")) if raw_resp is not None else None
        post_for_mask = bounded_body(raw_post)
        response_for_match = bounded_body(raw_resp)
        dom_for_match = bounded_body(raw_dom)
        req_headers = raw_req_hdrs if isinstance(raw_req_hdrs, Mapping) else {}
        resp_headers = raw_resp_hdrs if isinstance(raw_resp_hdrs, Mapping) else {}
        req_is_binary, _ = extract_binary_metadata(_header_value(req_headers, "content-type"), raw_post)
        resp_is_binary, _ = extract_binary_metadata(_header_value(resp_headers, "content-type"), raw_resp)
        if (capture_bodies and not req_is_binary and not resp_is_binary
                and str(sanitized.get("event_kind") or "http_exchange") == "http_exchange"):
            sanitized["_passive_reflections"] = analyze_passive_reflections(
                url=raw_url,
                request_body=post_for_mask,
                request_headers=req_headers,
                response_body=response_for_match,
                truncated=bool(raw_event.get("response_body_truncated")) or raw_resp_len > max_body_preview_chars,
                scope_id=str(raw_event.get("assessment_id") or sanitized.get("scan_id") or sanitized.get("session_id") or ""),
                dom_body=dom_for_match,
                dom_truncated=bool(raw_event.get("dom_truncated")) or raw_dom_len > max_body_preview_chars,
                method=str(sanitized.get("method") or "GET"),
            )
        else:
            sanitized["_passive_reflections"] = []
        sanitized["_token_observations"] = summarize_token_headers(
            req_headers, resp_headers,
        )
        sanitized["_precomputed_input_points"] = parse_input_points(
            url_scope.redact_url(raw_url), _redact_headers_safe(req_headers),
            None if req_is_binary else post_for_mask,
        )
        sanitized["_precomputed_omitted_fields"] = omitted_before_capture
        sanitized["_observed_request_size"] = raw_post_size
        sanitized["_observed_response_size"] = raw_resp_size
        if not capture_bodies:
            if req_is_binary:
                _, req_bin_meta = extract_binary_metadata(_header_value(req_headers, "content-type"), raw_post)
                sanitized["_precomputed_req_binary"] = req_bin_meta
            elif raw_post is not None:
                omitted_before_capture.append("request_body")
            if resp_is_binary:
                _, resp_bin_meta = extract_binary_metadata(_header_value(resp_headers, "content-type"), raw_resp)
                sanitized["_precomputed_resp_binary"] = resp_bin_meta
            elif raw_resp is not None and str(sanitized.get("event_kind") or "http_exchange") not in ("browser_action", "navigation"):
                omitted_before_capture.append("response_body")
            if raw_dom is not None:
                omitted_before_capture.append("dom_snapshot")
            sanitized["_precomputed_omitted_fields"] = omitted_before_capture
            sanitized["post_data"] = None
            sanitized["response_body"] = None
            sanitized.pop("body", None)
            sanitized["dom_snapshot"] = None
            sanitized.pop("dom", None)
        else:
            if raw_post is not None:
                if req_is_binary:
                    _, req_bin_meta = extract_binary_metadata(_header_value(req_headers, "content-type"), raw_post)
                    sanitized["post_data"] = None
                    sanitized["_precomputed_req_binary"] = req_bin_meta
                else:
                    sanitized["post_data"] = _redact_observed_text_for_queue(
                        post_for_mask, req_headers, resp_headers, request_body=post_for_mask, url=raw_url)
                    if raw_post_len > max_body_preview_chars:
                        sanitized["request_body_truncated"] = True
            if raw_resp is not None:
                if resp_is_binary:
                    _, resp_bin_meta = extract_binary_metadata(_header_value(resp_headers, "content-type"), raw_resp)
                    sanitized["response_body"] = None
                    sanitized.pop("body", None)
                    sanitized["_precomputed_resp_binary"] = resp_bin_meta
                else:
                    safe_resp = _redact_observed_text_for_queue(
                        response_for_match, req_headers, resp_headers, request_body=post_for_mask, url=raw_url)
                    sanitized["response_body"] = safe_resp
                    sanitized.pop("body", None)
                    if raw_resp_len > max_body_preview_chars:
                        sanitized["response_body_truncated"] = True
            if raw_dom is not None:
                sanitized["dom_snapshot"] = _redact_observed_text_for_queue(
                    dom_for_match, req_headers, resp_headers, request_body=post_for_mask, url=raw_url)
                sanitized.pop("dom", None)
                sanitized["dom_truncated"] = bool(raw_event.get("dom_truncated")) or raw_dom_len > max_body_preview_chars

    if is_auth_masked:
        sanitized["url"] = "[authentication]"
        sanitized["request_headers"] = {}
        sanitized.pop("headers", None)
        sanitized["response_headers"] = {}
        sanitized["post_data"] = None
        sanitized["response_body"] = None
        sanitized.pop("body", None)
        sanitized["dom_snapshot"] = None
        sanitized.pop("dom", None)
        sanitized["_passive_reflections"] = []
        sanitized["_token_observations"] = []
        sanitized["_precomputed_omitted_fields"] = ["request_body", "response_body", "dom_snapshot"]
    else:
        raw_url = str(sanitized.get("url") or "")
        sanitized["url"] = url_scope.redact_url(raw_url)
        raw_req_hdrs = sanitized.get("request_headers") or sanitized.get("headers") or {}
        raw_resp_hdrs = sanitized.get("response_headers") or {}
        req_hdrs = _redact_headers_safe(raw_req_hdrs)
        resp_hdrs = _redact_headers_safe(raw_resp_hdrs)
        sanitized["request_headers"] = req_hdrs
        sanitized.pop("headers", None)
        sanitized["response_headers"] = resp_hdrs


    raw_action = sanitized.get("browser_action")
    if isinstance(raw_action, Mapping):
        sanitized["browser_action"] = {
            "action_type": str(raw_action.get("action_type") or ""),
            "target": output_masks.clip(request_logger.redact_text(str(raw_action.get("target") or "")), 128),
            "page_url": "[authentication]" if is_auth_masked else url_scope.redact_url(str(raw_action.get("page_url") or "")),
        }
    sanitized["_observation_prepared"] = True
    return sanitized


def _redact_preview(text: Any, *, max_len: int = MAX_PREVIEW_LENGTH) -> tuple[Optional[str], bool]:
    """本文を伏字化し、上限長で打ち切る。(preview, was_truncated) を返す。"""
    try:
        max_len = max(1, min(int(max_len), MAX_OBSERVATION_TEXT_CHARS))
    except (TypeError, ValueError):
        max_len = MAX_PREVIEW_LENGTH
    if text is None:
        return None, False
    if isinstance(text, bytes):
        try:
            too_long = len(text) > MAX_OBSERVATION_TEXT_CHARS
            raw = output_masks.clip(text.decode("utf-8", errors="replace"), MAX_OBSERVATION_TEXT_CHARS)
        except Exception:
            return None, False
    else:
        full = str(text)
        too_long = len(full) > MAX_OBSERVATION_TEXT_CHARS
        raw = output_masks.clip(full, MAX_OBSERVATION_TEXT_CHARS)
    if not raw:
        return "", False

    already_truncated = too_long or raw.endswith("...<truncated>")
    cleaned = request_logger.redact_text(raw)
    cleaned = url_scope.redact_kv_values(cleaned)
    cleaned = _RE_URL_USERINFO.sub(r"\1<redacted>@", cleaned)
    cleaned = _RE_AUTH_BEARER.sub(r"\1<redacted>", cleaned)
    cleaned = _RE_AUTH_BASIC.sub(r"\1<redacted>", cleaned)

    cleaned = output_masks.mask(cleaned)
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "...<truncated>", True
    return cleaned, already_truncated


def is_binary_content_type(content_type: str) -> bool:
    ct = (content_type or "").split(";")[0].strip().lower()
    if not ct:
        return False
    return any(ct.startswith(prefix) for prefix in _BINARY_CONTENT_TYPE_PREFIXES)


def extract_binary_metadata(
    content_type: str,
    body: Any,
    content_length: Optional[int] = None,
) -> tuple[bool, Optional[dict[str, Any]]]:
    """バイナリ応答/要求を判定し、生データではなくメタデータのみを返す。"""
    is_bin = is_binary_content_type(content_type)
    raw_bytes: Optional[bytes] = None
    if isinstance(body, (bytes, bytearray)):
        raw_bytes = bytes(body)
        if not is_bin:
            # NUL バイトを含む場合はバイナリ扱い
            is_bin = b"\x00" in raw_bytes[:512]
    elif isinstance(body, str) and "\x00" in body[:512]:
        is_bin = True

    if not is_bin:
        return False, None

    size_bytes = content_length
    sha256_prefix: Optional[str] = None
    if raw_bytes is not None:
        if size_bytes is None:
            size_bytes = len(raw_bytes)
        sha256_prefix = hashlib.sha256(raw_bytes).hexdigest()[:16]
    elif isinstance(body, str) and size_bytes is None:
        encoded = body.encode("utf-8", errors="replace")
        size_bytes = len(encoded)
        sha256_prefix = hashlib.sha256(encoded).hexdigest()[:16]

    return True, {
        "content_type": (content_type or "application/octet-stream").split(";")[0].strip(),
        "size_bytes": size_bytes,
        "sha256_prefix": sha256_prefix,
    }


def extract_redirect_info(
    status: Optional[int],
    response_headers: Optional[Mapping[str, Any]],
    *,
    redirected_from_id: Any = None,
) -> dict[str, Any]:
    """リダイレクト応答と遷移先（伏字済み）を抽出する。"""
    loc = _header_value(response_headers, "location")
    is_redir = bool(
        (status is not None and 300 <= status < 400)
        or loc
        or redirected_from_id
    )
    redacted_loc = url_scope.redact_url(loc) if loc else None
    return {
        "is_redirect": is_redir,
        "redirect_location": redacted_loc,
        "redirect_from_id": str(redirected_from_id) if redirected_from_id else None,
    }


def compute_dedup_key(
    *,
    source: str,
    scan_id: str,
    session_id: str,
    event_kind: str,
    method: str,
    url: str,
    status: Optional[int],
    capture_id: str = "",
    timestamp: float = 0.0,
    action_signature: str = "",
    state_key: str = "",
) -> str:
    """重複イベントを冪等に畳み込むための安定した dedup_key を生成する。

    明示的な capture_id があればそれを優先し、無い場合は
    (source, scan_id, session_id, event_kind, method, redacted_url, status, action_signature, 秒バケット)
    のハッシュを使う。
    """
    if capture_id:
        raw = f"cid|{source}|{scan_id}|{session_id}|{capture_id}"
    else:
        ts_bucket = int(timestamp) if timestamp > 0 else 0
        raw = (
            f"evt|{source}|{scan_id}|{session_id}|{event_kind}|"
            f"{method.upper()}|{url_scope.redact_url(url)}|{status}|{action_signature}|{ts_bucket}"
        )
    if state_key:
        raw += f"|state:{state_key}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


@dataclass(frozen=True)
class ObservationConfig:
    """検査単位の受動観測設定。未設定・無効時は fail closed。"""

    enabled: bool = False
    paused: bool = False
    sources: tuple[str, ...] = ("manual_browser", "proxy", "scanner", "browser", "httpx")
    target_urls: tuple[str, ...] = ()
    access_urls: tuple[str, ...] = ()
    exclude_urls: tuple[str, ...] = ()
    retention_max_events: int = DEFAULT_RETENTION_MAX_EVENTS
    retention_ttl_seconds: int = 0
    persist_to_audit_log: bool = True
    capture_bodies: bool = True
    max_body_preview_chars: int = MAX_PREVIEW_LENGTH
    scan_id: str = ""
    session_id: str = ""

    @classmethod
    def from_mapping(cls, raw: Optional[Mapping[str, Any]]) -> "ObservationConfig":
        """後方互換の dict.get(key, default) で設定を構築する。"""
        if not isinstance(raw, Mapping):
            return cls()
        raw_sources = raw.get("sources")
        if isinstance(raw_sources, (list, tuple, set)):
            sources = tuple(
                dict.fromkeys(
                    normalize_source(s) for s in raw_sources if str(s or "").strip()
                )
            )
        else:
            sources = cls.sources

        def _tuple_urls(key: str) -> tuple[str, ...]:
            val = raw.get(key, ())
            if isinstance(val, str):
                return tuple(u.strip() for u in val.splitlines() if u.strip())
            if isinstance(val, (list, tuple, set)):
                return tuple(str(u).strip() for u in val if str(u or "").strip())
            return ()

        try:
            max_events = max(1, min(100_000, int(raw.get("retention_max_events", DEFAULT_RETENTION_MAX_EVENTS))))
        except (TypeError, ValueError):
            max_events = DEFAULT_RETENTION_MAX_EVENTS

        try:
            ttl = max(0, int(raw.get("retention_ttl_seconds", 0)))
        except (TypeError, ValueError):
            ttl = 0

        try:
            max_preview = max(32, min(4096, int(raw.get("max_body_preview_chars", MAX_PREVIEW_LENGTH))))
        except (TypeError, ValueError):
            max_preview = MAX_PREVIEW_LENGTH

        return cls(
            enabled=bool(raw.get("enabled", False)),
            paused=bool(raw.get("paused", False)),
            sources=sources,
            target_urls=_tuple_urls("target_urls"),
            access_urls=_tuple_urls("access_urls"),
            exclude_urls=_tuple_urls("exclude_urls"),
            retention_max_events=max_events,
            retention_ttl_seconds=ttl,
            persist_to_audit_log=bool(raw.get("persist_to_audit_log", True)),
            capture_bodies=bool(raw.get("capture_bodies", True)),
            max_body_preview_chars=max_preview,
            scan_id=str(raw.get("scan_id", "") or "").strip(),
            session_id=str(raw.get("session_id", "") or "").strip(),
        )

    def scope_policy(self) -> ScopePolicy:
        return ScopePolicy(
            target_urls=self.target_urls,
            access_urls=self.access_urls,
            exclude_urls=self.exclude_urls,
        )

    def to_public_dict(self) -> dict[str, Any]:
        """UI/API 向けに非秘匿の設定状態を返す。"""
        return {
            "enabled": self.enabled,
            "paused": self.paused,
            "sources": list(self.sources),
            "target_urls": url_scope.redact_config_lines(self.target_urls),
            "access_urls": url_scope.redact_config_lines(self.access_urls),
            "exclude_urls": url_scope.redact_config_lines(self.exclude_urls),
            "scope_configured": self.scope_policy().is_configured,
            "retention_max_events": self.retention_max_events,
            "retention_ttl_seconds": self.retention_ttl_seconds,
            "persist_to_audit_log": self.persist_to_audit_log,
            "capture_bodies": self.capture_bodies,
            "max_body_preview_chars": self.max_body_preview_chars,
            "scan_id": self.scan_id,
            "session_id": self.session_id,
        }


def build_observation_envelope(
    raw_event: Mapping[str, Any],
    *,
    scope_policy: Optional[ScopePolicy] = None,
    tls_config: Optional[TLSConfig] = None,
    scan_id: str = "",
    session_id: str = "",
    storage_status: str = "memory_only",
    capture_bodies: bool = True,
    max_body_preview_chars: int = MAX_PREVIEW_LENGTH,
) -> dict[str, Any]:
    """各種アダプタの生イベントを共通の Observation Envelope（dict）へ正規化する（純粋関数）。

    生シークレットは一切保持せず、欠損・省略・truncation・保存状態を明示的に区別する。
    """
    max_body_preview_chars = max(1, min(int(max_body_preview_chars), MAX_OBSERVATION_TEXT_CHARS))
    raw_event = sanitize_raw_event_for_queue(
        raw_event, max_body_preview_chars=max_body_preview_chars, scan_id=scan_id,
        session_id=session_id, capture_bodies=capture_bodies,
    )
    source = normalize_source(raw_event.get("source") or raw_event.get("transport") or raw_event.get("origin"))
    actor = str(raw_event.get("actor") or ("human" if source == "manual_browser" else source) or "unknown").strip()
    exploration = {
        key: output_masks.clip(request_logger.redact_text(url_scope.redact_url(str(raw_event[key]))), 256)
        for key in ("exploration_method", "state_key", "evidence_provenance", "exploration_status", "exploration_error")
        if raw_event.get(key) not in (None, "")
    }
    action_id = str(raw_event.get("action_id") or "")
    if not re.fullmatch(r"act_[0-9a-f]{32}", action_id):
        action_id = ""
    event_kind = str(raw_event.get("event_kind") or "http_exchange").strip()
    is_auth_masked = bool(raw_event.get("_authentication") or raw_event.get("authentication_active"))

    raw_url = str(raw_event.get("url") or "")
    redacted_url = "[authentication]" if is_auth_masked else url_scope.redact_url(raw_url)
    method = str(raw_event.get("method") or ("ACTION" if event_kind == "browser_action" else "GET")).upper()

    status_raw = raw_event.get("status")
    try:
        status: Optional[int] = int(status_raw) if status_raw is not None else None
    except (TypeError, ValueError):
        status = None

    ts_raw = raw_event.get("captured_at") or raw_event.get("ts") or raw_event.get("timestamp")
    captured_at = _normalize_timestamp(ts_raw)
    try:
        captured_at_iso = datetime.datetime.fromtimestamp(captured_at, tz=datetime.timezone.utc).isoformat()
    except Exception:
        captured_at_iso = ""

    raw_req_headers = raw_event.get("request_headers") or raw_event.get("headers") or {}
    raw_resp_headers = raw_event.get("response_headers") or {}

    if is_auth_masked:
        # 認証マスク済みイベントは URL がプレースホルダとなるため未対応プロトコルへ誤分類しない
        protocol, protocol_supported, unsupported_reason = "http", True, None
    else:
        protocol, protocol_supported, unsupported_reason = detect_protocol(raw_url, raw_req_headers)
        if not protocol_supported and event_kind == "http_exchange":
            event_kind = "unsupported_protocol"

    # スコープ判定（未設定・認証マスク時は安全側）
    if is_auth_masked:
        scope_info = {"allowed": True, "reason": "authentication_redacted", "matched_target": ""}
    elif scope_policy is None or not scope_policy.is_configured:
        scope_info = {"allowed": False, "reason": "scope_not_configured", "matched_target": ""}
    elif not protocol_supported:
        # 未対応プロトコル（ws/wss/grpc 等）も明示スコープ外のホストは fail closed で拒否する。
        mapped_url = raw_url
        lower_url = raw_url.lower()
        if lower_url.startswith("wss://"):
            mapped_url = "https://" + raw_url[6:]
        elif lower_url.startswith("ws://"):
            mapped_url = "http://" + raw_url[5:]
        elif lower_url.startswith("grpc://"):
            mapped_url = "https://" + raw_url[7:]
        decision = evaluate_scope(mapped_url, scope_policy)
        if decision.allowed:
            scope_info = {
                "allowed": True,
                "reason": "protocol_unsupported_metadata_only",
                "matched_target": url_scope.redact_url(decision.target) if decision.target else "",
            }
        else:
            scope_info = {
                "allowed": False,
                "reason": str(decision.reason),
                "matched_target": "",
            }
    else:
        decision = evaluate_scope(raw_url, scope_policy)
        scope_info = {
            "allowed": bool(decision.allowed),
            "reason": str(decision.reason),
            "matched_target": url_scope.redact_url(decision.target) if decision.target else "",
        }

    req_headers = {} if is_auth_masked else _redact_headers_safe(raw_req_headers)
    resp_headers = {} if is_auth_masked else _redact_headers_safe(raw_resp_headers)

    req_ct = _header_value(req_headers, "content-type")
    resp_ct = _header_value(resp_headers, "content-type")
    req_encoding = _header_value(req_headers, "content-encoding")
    resp_encoding = _header_value(resp_headers, "content-encoding")

    def _int_header(hdrs: Mapping[str, str], key: str) -> Optional[int]:
        raw_val = _header_value(hdrs, key)
        if not raw_val:
            return None
        try:
            return max(0, int(raw_val))
        except (TypeError, ValueError):
            return None

    req_cl = _int_header(req_headers, "content-length")
    resp_cl = _int_header(resp_headers, "content-length")

    raw_post = raw_event.get("post_data")
    raw_resp_body = raw_event.get("response_body")
    if raw_resp_body is None:
        raw_resp_body = raw_event.get("body")

    missing_fields: list[str] = []
    omitted_fields: list[str] = []
    truncated_fields: list[str] = []
    omitted_fields.extend(raw_event.get("_precomputed_omitted_fields") or [])

    if is_auth_masked:
        omitted_fields.extend(["auth_url", "auth_headers", "auth_body"])

    # バイナリ判定（本文は展開せずメタデータのみ保持）
    pre_req_bin = raw_event.get("_precomputed_req_binary")
    if isinstance(pre_req_bin, Mapping):
        req_is_bin, req_bin_meta = True, dict(pre_req_bin)
    else:
        req_is_bin, req_bin_meta = extract_binary_metadata(req_ct, raw_post, req_cl)
    pre_resp_bin = raw_event.get("_precomputed_resp_binary")
    if isinstance(pre_resp_bin, Mapping):
        resp_is_bin, resp_bin_meta = True, dict(pre_resp_bin)
    else:
        resp_is_bin, resp_bin_meta = extract_binary_metadata(resp_ct, raw_resp_body, resp_cl)
    is_binary = req_is_bin or resp_is_bin
    binary_metadata = resp_bin_meta or req_bin_meta

    # リクエスト本文の状態分類
    req_body_preview: Optional[str] = None
    if is_auth_masked:
        req_body_status = "omitted_auth"
    elif method in ("GET", "HEAD", "OPTIONS") and raw_post is None:
        req_body_status = "not_applicable"
    elif req_is_bin:
        req_body_status = "omitted_binary"
        omitted_fields.append("request_body_binary")
    elif not capture_bodies:
        req_body_status = "omitted"
        if raw_post is not None:
            omitted_fields.append("request_body")
    elif raw_post is None:
        req_body_status = "missing"
        if method in ("POST", "PUT", "PATCH"):
            missing_fields.append("request_body")
    else:
        req_body_preview, req_trunc = _redact_preview(raw_post, max_len=max_body_preview_chars)
        if req_trunc or bool(raw_event.get("request_body_truncated")):
            req_body_status = "truncated"
            truncated_fields.append("request_body")
        else:
            req_body_status = "captured"

    # レスポンス本文の状態分類
    resp_body_preview: Optional[str] = None
    if is_auth_masked:
        resp_body_status = "omitted_auth"
    elif event_kind in ("browser_action", "navigation"):
        resp_body_status = "not_applicable"
    elif resp_is_bin:
        resp_body_status = "omitted_binary"
        omitted_fields.append("response_body_binary")
    elif not capture_bodies:
        resp_body_status = "omitted"
        if raw_resp_body is not None:
            omitted_fields.append("response_body")
    elif raw_resp_body is None:
        resp_body_status = "missing"
        if event_kind == "http_exchange":
            missing_fields.append("response_body")
    else:
        resp_body_preview, resp_trunc = _redact_preview(raw_resp_body, max_len=max_body_preview_chars)
        if resp_trunc or bool(raw_event.get("response_body_truncated")):
            resp_body_status = "truncated"
            truncated_fields.append("response_body")
        else:
            resp_body_status = "captured"

    if not req_headers and event_kind == "http_exchange" and not is_auth_masked:
        missing_fields.append("request_headers")
    if not resp_headers and event_kind == "http_exchange" and status is not None and not is_auth_masked:
        missing_fields.append("response_headers")

    # 総合 capture_status.state
    if not protocol_supported:
        overall_state = "unsupported"
    elif truncated_fields:
        overall_state = "truncated"
    elif omitted_fields:
        overall_state = "omitted"
    elif missing_fields:
        overall_state = "partial"
    else:
        overall_state = "captured"

    req_size = req_cl if req_cl is not None else raw_event.get("_observed_request_size", (
        len(raw_post) if isinstance(raw_post, (bytes, bytearray))
        else len(str(raw_post).encode("utf-8", errors="replace")) if raw_post
        else 0
    ))
    resp_size = resp_cl if resp_cl is not None else raw_event.get("_observed_response_size", (
        len(raw_resp_body) if isinstance(raw_resp_body, (bytes, bytearray))
        else len(str(raw_resp_body).encode("utf-8", errors="replace")) if raw_resp_body is not None
        else None
    ))

    redirect_info = extract_redirect_info(
        status,
        raw_resp_headers if not is_auth_masked else {},
        redirected_from_id=raw_event.get("redirect_from_id") or raw_event.get("_redirected_from_req_id"),
    )

    input_points = raw_event.get("_precomputed_input_points")
    if not isinstance(input_points, Mapping) or event_kind != "http_exchange" or not protocol_supported or is_auth_masked:
        input_points = (
            parse_input_points(redacted_url, req_headers, None if (is_auth_masked or req_is_bin) else raw_post)
            if (event_kind == "http_exchange" and protocol_supported and not is_auth_masked)
            else {
                k: {"present": False, "count": 0}
                for k in ("query", "form", "json", "xml", "multipart", "cookie", "header", "graphql")
            }
        )
    raw_dom = raw_event.get("dom_snapshot") or raw_event.get("dom")
    reflections = raw_event.get("_passive_reflections")
    if not isinstance(reflections, list):
        reflections = []
        if event_kind == "http_exchange" and not is_auth_masked and capture_bodies and not req_is_bin and not resp_is_bin:
            reflections = analyze_passive_reflections(
                url=raw_url,
                request_body=raw_post[:max_body_preview_chars] if isinstance(raw_post, (str, bytes)) else raw_post,
                request_headers=raw_req_headers if isinstance(raw_req_headers, Mapping) else {},
                response_body=raw_resp_body[:max_body_preview_chars] if isinstance(raw_resp_body, (str, bytes)) else raw_resp_body,
                truncated=resp_body_status == "truncated",
                scope_id=str(raw_event.get("assessment_id") or raw_event.get("scan_id") or scan_id or raw_event.get("session_id") or session_id),
                dom_body=raw_dom[:max_body_preview_chars] if isinstance(raw_dom, (str, bytes)) else raw_dom,
                dom_truncated=bool(raw_event.get("dom_truncated")) or (isinstance(raw_dom, (str, bytes)) and len(raw_dom) > max_body_preview_chars),
                method=method,
            )
    elif not capture_bodies or req_is_bin or resp_is_bin or event_kind != "http_exchange" or is_auth_masked:
        reflections = []
    token_observations = raw_event.get("_token_observations")
    if not isinstance(token_observations, list):
        token_observations = summarize_token_headers(
            raw_req_headers if isinstance(raw_req_headers, Mapping) else {},
            raw_resp_headers if isinstance(raw_resp_headers, Mapping) else {},
        ) if event_kind == "http_exchange" and not is_auth_masked else []
    dom_preview, dom_truncated = _redact_preview(raw_dom, max_len=max_body_preview_chars) \
        if raw_dom is not None and not is_auth_masked and capture_bodies else (None, False)

    # ブラウザ操作メタデータ（入力生値は保持しない）
    browser_action = None
    raw_action = raw_event.get("browser_action")
    if isinstance(raw_action, Mapping):
        browser_action = {
            "action_type": str(raw_action.get("action_type") or event_kind),
            "target": output_masks.clip(request_logger.redact_text(str(raw_action.get("target") or "")), 128),
            "page_url": url_scope.redact_url(str(raw_action.get("page_url") or raw_url)),
            "value_redacted": True,
        }

    eff_scan_id = str(raw_event.get("scan_id") or scan_id or "")
    eff_session_id = str(raw_event.get("session_id") or session_id or "")
    explicit_cid = str(raw_event.get("capture_id") or raw_event.get("id") or "")
    action_sig = (
        f"{browser_action['action_type']}:{browser_action['target']}"
        if isinstance(browser_action, dict)
        else ""
    )
    dedup_key = compute_dedup_key(
        source=source,
        scan_id=eff_scan_id,
        session_id=eff_session_id,
        event_kind=event_kind,
        method=method,
        url=redacted_url,
        status=status,
        capture_id=explicit_cid,
        timestamp=captured_at,
        action_signature=action_sig,
        state_key=exploration.get("state_key", ""),
    )
    capture_id = explicit_cid or f"obs_{dedup_key[:16]}"

    return {
        "schema_version": OBSERVATION_ENVELOPE_VERSION,
        "capture_id": capture_id,
        "dedup_key": dedup_key,
        "source": source,
        "event_kind": event_kind,
        "protocol": protocol,
        "protocol_supported": protocol_supported,
        "unsupported_reason": unsupported_reason,
        "actor": actor,
        **exploration,
        "scope": scope_info,
        "scan_id": eff_scan_id,
        "session_id": eff_session_id,
        "action_id": action_id,
        "captured_at": captured_at,
        "captured_at_iso": captured_at_iso,
        "tls_policy": describe_tls_policy(tls_config),
        "http": {
            "method": method,
            "url": redacted_url,
            "status": status,
            "request_headers": req_headers,
            "response_headers": resp_headers,
            "request_content_type": req_ct,
            "response_content_type": resp_ct,
            "request_encoding": req_encoding,
            "response_encoding": resp_encoding,
            "request_size": req_size,
            "response_size": resp_size,
            "is_binary": is_binary,
            "binary_metadata": binary_metadata,
            "is_redirect": redirect_info["is_redirect"],
            "redirect_location": redirect_info["redirect_location"],
            "redirect_from_id": redirect_info["redirect_from_id"],
            "request_body_preview": req_body_preview,
            "response_body_preview": resp_body_preview,
            "input_points": input_points,
            "passive_reflections": reflections,
            "dom_preview": dom_preview,
            "token_observations": token_observations,
        },
        "browser_action": browser_action,
        "capture_status": {
            "state": overall_state,
            "request_body_status": req_body_status,
            "response_body_status": resp_body_status,
            "missing_fields": list(dict.fromkeys(missing_fields)),
            "omitted_fields": list(dict.fromkeys(omitted_fields)),
            "truncated_fields": list(dict.fromkeys(truncated_fields)),
            "dom_truncated": bool(dom_truncated or raw_event.get("dom_truncated")),
            "storage_status": storage_status,
        },
    }


def from_network_capture_pair(
    pair: Mapping[str, Any],
    *,
    source: str = "scanner",
    actor: str = "browser",
    scan_id: str = "",
    session_id: str = "",
) -> dict[str, Any]:
    """NetworkCapture の request/response ペアをパイプライン入力形式へ変換する。"""
    req = pair.get("request", {}) or {}
    resp = pair.get("response", {}) or {}
    req_id = req.get("_req_id") or resp.get("_req_id")
    seq = req.get("_capture_sequence")
    cid = f"net_{req_id}_{seq}" if req_id is not None else ""
    body = resp.get("body")
    body_truncated = isinstance(body, str) and len(body) >= 50000
    return {
        "capture_id": cid,
        "source": source,
        "actor": pair.get("actor", actor),
        "event_kind": "http_exchange",
        "scan_id": scan_id,
        "session_id": pair.get("session_id", session_id),
        "action_id": str(pair.get("action_id", "")),
        "method": req.get("method", "GET"),
        "url": req.get("url") or resp.get("url") or "",
        "request_headers": req.get("headers") or {},
        "post_data": req.get("post_data"),
        "status": resp.get("status"),
        "response_headers": resp.get("headers") or {},
        "response_body": body,
        "response_body_truncated": body_truncated,
        "redirect_from_id": req.get("_redirected_from_req_id"),
        "captured_at": req.get("timestamp") or resp.get("timestamp") or time.time(),
        "_authentication": bool(req.get("_authentication")),
    }


def from_manual_crawl_event(
    *,
    event_kind: str,
    url: str,
    method: str = "GET",
    status: Optional[int] = None,
    request_headers: Optional[Mapping[str, Any]] = None,
    response_headers: Optional[Mapping[str, Any]] = None,
    action_type: str = "",
    action_target: str = "",
    scan_id: str = "",
    session_id: str = "",
    capture_id: str = "",
) -> dict[str, Any]:
    """ManualCrawlSession の操作・遷移・通信イベントをパイプライン入力形式へ変換する。"""
    raw: dict[str, Any] = {
        "capture_id": capture_id,
        "source": "manual_browser",
        "actor": "human",
        "event_kind": event_kind,
        "scan_id": scan_id,
        "session_id": session_id,
        "method": method,
        "url": url,
        "status": status,
        "request_headers": dict(request_headers or {}),
        "response_headers": dict(response_headers or {}),
        "captured_at": time.time(),
    }
    if action_type:
        raw["browser_action"] = {
            "action_type": action_type,
            "target": action_target,
            "page_url": url,
        }
    return raw


def from_proxy_item(
    item: Mapping[str, Any],
    *,
    scan_id: str = "",
    session_id: str = "",
) -> dict[str, Any]:
    """proxy_importer / HAR 由来レコードをパイプライン入力形式へ変換する。"""
    return {
        "capture_id": str(item.get("id") or item.get("capture_id") or ""),
        "source": "proxy",
        "actor": "proxy",
        "event_kind": "http_exchange",
        "scan_id": scan_id,
        "session_id": session_id,
        "method": item.get("method", "GET"),
        "url": item.get("url", ""),
        "request_headers": item.get("request_headers") or item.get("headers") or {},
        "post_data": item.get("post_data") if "post_data" in item else item.get("body"),
        "status": item.get("status"),
        "response_headers": item.get("response_headers") or {},
        "response_body": item.get("response_body"),
        "captured_at": item.get("ts") or item.get("timestamp") or time.time(),
    }


def compact_envelope_for_audit_log(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """http_requests.jsonl へ添付する軽量・非秘匿の観測メタデータを生成する。"""
    http = envelope.get("http", {}) or {}
    return {
        "schema_version": envelope.get("schema_version", OBSERVATION_ENVELOPE_VERSION),
        "capture_id": envelope.get("capture_id", ""),
        "dedup_key": envelope.get("dedup_key", ""),
        "source": envelope.get("source", "unknown"),
        "event_kind": envelope.get("event_kind", "http_exchange"),
        **{key: output_masks.clip(request_logger.redact_text(url_scope.redact_url(str(envelope.get(key) or ""))), 256)
           for key in ("state_key", "exploration_method", "exploration_status", "exploration_error", "evidence_provenance")},
        "protocol": envelope.get("protocol", "http"),
        "protocol_supported": bool(envelope.get("protocol_supported", True)),
        "unsupported_reason": envelope.get("unsupported_reason"),
        "actor": envelope.get("actor", "unknown"),
        "scope": envelope.get("scope", {}),
        "scan_id": envelope.get("scan_id", ""),
        "session_id": envelope.get("session_id", ""),
        "action_id": envelope.get("action_id", ""),
        "captured_at": envelope.get("captured_at", 0.0),
        "captured_at_iso": envelope.get("captured_at_iso", ""),
        "tls_policy": envelope.get("tls_policy", {}),
        "content_encoding": {
            "request": http.get("request_encoding", ""),
            "response": http.get("response_encoding", ""),
        },
        "is_binary": bool(http.get("is_binary", False)),
        "binary_metadata": http.get("binary_metadata"),
        "is_redirect": bool(http.get("is_redirect", False)),
        "redirect_location": http.get("redirect_location"),
        "browser_action": envelope.get("browser_action"),
        "capture_status": envelope.get("capture_status", {}),
    }


class PassiveObservationPipeline:
    """capture → parse → enrich → knowledge/alert を非同期に分離処理する受動観測パイプライン。

    通信スレッド・ブラウザイベントからは ingest() でノンブロッキング投入するだけとし、
    解析・冪等統合・知識投影・アラート通知をバックグラウンドワーカーへ分離する。
    """

    def __init__(
        self,
        config: Optional[ObservationConfig] = None,
        *,
        tls_config: Optional[TLSConfig] = None,
        audit_logger: Any = None,
        queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE,
    ) -> None:
        self._config: ObservationConfig = config or ObservationConfig()
        self._tls_config: Optional[TLSConfig] = tls_config
        self._audit_logger = audit_logger
        self._queue_maxsize = max(16, int(queue_maxsize))
        self._queue: Optional[asyncio.Queue] = None
        self._worker_task: Optional[asyncio.Task] = None
        self._lock = threading.RLock()

        # dedup_key -> envelope（順序保持で上限超過時に古い項目から破棄）
        self._envelopes: "collections.OrderedDict[str, dict[str, Any]]" = collections.OrderedDict()
        # LLM 非依存の決定論的知識投影（LRU 上限付き）
        self._endpoints: "collections.OrderedDict[str, dict[str, Any]]" = collections.OrderedDict()
        self._alerts: list[dict[str, Any]] = []
        self._subscribers: list[Callable[[dict[str, Any]], Any]] = []
        self._token_refs: dict[tuple[str, str, str], str] = {}
        self._knowledge_dirty: bool = False

        # 統計カウンタ
        self.received_count: int = 0
        self.processed_count: int = 0
        self.dedup_merged_count: int = 0
        self.ignored_disabled_count: int = 0
        self.ignored_out_of_scope_count: int = 0
        self.ignored_source_count: int = 0
        self.unsupported_protocol_count: int = 0
        self.dropped_queue_full_count: int = 0
        self.purged_count: int = 0
        self.ingest_error_count: int = 0
        self.drain_timeout_count: int = 0

    @property
    def config(self) -> ObservationConfig:
        with self._lock:
            return self._config

    def bind_runtime(self, *, tls_config: Optional[TLSConfig] = None, audit_logger: Any = None) -> None:
        """共有パイプライン再利用時に実行時の TLSConfig / audit_logger を束縛する。"""
        with self._lock:
            self._tls_config = tls_config
            self._audit_logger = audit_logger

    def reset(self) -> None:
        """スキャン終了時・非有効時に fail closed 状態へ戻しランタイム束縛を解除する。"""
        with self._lock:
            self._config = ObservationConfig(enabled=False)
            self._tls_config = None
            self._audit_logger = None
            self._token_refs.clear()

    def configure(self, config: ObservationConfig) -> dict[str, Any]:
        """検査単位の観測設定を更新する。"""
        with self._lock:
            self._config = config
            self._apply_retention_locked()
            return self._config.to_public_dict()

    def pause(self) -> None:
        with self._lock:
            self._config = ObservationConfig.from_mapping({
                **self._config.to_public_dict(),
                "target_urls": list(self._config.target_urls),
                "access_urls": list(self._config.access_urls),
                "exclude_urls": list(self._config.exclude_urls),
                "paused": True,
            })

    def resume(self) -> None:
        with self._lock:
            self._config = ObservationConfig.from_mapping({
                **self._config.to_public_dict(),
                "target_urls": list(self._config.target_urls),
                "access_urls": list(self._config.access_urls),
                "exclude_urls": list(self._config.exclude_urls),
                "paused": False,
            })

    def subscribe(self, callback: Callable[[dict[str, Any]], Any]) -> None:
        """knowledge / alert 出力を受け取る購読者を登録する。"""
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    async def start(self) -> None:
        """非同期パイプラインワーカーを起動する（冪等）。"""
        if self._worker_task is not None and not self._worker_task.done():
            return
        self._queue = asyncio.Queue(maxsize=self._queue_maxsize)
        self._worker_task = asyncio.create_task(self._worker_loop(), name="passive-observation-worker")

    async def stop(self, *, drain_timeout: float = 2.0) -> None:
        """保留イベントを処理しきってからワーカーを停止する。タイムアウト時は残余を破棄する。"""
        if self._queue is not None:
            try:
                await asyncio.wait_for(self._queue.join(), timeout=drain_timeout)
            except asyncio.TimeoutError:
                self.drain_timeout_count += 1
                logger.debug("passive_observation stop drain timed out after %.2fs", drain_timeout)
        if self._worker_task is not None and not self._worker_task.done():
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        if self._queue is not None:
            while not self._queue.empty():
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                except asyncio.QueueEmpty:
                    break
            self._queue = None
        self._worker_task = None

    async def drain(self, *, timeout: float = 5.0) -> None:
        """キュー内の全イベントが処理完了するまで待機する。"""
        if self._queue is not None:
            await asyncio.wait_for(self._queue.join(), timeout=timeout)

    def ingest(self, raw_event: Mapping[str, Any]) -> bool:
        """通信経路からノンブロッキングでイベントを投入する。

        ワーカー稼働中はキュー投入前に同期的に秘匿値伏字・本文サイズ制限を行ってから
        put_nowait する（生シークレットや巨大本文をキューへ滞留させない）。
        """
        self.received_count += 1
        cfg = self.config
        if not cfg.enabled or cfg.paused:
            self.ignored_disabled_count += 1
            return False

        if self._queue is not None and self._worker_task is not None and not self._worker_task.done():
            try:
                safe_event = sanitize_raw_event_for_queue(
                    raw_event,
                    max_body_preview_chars=cfg.max_body_preview_chars,
                    scan_id=cfg.scan_id,
                    session_id=cfg.session_id,
                    capture_bodies=cfg.capture_bodies,
                )
                self._queue.put_nowait(safe_event)
                return True
            except asyncio.QueueFull:
                self.dropped_queue_full_count += 1
                return False
            except Exception as exc:
                self.ingest_error_count += 1
                logger.debug("passive_observation ingest error: %s", type(exc).__name__)
                return False

        # 非同期ワーカー未起動時は同期処理へフォールバック（テスト・オフラインインポート向け）
        return self.process_one(raw_event) is not None

    async def _worker_loop(self) -> None:
        assert self._queue is not None
        while True:
            raw_event = await self._queue.get()
            try:
                envelope = self.process_one(raw_event)
                if envelope is not None:
                    await self._notify_subscribers_async(envelope)
            except Exception as exc:
                self.ingest_error_count += 1
                logger.debug("passive_observation worker error: %s", type(exc).__name__)
            finally:
                self._queue.task_done()

    def process_one(self, raw_event: Mapping[str, Any]) -> Optional[dict[str, Any]]:
        """1 件のイベントを capture → parse → enrich → knowledge/alert で処理する。"""
        with self._lock:
            cfg = self._config
            # Stage 1: capture gate（fail closed）
            if not cfg.enabled or cfg.paused:
                self.ignored_disabled_count += 1
                return None

            src = normalize_source(raw_event.get("source") or raw_event.get("transport") or raw_event.get("origin"))
            if cfg.sources and src not in cfg.sources:
                self.ignored_source_count += 1
                return None

            policy = cfg.scope_policy()
            if not policy.is_configured:
                self.ignored_out_of_scope_count += 1
                return None

            # Stage 2: parse + normalize into common Envelope
            ev_kind_hint = str(raw_event.get("event_kind") or "http_exchange").strip()
            will_persist_or_logged = (
                cfg.persist_to_audit_log
                and self._audit_logger is not None
                and getattr(self._audit_logger, "enabled", False)
                and (
                    bool(raw_event.get("_already_logged_to_audit"))
                    or ev_kind_hint in ("http_exchange", "unsupported_protocol")
                )
            )
            storage_status = "persisted" if will_persist_or_logged else "memory_only"
            envelope = build_observation_envelope(
                raw_event,
                scope_policy=policy,
                tls_config=self._tls_config,
                scan_id=cfg.scan_id,
                session_id=cfg.session_id,
                storage_status=storage_status,
                capture_bodies=cfg.capture_bodies,
                max_body_preview_chars=cfg.max_body_preview_chars,
            )

            if not envelope["scope"]["allowed"]:
                self.ignored_out_of_scope_count += 1
                return None

            if not envelope["protocol_supported"]:
                self.unsupported_protocol_count += 1

            http = envelope.get("http") or {}
            dedup_key = envelope["dedup_key"]
            existing = self._envelopes.get(dedup_key)
            prior_tokens = {
                (row.get("kind"), row.get("name"), row.get("token_ref_id"), row.get("state"))
                for row in ((existing.get("http") or {}).get("token_observations") or [])
            } if existing is not None else set()
            token_scope = str(envelope.get("scan_id") or envelope.get("session_id") or "")
            token_events = []
            for item in http.get("token_observations", [])[:MAX_TOKEN_OBSERVATIONS]:
                observed_key = (item.get("kind"), item.get("name"), item.get("token_ref_id"), item.get("state"))
                if observed_key in prior_tokens:
                    continue
                key = (token_scope, str(item.get("kind") or ""), str(item.get("name") or ""))
                ref = str(item.get("token_ref_id") or "")
                if not token_scope:
                    state = "unscoped"
                elif item.get("state") == "expired":
                    state = "expired"
                    self._token_refs.pop(key, None)
                elif not self._token_refs.get(key):
                    state = "first_seen"
                    if len(self._token_refs) >= MAX_TOKEN_REF_STATES:
                        self._token_refs.pop(next(iter(self._token_refs)))
                    self._token_refs[key] = ref
                elif self._token_refs[key] != ref:
                    state = "updated"
                    self._token_refs[key] = ref
                else:
                    state = "present"
                token_events.append({"kind": item.get("kind"), "name": item.get("name"),
                                     "token_ref_id": ref, "state": state,
                                     "captured_at": envelope.get("captured_at"),
                                     "authentication_status": "unconfirmed"})
            http["token_lifecycle"] = token_events

            # Stage 3: enrich + idempotent deduplication
            if existing is not None:
                merged = self._merge_enrichment(existing, envelope)
                self._envelopes[dedup_key] = merged
                self._envelopes.move_to_end(dedup_key)
                self.dedup_merged_count += 1
                if not self._knowledge_dirty:
                    self._update_knowledge_locked(merged)
                return merged

            self._envelopes[dedup_key] = envelope
            self.processed_count += 1
            self._apply_retention_locked()

            # Stage 4: knowledge / alert（LLM 不要の決定論的投影）
            if not self._knowledge_dirty:
                self._update_knowledge_locked(envelope)
            self._maybe_emit_alert_locked(envelope)

            # 任意: 既存監査ログへ永続化（二重正本を作らず http_requests.jsonl へ委譲）
            if (
                cfg.persist_to_audit_log
                and self._audit_logger is not None
                and getattr(self._audit_logger, "enabled", False)
                and not raw_event.get("_already_logged_to_audit")
                and envelope["event_kind"] in ("http_exchange", "unsupported_protocol")
            ):
                log_obs = getattr(self._audit_logger, "log_observation", None)
                if callable(log_obs):
                    log_obs(envelope)

            return envelope

    @staticmethod
    def _merge_enrichment(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
        """同一 dedup_key の後着イベント（例: enrich_response）を冪等に統合する。"""
        merged = dict(existing)
        provenance = list(existing.get("provenance") or [])
        for event in (existing, incoming):
            row = {key: event.get(key, "") for key in
                   ("source", "session_id", "actor", "exploration_method", "state_key", "evidence_provenance")}
            if row not in provenance:
                provenance.append(row)
        merged["provenance"] = provenance
        http = dict(existing.get("http") or {})
        inc_http = incoming.get("http") or {}

        # 後着のレスポンス本文やステータス・サイズで欠損を補完する
        if http.get("response_body_preview") is None and inc_http.get("response_body_preview") is not None:
            http["response_body_preview"] = inc_http["response_body_preview"]
        if http.get("status") is None and inc_http.get("status") is not None:
            http["status"] = inc_http["status"]
        if http.get("response_size") is None and inc_http.get("response_size") is not None:
            http["response_size"] = inc_http["response_size"]
        if not http.get("response_headers") and inc_http.get("response_headers"):
            http["response_headers"] = inc_http["response_headers"]
        if not http.get("is_binary") and inc_http.get("is_binary"):
            http["is_binary"] = True
            http["binary_metadata"] = inc_http.get("binary_metadata")
        if not http.get("passive_reflections") and inc_http.get("passive_reflections"):
            http["passive_reflections"] = list(inc_http["passive_reflections"])
        if http.get("dom_preview") is None and inc_http.get("dom_preview") is not None:
            http["dom_preview"] = inc_http["dom_preview"]
        if inc_http.get("token_observations"):
            http["token_observations"] = list(inc_http["token_observations"])
        if inc_http.get("token_lifecycle"):
            lifecycle = list(http.get("token_lifecycle") or [])
            seen_lifecycle = {
                (row.get("captured_at"), row.get("kind"), row.get("name"), row.get("token_ref_id"))
                for row in lifecycle
            }
            for row in inc_http["token_lifecycle"]:
                key = (row.get("captured_at"), row.get("kind"), row.get("name"), row.get("token_ref_id"))
                if key not in seen_lifecycle:
                    lifecycle.append(row)
                    seen_lifecycle.add(key)
            http["token_lifecycle"] = lifecycle

        merged["http"] = http

        # capture_status も補完後の完全性へ更新
        st = dict(existing.get("capture_status") or {})
        inc_st = incoming.get("capture_status") or {}
        if st.get("response_body_status") == "missing" and inc_st.get("response_body_status") in (
            "captured", "truncated", "omitted_binary", "omitted_auth"
        ):
            st["response_body_status"] = inc_st["response_body_status"]
            st["missing_fields"] = [f for f in st.get("missing_fields", []) if f != "response_body"]
            if inc_st.get("response_body_status") == "truncated":
                st["truncated_fields"] = list(dict.fromkeys([*st.get("truncated_fields", []), "response_body"]))
                st["state"] = "truncated"
            elif inc_st.get("response_body_status") in ("omitted_binary", "omitted_auth"):
                st["omitted_fields"] = list(dict.fromkeys([*st.get("omitted_fields", []), *inc_st.get("omitted_fields", [])]))
                st["state"] = "omitted"
            elif not st["missing_fields"] and not st.get("truncated_fields") and not st.get("omitted_fields"):
                st["state"] = "captured"
        st["dom_truncated"] = bool(st.get("dom_truncated") or inc_st.get("dom_truncated"))
        merged["capture_status"] = st
        return merged

    def _update_knowledge_locked(self, envelope: Mapping[str, Any]) -> None:
        http = envelope.get("http") or {}
        url = str(http.get("url") or "")
        method = str(http.get("method") or "GET")
        if not url:
            return
        ep_key = f"{method} {url.split('?')[0]}"
        ep = self._endpoints.get(ep_key)
        if ep is None:
            ep = {
                "method": method,
                "url": url.split("?")[0],
                "sources": [],
                "exploration_methods": [],
                "session_ids": [],
                "actors": [],
                "state_keys": [],
                "evidence_provenance": [],
                "exploration_outcomes": [],
                "statuses": [],
                "input_point_kinds": [],
                "seen_count": 0,
                "last_seen": 0.0,
            }
            self._endpoints[ep_key] = ep
        else:
            self._endpoints.move_to_end(ep_key)
        src = str(envelope.get("source") or "unknown")
        if envelope.get("exploration_status"):
            outcome = {"status": envelope["exploration_status"], "reason": envelope.get("exploration_error", ""),
                       "state_key": envelope.get("state_key", "")}
            if outcome not in ep["exploration_outcomes"]:
                ep["exploration_outcomes"].append(outcome)
        if src not in ep["sources"]:
            ep["sources"].append(src)
        for field, value in (("exploration_methods", envelope.get("exploration_method")),
                             ("session_ids", envelope.get("session_id")),
                             ("actors", envelope.get("actor")),
                             ("state_keys", envelope.get("state_key")),
                             ("evidence_provenance", envelope.get("evidence_provenance"))):
            if value and value not in ep[field]:
                ep[field].append(value)
        for record in envelope.get("provenance") or []:
            for field, key in (("sources", "source"), ("exploration_methods", "exploration_method"),
                               ("session_ids", "session_id"), ("actors", "actor"),
                               ("state_keys", "state_key"), ("evidence_provenance", "evidence_provenance")):
                value = record.get(key)
                if value and value not in ep[field]:
                    ep[field].append(value)
        status = http.get("status")
        if status is not None and status not in ep["statuses"]:
            ep["statuses"].append(status)
        for kind, info in (http.get("input_points") or {}).items():
            if isinstance(info, Mapping) and info.get("present") and kind not in ep["input_point_kinds"]:
                ep["input_point_kinds"].append(kind)
        ep["seen_count"] += 1
        ep["last_seen"] = max(ep["last_seen"], float(envelope.get("captured_at") or 0.0))
        max_eps = min(self._config.retention_max_events, MAX_RETAINED_ENDPOINTS)
        while len(self._endpoints) > max_eps:
            self._endpoints.popitem(last=False)

    def _rebuild_knowledge_locked(self) -> None:
        """残存 _envelopes に合わせて _endpoints と _alerts を整合再構築する。"""
        self._endpoints.clear()
        retained_cids: set[str] = set()
        for env in self._envelopes.values():
            cid = str(env.get("capture_id") or "")
            if cid:
                retained_cids.add(cid)
            self._update_knowledge_locked(env)
        if self._alerts:
            self._alerts = [
                a for a in self._alerts
                if str(a.get("capture_id") or "") in retained_cids
            ]

    def _rebuild_token_refs_locked(self) -> None:
        """保持中の token lifecycle 観測だけから assessment ごとの最新参照を再構築する。"""
        self._token_refs.clear()
        rows = sorted(self._envelopes.values(), key=lambda item: float(item.get("captured_at") or 0.0))
        for env in rows:
            scope = str(env.get("scan_id") or env.get("session_id") or "")
            if not scope:
                continue
            for item in (env.get("http") or {}).get("token_lifecycle", [])[:MAX_TOKEN_OBSERVATIONS]:
                key = (scope, str(item.get("kind") or ""), str(item.get("name") or ""))
                if item.get("state") == "expired":
                    self._token_refs.pop(key, None)
                elif item.get("token_ref_id"):
                    if key not in self._token_refs and len(self._token_refs) >= MAX_TOKEN_REF_STATES:
                        self._token_refs.pop(next(iter(self._token_refs)))
                    self._token_refs[key] = str(item["token_ref_id"])

    def _maybe_emit_alert_locked(self, envelope: Mapping[str, Any]) -> None:
        if not envelope.get("protocol_supported", True):
            self._alerts.append({
                "kind": "unsupported_protocol",
                "capture_id": envelope.get("capture_id", ""),
                "protocol": envelope.get("protocol", "other"),
                "reason": envelope.get("unsupported_reason", ""),
                "captured_at": envelope.get("captured_at", 0.0),
            })
            if len(self._alerts) > 200:
                self._alerts = self._alerts[-200:]

    async def _notify_subscribers_async(self, envelope: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for fn in subs:
            try:
                res = fn(envelope)
                if asyncio.iscoroutine(res):
                    await res
            except Exception as exc:
                logger.debug("passive_observation subscriber error: %s", type(exc).__name__)

    def _ensure_knowledge_fresh_locked(self) -> None:
        """退避で遅延された知識投影を、参照時に一度だけ再構築する。"""
        if self._knowledge_dirty:
            self._rebuild_knowledge_locked()
            self._knowledge_dirty = False

    def _apply_retention_locked(self) -> None:
        cfg = self._config
        evicted = 0
        token_evicted = False
        if cfg.retention_ttl_seconds > 0:
            cutoff = time.time() - cfg.retention_ttl_seconds
            expired = [k for k, v in self._envelopes.items() if float(v.get("captured_at") or 0.0) < cutoff]
            for k in expired:
                popped = self._envelopes.pop(k, None)
                if popped is not None and ((popped.get("http") or {}).get("token_lifecycle")):
                    token_evicted = True
                self.purged_count += 1
                evicted += 1
        while len(self._envelopes) > cfg.retention_max_events:
            _, popped = self._envelopes.popitem(last=False)
            if popped is not None and ((popped.get("http") or {}).get("token_lifecycle")):
                token_evicted = True
            self.purged_count += 1
            evicted += 1
        if evicted > 0:
            # 上限到達後の毎イベント全件再構築（O(N^2)）を避け、知識投影は参照時に遅延再構築する。
            self._knowledge_dirty = True
            if token_evicted:
                self._rebuild_token_refs_locked()

    def purge(self, *, scan_id: str = "", older_than: Optional[float] = None) -> int:
        """保持中の観測イベントを条件指定（または全件）で削除する。"""
        with self._lock:
            removed = 0
            for key in list(self._envelopes.keys()):
                env = self._envelopes[key]
                match_scan = (not scan_id) or (env.get("scan_id") == scan_id)
                match_age = (older_than is None) or (float(env.get("captured_at") or 0.0) < older_than)
                if match_scan and match_age:
                    self._envelopes.pop(key, None)
                    removed += 1
            self.purged_count += removed
            if not scan_id and older_than is None:
                self._endpoints.clear()
                self._alerts.clear()
                self._token_refs.clear()
                self._knowledge_dirty = False
            elif removed > 0 or self._knowledge_dirty:
                self._rebuild_token_refs_locked()
                self._rebuild_knowledge_locked()
                self._knowledge_dirty = False
            return removed

    def list_envelopes(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        with self._lock:
            self._apply_retention_locked()
            items = list(self._envelopes.values())
            safe_offset = max(0, int(offset))
            safe_limit = max(1, min(500, int(limit)))
            return items[safe_offset : safe_offset + safe_limit]

    def trace_marker(self, marker: str, *, scan_id: str = "", session_id: str = "") -> dict[str, Any]:
        """保持済み観測だけを指定 assessment（scan）内で検索する。"""
        if not isinstance(marker, str) or not marker.strip() or len(marker) > MAX_MARKER_LENGTH:
            return trace_passive_marker((), marker if isinstance(marker, str) else "")
        with self._lock:
            self._apply_retention_locked()
            if not scan_id and not session_id:
                result = trace_passive_marker([], marker)
                result["scope_required"] = True
                return result
            rows = (env for env in self._envelopes.values()
                    if (env.get("scan_id") == scan_id if scan_id
                        else env.get("session_id") == session_id))
            return trace_passive_marker(rows, marker)

    def knowledge_snapshot(self) -> dict[str, Any]:
        """LLM 非依存の決定論的観測サマリ（エンドポイント・状態・アラート）を返す。"""
        with self._lock:
            self._apply_retention_locked()
            self._ensure_knowledge_fresh_locked()
            states: dict[str, int] = {}
            sources: dict[str, int] = {}
            storage: dict[str, int] = {}
            for env in self._envelopes.values():
                st = str((env.get("capture_status") or {}).get("state") or "unknown")
                states[st] = states.get(st, 0) + 1
                src = str(env.get("source") or "unknown")
                sources[src] = sources.get(src, 0) + 1
                stor = str((env.get("capture_status") or {}).get("storage_status") or "unknown")
                storage[stor] = storage.get(stor, 0) + 1
            return {
                "schema_version": OBSERVATION_ENVELOPE_VERSION,
                "retained_count": len(self._envelopes),
                "endpoints": list(self._endpoints.values()),
                "alerts": list(self._alerts),
                "capture_states": states,
                "sources": sources,
                "storage_states": storage,
            }

    def status(self) -> dict[str, Any]:
        """ダッシュボード・API 向けの観測パイプライン状態スナップショット。"""
        with self._lock:
            self._apply_retention_locked()
            return {
                "schema_version": OBSERVATION_ENVELOPE_VERSION,
                "config": self._config.to_public_dict(),
                "tls_policy": describe_tls_policy(self._tls_config),
                "adapter_capabilities": ADAPTER_CAPABILITIES,
                "worker_running": bool(self._worker_task is not None and not self._worker_task.done()),
                "stats": {
                    "received": self.received_count,
                    "processed": self.processed_count,
                    "retained": len(self._envelopes),
                    "pending": self._queue.qsize() if self._queue is not None else 0,
                    "dedup_merged": self.dedup_merged_count,
                    "ignored_disabled": self.ignored_disabled_count,
                    "ignored_out_of_scope": self.ignored_out_of_scope_count,
                    "ignored_source": self.ignored_source_count,
                    "unsupported_protocol": self.unsupported_protocol_count,
                    "dropped_queue_full": self.dropped_queue_full_count,
                    "purged": self.purged_count,
                    "ingest_errors": self.ingest_error_count,
                    "drain_timeouts": self.drain_timeout_count,
                },
                "knowledge": self.knowledge_snapshot(),
            }
