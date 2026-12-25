"""画面から保存する LLM 接続の形・検証・origin 正規化・読込（純粋関数）。

``output/wscan_settings.json`` の ``llm`` セクションを扱う。秘密（API キー・追加ヘッダ値）は
保存ファイルにのみ置き、公開用の辞書やエラー文には一切含めない。
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import quote, unquote, urlsplit

import httpx

from . import llm_endpoint, llm_gate, llm_privacy, llm_profiles, url_scope

SAVED_PROVIDERS = frozenset({"ollama", "openai", "openai_compatible", "claude", "gemini"})
ALL_ROLES: tuple[str, ...] = (
    "planner", "payload", "adaptive", "triage", "report",
    "page_analysis", "passive_alert", "manual_question", "agent", "recon",
)
VALID_ROLES = frozenset(ALL_ROLES)
REASONING_EFFORTS = frozenset({"low", "medium", "high"})
EXHAUSTED_ACTIONS = frozenset({"continue", "pause", "stop"})
ROLE_PARAM_KEYS = frozenset({"temperature", "max_output", "reasoning_effort"})
ROLES_INPUT_KEYS = frozenset({
    "role_connections", "models", "disabled_roles", "params",
    "role_fallbacks", "fallback_connections", "on_llm_exhausted", "revision",
})
ID_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_GEMINI_MODEL_RE = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$")

MAX_CONNECTIONS, MAX_HEADERS = 20, 20
MAX_HEADER_NAME_LEN, MAX_HEADER_VALUE_LEN = 64, 4096
MAX_NAME_LEN, MAX_MODEL_LEN, MAX_API_KEY_LEN = 120, 200, 4096

AUTH_TYPES = frozenset({"bearer", "header", "none"})
FORBIDDEN_HEADERS = frozenset({
    "host", "content-length", "transfer-encoding", "cookie", "connection", "upgrade", "te", "trailer",
})
ENV_KEY_FIELDS = frozenset({"api_key_env", "key_env", "api_key_from_env", "env", "env_var"})
CONNECTION_INPUT_KEYS = frozenset({
    "id", "name", "provider", "base_url", "model", "enabled", "auth", "headers",
    "api_key", "allow", "allow_private", "tls_verify", "timeout", "max_retries", "max_output", "concurrency",
    *llm_profiles.LIMIT_KEYS,
})
STORED_CONNECTION_KEYS = CONNECTION_INPUT_KEYS | frozenset({"api_key_destination", "revision"})
STORED_TOP_KEYS = frozenset({
    "connections", "revisions", "role_connections", "models", "disabled_roles",
    "params", "role_fallbacks", "fallback_connections", "on_llm_exhausted", "roles_revision",
    "budget", "limits_revision",
})
DUPLICATE_INPUT_KEYS = frozenset({"id", "name", "base_url", "copy_secret", "check", "confirm"})
_CONTENT_FIELDS = (
    "name", "provider", "base_url", "model", "enabled", "auth", "headers", "api_key",
    "api_key_destination", "allow", "allow_private", "tls_verify", "timeout", "max_retries", "max_output", "concurrency",
    *llm_profiles.LIMIT_KEYS,
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
_KEY_LEAK_MIN_LEN, _HEADER_LEAK_MIN_LEN = 8, 16
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$")
_DEFAULT_BASES = {
    "openai": llm_endpoint.DEFAULT_OPENAI_BASE,
    "ollama": "http://localhost:11434",
    "claude": "https://api.anthropic.com",
    "gemini": llm_gate.GEMINI_BASE,
}


class ValidationError(ValueError):
    """入力検証の失敗（秘密の値をメッセージに含めない）。"""


@dataclass(frozen=True)
class LoadedSavedLLM:
    connections: tuple[dict[str, Any], ...]
    raw_entries: tuple[Any, ...]
    revisions: Mapping[str, int]
    errors: tuple[dict[str, Any], ...]
    usable: bool
    valid_indices: Mapping[str, int] = field(default_factory=dict)
    broken: bool = False  # ``llm`` 節の構造が壊れていて、接続を 1 つも読めない
    role_connections: Mapping[str, str] = field(default_factory=dict)
    models: Mapping[str, str] = field(default_factory=dict)
    disabled_roles: tuple[str, ...] = ()
    params: Mapping[str, dict[str, Any]] = field(default_factory=dict)
    fallback_connections: tuple[str, ...] = ()
    role_fallbacks: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    on_llm_exhausted: str | None = None
    roles_revision: int = 0
    has_role_settings: bool = False
    budget: Mapping[str, Any] = field(default_factory=dict)  # 検査全体の上限
    limits_revision: int = 0


def _normalize_host(host: str) -> str | None:
    raw = str(host or "").strip()
    if not raw or any(c.isspace() or not c.isprintable() for c in raw):
        return None
    if ":" in raw:
        if "%" in raw:
            return None
        try:
            return ipaddress.IPv6Address(raw).compressed
        except ValueError:
            return None
    low = raw.lower()
    try:
        return str(ipaddress.IPv4Address(low))
    except ValueError:
        pass
    if low.endswith("."):
        low = low[:-1]
        if not low or low.endswith("."):
            return None
        try:
            ipaddress.IPv4Address(low)
            return None
        except ValueError:
            pass
    if ".." in low:
        return None
    normalized = url_scope.idna_host(low)
    if not normalized or not any(c.isalnum() for c in normalized):
        return None
    return normalized if all(_HOST_LABEL_RE.fullmatch(lbl) for lbl in normalized.split(".")) else None


def _httpx_origin_parts(url: str) -> tuple[str, str, int] | None:
    """httpx が実際に送る ``(scheme, 正規化 host, 実効 port)`` を返す。"""
    try:
        parsed = httpx.URL(url)
        raw_host = parsed.raw_host.decode("ascii")
        hx_port = parsed.port
    except (httpx.InvalidURL, UnicodeDecodeError, AttributeError, ValueError):
        return None
    hx_scheme = (parsed.scheme or "").lower()
    if hx_scheme not in _DEFAULT_PORTS or not raw_host or (hx_port is not None and not 1 <= hx_port <= 65535):
        return None
    if ":" in raw_host:
        if "%" in raw_host:
            return None
        try:
            hx_host = ipaddress.IPv6Address(raw_host).compressed
        except ValueError:
            return None
    else:
        hx_host = raw_host.lower()
        if hx_host.endswith("."):
            hx_host = hx_host[:-1]
        if not hx_host:
            return None
    return hx_scheme, hx_host, hx_port or _DEFAULT_PORTS[hx_scheme]


def origin_parts(url: str) -> tuple[str, str, int] | None:
    """``(scheme, 正規化ホスト, 実効ポート)``。大小・既定 port・末尾ドット・IPv6 表記差を吸収。

    scheme・host・port のいずれかが ``httpx.URL`` の解釈と食い違う URL は ``None``（拒否）にする。
    """
    if not isinstance(url, str) or not url or any(not c.isprintable() or c.isspace() for c in url):
        return None
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname or (port is not None and not 1 <= port <= 65535):
        return None
    host = _normalize_host(parts.hostname)
    if not host:
        return None
    result = (scheme, host, port or _DEFAULT_PORTS[scheme])
    return result if _httpx_origin_parts(url) == result else None


def canonical_origin(url: str) -> str:
    parts = origin_parts(url)
    if parts is None:
        return ""
    scheme, host, port = parts
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" if port == _DEFAULT_PORTS[scheme] else f"{scheme}://{shown}:{port}"


def same_origin(left: str, right: str) -> bool:
    a, b = origin_parts(left), origin_parts(right)
    return a is not None and a == b


def _reject_env_and_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str]) -> None:
    for key in raw:
        if not isinstance(key, str):
            raise ValidationError("キー名は文字列で指定してください。")
        if key in ENV_KEY_FIELDS or key.endswith("_env"):
            raise ValidationError("画面で保存する接続では環境変数名（api_key_env 等）を指定できません。")
        if key not in allowed:
            raise ValidationError("受け付けない項目が含まれています。")


def _check_str(value: Any, label: str, *, max_len: int, strip: bool = True) -> str:
    if not isinstance(value, str) or any(not c.isprintable() for c in value):
        raise ValidationError(f"{label} は制御文字を含まない文字列で指定してください。")
    text = value.strip() if strip else value
    if len(text) > max_len:
        raise ValidationError(f"{label} は {max_len} 文字以内で指定してください。")
    return text


def validate_connection_id(raw: Any) -> str:
    if not isinstance(raw, str) or not ID_RE.fullmatch(raw):
        raise ValidationError("id は [a-z0-9_-] の 1〜40 文字で指定してください。")
    return raw


def validate_provider(raw: Any) -> str:
    if not isinstance(raw, str) or raw.strip() not in SAVED_PROVIDERS:
        raise ValidationError("provider は ollama / openai / openai_compatible / claude / gemini のいずれかです。")
    return raw.strip()


def validate_base_url(raw: Any, provider: str) -> str:
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        default = _DEFAULT_BASES.get(provider)
        if not default:
            raise ValidationError(f"{provider} では base_url の指定が必要です。")
        return default
    text = _check_str(raw, "base_url", max_len=2048)
    if llm_gate.unsafe_url(text):
        raise ValidationError("base_url に使用できない形式（userinfo・..・%2e・%2f・\\ 等）が含まれています。")
    try:
        parts = urlsplit(text)
        parts.port
    except ValueError as exc:
        raise ValidationError("base_url の URL 形式が正しくありません。") from exc
    if parts.query or parts.fragment or parts.username is not None or parts.password is not None or origin_parts(text) is None:
        raise ValidationError("base_url には認証情報・クエリ・フラグメントを含まない有効な http(s) URL を指定してください。")
    return text.rstrip("/")


def default_auth(provider: str) -> dict[str, str]:
    canon = llm_endpoint.canonical_provider(provider)
    return {"openai": {"type": "bearer", "header": ""},
            "claude": {"type": "header", "header": "x-api-key"},
            "gemini": {"type": "header", "header": "x-goog-api-key"}}.get(canon, {"type": "none", "header": ""})


def default_allow(provider: str) -> list[str]:
    return [llm_gate.INFERENCE[llm_endpoint.canonical_provider(provider)]]


def validate_header_name(raw: Any, *, label: str = "ヘッダ名") -> str:
    if not isinstance(raw, str) or not (1 <= len(raw) <= MAX_HEADER_NAME_LEN) or not _HEADER_NAME_RE.fullmatch(raw):
        raise ValidationError(f"{label} は 1〜{MAX_HEADER_NAME_LEN} 文字の有効な HTTP ヘッダ名で指定してください。")
    low = raw.lower()
    if low in FORBIDDEN_HEADERS or low.startswith("proxy-"):
        raise ValidationError(f"{label} に禁止ヘッダは指定できません。")
    return raw


def validate_auth(raw: Any, provider: str) -> dict[str, str]:
    if raw is None:
        return default_auth(provider)
    if not isinstance(raw, Mapping):
        raise ValidationError("auth はオブジェクトで指定してください。")
    _reject_env_and_unknown_keys(raw, frozenset({"type", "header"}))
    auth_type = raw.get("type")
    if not isinstance(auth_type, str) or auth_type not in AUTH_TYPES:
        raise ValidationError("auth.type は bearer / header / none のいずれかで指定してください。")
    header_raw = "" if raw.get("header") is None else raw.get("header")
    if auth_type == "header":
        return {"type": "header", "header": validate_header_name(header_raw, label="auth.header")}
    if not isinstance(header_raw, str) or header_raw != "":
        raise ValidationError("auth.header は auth.type が header のときだけ指定できます。")
    return {"type": auth_type, "header": ""}


def validate_allow(raw: Any, provider: str) -> list[str]:
    allowed_set = llm_gate.OPERATIONS[llm_endpoint.canonical_provider(provider)]
    if raw is None:
        return default_allow(provider)
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ValidationError("allow は操作名（文字列）の配列で指定してください。")
    out: list[str] = []
    for op in raw:
        if op not in allowed_set:
            raise ValidationError("allow にこの provider で未対応の操作が含まれています。")
        if op not in out:
            out.append(op)
    return out


def _opt_num(raw: Any, label: str, *, low: float, high: float, integer: bool) -> Any:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValidationError(f"{label} は数値で指定してください。")
    try:
        ok = math.isfinite(raw)
    except OverflowError:
        ok = False
    if not ok or (integer and raw != int(raw)) or not (low <= raw <= high):
        raise ValidationError(f"{label} は {low:g} から {high:g} の{'整数' if integer else '数値'}で指定してください。")
    return int(raw) if integer else float(raw)


def _opt_bool(raw: Any, label: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValidationError(f"{label} は true か false で指定してください。")
    return raw


def _validate_headers(raw: Any, auth: Mapping[str, str], *, existing: Mapping[str, str] | None = None, dest_mismatch: bool = False) -> dict[str, str]:
    if raw is None:
        if not existing:
            return {}
        if dest_mismatch:
            raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
        raw = dict(existing)
    if not isinstance(raw, Mapping):
        raise ValidationError("headers はオブジェクトで指定してください。")
    if len(raw) > MAX_HEADERS:
        raise ValidationError(f"headers は最大 {MAX_HEADERS} 個までです。")
    existing_ci = {k.lower(): v for k, v in (existing or {}).items()}
    seen: set[str] = set()
    out: dict[str, str] = {}
    for name_raw, val_raw in raw.items():
        name = validate_header_name(name_raw, label="headers のキー")
        low = name.lower()
        if low in seen:
            raise ValidationError("headers に大文字小文字だけが異なる重複ヘッダがあります。")
        if auth["type"] == "bearer" and low == "authorization":
            raise ValidationError("auth.type が bearer のとき headers に Authorization は指定できません。")
        if auth["type"] == "header" and low == auth["header"].lower():
            raise ValidationError("auth.header と同じ名前のヘッダを headers には指定できません。")
        seen.add(low)
        if val_raw is None or val_raw == "":
            if low in existing_ci and existing_ci[low] != "":
                if dest_mismatch:
                    raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
                out[name] = existing_ci[low]
                continue
            raise ValidationError("headers に空の値が含まれています。")
        if not isinstance(val_raw, str) or any(not c.isprintable() for c in val_raw) or len(val_raw) > MAX_HEADER_VALUE_LEN:
            raise ValidationError(f"headers の値は制御文字・改行を含まない {MAX_HEADER_VALUE_LEN} 文字以内の文字列にしてください。")
        out[name] = val_raw
    return out


def _reject_secret_in_metadata(api_key: str, headers: Mapping[str, str], *, name: str, model: str, base_url: str) -> None:
    """書き込み要求時のみ、長いキー・ヘッダ値のメタデータ誤貼付を 400 にする（値は出さない）。"""
    def _has(haystack: str, needle: str) -> bool:
        return bool(haystack) and (needle in haystack or quote(needle, safe="") in haystack or needle in unquote(haystack))

    if len(api_key) >= _KEY_LEAK_MIN_LEN:
        for field_name, field_val in (("name", name), ("model", model), ("base_url", base_url)):
            if _has(field_val, api_key):
                raise ValidationError(f"{field_name} に API キーを含めることはできません。")
    for hdr_name, hdr_val in headers.items():
        if len(hdr_val) >= _HEADER_LEAK_MIN_LEN:
            for field_name, field_val in (("name", name), ("base_url", base_url)):
                if _has(field_val, hdr_val):
                    raise ValidationError(f"{field_name} にヘッダ {hdr_name} の値を含めることはできません。")


def build_saved_connection(
    payload: Mapping[str, Any],
    *,
    existing: Mapping[str, Any] | None = None,
    high_water_revision: int = 0,
    path_id: str | None = None,
    _recheck: bool = True,
) -> dict[str, Any]:
    """作成・更新要求を検証し、保存用の辞書を組み立てる。"""
    if not isinstance(payload, Mapping):
        raise ValidationError("接続設定はオブジェクトで指定してください。")
    _reject_env_and_unknown_keys(payload, CONNECTION_INPUT_KEYS | ({"revision"} if existing is not None else frozenset()))
    if existing is None:
        conn_id = validate_connection_id(payload.get("id"))
    else:
        conn_id = validate_connection_id(path_id if path_id is not None else existing.get("id"))
        if "id" in payload and payload["id"] != conn_id:
            raise ValidationError("URL と本文の id が一致しません。")

    def pick(key, default=None):
        return payload[key] if key in payload else (existing[key] if existing else default)

    provider = validate_provider(pick("provider"))
    base_url = validate_base_url(pick("base_url"), provider)
    name = "" if pick("name", "") is None else _check_str(pick("name", ""), "name", max_len=MAX_NAME_LEN)
    model_raw = pick("model", "")
    model = "" if model_raw in (None, "") else _check_str(model_raw, "model", max_len=MAX_MODEL_LEN)
    if model and llm_endpoint.canonical_provider(provider) == "gemini" and not _GEMINI_MODEL_RE.fullmatch(model):
        raise ValidationError("gemini の model は [A-Za-z0-9._-] の 1〜128 文字（. / .. 不可）で指定してください。")
    enabled = _opt_bool(pick("enabled", True), "enabled", True)
    auth = validate_auth(pick("auth"), provider)
    if "allow" in payload:
        allow = validate_allow(payload.get("allow"), provider)
    elif existing is not None and llm_endpoint.canonical_provider(existing["provider"]) == llm_endpoint.canonical_provider(provider):
        allow = list(existing["allow"])
    else:
        allow = default_allow(provider)
    allow_private = _opt_bool(pick("allow_private", False), "allow_private", False)
    tls_verify = _opt_bool(pick("tls_verify", True), "tls_verify", True)
    timeout = _opt_num(pick("timeout"), "timeout", low=1, high=600, integer=False)
    max_retries = _opt_num(pick("max_retries"), "max_retries", low=0, high=10, integer=True)
    max_output = _opt_num(pick("max_output"), "max_output", low=1, high=1_000_000, integer=True)
    concurrency = _opt_num(pick("concurrency"), "concurrency", low=1, high=64, integer=True)

    # 秘密の引き継ぎは「新しい宛先が保存済み api_key_destination と一致する」ときだけ許す。
    existing_dest = str(existing.get("api_key_destination") or "") if existing is not None else ""
    dest_mismatch = existing is not None and (
        not same_origin(existing["base_url"], base_url)
        or not (bool(existing_dest) and same_origin(existing_dest, base_url))
    )
    auth_changed = existing is not None and (
        existing["auth"]["type"] != auth["type"] or existing["auth"]["header"].lower() != auth["header"].lower()
    )
    headers = _validate_headers(
        payload.get("headers") if "headers" in payload else None, auth,
        existing=existing["headers"] if existing else None, dest_mismatch=dest_mismatch,
    )
    raw_key = payload.get("api_key")
    new_key = "" if raw_key in (None, "") else _check_str(raw_key, "api_key", max_len=MAX_API_KEY_LEN, strip=False)
    if auth["type"] == "none":
        if new_key:
            raise ValidationError("auth.type が none のときは api_key を設定できません。")
        api_key = ""
    elif new_key:
        api_key = new_key
    elif existing is not None and existing.get("api_key"):
        if dest_mismatch:
            raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
        if auth_changed:
            raise ValidationError("認証方式または認証ヘッダ名が変わるため、API キーを入れ直してください。")
        api_key = existing["api_key"]
    else:
        api_key = ""

    # 書き込み要求のときだけ誤貼付（長いキー・ヘッダ値のメタデータ混入）と proxy+allow_private を 400 にする。
    if _recheck:
        _reject_secret_in_metadata(api_key, headers, name=name, model=model, base_url=base_url)
        if allow_private and llm_gate.env_proxy_applies(base_url):
            raise ValidationError(
                "この接続先には環境 proxy が効くため allow_private は有効にできません（proxy_with_allow_private）。"
                "NO_PROXY に対象を追加するか allow_private を無効にしてください。"
            )

    candidate = {
        "id": conn_id, "name": name, "provider": provider, "base_url": base_url, "model": model,
        "enabled": enabled, "auth": auth, "headers": headers, "api_key": api_key,
        "api_key_destination": canonical_origin(base_url) if (api_key or headers) else "",
        "allow": allow, "allow_private": allow_private, "tls_verify": tls_verify,
        "timeout": timeout, "max_retries": max_retries, "max_output": max_output, "concurrency": concurrency,
    }
    # レート・予算・単価は指定があるときだけ持つ（null で消す）。
    limits = {key: payload[key] if key in payload else (existing or {}).get(key) for key in llm_profiles.LIMIT_KEYS}
    candidate.update({key: value for key, value in limits.items() if value is not None})
    try:
        llm_profiles.parse_connection_limits(candidate)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
    if existing is None:
        rev = max(int(high_water_revision or 0), 0) + 1
    else:
        changed = any(candidate.get(f) != existing.get(f) for f in _CONTENT_FIELDS)
        prev = int(existing.get("revision") or 0)
        rev = max(prev, int(high_water_revision or 0)) + 1 if changed else prev
    candidate["revision"] = rev
    if _recheck:
        _validate_stored_entry(candidate)
    return candidate


def _validate_stored_entry(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValidationError("接続エントリがオブジェクトではありません。")
    _reject_env_and_unknown_keys(raw, STORED_CONNECTION_KEYS)
    rev = raw.get("revision")
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
        raise ValidationError("revision が 1 以上の整数ではありません。")
    parsed = build_saved_connection(
        {k: v for k, v in raw.items() if k not in ("revision", "api_key_destination")}, _recheck=False,
    )
    dest = raw.get("api_key_destination", "")
    if not isinstance(dest, str):
        raise ValidationError("api_key_destination が文字列ではありません。")
    if parsed["api_key"] or parsed["headers"]:
        if not dest or origin_parts(dest) is None:
            raise ValidationError("api_key_destination が不正です。")
        parsed["api_key_destination"] = canonical_origin(dest)
    else:
        parsed["api_key_destination"] = canonical_origin(dest) if dest else ""
    parsed["revision"] = rev
    return parsed


def _validate_role_name(raw: Any, label: str = "役割名") -> str:
    if not isinstance(raw, str) or raw.strip() not in VALID_ROLES:
        raise ValidationError(f"{label}は対応している 10 役割のいずれかで指定してください。")
    return raw.strip()


def _validate_role_params_entry(raw: Any, role: str) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValidationError(f"params.{role} はオブジェクトで指定してください。")
    _reject_env_and_unknown_keys(raw, ROLE_PARAM_KEYS)
    out: dict[str, Any] = {}
    if "temperature" in raw and raw["temperature"] is not None:
        out["temperature"] = _opt_num(raw["temperature"], f"params.{role}.temperature", low=0.0, high=2.0, integer=False)
    if "max_output" in raw and raw["max_output"] is not None:
        out["max_output"] = _opt_num(raw["max_output"], f"params.{role}.max_output", low=1, high=1_000_000, integer=True)
    if "reasoning_effort" in raw and raw["reasoning_effort"] not in (None, ""):
        eff = raw["reasoning_effort"]
        if not isinstance(eff, str) or eff.strip() not in REASONING_EFFORTS:
            raise ValidationError(f"params.{role}.reasoning_effort は low / medium / high のいずれかで指定してください。")
        out["reasoning_effort"] = eff.strip()
    return out


def validate_saved_roles_config(
    payload: Mapping[str, Any],
    *,
    existing: Mapping[str, Any] | None = None,
    enabled_ids: set[str] | frozenset[str] | None = None,
    effective_connections: Mapping[str, Mapping[str, Any]] | None = None,
    high_water_revision: int = 0,
    enforce_existing_conns: bool = True,
) -> dict[str, Any]:
    """役割割当・モデル・無効化・パラメータ・フォールバック設定を検証し保存辞書を返す（純粋）。"""
    if not isinstance(payload, Mapping):
        raise ValidationError("役割設定はオブジェクトで指定してください。")
    _reject_env_and_unknown_keys(payload, ROLES_INPUT_KEYS)
    prev = existing if isinstance(existing, Mapping) else {}

    def _pick(key: str, default: Any):
        return payload[key] if key in payload else prev.get(key, default)

    # role_connections（今回の要求で変えていない壊れた参照は他項目の保存を拒まず残す）
    prev_rc = prev.get("role_connections") if isinstance(prev.get("role_connections"), Mapping) else {}
    raw_rc = _pick("role_connections", {})
    if raw_rc is None:
        raw_rc = {}
    if not isinstance(raw_rc, Mapping):
        raise ValidationError("role_connections はオブジェクトで指定してください。")
    role_connections: dict[str, str] = {}
    for rk_raw, cid_raw in raw_rc.items():
        rk = _validate_role_name(rk_raw, "role_connections のキー")
        if cid_raw in (None, ""):
            continue
        cid = validate_connection_id(cid_raw)
        if enforce_existing_conns and enabled_ids is not None and cid not in enabled_ids:
            if prev_rc.get(rk) != cid:
                raise ValidationError(f"role_connections.{rk} に指定した接続は存在しないか無効です。")
        role_connections[rk] = cid

    # models
    raw_models = _pick("models", {})
    if raw_models is None:
        raw_models = {}
    if not isinstance(raw_models, Mapping):
        raise ValidationError("models はオブジェクトで指定してください。")
    models: dict[str, str] = {}
    for rk_raw, m_raw in raw_models.items():
        rk = _validate_role_name(rk_raw, "models のキー")
        if m_raw in (None, ""):
            continue
        model = _check_str(m_raw, f"models.{rk}", max_len=MAX_MODEL_LEN)
        if not model:
            continue
        if effective_connections is not None:
            eff_cid = role_connections.get(rk, "default")
            eff_conn = effective_connections.get(eff_cid)
            if (eff_conn and eff_conn.get("source") == "saved"
                    and llm_endpoint.canonical_provider(str(eff_conn.get("provider") or "")) == "gemini"
                    and not _GEMINI_MODEL_RE.fullmatch(model)):
                raise ValidationError(f"models.{rk} の gemini モデル形式が不正です。")
        models[rk] = model

    # disabled_roles
    raw_dis = _pick("disabled_roles", [])
    if raw_dis is None:
        raw_dis = []
    if not isinstance(raw_dis, (list, tuple)):
        raise ValidationError("disabled_roles は配列で指定してください。")
    disabled_roles: list[str] = []
    for item in raw_dis:
        rk = _validate_role_name(item, "disabled_roles の要素")
        if rk not in disabled_roles:
            disabled_roles.append(rk)
    disabled_roles.sort()

    # params
    raw_params = _pick("params", {})
    if raw_params is None:
        raw_params = {}
    if not isinstance(raw_params, Mapping):
        raise ValidationError("params はオブジェクトで指定してください。")
    params: dict[str, dict[str, Any]] = {}
    for rk_raw, entry in raw_params.items():
        rk = _validate_role_name(rk_raw, "params のキー")
        if entry is None or entry == {}:
            continue
        cleaned = _validate_role_params_entry(entry, rk)
        if cleaned:
            params[rk] = cleaned

    # fallback_connections
    def _validate_id_list(val: Any, label: str, prev_ids: Any = ()) -> list[str]:
        if val is None:
            return []
        if not isinstance(val, (list, tuple)):
            raise ValidationError(f"{label} は配列で指定してください。")
        prev_set = {x for x in prev_ids if isinstance(x, str)} if isinstance(prev_ids, (list, tuple)) else set()
        out: list[str] = []
        for item in val:
            cid = validate_connection_id(item)
            if enforce_existing_conns and enabled_ids is not None and cid not in enabled_ids:
                if cid not in prev_set:
                    raise ValidationError(f"{label} に指定した接続は存在しないか無効です。")
            if cid not in out:
                out.append(cid)
        return out

    fallback_connections = _validate_id_list(
        _pick("fallback_connections", []), "fallback_connections", prev.get("fallback_connections", ()),
    )

    # role_fallbacks
    prev_rf = prev.get("role_fallbacks") if isinstance(prev.get("role_fallbacks"), Mapping) else {}
    raw_rf = _pick("role_fallbacks", {})
    if raw_rf is None:
        raw_rf = {}
    if not isinstance(raw_rf, Mapping):
        raise ValidationError("role_fallbacks はオブジェクトで指定してください。")
    role_fallbacks: dict[str, list[str]] = {}
    for rk_raw, cids_raw in raw_rf.items():
        rk = _validate_role_name(rk_raw, "role_fallbacks のキー")
        if cids_raw is None:
            continue
        role_fallbacks[rk] = _validate_id_list(cids_raw, f"role_fallbacks.{rk}", prev_rf.get(rk, ()))

    # on_llm_exhausted
    raw_ex = _pick("on_llm_exhausted", None)
    if raw_ex in (None, ""):
        on_llm_exhausted = None
    elif isinstance(raw_ex, str) and raw_ex.strip() in EXHAUSTED_ACTIONS:
        on_llm_exhausted = raw_ex.strip()
    else:
        raise ValidationError("on_llm_exhausted は continue / pause / stop のいずれかで指定してください。")

    result: dict[str, Any] = {
        "role_connections": dict(sorted(role_connections.items())),
        "models": dict(sorted(models.items())),
        "disabled_roles": disabled_roles,
        "params": dict(sorted(params.items())),
        "fallback_connections": fallback_connections,
        "role_fallbacks": dict(sorted(role_fallbacks.items())),
    }
    if on_llm_exhausted is not None:
        result["on_llm_exhausted"] = on_llm_exhausted

    prev_norm = {
        "role_connections": dict(sorted((prev.get("role_connections") or {}).items())) if isinstance(prev.get("role_connections"), Mapping) else {},
        "models": dict(sorted((prev.get("models") or {}).items())) if isinstance(prev.get("models"), Mapping) else {},
        "disabled_roles": sorted(prev.get("disabled_roles") or ()) if isinstance(prev.get("disabled_roles"), (list, tuple)) else [],
        "params": dict(sorted((prev.get("params") or {}).items())) if isinstance(prev.get("params"), Mapping) else {},
        "fallback_connections": list(prev.get("fallback_connections") or ()) if isinstance(prev.get("fallback_connections"), (list, tuple)) else [],
        "role_fallbacks": dict(sorted((prev.get("role_fallbacks") or {}).items())) if isinstance(prev.get("role_fallbacks"), Mapping) else {},
    }
    if prev.get("on_llm_exhausted") is not None:
        prev_norm["on_llm_exhausted"] = prev["on_llm_exhausted"]
    prev_rev = int(high_water_revision or 0)
    changed = result != prev_norm or existing is None
    result["roles_revision"] = prev_rev + 1 if changed else prev_rev
    return result


def load_saved_llm(raw: Any) -> LoadedSavedLLM:
    """``wscan_settings.json`` の ``llm`` を読む。不正な接続も黙って捨てず理由を残す。"""
    if raw is None or raw == {}:
        return LoadedSavedLLM((), (), {}, (), True, {})
    if not isinstance(raw, Mapping):
        return LoadedSavedLLM((), (), {}, ({"id": "", "reason": "llm 設定がオブジェクトではありません。"},), False, {}, True)
    errors: list[dict[str, Any]] = [
        {"id": "", "reason": "未対応の llm 設定項目が含まれています。"} for k in raw if k not in STORED_TOP_KEYS
    ]
    revisions: dict[str, int] = {}
    raw_revs = raw.get("revisions")
    if raw_revs is not None:
        if not isinstance(raw_revs, Mapping):
            errors.append({"id": "", "reason": "llm.revisions がオブジェクトではありません。"})
        else:
            for k, v in raw_revs.items():
                if isinstance(k, str) and ID_RE.fullmatch(k) and not isinstance(v, bool) and isinstance(v, int) and v >= 0:
                    revisions[k] = v
                else:
                    safe_k = k if isinstance(k, str) and ID_RE.fullmatch(k) else ""
                    errors.append({"id": safe_k, "reason": "llm.revisions に不正な値があります。"})
    raw_conns = raw.get("connections", [])
    if not isinstance(raw_conns, list):
        errors.append({"id": "", "reason": "llm.connections が配列ではありません。"})
        return LoadedSavedLLM((), (), revisions, tuple(errors), False, {}, True)
    if len(raw_conns) > MAX_CONNECTIONS:
        errors.append({"id": "", "reason": f"保存接続が上限（{MAX_CONNECTIONS} 件）を超えています。"})
    parsed, seen, valid_indices = [], set(), {}
    for idx, item in enumerate(raw_conns):
        raw_id = item.get("id") if isinstance(item, Mapping) else None
        entry_id = raw_id if isinstance(raw_id, str) and ID_RE.fullmatch(raw_id) else ""
        try:
            conn = _validate_stored_entry(item)
        except ValidationError as exc:
            errors.append({"id": entry_id, "index": idx, "reason": str(exc)})
            continue
        if conn["id"] in seen:
            errors.append({"id": conn["id"], "index": idx, "reason": "同じ id の保存接続が重複しています。"})
            continue
        seen.add(conn["id"])
        valid_indices[conn["id"]] = idx
        revisions[conn["id"]] = max(revisions.get(conn["id"], 0), conn["revision"])
        parsed.append(conn)

    # 役割・パラメータ・フォールバックの保存値を読む。
    role_keys = ("role_connections", "models", "disabled_roles", "params",
                 "role_fallbacks", "fallback_connections", "on_llm_exhausted")
    has_role_settings = any(k in raw for k in role_keys)
    roles_rev_raw = raw.get("roles_revision", 0)
    if isinstance(roles_rev_raw, bool) or not isinstance(roles_rev_raw, int) or roles_rev_raw < 0:
        errors.append({"id": "", "reason": "llm.roles_revision は 0 以上の整数である必要があります。"})
        roles_rev = 0
    else:
        roles_rev = roles_rev_raw

    role_conns: dict[str, str] = {}
    role_models: dict[str, str] = {}
    disabled_roles: tuple[str, ...] = ()
    role_params: dict[str, dict[str, Any]] = {}
    fb_conns: tuple[str, ...] = ()
    role_fbs: dict[str, tuple[str, ...]] = {}
    on_ex: str | None = None
    if has_role_settings:
        try:
            validated_roles = validate_saved_roles_config(
                {k: raw[k] for k in role_keys if k in raw},
                enforce_existing_conns=False,
                high_water_revision=roles_rev,
            )
            role_conns = validated_roles["role_connections"]
            role_models = validated_roles["models"]
            disabled_roles = tuple(validated_roles["disabled_roles"])
            role_params = validated_roles["params"]
            fb_conns = tuple(validated_roles["fallback_connections"])
            role_fbs = {k: tuple(v) for k, v in validated_roles["role_fallbacks"].items()}
            on_ex = validated_roles.get("on_llm_exhausted")
        except ValidationError as exc:
            errors.append({"id": "", "reason": str(exc)})

    budget: dict[str, Any] = {}
    limits_rev = raw.get("limits_revision", 0)
    if isinstance(limits_rev, bool) or not isinstance(limits_rev, int) or limits_rev < 0:
        errors.append({"id": "", "reason": "llm.limits_revision は 0 以上の整数である必要があります。"})
        limits_rev = 0
    try:
        budget = llm_profiles.parse_budget(raw.get("budget"), "llm.budget")
    except ValueError as exc:
        errors.append({"id": "", "reason": str(exc)})

    return LoadedSavedLLM(
        tuple(parsed), tuple(raw_conns), revisions, tuple(errors), not errors, valid_indices,
        budget=budget, limits_revision=limits_rev,
        role_connections=role_conns, models=role_models, disabled_roles=disabled_roles,
        params=role_params, fallback_connections=fb_conns, role_fallbacks=role_fbs,
        on_llm_exhausted=on_ex, roles_revision=roles_rev, has_role_settings=has_role_settings,
    )


def maskable_secret_values(api_key: str, headers: Any) -> tuple[str, ...]:
    """``output_masks`` に登録する秘密値を選ぶ（キーは常に登録、追加ヘッダは秘密名または 16 文字以上のみ）。"""
    out = [api_key] if isinstance(api_key, str) and api_key else []
    items = headers.items() if isinstance(headers, Mapping) else (headers or ())
    for name, val in items:
        if isinstance(val, str) and val and (
            url_scope.is_sensitive_query_key(str(name)) or len(val) >= _HEADER_LEAK_MIN_LEN
        ):
            out.append(val)
    return tuple(out)


def saved_secrets_of(conn: Mapping[str, Any]) -> tuple[str, ...]:
    return maskable_secret_values(
        conn["api_key"] if isinstance(conn.get("api_key"), str) else "",
        conn.get("headers") if isinstance(conn.get("headers"), Mapping) else None,
    )


def public_connection_dict(conn: Mapping[str, Any], *, source: str = "saved", readonly: bool = False, shadowed_by: str = "") -> dict[str, Any]:
    """API 応答用の安全な辞書（キー値・ヘッダ値は一切含めない）。"""
    headers = conn.get("headers") if isinstance(conn.get("headers"), Mapping) else {}
    auth = conn.get("auth") if isinstance(conn.get("auth"), Mapping) else {"type": "none", "header": ""}
    enabled, unused = bool(conn.get("enabled", True)), bool(shadowed_by)
    data: dict[str, Any] = {
        "id": str(conn.get("id") or ""), "name": str(conn.get("name") or ""), "provider": str(conn.get("provider") or ""),
        "base_url": url_scope.redact_config_url(str(conn.get("base_url") or "")), "model": str(conn.get("model") or ""),
        "enabled": enabled, "auth": {"type": str(auth.get("type") or "none"), "header": str(auth.get("header") or "")},
        "headers": sorted(str(k) for k in headers), "api_key_set": bool(conn.get("api_key") or conn.get("api_key_set")),
        "api_key_destination": str(conn.get("api_key_destination") or ""), "allow": list(conn.get("allow") or ()),
        "allow_private": bool(conn.get("allow_private", False)), "tls_verify": bool(conn.get("tls_verify", True)),
        "timeout": conn.get("timeout"), "max_retries": conn.get("max_retries"),
        "max_output": conn.get("max_output"), "concurrency": conn.get("concurrency"),
        **{key: conn[key] for key in llm_profiles.LIMIT_KEYS if conn.get(key) is not None},
        "source": source, "readonly": readonly, "active": enabled and not unused, "unused": unused,
    }
    if not readonly:
        data["revision"] = int(conn.get("revision") or 0)
    if shadowed_by:
        label = "環境変数" if shadowed_by == "env" else "設定ファイル（YAML）"
        data.update(shadowed_by=shadowed_by, unused_reason=f"{label}に同じ ID の接続があるため、この保存接続は使われていません。")
    return data


def _readonly_entry(cid: str, name: str, provider: str, base_url: str, model: str, enabled: bool, key_set: bool, source: str) -> dict[str, Any]:
    canon = llm_endpoint.canonical_provider(provider)
    return {
        "id": cid, "name": name, "provider": provider, "base_url": url_scope.redact_config_url(base_url.rstrip("/")),
        "model": model, "enabled": enabled, "auth": default_auth(provider), "headers": [],
        "api_key_set": key_set, "api_key_destination": canonical_origin(base_url),
        "allow": list(llm_gate.OPERATIONS[canon]), "allow_private": False, "tls_verify": True,
        "timeout": None, "max_retries": None, "max_output": None, "concurrency": None,
        "source": source, "readonly": True, "active": enabled, "unused": False,
    }


def operator_connection_owners(
    llm_cfg: Mapping[str, Any] | None,
    environ: Mapping[str, str] | None = None,
    request: Mapping[str, Any] | None = None,
    *,
    request_source: str = "request",
) -> dict[str, str]:
    """運用者（要求/CLI・env・YAML）が所有する接続 ID → 出所の共通判定。

    env の base URL は provider を決めず、実行時と同じく ``openai_compatible`` のときの
    ``WSCAN_LLM_BASE_URL``/``OPENAI_BASE_URL`` と ``claude`` のときの ``ANTHROPIC_BASE_URL``
    だけを効かせる。一覧 API と ``resolve_llm_config`` の双方がこの 1 関数を使う。
    """
    cfg = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    env = environ or {}
    req = request if isinstance(request, Mapping) else {}
    owners: dict[str, str] = {}

    raw_conns = cfg.get("connections") if "connections" in cfg else cfg.get("llm_connections")
    yaml_def_prov = ""
    for item in (raw_conns if isinstance(raw_conns, (list, tuple)) else ()):
        if isinstance(item, Mapping):
            cid = str(item.get("id") or "").strip()
            prov = str(item.get("provider") or "").strip()
            if cid and prov in SAVED_PROVIDERS:
                owners[cid] = "yaml"
                if cid == "default":
                    yaml_def_prov = prov

    cfg_prov = str(cfg.get("provider") if cfg.get("provider") is not None else (cfg.get("llm_provider") or "")).strip()
    cfg_openai_base = str(cfg.get("openai_base_url") or "").strip()
    cfg_ollama_url = str(cfg.get("ollama_url") or "").strip()
    if cfg_prov or cfg_openai_base or cfg_ollama_url:
        owners.setdefault("default", "yaml")

    eff_prov = yaml_def_prov or cfg_prov
    env_openai = (env.get(llm_endpoint.ENV_BASE_URL) or env.get("OPENAI_BASE_URL") or "").strip()
    env_anthropic = (env.get("ANTHROPIC_BASE_URL") or "").strip()
    if eff_prov == llm_endpoint.OPENAI_COMPATIBLE and not cfg_openai_base and env_openai:
        owners["default"] = "env"
    elif llm_endpoint.canonical_provider(eff_prov) == "claude" and env_anthropic:
        owners["default"] = "env"

    if any(req.get(k) not in (None, "") for k in ("provider", "llm", "openai_base_url", "llm_base_url", "ollama_url", "base_url")):
        owners["default"] = request_source

    return owners


def operator_connections(llm_cfg: Mapping[str, Any] | None, environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """env / YAML で定義された読み取り専用接続の一覧（秘密値は含めない）。"""
    cfg, env = (llm_cfg if isinstance(llm_cfg, Mapping) else {}), (environ or {})
    owners = operator_connection_owners(cfg, env)
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    env_openai = (env.get(llm_endpoint.ENV_BASE_URL) or env.get("OPENAI_BASE_URL") or "").strip()
    env_anthropic = (env.get("ANTHROPIC_BASE_URL") or "").strip()
    if owners.get("default") == "env":
        seen.add("default")
        raw_conns_pre = cfg.get("connections") if "connections" in cfg else cfg.get("llm_connections")
        yaml_def_prov = next((
            str(x.get("provider") or "").strip()
            for x in (raw_conns_pre if isinstance(raw_conns_pre, (list, tuple)) else ())
            if isinstance(x, Mapping) and str(x.get("id") or "").strip() == "default"
        ), "")
        eff_prov = yaml_def_prov or str(cfg.get("provider") if cfg.get("provider") is not None else (cfg.get("llm_provider") or "")).strip()
        if eff_prov == llm_endpoint.OPENAI_COMPATIBLE and env_openai:
            out.append(_readonly_entry(
                "default", "環境変数（default）", "openai_compatible", env_openai,
                str(cfg.get("openai_model") or "").strip(),
                True, bool((env.get(llm_endpoint.ENV_API_KEY) or env.get("OPENAI_API_KEY") or "").strip()), "env",
            ))
        elif env_anthropic:
            out.append(_readonly_entry(
                "default", "環境変数（default）", "claude", env_anthropic,
                str(cfg.get("claude_model") or "").strip(),
                True, bool((env.get("ANTHROPIC_API_KEY") or "").strip()), "env",
            ))
    raw_conns = cfg.get("connections") if "connections" in cfg else cfg.get("llm_connections")
    for item in (raw_conns if isinstance(raw_conns, (list, tuple)) else ()):
        if not isinstance(item, Mapping):
            continue
        cid, prov = str(item.get("id") or "").strip(), str(item.get("provider") or "").strip()
        if not cid or cid in seen or prov not in SAVED_PROVIDERS:
            continue
        canon = llm_endpoint.canonical_provider(prov)
        base = str(item.get("base_url") or "").strip() or _DEFAULT_BASES.get(prov, "")
        key_env = str(item.get("api_key_env") or "").strip() or {
            "claude": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY",
            "openai": llm_endpoint.ENV_API_KEY if prov == "openai_compatible" else "OPENAI_API_KEY",
        }.get(canon, "")
        seen.add(cid)
        out.append(_readonly_entry(
            cid, str(item.get("name") or cid), prov, base, str(item.get("model") or "").strip(),
            item.get("enabled", True) is not False, bool(key_env and (env.get(key_env) or "").strip()), "yaml",
        ))
    if owners.get("default") == "yaml" and "default" not in seen:
        prov = str(cfg.get("provider") if cfg.get("provider") is not None else (cfg.get("llm_provider") or "ollama")).strip() or "ollama"
        if prov in SAVED_PROVIDERS:
            canon = llm_endpoint.canonical_provider(prov)
            base = (str(cfg.get("openai_base_url") or "").strip() if canon == "openai"
                    else str(cfg.get("ollama_url") or "").strip() if canon == "ollama" else "") or _DEFAULT_BASES.get(prov, "")
            model = str(cfg.get(f"{canon}_model") or "").strip()
            key_env = {"claude": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY",
                       "openai": llm_endpoint.ENV_API_KEY if prov == "openai_compatible" else "OPENAI_API_KEY"}.get(canon, "")
            seen.add("default")
            out.append(_readonly_entry(
                "default", "設定ファイル（default）", prov, base, model,
                True, bool(key_env and (env.get(key_env) or "").strip()), "yaml",
            ))
    return out


def connection_usage_impacts(
    conn_id: str,
    llm_cfg: Mapping[str, Any] | None = None,
    schedules: list[Mapping[str, Any]] | None = None,
    saved_llm: Mapping[str, Any] | None = None,
) -> list[str]:
    """指定接続の削除・無効化が影響する箇所（非秘密の識別子一覧）。"""
    cfg = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    saved = saved_llm if isinstance(saved_llm, Mapping) else {}
    impacts: list[str] = []
    if conn_id == "default":
        impacts.append("default")
        enabled_scheds = [s for s in (schedules or []) if isinstance(s, Mapping) and s.get("enabled", True)]
        if enabled_scheds:
            impacts.append(f"schedules:{len(enabled_scheds)}")
    for src in (cfg, saved):
        if isinstance(src.get("role_connections"), Mapping):
            for role, cid in sorted(src["role_connections"].items()):
                tag = f"role:{role}"
                if cid == conn_id and tag not in impacts:
                    impacts.append(tag)
        fb = src.get("llm_fallback") if isinstance(src.get("llm_fallback"), Mapping) else src
        if isinstance(fb, Mapping):
            if isinstance(fb.get("fallback_connections"), (list, tuple)) and conn_id in fb["fallback_connections"]:
                if "fallback" not in impacts:
                    impacts.append("fallback")
            if isinstance(fb.get("role_fallbacks"), Mapping):
                for role, cids in sorted(fb["role_fallbacks"].items()):
                    tag = f"role_fallback:{role}"
                    if isinstance(cids, (list, tuple)) and conn_id in cids and tag not in impacts:
                        impacts.append(tag)
    return impacts


def is_external_base_url(provider: str, base_url: str) -> bool:
    return llm_privacy.is_external_destination(provider, base_url)
