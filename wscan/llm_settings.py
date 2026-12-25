"""画面から保存する LLM 接続の形・検証・origin 正規化・読込（純粋関数）。

``output/wscan_settings.json`` の ``llm`` セクションを扱う。秘密（API キー・追加ヘッダ値）は
保存ファイルにのみ置き、公開用の辞書やエラー文には一切含めない。
"""
from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass
from typing import Any, Mapping
from urllib.parse import urlsplit

from . import llm_endpoint, llm_gate, llm_privacy, url_scope

SAVED_PROVIDERS: frozenset[str] = frozenset({
    "ollama", "openai", "openai_compatible", "claude", "gemini",
})
ID_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_GEMINI_MODEL_RE = re.compile(r"^(?!\.{1,2}$)[A-Za-z0-9._-]{1,128}$")

MAX_CONNECTIONS = 20
MAX_HEADERS = 20
MAX_HEADER_NAME_LEN = 64
MAX_HEADER_VALUE_LEN = 4096
MAX_NAME_LEN = 120
MAX_MODEL_LEN = 200
MAX_API_KEY_LEN = 4096

AUTH_TYPES: frozenset[str] = frozenset({"bearer", "header", "none"})
FORBIDDEN_HEADERS: frozenset[str] = frozenset({
    "host", "content-length", "transfer-encoding", "cookie",
    "connection", "upgrade", "te", "trailer",
})
ENV_KEY_FIELDS: frozenset[str] = frozenset({
    "api_key_env", "key_env", "api_key_from_env", "env", "env_var",
})
CONNECTION_INPUT_KEYS: frozenset[str] = frozenset({
    "id", "name", "provider", "base_url", "model", "enabled", "auth", "headers",
    "api_key", "allow", "allow_private", "tls_verify", "timeout", "max_retries",
    "max_output", "concurrency",
})
STORED_CONNECTION_KEYS: frozenset[str] = CONNECTION_INPUT_KEYS | frozenset({
    "api_key_destination", "revision",
})
STORED_TOP_KEYS: frozenset[str] = frozenset({"connections", "revisions"})
DUPLICATE_INPUT_KEYS: frozenset[str] = frozenset({
    "id", "name", "base_url", "copy_secret", "check", "confirm",
})
_CONTENT_FIELDS: tuple[str, ...] = (
    "name", "provider", "base_url", "model", "enabled", "auth", "headers",
    "api_key", "api_key_destination", "allow", "allow_private", "tls_verify",
    "timeout", "max_retries", "max_output", "concurrency",
)
_DEFAULT_PORTS = {"http": 80, "https": 443}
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
    """保存ファイル ``llm`` セクションの読込結果。"""

    connections: tuple[dict[str, Any], ...]
    raw_entries: tuple[Any, ...]
    revisions: Mapping[str, int]
    errors: tuple[dict[str, Any], ...]
    usable: bool


# ── origin 正規化 ────────────────────────────────────────────────────────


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
    # IPv4 は末尾ドットを付けない形で確定する。
    try:
        return str(ipaddress.IPv4Address(low))
    except ValueError:
        pass
    # FQDN の末尾ドット 1 つは同一ホストとして扱う（二重ドットや IPv4 末尾ドットは拒否）。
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
    if not normalized or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", normalized):
        return None
    return normalized


def origin_parts(url: str) -> tuple[str, str, int] | None:
    """``(scheme, 正規化ホスト, 実効ポート)`` を返す。不正なら ``None``。

    host の大小・既定 port・末尾ドット・IPv6 の表記差を吸収する。
    """
    if not isinstance(url, str):
        return None
    text = url.strip()
    if not text or any(not c.isprintable() or c.isspace() for c in text):
        return None
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None
    host = _normalize_host(parts.hostname)
    if not host:
        return None
    return scheme, host, port or _DEFAULT_PORTS[scheme]


def canonical_origin(url: str) -> str:
    """比較・保存用の正規化 origin（``scheme://host[:port]``）。不正なら空文字。"""
    parts = origin_parts(url)
    if parts is None:
        return ""
    scheme, host, port = parts
    shown_host = f"[{host}]" if ":" in host else host
    return (f"{scheme}://{shown_host}" if port == _DEFAULT_PORTS[scheme]
            else f"{scheme}://{shown_host}:{port}")


def same_origin(left: str, right: str) -> bool:
    """2 つの URL が同じ origin か（大小・既定 port・末尾ドット・IPv6 表記差を同一視）。"""
    a, b = origin_parts(left), origin_parts(right)
    return a is not None and a == b


# ── 単項目検証 ────────────────────────────────────────────────────────────


def _reject_env_and_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str]) -> None:
    for key in raw:
        if not isinstance(key, str):
            raise ValidationError("キー名は文字列で指定してください。")
        if key in ENV_KEY_FIELDS or key.endswith("_env"):
            raise ValidationError("画面で保存する接続では環境変数名（api_key_env 等）を指定できません。")
        if key not in allowed:
            raise ValidationError(f"受け付けない項目が含まれています: {key}")


def _check_printable_str(value: Any, label: str, *, max_len: int, strip: bool = True) -> str:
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
    text = _check_printable_str(raw, "base_url", max_len=2048)
    if llm_gate.unsafe_url(text):
        raise ValidationError("base_url に使用できない形式（userinfo・..・%2e・%2f・\\ 等）が含まれています。")
    try:
        parts = urlsplit(text)
        parts.port
    except ValueError as exc:
        raise ValidationError("base_url の URL 形式が正しくありません。") from exc
    if parts.query or parts.fragment or parts.username is not None or parts.password is not None:
        raise ValidationError("base_url には認証情報・クエリ・フラグメントを含められません。")
    if origin_parts(text) is None:
        raise ValidationError("base_url は有効な http(s) URL を指定してください。")
    return text.rstrip("/")


def default_auth(provider: str) -> dict[str, str]:
    canon = llm_endpoint.canonical_provider(provider)
    if canon == "openai":
        return {"type": "bearer", "header": ""}
    if canon == "claude":
        return {"type": "header", "header": "x-api-key"}
    if canon == "gemini":
        return {"type": "header", "header": "x-goog-api-key"}
    return {"type": "none", "header": ""}


def default_allow(provider: str) -> list[str]:
    canon = llm_endpoint.canonical_provider(provider)
    return [llm_gate.INFERENCE[canon]]


def validate_header_name(raw: Any, *, label: str = "ヘッダ名") -> str:
    if not isinstance(raw, str):
        raise ValidationError(f"{label} は文字列で指定してください。")
    if not (1 <= len(raw) <= MAX_HEADER_NAME_LEN) or not _HEADER_NAME_RE.fullmatch(raw):
        raise ValidationError(f"{label} は 1〜{MAX_HEADER_NAME_LEN} 文字の有効な HTTP ヘッダ名で指定してください。")
    low = raw.lower()
    if low in FORBIDDEN_HEADERS or low.startswith("proxy-"):
        raise ValidationError(f"{label} に禁止ヘッダ（{low}）は指定できません。")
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
    header_raw = raw.get("header", "")
    if header_raw is None:
        header_raw = ""
    if auth_type == "header":
        header = validate_header_name(header_raw, label="auth.header")
        return {"type": "header", "header": header}
    if not isinstance(header_raw, str) or header_raw != "":
        raise ValidationError("auth.header は auth.type が header のときだけ指定できます。")
    return {"type": auth_type, "header": ""}


def validate_allow(raw: Any, provider: str) -> list[str]:
    canon = llm_endpoint.canonical_provider(provider)
    allowed_set = llm_gate.OPERATIONS[canon]
    if raw is None:
        return default_allow(provider)
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ValidationError("allow は操作名（文字列）の配列で指定してください。")
    out: list[str] = []
    for op in raw:
        if op not in allowed_set:
            raise ValidationError(f"allow にこの provider で未対応の操作が含まれています: {op}")
        if op not in out:
            out.append(op)
    return out


def _validate_optional_number(raw: Any, label: str, *, low: float, high: float, integer: bool) -> Any:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValidationError(f"{label} は数値で指定してください。")
    try:
        finite = math.isfinite(raw)
    except OverflowError:
        finite = False
    if not finite or (integer and raw != int(raw)) or not (low <= raw <= high):
        kind = "整数" if integer else "数値"
        raise ValidationError(f"{label} は {low:g} から {high:g} の{kind}で指定してください。")
    return int(raw) if integer else float(raw)


def _validate_bool(raw: Any, label: str, default: bool) -> bool:
    if raw is None:
        return default
    if not isinstance(raw, bool):
        raise ValidationError(f"{label} は true か false で指定してください。")
    return raw


def _validate_headers(
    raw: Any,
    auth: Mapping[str, str],
    *,
    existing_headers: Mapping[str, str] | None = None,
    origin_changed: bool = False,
) -> dict[str, str]:
    if raw is None:
        if existing_headers:
            if origin_changed:
                raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
            return dict(existing_headers)
        return {}
    if not isinstance(raw, Mapping):
        raise ValidationError("headers はオブジェクトで指定してください。")
    if len(raw) > MAX_HEADERS:
        raise ValidationError(f"headers は最大 {MAX_HEADERS} 個までです。")

    existing_ci = {k.lower(): v for k, v in (existing_headers or {}).items()}
    seen: set[str] = set()
    out: dict[str, str] = {}
    for name_raw, val_raw in raw.items():
        name = validate_header_name(name_raw, label="headers のキー")
        low = name.lower()
        if low in seen:
            raise ValidationError(f"headers に大文字小文字だけが異なる重複ヘッダがあります: {low}")
        if auth["type"] == "bearer" and low == "authorization":
            raise ValidationError("auth.type が bearer のとき headers に Authorization は指定できません。")
        if auth["type"] == "header" and low == auth["header"].lower():
            raise ValidationError("auth.header と同じ名前のヘッダを headers には指定できません。")
        seen.add(low)
        if val_raw is None or val_raw == "":
            if low in existing_ci and existing_ci[low] != "":
                if origin_changed:
                    raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
                out[name] = existing_ci[low]
                continue
            raise ValidationError(f"headers の値（{name}）が空です。")
        if not isinstance(val_raw, str) or any(not c.isprintable() for c in val_raw):
            raise ValidationError(f"headers の値（{name}）に制御文字・改行は使えません。")
        if len(val_raw) > MAX_HEADER_VALUE_LEN:
            raise ValidationError(f"headers の値（{name}）は {MAX_HEADER_VALUE_LEN} 文字以内にしてください。")
        out[name] = val_raw
    return out


def _validate_api_key(raw: Any) -> str:
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str) or any(not c.isprintable() for c in raw):
        raise ValidationError("api_key は制御文字・改行を含まない文字列で指定してください。")
    if len(raw) > MAX_API_KEY_LEN:
        raise ValidationError(f"api_key は {MAX_API_KEY_LEN} 文字以内で指定してください。")
    return raw


def _validate_model(raw: Any, provider: str) -> str:
    if raw is None or raw == "":
        return ""
    model = _check_printable_str(raw, "model", max_len=MAX_MODEL_LEN)
    if model and llm_endpoint.canonical_provider(provider) == "gemini":
        if not _GEMINI_MODEL_RE.fullmatch(model):
            raise ValidationError("gemini の model は [A-Za-z0-9._-] の 1〜128 文字（. / .. 不可）で指定してください。")
    return model


def build_saved_connection(
    payload: Mapping[str, Any],
    *,
    existing: Mapping[str, Any] | None = None,
    high_water_revision: int = 0,
    path_id: str | None = None,
) -> dict[str, Any]:
    """作成・更新要求を検証し、保存用の辞書を組み立てる。"""
    if not isinstance(payload, Mapping):
        raise ValidationError("接続設定はオブジェクトで指定してください。")
    allowed = CONNECTION_INPUT_KEYS | ({"revision"} if existing is not None else frozenset())
    _reject_env_and_unknown_keys(payload, allowed)

    if existing is None:
        conn_id = validate_connection_id(payload.get("id"))
    else:
        conn_id = validate_connection_id(path_id if path_id is not None else existing.get("id"))
        if "id" in payload and payload["id"] != conn_id:
            raise ValidationError("URL と本文の id が一致しません。")

    provider = validate_provider(payload.get("provider", existing["provider"] if existing else None))
    base_url = validate_base_url(
        payload.get("base_url") if "base_url" in payload else (existing["base_url"] if existing else None),
        provider,
    )
    name_raw = payload.get("name") if "name" in payload else (existing["name"] if existing else "")
    name = "" if name_raw is None else _check_printable_str(name_raw, "name", max_len=MAX_NAME_LEN)
    model_raw = payload.get("model") if "model" in payload else (existing["model"] if existing else "")
    model = _validate_model(model_raw, provider)
    enabled = _validate_bool(
        payload.get("enabled") if "enabled" in payload else (existing["enabled"] if existing else True),
        "enabled", True,
    )
    auth = validate_auth(
        payload.get("auth") if "auth" in payload else (existing["auth"] if existing else None),
        provider,
    )
    if "allow" in payload:
        allow = validate_allow(payload.get("allow"), provider)
    elif existing is not None and llm_endpoint.canonical_provider(existing["provider"]) == llm_endpoint.canonical_provider(provider):
        allow = list(existing["allow"])
    else:
        allow = default_allow(provider)

    allow_private = _validate_bool(
        payload.get("allow_private") if "allow_private" in payload else (existing["allow_private"] if existing else False),
        "allow_private", False,
    )
    tls_verify = _validate_bool(
        payload.get("tls_verify") if "tls_verify" in payload else (existing["tls_verify"] if existing else True),
        "tls_verify", True,
    )
    timeout = _validate_optional_number(
        payload.get("timeout") if "timeout" in payload else (existing["timeout"] if existing else None),
        "timeout", low=1, high=600, integer=False,
    )
    max_retries = _validate_optional_number(
        payload.get("max_retries") if "max_retries" in payload else (existing["max_retries"] if existing else None),
        "max_retries", low=0, high=10, integer=True,
    )
    max_output = _validate_optional_number(
        payload.get("max_output") if "max_output" in payload else (existing["max_output"] if existing else None),
        "max_output", low=1, high=1_000_000, integer=True,
    )
    concurrency = _validate_optional_number(
        payload.get("concurrency") if "concurrency" in payload else (existing["concurrency"] if existing else None),
        "concurrency", low=1, high=64, integer=True,
    )

    origin_changed = existing is not None and not same_origin(existing["base_url"], base_url)
    auth_changed = existing is not None and (
        existing["auth"]["type"] != auth["type"]
        or existing["auth"]["header"].lower() != auth["header"].lower()
    )

    headers = _validate_headers(
        payload.get("headers") if "headers" in payload else None,
        auth,
        existing_headers=existing["headers"] if existing else None,
        origin_changed=origin_changed,
    )

    new_key = _validate_api_key(payload.get("api_key"))
    if auth["type"] == "none":
        if new_key:
            raise ValidationError("auth.type が none のときは api_key を設定できません。")
        api_key = ""
    elif new_key:
        api_key = new_key
    elif existing is not None and existing.get("api_key"):
        if origin_changed:
            raise ValidationError("送り先が変わるため、API キーと値のあるヘッダを入れ直してください。")
        if auth_changed:
            raise ValidationError("認証方式または認証ヘッダ名が変わるため、API キーを入れ直してください。")
        api_key = existing["api_key"]
    else:
        api_key = ""

    # キーまたは追加ヘッダ値がある場合は送り先の正規化 origin へ固定する。
    api_key_destination = canonical_origin(base_url) if (api_key or headers) else ""

    candidate = {
        "id": conn_id,
        "name": name,
        "provider": provider,
        "base_url": base_url,
        "model": model,
        "enabled": enabled,
        "auth": auth,
        "headers": headers,
        "api_key": api_key,
        "api_key_destination": api_key_destination,
        "allow": allow,
        "allow_private": allow_private,
        "tls_verify": tls_verify,
        "timeout": timeout,
        "max_retries": max_retries,
        "max_output": max_output,
        "concurrency": concurrency,
    }
    if existing is None:
        rev = max(int(high_water_revision or 0), 0) + 1
    else:
        changed = any(candidate[f] != existing.get(f) for f in _CONTENT_FIELDS)
        prev = int(existing.get("revision") or 0)
        rev = max(prev, int(high_water_revision or 0)) + 1 if changed else prev
    candidate["revision"] = rev
    return candidate


# ── 保存ファイルの読込と公開整形 ────────────────────────────────────────


def _validate_stored_entry(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValidationError("接続エントリがオブジェクトではありません。")
    _reject_env_and_unknown_keys(raw, STORED_CONNECTION_KEYS)
    rev = raw.get("revision")
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 1:
        raise ValidationError("revision が 1 以上の整数ではありません。")
    # 必須項目をそのまま検証（api_key_destination 除く）
    stripped = {k: v for k, v in raw.items() if k not in ("revision", "api_key_destination")}
    parsed = build_saved_connection(stripped)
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


def load_saved_llm(raw: Any) -> LoadedSavedLLM:
    """``wscan_settings.json`` の ``llm`` を読む。不正な接続も黙って捨てず理由を残す。"""
    if raw is None or raw == {}:
        return LoadedSavedLLM((), (), {}, (), True)
    if not isinstance(raw, Mapping):
        return LoadedSavedLLM((), (), {}, ({"id": "", "reason": "llm 設定がオブジェクトではありません。"},), False)

    errors: list[dict[str, Any]] = []
    for key in raw:
        if key not in STORED_TOP_KEYS:
            errors.append({"id": "", "reason": f"未対応の llm 設定項目が含まれています: {key}"})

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
                    errors.append({"id": str(k) if isinstance(k, str) else "", "reason": "llm.revisions に不正な値があります。"})

    raw_conns = raw.get("connections", [])
    if not isinstance(raw_conns, list):
        errors.append({"id": "", "reason": "llm.connections が配列ではありません。"})
        return LoadedSavedLLM((), (), revisions, tuple(errors), False)

    parsed: list[dict[str, Any]] = []
    seen: set[str] = set()
    if len(raw_conns) > MAX_CONNECTIONS:
        errors.append({"id": "", "reason": f"保存接続が上限（{MAX_CONNECTIONS} 件）を超えています。"})

    for idx, item in enumerate(raw_conns):
        entry_id = item.get("id") if isinstance(item, Mapping) and isinstance(item.get("id"), str) else ""
        try:
            conn = _validate_stored_entry(item)
        except ValidationError as exc:
            errors.append({"id": entry_id, "index": idx, "reason": str(exc)})
            continue
        if conn["id"] in seen:
            errors.append({"id": conn["id"], "index": idx, "reason": "同じ id の保存接続が重複しています。"})
            continue
        seen.add(conn["id"])
        revisions[conn["id"]] = max(revisions.get(conn["id"], 0), conn["revision"])
        parsed.append(conn)

    return LoadedSavedLLM(tuple(parsed), tuple(raw_conns), revisions, tuple(errors), not errors)


def saved_secrets_of(conn: Mapping[str, Any]) -> tuple[str, ...]:
    """1 接続が持つ秘密値（API キーと全ヘッダ値）。伏せ込み登録にだけ使う。"""
    values: list[str] = []
    key = conn.get("api_key")
    if isinstance(key, str) and key:
        values.append(key)
    headers = conn.get("headers")
    if isinstance(headers, Mapping):
        for val in headers.values():
            if isinstance(val, str) and val:
                values.append(val)
    return tuple(values)


def public_connection_dict(
    conn: Mapping[str, Any],
    *,
    source: str = "saved",
    readonly: bool = False,
    shadowed_by: str = "",
) -> dict[str, Any]:
    """API 応答用の安全な辞書（キー値・ヘッダ値は一切含めない）。"""
    headers = conn.get("headers") if isinstance(conn.get("headers"), Mapping) else {}
    auth = conn.get("auth") if isinstance(conn.get("auth"), Mapping) else {"type": "none", "header": ""}
    base_url = url_scope.redact_config_url(str(conn.get("base_url") or ""))
    enabled = bool(conn.get("enabled", True))
    unused = bool(shadowed_by)
    data: dict[str, Any] = {
        "id": str(conn.get("id") or ""),
        "name": str(conn.get("name") or ""),
        "provider": str(conn.get("provider") or ""),
        "base_url": base_url,
        "model": str(conn.get("model") or ""),
        "enabled": enabled,
        "auth": {"type": str(auth.get("type") or "none"), "header": str(auth.get("header") or "")},
        "headers": sorted(str(k) for k in headers),
        "api_key_set": bool(conn.get("api_key") or conn.get("api_key_set")),
        "api_key_destination": str(conn.get("api_key_destination") or ""),
        "allow": list(conn.get("allow") or ()),
        "allow_private": bool(conn.get("allow_private", False)),
        "tls_verify": bool(conn.get("tls_verify", True)),
        "timeout": conn.get("timeout"),
        "max_retries": conn.get("max_retries"),
        "max_output": conn.get("max_output"),
        "concurrency": conn.get("concurrency"),
        "source": source,
        "readonly": readonly,
        "active": enabled and not unused,
        "unused": unused,
    }
    if not readonly:
        data["revision"] = int(conn.get("revision") or 0)
    if shadowed_by:
        origin_label = "環境変数" if shadowed_by == "env" else "設定ファイル（YAML）"
        data["shadowed_by"] = shadowed_by
        data["unused_reason"] = f"{origin_label}に同じ ID の接続があるため、この保存接続は使われていません。"
    return data


# ── env / YAML の読み取り専用接続 ───────────────────────────────────────


def operator_connections(llm_cfg: Mapping[str, Any] | None, environ: Mapping[str, str] | None = None) -> list[dict[str, Any]]:
    """env / YAML で定義された読み取り専用接続の一覧（秘密値は含めない）。"""
    cfg = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    env = environ if environ is not None else {}
    out: list[dict[str, Any]] = []
    seen: set[str] = set()

    # 1. env の接続先指定（WSCAN_LLM_BASE_URL / OPENAI_BASE_URL / ANTHROPIC_BASE_URL）
    env_openai_base = (env.get(llm_endpoint.ENV_BASE_URL) or env.get("OPENAI_BASE_URL") or "").strip()
    env_anthropic_base = (env.get("ANTHROPIC_BASE_URL") or "").strip()
    if env_openai_base:
        seen.add("default")
        out.append({
            "id": "default", "name": "環境変数（default）", "provider": "openai_compatible",
            "base_url": url_scope.redact_config_url(env_openai_base.rstrip("/")),
            "model": (env.get(llm_endpoint.ENV_MODEL) or "").strip(),
            "enabled": True, "auth": {"type": "bearer", "header": ""}, "headers": [],
            "api_key_set": bool((env.get(llm_endpoint.ENV_API_KEY) or env.get("OPENAI_API_KEY") or "").strip()),
            "api_key_destination": canonical_origin(env_openai_base),
            "allow": list(llm_gate.OPERATIONS["openai"]),
            "allow_private": False, "tls_verify": True,
            "timeout": None, "max_retries": None, "max_output": None, "concurrency": None,
            "source": "env", "readonly": True, "active": True, "unused": False,
        })
    elif env_anthropic_base:
        seen.add("default")
        out.append({
            "id": "default", "name": "環境変数（default）", "provider": "claude",
            "base_url": url_scope.redact_config_url(env_anthropic_base.rstrip("/")),
            "model": "", "enabled": True, "auth": {"type": "header", "header": "x-api-key"},
            "headers": [], "api_key_set": bool((env.get("ANTHROPIC_API_KEY") or "").strip()),
            "api_key_destination": canonical_origin(env_anthropic_base),
            "allow": list(llm_gate.OPERATIONS["claude"]),
            "allow_private": False, "tls_verify": True,
            "timeout": None, "max_retries": None, "max_output": None, "concurrency": None,
            "source": "env", "readonly": True, "active": True, "unused": False,
        })

    # 2. YAML の明示 connections
    raw_conns = cfg.get("connections") if "connections" in cfg else cfg.get("llm_connections")
    if isinstance(raw_conns, (list, tuple)):
        for item in raw_conns:
            if not isinstance(item, Mapping):
                continue
            cid = str(item.get("id") or "").strip()
            prov = str(item.get("provider") or "").strip()
            if not cid or cid in seen or prov not in SAVED_PROVIDERS:
                continue
            canon = llm_endpoint.canonical_provider(prov)
            base = str(item.get("base_url") or "").strip() or _DEFAULT_BASES.get(prov, "")
            key_env = str(item.get("api_key_env") or "").strip()
            if not key_env:
                key_env = {"claude": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY",
                           "openai": llm_endpoint.ENV_API_KEY if prov == "openai_compatible" else "OPENAI_API_KEY"}.get(canon, "")
            enabled = item.get("enabled", True) is not False
            seen.add(cid)
            out.append({
                "id": cid, "name": str(item.get("name") or cid), "provider": prov,
                "base_url": url_scope.redact_config_url(base.rstrip("/")),
                "model": str(item.get("model") or "").strip(),
                "enabled": enabled, "auth": default_auth(prov), "headers": [],
                "api_key_set": bool(key_env and (env.get(key_env) or "").strip()),
                "api_key_destination": canonical_origin(base),
                "allow": list(llm_gate.OPERATIONS[canon]),
                "allow_private": False, "tls_verify": True,
                "timeout": None, "max_retries": None, "max_output": None, "concurrency": None,
                "source": "yaml", "readonly": True, "active": enabled, "unused": False,
            })
    return out


def connection_usage_impacts(
    conn_id: str,
    llm_cfg: Mapping[str, Any] | None = None,
    schedules: list[Mapping[str, Any]] | None = None,
) -> list[str]:
    """指定接続の削除・無効化が影響する箇所（非秘密の識別子一覧）。"""
    cfg = llm_cfg if isinstance(llm_cfg, Mapping) else {}
    impacts: list[str] = []
    if conn_id == "default":
        impacts.append("default")
        enabled_scheds = [s for s in (schedules or []) if isinstance(s, Mapping) and s.get("enabled", True)]
        if enabled_scheds:
            impacts.append(f"schedules:{len(enabled_scheds)}")
    role_conns = cfg.get("role_connections")
    if isinstance(role_conns, Mapping):
        for role, cid in sorted(role_conns.items()):
            if cid == conn_id:
                impacts.append(f"role:{role}")
    fb = cfg.get("llm_fallback") if isinstance(cfg.get("llm_fallback"), Mapping) else cfg
    fb_conns = fb.get("fallback_connections") if isinstance(fb, Mapping) else None
    if isinstance(fb_conns, (list, tuple)) and conn_id in fb_conns:
        impacts.append("fallback")
    role_fb = fb.get("role_fallbacks") if isinstance(fb, Mapping) else None
    if isinstance(role_fb, Mapping):
        for role, cids in sorted(role_fb.items()):
            if isinstance(cids, (list, tuple)) and conn_id in cids:
                impacts.append(f"role_fallback:{role}")
    return impacts


def is_external_base_url(provider: str, base_url: str) -> bool:
    """確認対象の外部送信先か（純粋）。"""
    return llm_privacy.is_external_destination(provider, base_url)
